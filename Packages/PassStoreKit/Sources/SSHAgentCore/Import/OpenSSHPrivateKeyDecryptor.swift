import Darwin

/// A passphrase for an encrypted key file, held as bytes this package zeroes when the last
/// reference goes away. OpenSSH uses the passphrase's bytes as typed (UTF-8 from a terminal),
/// without normalisation, so callers pass the same bytes.
public final class SSHKeyPassphrase: Sendable {
    let bytes: SensitiveBytes

    /// Takes the bytes and zeroes `source`.
    public init(wiping source: inout [UInt8]) {
        bytes = SensitiveBytes(source)
        wipe(&source)
    }

    /// Copies the bytes; the caller remains responsible for `buffer`.
    public init(copying buffer: UnsafeRawBufferPointer) {
        bytes = SensitiveBytes(buffer)
    }

    public var isEmpty: Bool { bytes.count == 0 }
}

/// Why an encrypted key could not be decrypted.
public enum SSHKeyDecryptionError: Error, Hashable, Sendable {
    /// The passphrase is wrong or the encrypted data is damaged. The two are deliberately not
    /// told apart: both show up as the check integers differing, a GCM tag that does not
    /// verify, or a private section that does not parse. An empty passphrase is also refused
    /// this way, as OpenSSH does.
    case wrongPassphraseOrCorrupted
    /// A cipher this package does not decrypt, by its name in the file (for example
    /// `chacha20-poly1305@openssh.com`, or `3des-cbc`). Re-encrypting the file with
    /// `ssh-keygen -p -Z aes256-ctr` makes it importable.
    case unsupportedCipher(String)
    /// A KDF other than `bcrypt`, by its name in the file.
    case unsupportedKDF(String)
    /// A `bcrypt` round count of 0, or above `OpenSSHPrivateKeyDecryptor.maximumRounds`.
    case roundsOutOfRange(UInt32)
    /// The key in the file is of a type or size this package does not handle, as read from
    /// the unencrypted public key (so before any work on the passphrase).
    case unsupportedKey(SSHKeyError)
    /// The task was cancelled during key derivation.
    case cancelled
}

/// Decrypts passphrase-protected `openssh-key-v1` files: `bcrypt_pbkdf` derives the cipher's
/// key and IV from the passphrase, the private section is decrypted, and the plaintext goes
/// through the same checks as an unencrypted key (`parsePrivateSection`).
///
/// Everything cheap is checked before deriving the key: cipher, KDF, rounds, key type, and the
/// section's length against the cipher's block and tag sizes. The derived key and IV and the
/// plaintext are zeroed before returning.
public enum OpenSSHPrivateKeyDecryptor {
    /// The highest `bcrypt` round count accepted.
    ///
    /// Older `ssh-keygen` releases default to 16 rounds; 10.5 writes 24 (`-a` changes it). Each round costs one `bcrypt_hash` per 32 bytes of key and IV, so two
    /// for every supported cipher. Measured on an Apple M3 Pro for the 48 bytes of
    /// `aes256-ctr`: about 5.7 ms per round in a release build (23 ms in a debug build), so 24
    /// rounds take ~140 ms and 1024 rounds ~5.6 s, the same as `ssh-keygen -y` 10.5 takes on
    /// that key. 1024 is over 40 times the default, so a key someone really protected with
    /// many rounds still imports. A hostile file asking for up to `UInt32.max` rounds would
    /// otherwise keep a core busy for months. The derivation also stops within one
    /// `bcrypt_hash` (a few milliseconds) when its task is cancelled.
    public static let maximumRounds: UInt32 = 1024

    /// Decrypts `encrypted` with `passphrase`. CPU-bound for tens of milliseconds to seconds,
    /// so it always runs on the concurrent executor, never on the caller's actor; cancelling
    /// the calling task stops the key derivation within a few milliseconds.
    @concurrent
    public static func decrypt(
        _ encrypted: EncryptedOpenSSHPrivateKey,
        passphrase: SSHKeyPassphrase
    ) async throws(SSHKeyDecryptionError) -> (key: SSHPrivateKey, comment: [UInt8]) {
        try decryptSynchronously(encrypted, passphrase: passphrase, shouldCancel: { Task.isCancelled })
    }

    static func decryptSynchronously(
        _ encrypted: EncryptedOpenSSHPrivateKey,
        passphrase: SSHKeyPassphrase,
        shouldCancel: () -> Bool
    ) throws(SSHKeyDecryptionError) -> (key: SSHPrivateKey, comment: [UInt8]) {
        guard let cipher = OpenSSHCipher.named(encrypted.cipherName) else {
            throw .unsupportedCipher(encrypted.cipherName)
        }
        let salt: [UInt8], rounds: UInt32
        switch encrypted.kdf {
        case let .bcrypt(bcryptSalt, bcryptRounds): (salt, rounds) = (bcryptSalt, bcryptRounds)
        case let .other(name, _): throw .unsupportedKDF(name)
        }
        guard rounds >= 1, rounds <= maximumRounds else { throw .roundsOutOfRange(rounds) }
        let publicKey: SSHPublicKey
        if let parsed = encrypted.publicKey {
            publicKey = parsed
        } else {
            do {
                publicKey = try SSHPublicKey(blob: encrypted.publicKeyBlob.blob)
            } catch {
                throw .unsupportedKey(error)
            }
        }
        // An RSA key outside the D9 range would decrypt and then fail as a private key, which
        // must not read as a wrong passphrase.
        if let bits = publicKey.rsaModulusBits, !publicKey.isSupportedForSigning {
            throw .unsupportedKey(.rsaKeySizeOutOfRange(bits: bits))
        }
        // Structure first, so a damaged file fails before the passphrase costs anything.
        guard !salt.isEmpty, salt.count <= BcryptPBKDF.maximumSaltLength,
              encrypted.encryptedSection.count >= cipher.blockSize,
              encrypted.encryptedSection.count % cipher.blockSize == 0,
              encrypted.trailer.count == cipher.tagLength,
              !passphrase.isEmpty
        else { throw .wrongPassphraseOrCorrupted }

        let derived = passphrase.bytes.withUnsafeBytes { secret in
            salt.withUnsafeBytes { saltBytes in
                Result { () throws(BcryptPBKDFError) in
                    try BcryptPBKDF.deriveKey(
                        passphrase: secret, salt: saltBytes, rounds: rounds,
                        keyLength: cipher.keyLength + cipher.ivLength, shouldCancel: shouldCancel
                    )
                }
            }
        }
        let keyAndIV: SensitiveBytes
        switch derived {
        case let .success(bytes): keyAndIV = bytes
        case .failure(.cancelled): throw .cancelled
        case .failure(.invalidParameters): throw .wrongPassphraseOrCorrupted
        }

        guard var plaintext = keyAndIV.withUnsafeBytes({
            cipher.decrypt(encrypted.encryptedSection, tag: encrypted.trailer, keyAndIV: $0)
        }) else { throw .wrongPassphraseOrCorrupted }
        defer { wipe(&plaintext) }

        do {
            return try OpenSSHPrivateKeyParser.parsePrivateSection(plaintext, blockSize: cipher.blockSize, expectedPublicKey: publicKey)
        } catch {
            throw .wrongPassphraseOrCorrupted
        }
    }
}
