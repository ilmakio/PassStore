import Foundation

/// Why a private key file was refused.
public enum SSHKeyImportError: Error, Hashable, Sendable {
    /// The input is larger than `OpenSSHPrivateKeyParser.maximumInputLength`.
    case inputTooLarge(byteCount: Int)
    /// No `-----BEGIN OPENSSH PRIVATE KEY-----` armor, bad Base64, or a wrong magic.
    case notOpenSSHFormat
    case malformed(SSHWireError)
    /// The file holds a number of keys other than one.
    case unsupportedKeyCount(UInt32)
    /// Unencrypted files must say `none` for both cipher and KDF, with empty KDF options.
    case inconsistentEncryptionHeader
    /// The private section's two check integers differ (for an encrypted key: a wrong
    /// passphrase).
    case checkIntegerMismatch
    /// The private section is not padded with 1, 2, 3, … to the cipher's block size.
    case invalidPadding
    /// The key type inside the private section differs from the public key in the header.
    case publicKeyMismatch
    case key(SSHKeyError)
}

/// The cipher and KDF of an encrypted key, as named in its header, and its encrypted bytes:
/// everything `OpenSSHPrivateKeyDecryptor.decrypt` needs besides the passphrase.
public struct EncryptedOpenSSHPrivateKey: Hashable, Sendable {
    public enum KDF: Hashable, Sendable {
        /// `bcrypt` with its salt and round count (`PROTOCOL.key` §2).
        case bcrypt(salt: [UInt8], rounds: UInt32)
        /// Any other KDF, with its raw options.
        case other(name: String, options: [UInt8])
    }

    /// The cipher name, for example `aes256-ctr` (the `ssh-keygen` default) or
    /// `aes256-gcm@openssh.com`.
    public let cipherName: String
    public let kdf: KDF
    /// The public key from the unencrypted header, when it is of a supported type.
    public let publicKey: SSHPublicKey?
    /// The header's public key blob, whatever its type.
    public let publicKeyBlob: SSHKeyBlob
    /// The still-encrypted private section (for AEAD ciphers, followed by its tag).
    public let encryptedSection: [UInt8]
    /// Bytes after the encrypted section: empty, or the AEAD tag for ciphers that have one.
    public let trailer: [UInt8]
}

/// The result of reading an OpenSSH private key file.
public enum OpenSSHPrivateKeyFile: Sendable {
    case unencrypted(key: SSHPrivateKey, comment: [UInt8])
    /// A passphrase-protected key: cipher, KDF and the encrypted bytes. Decrypt it with
    /// `OpenSSHPrivateKeyDecryptor.decrypt`, which checks the plaintext like an unencrypted key.
    case encrypted(EncryptedOpenSSHPrivateKey)
}

/// What an OpenSSH private key file's unencrypted header says, read without touching its
/// private section (`OpenSSHPrivateKeyParser.header`). Nothing here is checked against the
/// private section: `parse` does that.
public struct OpenSSHPrivateKeyHeader: Hashable, Sendable {
    /// The public key, when it is of a supported type.
    public let publicKey: SSHPublicKey?
    /// Whether the private section is passphrase-protected.
    public let isEncrypted: Bool
}

/// Reads `openssh-key-v1` private keys (`PROTOCOL.key`), the format `ssh-keygen` writes by
/// default.
///
/// Every structural rule is checked: magic, one key, `none`/`none` for unencrypted keys, equal
/// check integers, the 1, 2, 3, … padding to the block size, no trailing bytes, the private
/// key's type and public half equal to the header's public key, and the per-type consistency
/// checks of `SSHPrivateKey`. Intermediate buffers that held private material are zeroed.
public enum OpenSSHPrivateKeyParser {
    public static let maximumInputLength = 64 * 1024
    static let magic = Array("openssh-key-v1".utf8) + [0]
    static let beginMarker = "-----BEGIN OPENSSH PRIVATE KEY-----"
    static let endMarker = "-----END OPENSSH PRIVATE KEY-----"
    /// The block size of cipher `none`.
    static let unencryptedBlockSize = 8

    /// Parses the armored text form.
    public static func parse(armored text: some StringProtocol) throws(SSHKeyImportError) -> OpenSSHPrivateKeyFile {
        var bytes = try binary(armored: text)
        defer { wipe(&bytes) }
        return try parse(binary: bytes)
    }

    /// Reads only the header of the armored text form: the public key and whether the key is
    /// encrypted. The private section is skipped, not decoded.
    public static func header(armored text: some StringProtocol) throws(SSHKeyImportError) -> OpenSSHPrivateKeyHeader {
        var bytes = try binary(armored: text)
        defer { wipe(&bytes) }
        return try header(binary: bytes)
    }

    /// Reads only the header of the binary form, with the same header rules as `parse`.
    public static func header(binary bytes: [UInt8]) throws(SSHKeyImportError) -> OpenSSHPrivateKeyHeader {
        guard bytes.count <= maximumInputLength else { throw .inputTooLarge(byteCount: bytes.count) }
        guard bytes.starts(with: magic) else { throw .notOpenSSHFormat }
        var reader = SSHWireReader(bytes[magic.count...])
        let (cipher, kdfName, kdfOptions, count, publicBlob) = try importing { () throws(SSHWireError) in
            let cipher = try reader.readText(maximumLength: 64)
            let kdf = try reader.readText(maximumLength: 64)
            let kdfOptions = Array(try reader.readString(maximumLength: 1024))
            let count = try reader.readUInt32()
            let publicBlob = try SSHKeyBlob(Array(try reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength)))
            return (cipher, kdf, kdfOptions, count, publicBlob)
        }
        guard count == 1 else { throw .unsupportedKeyCount(count) }
        if cipher == "none" {
            guard kdfName == "none", kdfOptions.isEmpty else { throw .inconsistentEncryptionHeader }
        } else {
            guard kdfName != "none" else { throw .inconsistentEncryptionHeader }
        }
        return OpenSSHPrivateKeyHeader(publicKey: try? SSHPublicKey(blob: publicBlob.blob), isEncrypted: cipher != "none")
    }

    /// The Base64-decoded armor body. The caller zeroes it.
    private static func binary(armored text: some StringProtocol) throws(SSHKeyImportError) -> [UInt8] {
        let utf8Count = text.utf8.count
        guard utf8Count <= maximumInputLength else { throw .inputTooLarge(byteCount: utf8Count) }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(beginMarker), trimmed.hasSuffix(endMarker),
              trimmed.count >= beginMarker.count + endMarker.count
        else { throw .notOpenSSHFormat }
        let body = trimmed.dropFirst(beginMarker.count).dropLast(endMarker.count)
        // `isWhitespace`, not a list of characters: "\r\n" is a single `Character`.
        var base64 = body.filter { !$0.isWhitespace }
        defer { base64.removeAll() }
        guard var data = Data(base64Encoded: base64) else { throw .notOpenSSHFormat }
        let bytes = Array(data)
        data.resetBytes(in: 0..<data.count)
        return bytes
    }

    /// Parses the binary form (the Base64-decoded armor body).
    public static func parse(binary bytes: [UInt8]) throws(SSHKeyImportError) -> OpenSSHPrivateKeyFile {
        guard bytes.count <= maximumInputLength else { throw .inputTooLarge(byteCount: bytes.count) }
        guard bytes.starts(with: magic) else { throw .notOpenSSHFormat }
        var reader = SSHWireReader(bytes[magic.count...])
        let header = try importing { () throws(SSHWireError) in
            let cipher = try reader.readText(maximumLength: 64)
            let kdf = try reader.readText(maximumLength: 64)
            let kdfOptions = Array(try reader.readString(maximumLength: 1024))
            let count = try reader.readUInt32()
            return (cipher, kdf, kdfOptions, count)
        }
        guard header.3 == 1 else { throw .unsupportedKeyCount(header.3) }
        let (publicBlob, privateSection) = try importing { () throws(SSHWireError) in
            let publicBlob = try SSHKeyBlob(Array(try reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength)))
            let privateSection = try reader.readString()
            return (publicBlob, privateSection)
        }
        let (cipher, kdfName, kdfOptions, _) = header

        if cipher == "none" {
            guard kdfName == "none", kdfOptions.isEmpty else { throw .inconsistentEncryptionHeader }
            try importing { () throws(SSHWireError) in try reader.expectEnd() }
            let publicKey: SSHPublicKey
            do {
                publicKey = try SSHPublicKey(blob: publicBlob.blob)
            } catch {
                throw .key(error)
            }
            var plaintext = Array(privateSection)
            defer { wipe(&plaintext) }
            let (key, comment) = try parsePrivateSection(plaintext, blockSize: unencryptedBlockSize, expectedPublicKey: publicKey)
            return .unencrypted(key: key, comment: comment)
        }

        guard kdfName != "none" else { throw .inconsistentEncryptionHeader }
        let kdf: EncryptedOpenSSHPrivateKey.KDF
        if kdfName == "bcrypt" {
            var options = SSHWireReader(kdfOptions)
            kdf = try importing { () throws(SSHWireError) in
                let salt = Array(try options.readString(maximumLength: 1024))
                let rounds = try options.readUInt32()
                try options.expectEnd()
                return .bcrypt(salt: salt, rounds: rounds)
            }
        } else {
            kdf = .other(name: kdfName, options: kdfOptions)
        }
        return .encrypted(EncryptedOpenSSHPrivateKey(
            cipherName: cipher,
            kdf: kdf,
            publicKey: try? SSHPublicKey(blob: publicBlob.blob),
            publicKeyBlob: publicBlob,
            encryptedSection: Array(privateSection),
            trailer: Array(reader.readRemaining())
        ))
    }

    /// Parses a decrypted private section: `uint32 check1; uint32 check2; <key>; string comment;
    /// padding`. `blockSize` is the cipher's block size (8 for `none`, 16 for AES).
    ///
    /// Public so that encrypted import can call it after decrypting.
    public static func parsePrivateSection(
        _ plaintext: [UInt8],
        blockSize: Int,
        expectedPublicKey: SSHPublicKey
    ) throws(SSHKeyImportError) -> (key: SSHPrivateKey, comment: [UInt8]) {
        guard blockSize > 0, plaintext.count % blockSize == 0 else { throw .invalidPadding }
        var reader = SSHWireReader(plaintext)
        let (check1, check2) = try importing { () throws(SSHWireError) in
            (try reader.readUInt32(), try reader.readUInt32())
        }
        guard check1 == check2 else { throw .checkIntegerMismatch }
        let typeName = try importing { () throws(SSHWireError) in try reader.readText(maximumLength: 128) }
        guard let type = SSHKeyType(rawValue: typeName) else { throw .key(.unsupportedType(typeName)) }
        guard type == expectedPublicKey.type else { throw .publicKeyMismatch }

        let key = try readKey(type, from: &reader, expectedPublicKey: expectedPublicKey)
        guard key.publicKey == expectedPublicKey else { throw .publicKeyMismatch }

        let comment = try importing { () throws(SSHWireError) in try reader.readComment() }
        let padding = reader.readRemaining()
        guard padding.count < blockSize else { throw .invalidPadding }
        for (offset, byte) in padding.enumerated() where Int(byte) != offset + 1 {
            throw .invalidPadding
        }
        return (key, comment)
    }

    /// Reads the type-specific private fields (the same layout as `SSH_AGENTC_ADD_IDENTITY`,
    /// RFC 9987 §5.2) and builds the key. The public fields must match the header.
    private static func readKey(
        _ type: SSHKeyType,
        from reader: inout SSHWireReader,
        expectedPublicKey: SSHPublicKey
    ) throws(SSHKeyImportError) -> SSHPrivateKey {
        do {
            switch type {
            case .ed25519:
                // Bound directly to `var`s so the arrays are uniquely owned and `wipe` clears
                // the only copy rather than triggering a copy-on-write.
                var (publicKey, secretCopy) = try importing { () throws(SSHWireError) in
                    (Array(try reader.readString(maximumLength: 32)), Array(try reader.readString(maximumLength: 64)))
                }
                defer { wipe(&secretCopy); publicKey.removeAll() }
                // `k ‖ ENC(A)`: the 32-byte seed, then the public key again.
                guard publicKey.count == 32, secretCopy.count == 64,
                      constantTimeEqual(secretCopy[32...], publicKey),
                      publicKey == expectedPublicKey.keyData
                else { throw SSHKeyImportError.publicKeyMismatch }
                return try SSHPrivateKey(ed25519Seed: secretCopy[..<32])
            case .ecdsaP256, .ecdsaP384, .ecdsaP521:
                var (curve, point, scalarCopy) = try importing { () throws(SSHWireError) in
                    (try reader.readText(maximumLength: 32),
                     Array(try reader.readString(maximumLength: 1 + 2 * 66)),
                     Array(try reader.readMPInt(maximumLength: 67)))
                }
                defer { wipe(&scalarCopy); curve.removeAll(); point.removeAll() }
                guard curve == type.curveName, point == expectedPublicKey.keyData else {
                    throw SSHKeyImportError.publicKeyMismatch
                }
                return try SSHPrivateKey(ecdsa: type, scalar: scalarCopy)
            case .rsa:
                // n, e, d, iqmp, p, q
                var secrets = try importing { () throws(SSHWireError) in
                    try (0..<6).map { _ throws(SSHWireError) in Array(try reader.readMPInt(maximumLength: 8192 / 8 + 1)) }
                }
                defer { for index in secrets.indices { wipe(&secrets[index]) } }
                guard secrets[0] == expectedPublicKey.keyData, secrets[1] == expectedPublicKey.rsaExponent else {
                    throw SSHKeyImportError.publicKeyMismatch
                }
                return try SSHPrivateKey(
                    rsaModulus: secrets[0], publicExponent: secrets[1], privateExponent: secrets[2],
                    iqmp: secrets[3], p: secrets[4], q: secrets[5]
                )
            }
        } catch let error as SSHKeyImportError {
            throw error
        } catch let error as SSHKeyError {
            throw .key(error)
        } catch {
            throw .key(.cryptoFailure)
        }
    }

    private static func importing<T>(_ body: () throws(SSHWireError) -> T) throws(SSHKeyImportError) -> T {
        do {
            return try body()
        } catch {
            throw .malformed(error)
        }
    }
}
