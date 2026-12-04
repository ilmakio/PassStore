import CommonCrypto
import CryptoKit
import Foundation

/// A cipher `openssh-key-v1` files may name, with the key, IV, block and tag lengths OpenSSH's
/// `cipher.c` gives it. `bcrypt_pbkdf` derives `keyLength + ivLength` bytes: the key, then the
/// IV (`sshkey.c`, `private2_decrypt`).
struct OpenSSHCipher: Hashable, Sendable {
    enum Mode: Hashable, Sendable {
        /// AES-CTR, with the whole 16-byte IV as one big-endian counter.
        case ctr
        case cbc
        /// AES-GCM with the 12-byte IV as nonce, no associated data, and the 16-byte tag
        /// stored after the encrypted section.
        case gcm
    }

    let name: String
    let mode: Mode
    let keyLength: Int
    let ivLength: Int
    let blockSize: Int
    let tagLength: Int

    /// The ciphers this package decrypts. Of the others `ssh-keygen -Z` accepts, `3des-cbc` is
    /// legacy and `chacha20-poly1305@openssh.com` is OpenSSH's own construction (original
    /// 64-bit-nonce ChaCha20 and a raw Poly1305 tag), which CryptoKit's IETF ChaChaPoly cannot
    /// compute; both are refused as unsupported.
    static let supported: [OpenSSHCipher] = [
        OpenSSHCipher(name: "aes128-ctr", mode: .ctr, keyLength: 16, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes192-ctr", mode: .ctr, keyLength: 24, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes256-ctr", mode: .ctr, keyLength: 32, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes128-cbc", mode: .cbc, keyLength: 16, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes192-cbc", mode: .cbc, keyLength: 24, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes256-cbc", mode: .cbc, keyLength: 32, ivLength: 16, blockSize: 16, tagLength: 0),
        OpenSSHCipher(name: "aes128-gcm@openssh.com", mode: .gcm, keyLength: 16, ivLength: 12, blockSize: 16, tagLength: 16),
        OpenSSHCipher(name: "aes256-gcm@openssh.com", mode: .gcm, keyLength: 32, ivLength: 12, blockSize: 16, tagLength: 16),
    ]

    static func named(_ name: String) -> OpenSSHCipher? {
        supported.first { $0.name == name }
    }

    /// Decrypts `ciphertext` with `keyAndIV` (`keyLength + ivLength` bytes). Returns nil when
    /// the data cannot be decrypted (bad length, or a GCM tag that does not verify). The
    /// caller wipes the result.
    func decrypt(_ ciphertext: [UInt8], tag: [UInt8], keyAndIV: UnsafeRawBufferPointer) -> [UInt8]? {
        guard keyAndIV.count == keyLength + ivLength, tag.count == tagLength,
              !ciphertext.isEmpty, ciphertext.count % blockSize == 0
        else { return nil }
        let key = UnsafeRawBufferPointer(rebasing: keyAndIV[0..<keyLength])
        let iv = UnsafeRawBufferPointer(rebasing: keyAndIV[keyLength...])
        switch mode {
        case .cbc:
            return commonCrypto(kCCDecrypt, kCCModeCBC, ciphertext, key: key, iv: iv.baseAddress)
        case .ctr:
            return ctrDecrypt(ciphertext, key: key, iv: iv)
        case .gcm:
            do {
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: ciphertext, tag: tag)
                var plaintext = try AES.GCM.open(box, using: SymmetricKey(data: key))
                defer { plaintext.resetBytes(in: 0..<plaintext.count) }
                return Array(plaintext)
            } catch {
                return nil
            }
        }
    }

    /// AES-CTR with the whole 16-byte IV incremented as one big-endian integer, as OpenSSL's
    /// `CRYPTO_ctr128_encrypt` (and so OpenSSH) does. CommonCrypto's `kCCModeCTR` does not
    /// carry out of the low 64 bits, so the counter blocks are built here and encrypted with
    /// AES-ECB.
    private func ctrDecrypt(_ ciphertext: [UInt8], key: UnsafeRawBufferPointer, iv: UnsafeRawBufferPointer) -> [UInt8]? {
        var counters = [UInt8](repeating: 0, count: ciphertext.count)
        defer { wipe(&counters) }
        var counter = Array(iv)
        defer { wipe(&counter) }
        for offset in stride(from: 0, to: counters.count, by: 16) {
            counters.replaceSubrange(offset..<(offset + 16), with: counter)
            for index in (0..<16).reversed() {
                counter[index] &+= 1
                if counter[index] != 0 { break }
            }
        }
        guard var plaintext = commonCrypto(kCCEncrypt, kCCModeECB, counters, key: key, iv: nil) else { return nil }
        for index in plaintext.indices { plaintext[index] ^= ciphertext[index] }
        return plaintext
    }

    /// One CommonCrypto pass over whole blocks, without padding. The caller wipes the result.
    private func commonCrypto(
        _ operation: Int, _ mode: Int, _ input: [UInt8], key: UnsafeRawBufferPointer, iv: UnsafeRawPointer?
    ) -> [UInt8]? {
        var cryptor: CCCryptorRef?
        let status = CCCryptorCreateWithMode(
            CCOperation(operation), CCMode(mode), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
            iv, key.baseAddress, key.count, nil, 0, 0, 0, &cryptor
        )
        guard status == kCCSuccess, let cryptor else { return nil }
        // Releasing the cryptor clears its key schedule.
        defer { CCCryptorRelease(cryptor) }

        var output = [UInt8](repeating: 0, count: input.count)
        var moved = 0
        var finalMoved = 0
        let finished = output.withUnsafeMutableBytes { buffer -> CCCryptorStatus in
            let update = CCCryptorUpdate(cryptor, input, input.count, buffer.baseAddress, buffer.count, &moved)
            guard update == kCCSuccess, moved <= buffer.count else { return update }
            return CCCryptorFinal(cryptor, buffer.baseAddress! + moved, buffer.count - moved, &finalMoved)
        }
        guard finished == kCCSuccess, moved + finalMoved == input.count else {
            wipe(&output)
            return nil
        }
        return output
    }
}
