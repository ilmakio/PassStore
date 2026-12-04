import CommonCrypto
import Darwin

/// Why `BcryptPBKDF.deriveKey` refused to run or stopped.
enum BcryptPBKDFError: Error, Hashable, Sendable {
    /// Parameters `bcrypt_pbkdf` itself rejects: zero rounds, an empty passphrase or salt, a
    /// salt over 1 MiB, or a key length of 0 or over 1024 bytes.
    case invalidParameters
    case cancelled
}

/// `bcrypt_pbkdf` exactly as OpenSSH implements it (`openbsd-compat/bcrypt_pbkdf.c`, from
/// OpenBSD's libutil), the KDF of passphrase-protected `openssh-key-v1` files.
///
/// It is PBKDF2 with `bcrypt_hash` as the PRF, with three deviations that matter for
/// interoperability:
/// - the passphrase and each salt are pre-hashed with SHA-512, and `bcrypt_hash` runs
///   Eksblowfish keyed by both 64-byte digests, then encrypts "OxychromaticBlowfishSwatDynamite"
///   64 times and outputs the words little-endian;
/// - the 32-byte blocks are not concatenated: output byte `i` of block `n` (counting from 1)
///   lands at `key[i * stride + n - 1]`, where `stride` is the number of blocks, so every block
///   contributes to the whole key ("stride" interleaving);
/// - keys up to 32 × 32 = 1024 bytes are accepted.
///
/// Cost: one `bcrypt_hash` per round per 32-byte output block, each about 129 Blowfish key
/// schedules (~67k block encryptions). An `aes256-ctr` key needs 48 bytes, so 2 blocks. Measured
/// figures are in `OpenSSHPrivateKeyDecryptor.maximumRounds`.
enum BcryptPBKDF {
    static let hashLength = 32
    static let maximumKeyLength = hashLength * hashLength
    static let maximumSaltLength = 1 << 20
    private static let magic = Array("OxychromaticBlowfishSwatDynamite".utf8)
    private static let digestLength = Int(CC_SHA512_DIGEST_LENGTH)

    /// Derives `keyLength` bytes. `shouldCancel` is polled before every `bcrypt_hash` (a few
    /// milliseconds apart), so a cancelled derivation stops promptly; by default it reports
    /// the current task's cancellation. Every intermediate buffer is zeroed before returning.
    static func deriveKey(
        passphrase: UnsafeRawBufferPointer,
        salt: UnsafeRawBufferPointer,
        rounds: UInt32,
        keyLength: Int,
        shouldCancel: () -> Bool = { Task.isCancelled }
    ) throws(BcryptPBKDFError) -> SensitiveBytes {
        guard rounds >= 1, !passphrase.isEmpty, !salt.isEmpty, salt.count <= maximumSaltLength,
              keyLength > 0, keyLength <= maximumKeyLength
        else { throw .invalidParameters }

        let stride = (keyLength + hashLength - 1) / hashLength
        var amount = (keyLength + stride - 1) / stride

        // One scratch allocation for everything derived from the passphrase.
        let scratchLength = 2 * digestLength + 2 * hashLength + keyLength
        let scratch = UnsafeMutableRawBufferPointer.allocate(byteCount: scratchLength, alignment: 8)
        scratch.initializeMemory(as: UInt8.self, repeating: 0)
        defer {
            _ = memset_s(scratch.baseAddress, scratchLength, 0, scratchLength)
            scratch.deallocate()
        }
        let sha2Pass = UnsafeMutableRawBufferPointer(rebasing: scratch[0..<digestLength])
        let sha2Salt = UnsafeMutableRawBufferPointer(rebasing: scratch[digestLength..<(2 * digestLength)])
        let out = UnsafeMutableRawBufferPointer(rebasing: scratch[(2 * digestLength)..<(2 * digestLength + hashLength)])
        let tmpOut = UnsafeMutableRawBufferPointer(rebasing: scratch[(2 * digestLength + hashLength)..<(2 * digestLength + 2 * hashLength)])
        let key = UnsafeMutableRawBufferPointer(rebasing: scratch[(2 * digestLength + 2 * hashLength)...])

        sha512([passphrase], into: sha2Pass)

        var remaining = keyLength
        var count: UInt32 = 1
        while remaining > 0 {
            var countSalt = [UInt8(truncatingIfNeeded: count >> 24), UInt8(truncatingIfNeeded: count >> 16),
                             UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]
            countSalt.withUnsafeBytes { sha512([salt, $0], into: sha2Salt) }
            countSalt.removeAll()

            // First round: the salt is the salt.
            guard !shouldCancel() else { throw .cancelled }
            bcryptHash(sha2Pass: UnsafeRawBufferPointer(sha2Pass), sha2Salt: UnsafeRawBufferPointer(sha2Salt), into: tmpOut)
            out.copyMemory(from: UnsafeRawBufferPointer(tmpOut))

            // Subsequent rounds: the salt is the previous output.
            var round: UInt32 = 1
            while round < rounds {
                guard !shouldCancel() else { throw .cancelled }
                sha512([UnsafeRawBufferPointer(tmpOut)], into: sha2Salt)
                bcryptHash(sha2Pass: UnsafeRawBufferPointer(sha2Pass), sha2Salt: UnsafeRawBufferPointer(sha2Salt), into: tmpOut)
                for index in 0..<hashLength { out[index] ^= tmpOut[index] }
                round += 1
            }

            // The pbkdf2 deviation: spread this block across the key.
            amount = min(amount, remaining)
            var index = 0
            while index < amount {
                let destination = index * stride + Int(count - 1)
                if destination >= keyLength { break }
                key[destination] = out[index]
                index += 1
            }
            remaining -= index
            count += 1
        }
        return SensitiveBytes(UnsafeRawBufferPointer(key))
    }

    /// `bcrypt_hash`: Eksblowfish keyed by the two SHA-512 digests, then 64 encryptions of the
    /// magic string, output as little-endian words.
    static func bcryptHash(sha2Pass: UnsafeRawBufferPointer, sha2Salt: UnsafeRawBufferPointer, into output: UnsafeMutableRawBufferPointer) {
        precondition(sha2Pass.count == digestLength && sha2Salt.count == digestLength && output.count == hashLength)
        let cipher = Blowfish()
        cipher.expandState(data: sha2Salt, key: sha2Pass)
        for _ in 0..<64 {
            cipher.expand0State(key: sha2Salt)
            cipher.expand0State(key: sha2Pass)
        }

        // Eight big-endian words of the magic, encrypted 64 times as four ECB blocks.
        var words = (0..<8).map { word in
            magic[(4 * word)..<(4 * word + 4)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
        words.withUnsafeMutableBufferPointer { cdata in
            for _ in 0..<64 {
                var block = 0
                while block < 8 {
                    cipher.encrypt(&cdata[block], &cdata[block + 1])
                    block += 2
                }
            }
            for (index, word) in cdata.enumerated() {
                output[4 * index] = UInt8(truncatingIfNeeded: word)
                output[4 * index + 1] = UInt8(truncatingIfNeeded: word >> 8)
                output[4 * index + 2] = UInt8(truncatingIfNeeded: word >> 16)
                output[4 * index + 3] = UInt8(truncatingIfNeeded: word >> 24)
            }
            _ = memset_s(cdata.baseAddress, cdata.count * 4, 0, cdata.count * 4)
        }
    }

    /// SHA-512 of the concatenated parts, written into `output`. CommonCrypto rather than
    /// CryptoKit so the digest lands in memory this type zeroes, and the context is zeroed too.
    private static func sha512(_ parts: [UnsafeRawBufferPointer], into output: UnsafeMutableRawBufferPointer) {
        precondition(output.count == digestLength)
        var context = CC_SHA512_CTX()
        CC_SHA512_Init(&context)
        for part in parts {
            CC_SHA512_Update(&context, part.baseAddress, CC_LONG(part.count))
        }
        CC_SHA512_Final(output.baseAddress!.assumingMemoryBound(to: UInt8.self), &context)
        withUnsafeMutableBytes(of: &context) { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) }
    }
}
