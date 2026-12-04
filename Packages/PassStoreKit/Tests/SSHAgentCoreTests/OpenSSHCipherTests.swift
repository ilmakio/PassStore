import CommonCrypto
import Foundation
@testable import SSHAgentCore
import Testing

/// The cipher table and the CTR counter, which end-to-end tests with random IVs almost never
/// drive across a byte boundary.
@Suite("OpenSSH ciphers")
struct OpenSSHCipherTests {
    /// Key and IV lengths as in OpenSSH's `cipher.c` (an IV length of 0 there means the block
    /// size), block sizes, and tag lengths.
    @Test func tableMatchesOpenSSH() {
        let expected: [String: (key: Int, iv: Int, block: Int, tag: Int)] = [
            "aes128-ctr": (16, 16, 16, 0), "aes192-ctr": (24, 16, 16, 0), "aes256-ctr": (32, 16, 16, 0),
            "aes128-cbc": (16, 16, 16, 0), "aes192-cbc": (24, 16, 16, 0), "aes256-cbc": (32, 16, 16, 0),
            "aes128-gcm@openssh.com": (16, 12, 16, 16), "aes256-gcm@openssh.com": (32, 12, 16, 16),
        ]
        #expect(Set(OpenSSHCipher.supported.map(\.name)) == Set(expected.keys))
        for cipher in OpenSSHCipher.supported {
            let lengths = expected[cipher.name]!
            #expect((cipher.keyLength, cipher.ivLength, cipher.blockSize, cipher.tagLength) == lengths, "\(cipher.name)")
        }
        #expect(OpenSSHCipher.named("chacha20-poly1305@openssh.com") == nil)
        #expect(OpenSSHCipher.named("3des-cbc") == nil)
    }

    /// AES-CTR increments the whole 16-byte IV as one big-endian integer, as OpenSSL (and so
    /// OpenSSH) does: carries cross every byte and the counter wraps at 2^128. Checked against
    /// AES-ECB of the expected counter blocks.
    @Test(arguments: [
        "000102030405060708090a0b0c0d0efe",
        "00000000000000ffffffffffffffffff",
        "ffffffffffffffffffffffffffffffff",
    ])
    func ctrCounterCarriesAcrossTheWholeBlock(_ ivHex: String) throws {
        let key = (0..<32).map { UInt8($0) }
        let iv = Hex.bytes(ivHex)
        let cipher = try #require(OpenSSHCipher.named("aes256-ctr"))
        let blocks = 4
        let keystream = try #require((key + iv).withUnsafeBytes {
            cipher.decrypt([UInt8](repeating: 0, count: 16 * blocks), tag: [], keyAndIV: $0)
        })

        var counter = iv
        var expected: [UInt8] = []
        for _ in 0..<blocks {
            expected += try Self.ecbEncrypt(counter, key: key)
            for index in (0..<16).reversed() {
                counter[index] &+= 1
                if counter[index] != 0 { break }
            }
        }
        #expect(keystream == expected)
    }

    private static func ecbEncrypt(_ block: [UInt8], key: [UInt8]) throws -> [UInt8] {
        var output = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let status = CCCrypt(
            CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
            key, key.count, nil, block, block.count, &output, output.count, &moved
        )
        try #require(status == kCCSuccess && moved == 16)
        return output
    }

    /// Inputs a cipher cannot take are refused, not truncated.
    @Test func refusesBadLengths() {
        let cipher = OpenSSHCipher.named("aes256-gcm@openssh.com")!
        let keyAndIV = [UInt8](repeating: 1, count: 44)
        keyAndIV.withUnsafeBytes { buffer in
            #expect(cipher.decrypt([UInt8](repeating: 0, count: 16), tag: [], keyAndIV: buffer) == nil)
            #expect(cipher.decrypt([], tag: [UInt8](repeating: 0, count: 16), keyAndIV: buffer) == nil)
            #expect(cipher.decrypt([UInt8](repeating: 0, count: 15), tag: [UInt8](repeating: 0, count: 16), keyAndIV: buffer) == nil)
            #expect(cipher.decrypt([UInt8](repeating: 0, count: 16), tag: [UInt8](repeating: 0, count: 16),
                                   keyAndIV: UnsafeRawBufferPointer(rebasing: buffer[0..<43])) == nil)
        }
    }
}
