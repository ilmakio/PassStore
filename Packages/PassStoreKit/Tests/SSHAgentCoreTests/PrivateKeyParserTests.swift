import Foundation
@testable import SSHAgentCore
import Testing

/// An `openssh-key-v1` file taken apart, so tests can change one field and rebuild it.
private struct KeyFileParts {
    var magic = Array("openssh-key-v1".utf8) + [0]
    var cipher = "none"
    var kdf = "none"
    var kdfOptions: [UInt8] = []
    var count: UInt32 = 1
    var publicBlob: [UInt8]
    var check1: UInt32
    var check2: UInt32
    var typeName: String
    /// Each type-specific field as a wire `string` (an mpint is one too).
    var fields: [[UInt8]]
    var comment: [UInt8]
    /// nil: correct 1, 2, 3, … padding to 8 bytes.
    var padding: [UInt8]?
    var afterPrivateSection: [UInt8] = []

    static func fieldCount(_ type: String) -> Int {
        switch type {
        case "ssh-ed25519": 2
        case "ssh-rsa": 6
        default: 3
        }
    }

    init(armored: String) throws {
        let body = armored
            .replacingOccurrences(of: "-----BEGIN OPENSSH PRIVATE KEY-----", with: "")
            .replacingOccurrences(of: "-----END OPENSSH PRIVATE KEY-----", with: "")
            .filter { !$0.isWhitespace }
        try self.init(binary: Array(try #require(Data(base64Encoded: body))))
    }

    init(binary: [UInt8]) throws {
        var reader = SSHWireReader(Array(binary.dropFirst(15)))
        cipher = try reader.readText()
        kdf = try reader.readText()
        kdfOptions = Array(try reader.readString())
        count = try reader.readUInt32()
        publicBlob = Array(try reader.readString())
        var inner = SSHWireReader(try reader.readString())
        check1 = try inner.readUInt32()
        check2 = try inner.readUInt32()
        typeName = try inner.readText()
        fields = try (0..<Self.fieldCount(typeName)).map { _ in Array(try inner.readString()) }
        comment = Array(try inner.readString())
        padding = nil
    }

    var privateSection: [UInt8] {
        var bytes = SSHWireWriter.build { writer in
            writer.writeUInt32(check1)
            writer.writeUInt32(check2)
            writer.writeString(typeName)
            for field in fields { writer.writeString(field) }
            writer.writeString(comment)
        }
        if let padding {
            bytes += padding
        } else {
            var next: UInt8 = 1
            while bytes.count % 8 != 0 {
                bytes.append(next)
                next += 1
            }
        }
        return bytes
    }

    var binary: [UInt8] {
        magic + SSHWireWriter.build { writer in
            writer.writeString(cipher)
            writer.writeString(kdf)
            writer.writeString(kdfOptions)
            writer.writeUInt32(count)
            writer.writeString(publicBlob)
            writer.writeString(privateSection)
            writer.writeRaw(afterPrivateSection)
        }
    }

    var armored: String {
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + Data(binary).base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
            + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }
}

private func parts(_ name: String) throws -> KeyFileParts {
    try KeyFileParts(armored: try TestKeys.key(name).privateKeyText())
}

private func expectRejection(_ expected: SSHKeyImportError, _ binary: [UInt8], sourceLocation: SourceLocation = #_sourceLocation) {
    #expect(throws: expected, sourceLocation: sourceLocation) { try OpenSSHPrivateKeyParser.parse(binary: binary) }
}

@Suite("OpenSSH private key parser", .enabled(if: OpenSSHTools.available, "needs /usr/bin/ssh-keygen"))
struct PrivateKeyParserTests {
    @Test(arguments: TestKeys.supportedSpecs.map(\.name))
    func acceptsEverySupportedType(_ name: String) throws {
        let generated = try TestKeys.key(name)
        guard case let .unencrypted(key, comment) = try OpenSSHPrivateKeyParser.parse(armored: try generated.privateKeyText()) else {
            Issue.record("expected an unencrypted key")
            return
        }
        #expect(key.publicKey == (try generated.publicKey()))
        #expect(String(decoding: comment, as: UTF8.self) == "passstore-test-only-\(name)")
        // Rebuilding from the parts gives the same bytes, so the table below changes one thing.
        let original = try parts(name)
        #expect(try KeyFileParts(binary: original.binary).binary == original.binary)
        // CRLF line endings and surrounding whitespace are accepted.
        let crlf = "\n  " + (try generated.privateKeyText()).replacingOccurrences(of: "\n", with: "\r\n")
        #expect(throws: Never.self) { try OpenSSHPrivateKeyParser.parse(armored: crlf) }
    }

    /// Listing keys reads only the header: the public key and whether the key is encrypted.
    /// The private section is not decoded, so a broken one does not stop the header.
    @Test func theHeaderIsReadWithoutThePrivateSection() throws {
        let plain = try parts("ed25519")
        let expected = try TestKeys.key("ed25519").publicKey()
        let header = try OpenSSHPrivateKeyParser.header(armored: plain.armored)
        #expect(header.publicKey == expected)
        #expect(!header.isEncrypted)

        var broken = plain
        broken.check2 &+= 1
        expectRejection(.checkIntegerMismatch, broken.binary)
        #expect(try OpenSSHPrivateKeyParser.header(binary: broken.binary).publicKey == expected)

        let generated = try TestKeys.key("ed25519-encrypted")
        let encrypted = try OpenSSHPrivateKeyParser.header(armored: try generated.privateKeyText())
        #expect(encrypted.isEncrypted)
        #expect(encrypted.publicKey == (try generated.publicKey()))

        // The header rules are `parse`'s.
        var mixed = plain
        mixed.kdf = "bcrypt"
        #expect(throws: SSHKeyImportError.inconsistentEncryptionHeader) { try OpenSSHPrivateKeyParser.header(binary: mixed.binary) }
        var two = plain
        two.count = 2
        #expect(throws: SSHKeyImportError.unsupportedKeyCount(2)) { try OpenSSHPrivateKeyParser.header(binary: two.binary) }
    }

    /// Encrypted keys stop at the typed seam: cipher, KDF and its parameters, the public key.
    @Test func encryptedKeyGivesTheTypedSeam() throws {
        let generated = try TestKeys.key("ed25519-encrypted")
        guard case let .encrypted(encrypted) = try OpenSSHPrivateKeyParser.parse(armored: try generated.privateKeyText()) else {
            Issue.record("expected an encrypted key")
            return
        }
        #expect(encrypted.cipherName == "aes256-ctr")
        guard case let .bcrypt(salt, rounds) = encrypted.kdf else {
            Issue.record("expected bcrypt")
            return
        }
        #expect(salt.count == 16)
        #expect(rounds == 24) // ssh-keygen 10.5 default
        #expect(encrypted.publicKey == (try generated.publicKey()))
        #expect(encrypted.publicKeyBlob.typeName == "ssh-ed25519")
        #expect(encrypted.encryptedSection.count % 16 == 0)
        #expect(encrypted.trailer.isEmpty)
    }

    /// Changing any single rule gives the specific error.
    @Test func rejectionTable() throws {
        var file = try parts("ed25519")

        var change = file
        change.magic = Array("openssh-key-v2".utf8) + [0]
        expectRejection(.notOpenSSHFormat, change.binary)

        change = file
        change.count = 2
        expectRejection(.unsupportedKeyCount(2), change.binary)

        change = file
        change.kdf = "bcrypt"
        expectRejection(.inconsistentEncryptionHeader, change.binary)

        change = file
        change.kdfOptions = [0, 0, 0, 0]
        expectRejection(.inconsistentEncryptionHeader, change.binary)

        change = file
        change.cipher = "aes256-ctr"
        expectRejection(.inconsistentEncryptionHeader, change.binary)

        change = file
        change.check2 ^= 1
        expectRejection(.checkIntegerMismatch, change.binary)

        var unpadded = file
        unpadded.padding = []
        let paddingLength = (8 - unpadded.privateSection.count % 8) % 8
        try #require(paddingLength > 1, "the test key's comment should leave room for padding")

        change = file
        change.padding = (1...UInt8(paddingLength)).map { $0 == 2 ? 9 : $0 }
        expectRejection(.invalidPadding, change.binary) // 1, 9, … instead of 1, 2, …

        change = file
        change.padding = Array(1...UInt8(paddingLength + 8))
        expectRejection(.invalidPadding, change.binary) // a whole block or more of padding

        change = file
        change.padding = Array(1...UInt8(paddingLength + 1))
        expectRejection(.invalidPadding, change.binary) // not a multiple of the block size

        change = file
        change.afterPrivateSection = [0]
        expectRejection(.malformed(.trailingData(byteCount: 1)), change.binary)

        change = file
        change.publicBlob = try TestKeys.key("ed25519-other").publicKey().blob
        expectRejection(.publicKeyMismatch, change.binary)

        change = file
        change.fields[1][40] ^= 1 // second half of `k ‖ ENC(A)` differs from the public key
        expectRejection(.publicKeyMismatch, change.binary)

        change = file
        change.fields[1][3] ^= 1 // the seed: derives a different public key
        expectRejection(.publicKeyMismatch, change.binary)

        change = file
        change.fields[1] = Array(change.fields[1].prefix(63))
        expectRejection(.publicKeyMismatch, change.binary)

        change = file
        change.typeName = "ssh-dss"
        expectRejection(.key(.unsupportedType("ssh-dss")), change.binary)

        // A private section of another type under this public key.
        let ecdsa = try parts("ecdsa-p256")
        change = file
        change.typeName = ecdsa.typeName
        change.fields = ecdsa.fields
        expectRejection(.publicKeyMismatch, change.binary)

        // ECDSA: another key's scalar, and a wrong curve name.
        file = ecdsa
        change = file
        change.fields[2] = try parts("ecdsa-p256-other").fields[2]
        expectRejection(.publicKeyMismatch, change.binary)
        change = file
        change.fields[0] = Array("nistp384".utf8)
        expectRejection(.publicKeyMismatch, change.binary)

        // RSA: inconsistent CRT coefficient, private exponent, and swapped primes.
        file = try parts("rsa-2048")
        change = file
        change.fields[3][change.fields[3].count - 1] ^= 2
        expectRejection(.key(.inconsistentPrivateKey), change.binary)
        change = file
        change.fields[2][change.fields[2].count - 1] ^= 2
        expectRejection(.key(.inconsistentPrivateKey), change.binary)
        change = file
        change.fields.swapAt(4, 5)
        expectRejection(.key(.inconsistentPrivateKey), change.binary)
        change = file
        change.fields[0][change.fields[0].count - 1] ^= 2
        expectRejection(.publicKeyMismatch, change.binary)
    }

    /// Fake armor, assembled at run time so no key-shaped block appears in the source.
    private func armor(_ kind: String, body: String) -> String {
        let label = kind + " PRIVATE" + " KEY"
        return "-----BEGIN \(label)-----\n\(body)\n-----END \(label)-----"
    }

    @Test func armorAndSizeLimits() throws {
        #expect(throws: SSHKeyImportError.notOpenSSHFormat) { try OpenSSHPrivateKeyParser.parse(armored: "ssh-ed25519 AAAA") }
        #expect(throws: SSHKeyImportError.notOpenSSHFormat) {
            try OpenSSHPrivateKeyParser.parse(armored: armor("OPENSSH", body: "!!!"))
        }
        #expect(throws: SSHKeyImportError.notOpenSSHFormat) {
            try OpenSSHPrivateKeyParser.parse(armored: armor("RSA", body: "AAAA"))
        }
        let huge = String(repeating: "A", count: OpenSSHPrivateKeyParser.maximumInputLength + 1)
        #expect(throws: SSHKeyImportError.inputTooLarge(byteCount: huge.utf8.count)) { try OpenSSHPrivateKeyParser.parse(armored: huge) }
    }

    /// Every prefix of every valid file is refused, never accepted or crashed on.
    @Test(arguments: TestKeys.supportedSpecs.map(\.name))
    func everyTruncationIsRefused(_ name: String) throws {
        let binary = try parts(name).binary
        for length in 0..<binary.count {
            #expect(throws: SSHKeyImportError.self, "\(name) prefix \(length)") {
                try OpenSSHPrivateKeyParser.parse(binary: Array(binary[..<length]))
            }
        }
    }
}
