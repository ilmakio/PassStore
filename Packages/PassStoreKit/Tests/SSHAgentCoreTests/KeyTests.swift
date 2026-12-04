import CryptoKit
import Foundation
@testable import SSHAgentCore
import Testing

@Suite("Keys and signatures", .enabled(if: OpenSSHTools.available, "needs /usr/bin/ssh-keygen"))
struct KeyTests {
    static let supported = TestKeys.supportedSpecs.map(\.name)

    /// The parsed private key's public half equals the `.pub` file, and the fingerprint
    /// matches `ssh-keygen -l`.
    @Test(arguments: supported)
    func publicKeyAndFingerprintMatchOpenSSH(_ name: String) throws {
        let generated = try TestKeys.key(name)
        let privateKey = try generated.privateKey()
        let publicKey = try generated.publicKey()
        #expect(privateKey.publicKey == publicKey)
        #expect(publicKey.openSSHString(comment: "passstore-test-only-\(name)") == (try generated.publicKeyLine()))
        let listing = try OpenSSHTools.run(OpenSSHTools.sshKeygen, ["-l", "-E", "sha256", "-f", generated.publicPath], home: try TestKeys.directory)
        #expect(listing.status == 0)
        #expect(listing.stdout.contains(" \(publicKey.fingerprint) "), "\(listing.stdout)")
    }

    /// Signatures made here verify with `ssh-keygen -Y verify` (and with this package).
    @Test(arguments: supported)
    func signaturesVerifyWithSSHKeygen(_ name: String) throws {
        let generated = try TestKeys.key(name)
        let key = try generated.privateKey()
        let scratch = try ScratchDirectory()
        let message = Array("PassStore test message for \(name)\n".utf8)
        try Data(message).write(to: URL(fileURLWithPath: scratch.file("message")))
        try "test@passstore namespaces=\"git\" \(key.publicKey.openSSHString())\n"
            .write(toFile: scratch.file("allowed_signers"), atomically: true, encoding: .utf8)

        let algorithms: [SSHSignatureAlgorithm] = key.type == .rsa ? [.rsaSHA512, .rsaSHA256] : key.publicKey.signatureAlgorithms
        for algorithm in algorithms {
            let signed = Wire.sshsigSignedData(namespace: "git", message: message)
            let signature = try key.signature(for: signed, algorithm: algorithm)
            #expect(key.publicKey.isValidSignature(signature, for: signed))
            try Wire.armoredSSHSIG(publicKey: key.publicKey, namespace: "git", signature: signature)
                .write(toFile: scratch.file("message.sig"), atomically: true, encoding: .utf8)
            let verify = try OpenSSHTools.run(
                OpenSSHTools.sshKeygen,
                ["-Y", "verify", "-f", scratch.file("allowed_signers"), "-I", "test@passstore", "-n", "git", "-s", scratch.file("message.sig")],
                home: scratch.path, stdinFile: scratch.file("message")
            )
            #expect(verify.status == 0, "\(name) \(algorithm.name): \(verify.stderr)")
        }
    }

    /// Signatures made by `ssh-keygen -Y sign` from the private key file verify here.
    @Test(arguments: supported)
    func sshKeygenSignaturesVerifyHere(_ name: String) throws {
        let generated = try TestKeys.key(name)
        let scratch = try ScratchDirectory()
        let message = Array("message signed by OpenSSH for \(name)\n".utf8)
        try Data(message).write(to: URL(fileURLWithPath: scratch.file("message")))
        let sign = try OpenSSHTools.run(OpenSSHTools.sshKeygen, ["-Y", "sign", "-n", "file", "-f", generated.privatePath, scratch.file("message")], home: scratch.path)
        #expect(sign.status == 0, "\(sign.stderr)")
        let parsed = try Wire.parseArmoredSSHSIG(try String(contentsOfFile: scratch.file("message.sig"), encoding: .utf8))
        #expect(parsed.publicKey == (try generated.publicKey()))
        let signed = Wire.sshsigSignedData(namespace: "file", message: message, hash: parsed.hashAlgorithm)
        #expect(parsed.publicKey.isValidSignature(parsed.signature, for: signed))
    }

    /// ECDSA `r` and `s` are minimal mpints (a sign byte only when the top bit is set), and
    /// the blob carries the right algorithm name.
    @Test(arguments: ["ecdsa-p256", "ecdsa-p384", "ecdsa-p521"])
    func ecdsaSignatureEncoding(_ name: String) throws {
        let key = try TestKeys.key(name).privateKey()
        let fieldLength = key.type.ecdsaFieldLength!
        var sawSignByte = false
        for round in 0..<32 {
            let blob = try key.signature(for: [UInt8(round)], algorithm: key.publicKey.signatureAlgorithms[0])
            var reader = SSHWireReader(blob)
            #expect(try reader.readText() == key.type.name)
            var inner = SSHWireReader(try reader.readString())
            try reader.expectEnd()
            for _ in 0..<2 {
                let value = try inner.readMPInt(maximumLength: fieldLength + 1) // strict: rejects non-minimal
                #expect(value.count <= fieldLength)
                if value.count == fieldLength, value.first! & 0x80 != 0 { sawSignByte = true }
            }
            try inner.expectEnd()
        }
        // P-256/P-384 values have the top bit set about half the time.
        if key.type != .ecdsaP521 { #expect(sawSignByte) }
    }

    @Test func rsaSignaturesHaveTheModulusLengthAndRefuseSHA1() throws {
        let key = try TestKeys.key("rsa-2048").privateKey()
        for algorithm in [SSHSignatureAlgorithm.rsaSHA256, .rsaSHA512] {
            let blob = try key.signature(for: [1, 2, 3], algorithm: algorithm)
            let (parsedAlgorithm, raw) = try SSHPublicKey.parseSignatureBlob(blob)
            #expect(parsedAlgorithm == algorithm)
            #expect(raw.count == 256)
        }
        // `ssh-rsa` (SHA-1) is not an algorithm here at all, so a SHA-1 blob never verifies.
        #expect(SSHSignatureAlgorithm(rawValue: "ssh-rsa") == nil)
        let sha1Blob = SSHWireWriter.build {
            $0.writeString("ssh-rsa")
            $0.writeString([UInt8](repeating: 1, count: 256))
        }
        #expect(!key.publicKey.isValidSignature(sha1Blob, for: [1, 2, 3]))
        #expect(SSHSignatureAlgorithm(keyType: .rsa, flags: []) == nil)
        #expect(SSHSignatureAlgorithm(keyType: .rsa, flags: .rsaSHA2_512) == .rsaSHA512)
        #expect(SSHSignatureAlgorithm(keyType: .rsa, flags: [.rsaSHA2_256, .rsaSHA2_512]) == .rsaSHA256)
        #expect(SSHSignatureAlgorithm(keyType: .rsa, flags: [.rsaSHA2_512, .reservedLegacy]) == nil)
        #expect(SSHSignatureAlgorithm(keyType: .ed25519, flags: .rsaSHA2_256) == .ed25519)
    }

    @Test func wrongAlgorithmForKeyIsRefused() throws {
        let key = try TestKeys.key("ed25519").privateKey()
        #expect(throws: SSHKeyError.self) { try key.signature(for: [1], algorithm: .ecdsaP256) }
        let blob = try key.signature(for: [1], algorithm: .ed25519)
        let other = try TestKeys.key("ed25519-other").publicKey()
        #expect(!other.isValidSignature(blob, for: [1]))
    }

    @Test func rsaKeysBelow2048BitsAreNotSignable() throws {
        let publicKey = try TestKeys.key("rsa-1024").publicKey()
        #expect(publicKey.rsaModulusBits == 1024)
        #expect(!publicKey.isSupportedForSigning)
        #expect(throws: SSHKeyImportError.key(.rsaKeySizeOutOfRange(bits: 1024))) {
            try OpenSSHPrivateKeyParser.parse(armored: try TestKeys.key("rsa-1024").privateKeyText())
        }
    }
}

@Suite("Public key blobs")
struct PublicKeyBlobTests {
    @Test func rejectsUnsupportedAndNonCanonicalBlobs() throws {
        let host = TestHostKey().publicKey
        #expect(throws: SSHKeyError.unsupportedType("ssh-dss")) { try SSHPublicKey(blob: Wire.string(Array("ssh-dss".utf8)) + [0, 0, 0, 0]) }
        #expect(throws: SSHKeyError.unsupportedType("ssh-ed25519-cert-v01@openssh.com")) {
            try SSHPublicKey(blob: Wire.string(Array("ssh-ed25519-cert-v01@openssh.com".utf8)))
        }
        #expect(throws: SSHKeyError.self) { try SSHPublicKey(blob: host.blob + [0]) }
        #expect(throws: SSHKeyError.self) { try SSHPublicKey(blob: Array(host.blob.dropLast())) }
        // Wrong curve name for the type.
        let p256 = P256.Signing.PrivateKey().publicKey
        let mismatched = SSHWireWriter.build {
            $0.writeString("ecdsa-sha2-nistp256")
            $0.writeString("nistp384")
            $0.writeString(Array(p256.x963Representation))
        }
        #expect(throws: SSHKeyError.curveMismatch) { try SSHPublicKey(blob: mismatched) }
        // A point that is not on the curve.
        var offCurve = Array(p256.x963Representation)
        offCurve[40] ^= 1
        let bad = SSHWireWriter.build {
            $0.writeString("ecdsa-sha2-nistp256")
            $0.writeString("nistp256")
            $0.writeString(offCurve)
        }
        #expect(throws: SSHKeyError.invalidPublicKey) { try SSHPublicKey(blob: bad) }
    }

    @Test func fingerprintFormat() throws {
        // `ssh-keygen -l` of the golden Ed25519 key, computed independently.
        let (key, _) = try Golden.manifestKey("ed25519")
        let expected = "SHA256:" + Data(SHA256.hash(data: key.blob)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        #expect(key.fingerprint == expected)
        #expect(!key.fingerprint.hasSuffix("="))
        #expect(key.fingerprint.count == 7 + 43)
    }

    @Test func bigUIntArithmetic() {
        let a = BigUInt(bigEndian: [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]) // 2^64 + 1
        let b = BigUInt(bigEndian: [0xFF, 0xFF, 0xFF, 0xFF]) // 2^32 - 1
        #expect((a * b).bigEndianBytes == [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF])
        #expect(a.modulo(b).bigEndianBytes == [2]) // 2^32 ≡ 1, so 2^64 + 1 ≡ 2
        #expect(BigUInt(bigEndian: [1, 0]).minusOne().bigEndianBytes == [0xFF])
        #expect(BigUInt(bigEndian: [0, 0, 5]).bitWidth == 3)
        #expect(BigUInt(bigEndian: [7]).modulo(BigUInt(bigEndian: [9])) == BigUInt(bigEndian: [7]))
    }
}
