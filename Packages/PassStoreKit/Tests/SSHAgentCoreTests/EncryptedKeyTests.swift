import Foundation
@testable import SSHAgentCore
import Testing

private func passphrase(_ text: String) -> SSHKeyPassphrase {
    var bytes = Array(text.utf8)
    return SSHKeyPassphrase(wiping: &bytes)
}

private func encryptedKey(_ armored: String) throws -> EncryptedOpenSSHPrivateKey {
    guard case let .encrypted(encrypted) = try OpenSSHPrivateKeyParser.parse(armored: armored) else {
        throw POSIXError(.EINVAL)
    }
    return encrypted
}

private func decrypt(_ encrypted: EncryptedOpenSSHPrivateKey, _ text: String) async throws(SSHKeyDecryptionError) -> (key: SSHPrivateKey, comment: [UInt8]) {
    try await OpenSSHPrivateKeyDecryptor.decrypt(encrypted, passphrase: passphrase(text))
}

/// The same encrypted key with one field changed.
private func changing(
    _ key: EncryptedOpenSSHPrivateKey,
    cipherName: String? = nil,
    kdf: EncryptedOpenSSHPrivateKey.KDF? = nil,
    encryptedSection: [UInt8]? = nil,
    trailer: [UInt8]? = nil
) -> EncryptedOpenSSHPrivateKey {
    EncryptedOpenSSHPrivateKey(
        cipherName: cipherName ?? key.cipherName,
        kdf: kdf ?? key.kdf,
        publicKey: key.publicKey,
        publicKeyBlob: key.publicKeyBlob,
        encryptedSection: encryptedSection ?? key.encryptedSection,
        trailer: trailer ?? key.trailer
    )
}

private func expectWrongOrCorrupted(
    _ key: EncryptedOpenSSHPrivateKey, _ text: String, _ comment: Comment? = nil,
    sourceLocation: SourceLocation = #_sourceLocation
) async {
    await #expect(throws: SSHKeyDecryptionError.wrongPassphraseOrCorrupted, comment, sourceLocation: sourceLocation) {
        try await decrypt(key, text)
    }
}

/// Checked-in, `ssh-keygen`-generated encrypted keys: these run everywhere.
@Suite("Encrypted OpenSSH keys: fixed vectors")
struct EncryptedKeyFixtureTests {
    @Test(arguments: EncryptedKeyFixture.supported)
    func decryptsToTheRecordedKey(_ fixture: EncryptedKeyFixture) async throws {
        let encrypted = try encryptedKey(fixture.armored)
        #expect(encrypted.cipherName == fixture.cipher)
        #expect(encrypted.kdf == .bcrypt(salt: encrypted.kdf.salt, rounds: fixture.rounds))
        let (key, comment) = try await decrypt(encrypted, fixture.passphrase)
        #expect(key.publicKey.openSSHString() == fixture.publicKey)
        #expect(String(decoding: comment, as: UTF8.self) == fixture.comment)
        // The recovered key signs, and its signature verifies.
        let message = Array("signed by a decrypted test-only key".utf8)
        for algorithm in key.publicKey.signatureAlgorithms {
            #expect(key.publicKey.isValidSignature(try key.signature(for: message, algorithm: algorithm), for: message))
        }
    }

    /// A wrong passphrase, an empty one, one differing only in Unicode normalisation or case,
    /// and the right one with a trailing newline all give the same error.
    @Test(arguments: EncryptedKeyFixture.supported)
    func wrongPassphrasesAreIndistinguishable(_ fixture: EncryptedKeyFixture) async throws {
        let encrypted = try encryptedKey(fixture.armored)
        var wrong = ["wrong", "", fixture.passphrase + "\n", fixture.passphrase.uppercased()]
        if fixture.passphrase == EncryptedKeyFixture.unicodePassphrase {
            // "ä" and "ö" decomposed: equal as Swift strings, different bytes.
            wrong.append(fixture.passphrase.decomposedStringWithCanonicalMapping)
            #expect(Array(wrong.last!.utf8) != Array(fixture.passphrase.utf8))
        }
        for text in wrong {
            await expectWrongOrCorrupted(encrypted, text, "\(fixture.name) with \(text.debugDescription)")
        }
    }

    /// Damaged ciphertext gives the same error as a wrong passphrase: a flipped check integer,
    /// a flipped byte of key material, a missing block; for GCM any change to data or tag.
    @Test(arguments: EncryptedKeyFixture.supported)
    func corruptedDataIsIndistinguishableFromAWrongPassphrase(_ fixture: EncryptedKeyFixture) async throws {
        let encrypted = try encryptedKey(fixture.armored)
        let section = encrypted.encryptedSection
        for offset in [0, 5, section.count / 2] {
            var damaged = section
            damaged[offset] ^= 0x01
            await expectWrongOrCorrupted(changing(encrypted, encryptedSection: damaged), fixture.passphrase, "\(fixture.name) byte \(offset)")
        }
        await expectWrongOrCorrupted(changing(encrypted, encryptedSection: Array(section.dropLast(16))), fixture.passphrase, "one block short")
        await expectWrongOrCorrupted(changing(encrypted, encryptedSection: Array(section.dropLast())), fixture.passphrase, "one byte short")
        await expectWrongOrCorrupted(changing(encrypted, encryptedSection: section + [UInt8](repeating: 0, count: 16)), fixture.passphrase, "one block long")
        await expectWrongOrCorrupted(changing(encrypted, trailer: encrypted.trailer + [0]), fixture.passphrase, "trailing byte")
        if !encrypted.trailer.isEmpty {
            var tag = encrypted.trailer
            tag[tag.count - 1] ^= 0x80
            await expectWrongOrCorrupted(changing(encrypted, trailer: tag), fixture.passphrase, "flipped tag")
            await expectWrongOrCorrupted(changing(encrypted, trailer: []), fixture.passphrase, "missing tag")
            var last = section
            last[last.count - 1] ^= 0x01
            await expectWrongOrCorrupted(changing(encrypted, encryptedSection: last), fixture.passphrase, "flipped last byte")
        }
    }

    /// Every prefix of the file is refused, by the parser or (for a GCM tag cut short) by the
    /// structural check before any key derivation.
    @Test(arguments: EncryptedKeyFixture.supported)
    func everyTruncationIsRefused(_ fixture: EncryptedKeyFixture) async throws {
        let binary = try #require(Data(base64Encoded: fixture.body.filter { !$0.isWhitespace }))
        for length in 0..<binary.count {
            let parsed: OpenSSHPrivateKeyFile
            do {
                parsed = try OpenSSHPrivateKeyParser.parse(binary: Array(binary.prefix(length)))
            } catch {
                continue
            }
            guard case let .encrypted(truncated) = parsed else {
                Issue.record("prefix \(length) parsed as an unencrypted key")
                continue
            }
            await expectWrongOrCorrupted(truncated, fixture.passphrase, "\(fixture.name) prefix \(length)")
        }
    }

    @Test func unsupportedCiphersAreNamed() async throws {
        for (name, cipher) in [
            ("ed25519-chacha20-poly1305", "chacha20-poly1305@openssh.com"),
            ("ed25519-3des-cbc", "3des-cbc"),
        ] {
            let fixture = EncryptedKeyFixture.named(name)
            let encrypted = try encryptedKey(fixture.armored)
            await #expect(throws: SSHKeyDecryptionError.unsupportedCipher(cipher)) { try await decrypt(encrypted, fixture.passphrase) }
        }
        let encrypted = try encryptedKey(EncryptedKeyFixture.named("ed25519-aes256-ctr").armored)
        for cipher in ["none", "aes256-ctr ", "AES256-CTR", "rijndael-cbc@lysator.liu.se", "aes128-gcm"] {
            await #expect(throws: SSHKeyDecryptionError.unsupportedCipher(cipher)) {
                try await decrypt(changing(encrypted, cipherName: cipher), EncryptedKeyFixture.standardPassphrase)
            }
        }
    }

    @Test func unsupportedKDFIsNamed() async throws {
        let encrypted = try encryptedKey(EncryptedKeyFixture.named("ed25519-aes256-ctr").armored)
        await #expect(throws: SSHKeyDecryptionError.unsupportedKDF("scrypt")) {
            try await decrypt(changing(encrypted, kdf: .other(name: "scrypt", options: [])), EncryptedKeyFixture.standardPassphrase)
        }
    }

    /// The key type is checked from the public header, before the passphrase is used.
    @Test func unsupportedKeySizeIsReportedBeforeDecrypting() async throws {
        let fixture = EncryptedKeyFixture.named("rsa-1024-aes256-ctr")
        let encrypted = try encryptedKey(fixture.armored)
        await #expect(throws: SSHKeyDecryptionError.unsupportedKey(.rsaKeySizeOutOfRange(bits: 1024))) {
            try await decrypt(encrypted, fixture.passphrase)
        }
        await #expect(throws: SSHKeyDecryptionError.unsupportedKey(.rsaKeySizeOutOfRange(bits: 1024))) {
            try await decrypt(encrypted, "wrong")
        }
    }

    @Test func roundsOutsideTheCeilingAreRefusedBeforeDeriving() async throws {
        let encrypted = try encryptedKey(EncryptedKeyFixture.named("ed25519-aes256-ctr").armored)
        let salt = encrypted.kdf.salt
        for rounds: UInt32 in [0, OpenSSHPrivateKeyDecryptor.maximumRounds + 1, 1 << 20, .max] {
            await #expect(throws: SSHKeyDecryptionError.roundsOutOfRange(rounds)) {
                try await decrypt(changing(encrypted, kdf: .bcrypt(salt: salt, rounds: rounds)), EncryptedKeyFixture.standardPassphrase)
            }
        }
        await expectWrongOrCorrupted(changing(encrypted, kdf: .bcrypt(salt: [], rounds: 16)), EncryptedKeyFixture.standardPassphrase, "empty salt")
    }

    /// The ceiling itself is accepted, and cancelling the task stops the derivation promptly
    /// instead of running all 1024 rounds.
    @Test(.timeLimit(.minutes(1)))
    func cancellationStopsAnExpensiveDerivation() async throws {
        let encrypted = try encryptedKey(EncryptedKeyFixture.named("ed25519-aes256-ctr").armored)
        let expensive = changing(encrypted, kdf: .bcrypt(salt: encrypted.kdf.salt, rounds: OpenSSHPrivateKeyDecryptor.maximumRounds))
        let task = Task { try await decrypt(expensive, EncryptedKeyFixture.standardPassphrase) }
        try await Task.sleep(for: .milliseconds(50))
        task.cancel()
        // No wall-clock bound here: on a loaded CI runner a debug build can take seconds to
        // reach its next poll. A derivation that ran to the end would return a key instead of
        // throwing, and the exact stopping point is pinned deterministically below.
        await #expect(throws: SSHKeyDecryptionError.cancelled) { try await task.value }

        // Through the internal entry point: the range check passes and the first poll stops it.
        var polls = 0
        #expect(throws: SSHKeyDecryptionError.cancelled) {
            try OpenSSHPrivateKeyDecryptor.decryptSynchronously(expensive, passphrase: passphrase(EncryptedKeyFixture.standardPassphrase)) {
                polls += 1
                return true
            }
        }
        #expect(polls == 1)
    }

    /// Derivations run outside Swift's cooperative pool, so they cannot starve the rest of the
    /// process (an agent answering `ssh-add`, for one). With more slow derivations in flight
    /// than the pool has threads, a new task still runs while all of them are still deriving.
    /// No clock is involved: a derivation that held a pool thread would have to finish (and
    /// return an error other than `cancelled`) before the probe could run. 256 rounds keeps a
    /// regression's failure short; the ceiling is covered by the cancellation test above.
    @Test(.timeLimit(.minutes(5)))
    func derivationsLeaveTheConcurrencyPoolFree() async throws {
        let encrypted = try encryptedKey(EncryptedKeyFixture.named("ed25519-aes256-ctr").armored)
        let expensive = changing(encrypted, kdf: .bcrypt(salt: encrypted.kdf.salt, rounds: 256))
        let count = ProcessInfo.processInfo.activeProcessorCount * 2
        let derivations = (0..<count).map { _ in
            Task { try await decrypt(expensive, EncryptedKeyFixture.standardPassphrase) }
        }
        await Task.detached {}.value
        for derivation in derivations { derivation.cancel() }
        for derivation in derivations {
            await #expect(throws: SSHKeyDecryptionError.cancelled) { try await derivation.value }
        }
    }

    /// The passphrase source array is zeroed and emptied.
    @Test func passphraseSourceIsWiped() {
        var bytes = Array("test-only".utf8)
        let phrase = SSHKeyPassphrase(wiping: &bytes)
        #expect(bytes.isEmpty)
        #expect(!phrase.isEmpty)
        #expect(phrase.bytes.copyBytes() == Array("test-only".utf8))
    }
}

/// Keys generated by `ssh-keygen` at test time for every supported cipher, key type and a range
/// of round counts and passphrases; decrypted here and checked against OpenSSH itself.
@Suite("Encrypted OpenSSH keys: ssh-keygen", .enabled(if: OpenSSHTools.available, "needs /usr/bin/ssh-keygen"))
struct EncryptedKeyEndToEndTests {
    static let ciphers = OpenSSHCipher.supported.map(\.name)
    static let keyTypes = TestKeys.supportedSpecs

    /// Runs `ssh-keygen arguments… <passphraseFlag> <passphrase>` with the passphrase's exact
    /// UTF-8 bytes. Foundation's `Process` converts arguments to the decomposed (NFD) file
    /// system representation, so "é" would reach `ssh-keygen` as "e" + U+0301; the passphrase
    /// therefore goes through a 0600 file and `sh`, which passes bytes through unchanged.
    static func sshKeygen(
        _ arguments: [String], passphraseFlag: String, passphrase: String, scratch: ScratchDirectory, timeout: TimeInterval = 20
    ) throws -> OpenSSHTools.Result {
        let file = scratch.file("passphrase-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: file, contents: Data(passphrase.utf8), attributes: [.posixPermissions: 0o600]) else {
            throw POSIXError(.EIO)
        }
        defer { try? FileManager.default.removeItem(atPath: file) }
        let script = #"flag="$1"; pass="$(cat "$2")"; shift 2; exec "$0" "$@" "$flag" "$pass""#
        return try OpenSSHTools.run(
            "/bin/sh", ["-c", script, OpenSSHTools.sshKeygen, passphraseFlag, file] + arguments,
            home: scratch.path, timeout: timeout
        )
    }

    /// Generates a key with `ssh-keygen -N <passphrase> -Z <cipher> -a <rounds>` in `scratch`.
    static func generate(
        _ typeArguments: [String], cipher: String, rounds: UInt32, passphrase: String, in scratch: ScratchDirectory, name: String = "key"
    ) throws -> String {
        let path = scratch.file(name)
        let result = try sshKeygen(
            ["-q", "-C", "passstore-test-only", "-f", path, "-Z", cipher, "-a", String(rounds)] + typeArguments,
            passphraseFlag: "-N", passphrase: passphrase, scratch: scratch, timeout: 60
        )
        guard result.status == 0, !result.timedOut else {
            Issue.record("ssh-keygen failed: \(result.stderr)")
            throw POSIXError(.EIO)
        }
        return path
    }

    /// Decrypts the key at `path` and checks it against OpenSSH: the public key equals
    /// `ssh-keygen -y` (which decrypts with OpenSSH's own code), and a signature made with the
    /// recovered key verifies with `ssh-keygen -Y verify`.
    static func decryptAndCheck(_ path: String, passphrase text: String, scratch: ScratchDirectory) async throws {
        let encrypted = try encryptedKey(try String(contentsOfFile: path, encoding: .utf8))
        let (key, comment) = try await decrypt(encrypted, text)
        #expect(String(decoding: comment, as: UTF8.self) == "passstore-test-only")

        let derived = try sshKeygen(["-y", "-f", path], passphraseFlag: "-P", passphrase: text, scratch: scratch)
        #expect(derived.status == 0, "\(derived.stderr)")
        let openSSHPublic = derived.stdout.split(separator: " ").prefix(2).joined(separator: " ")
        #expect(key.publicKey.openSSHString() == openSSHPublic)

        let message = Array("message signed with a decrypted test-only key\n".utf8)
        try Data(message).write(to: URL(fileURLWithPath: scratch.file("message")))
        try "test@passstore namespaces=\"git\" \(key.publicKey.openSSHString())\n"
            .write(toFile: scratch.file("allowed_signers"), atomically: true, encoding: .utf8)
        let algorithm = key.publicKey.signatureAlgorithms[0]
        let signature = try key.signature(for: Wire.sshsigSignedData(namespace: "git", message: message), algorithm: algorithm)
        try Wire.armoredSSHSIG(publicKey: key.publicKey, namespace: "git", signature: signature)
            .write(toFile: scratch.file("message.sig"), atomically: true, encoding: .utf8)
        let verify = try OpenSSHTools.run(
            OpenSSHTools.sshKeygen,
            ["-Y", "verify", "-f", scratch.file("allowed_signers"), "-I", "test@passstore", "-n", "git", "-s", scratch.file("message.sig")],
            home: scratch.path, stdinFile: scratch.file("message")
        )
        #expect(verify.status == 0, "\(algorithm.name): \(verify.stderr)")
    }

    /// Every supported cipher with every key type; a wrong passphrase fails the same way for
    /// each.
    @Test(arguments: ciphers, keyTypes.map(\.name))
    func everyCipherAndKeyType(_ cipher: String, _ keyType: String) async throws {
        let scratch = try ScratchDirectory()
        let arguments = try #require(Self.keyTypes.first { $0.name == keyType }).arguments
        let path = try Self.generate(arguments, cipher: cipher, rounds: 2, passphrase: EncryptedKeyFixture.standardPassphrase, in: scratch)
        let encrypted = try encryptedKey(try String(contentsOfFile: path, encoding: .utf8))
        #expect(encrypted.cipherName == cipher)
        try await Self.decryptAndCheck(path, passphrase: EncryptedKeyFixture.standardPassphrase, scratch: scratch)
        await expectWrongOrCorrupted(encrypted, "test-only-wrong-passphrase")
    }

    /// Round counts from the minimum to well above the default.
    @Test(arguments: [UInt32(1), 16, 24, 100])
    func roundCounts(_ rounds: UInt32) async throws {
        let scratch = try ScratchDirectory()
        let path = try Self.generate(["-t", "ed25519"], cipher: "aes256-ctr", rounds: rounds, passphrase: EncryptedKeyFixture.standardPassphrase, in: scratch)
        let encrypted = try encryptedKey(try String(contentsOfFile: path, encoding: .utf8))
        #expect(encrypted.kdf == .bcrypt(salt: encrypted.kdf.salt, rounds: rounds))
        try await Self.decryptAndCheck(path, passphrase: EncryptedKeyFixture.standardPassphrase, scratch: scratch)
    }

    /// The `ssh-keygen` default (no `-Z`, no `-a`) is what this machine's OpenSSH writes.
    @Test func sshKeygenDefaults() async throws {
        let scratch = try ScratchDirectory()
        let path = scratch.file("key")
        let result = try OpenSSHTools.run(
            OpenSSHTools.sshKeygen, ["-q", "-C", "passstore-test-only", "-f", path, "-N", EncryptedKeyFixture.standardPassphrase, "-t", "ed25519"],
            home: scratch.path
        )
        try #require(result.status == 0)
        try await Self.decryptAndCheck(path, passphrase: EncryptedKeyFixture.standardPassphrase, scratch: scratch)
    }

    /// Edge passphrases OpenSSH accepts: one character, a lone space, non-ASCII, long, shell
    /// metacharacters, control characters.
    @Test(arguments: [
        "x",
        " ",
        EncryptedKeyFixture.unicodePassphrase,
        "é",
        String(repeating: "test-only-long-passphrase/", count: 40),
        "test-only \"quoted\" 'single' \\ $HOME `cmd` ; | & *",
        "test-only\ttab\nnewline",
    ])
    func edgePassphrases(_ text: String) async throws {
        let scratch = try ScratchDirectory()
        let path = try Self.generate(["-t", "ed25519"], cipher: "aes256-ctr", rounds: 2, passphrase: text, in: scratch)
        try await Self.decryptAndCheck(path, passphrase: text, scratch: scratch)
        let encrypted = try encryptedKey(try String(contentsOfFile: path, encoding: .utf8))
        if text.decomposedStringWithCanonicalMapping.utf8.count != text.utf8.count {
            // Same characters, other bytes: OpenSSH does not normalise, and neither do we.
            await expectWrongOrCorrupted(encrypted, text.decomposedStringWithCanonicalMapping)
        }
        await expectWrongOrCorrupted(encrypted, String(text.dropLast()))
    }

    /// Ciphers `ssh-keygen` writes but this package refuses, with the name in the error.
    @Test(arguments: ["chacha20-poly1305@openssh.com", "3des-cbc"])
    func unsupportedCiphers(_ cipher: String) async throws {
        let scratch = try ScratchDirectory()
        let path = try Self.generate(["-t", "ed25519"], cipher: cipher, rounds: 2, passphrase: EncryptedKeyFixture.standardPassphrase, in: scratch)
        let encrypted = try encryptedKey(try String(contentsOfFile: path, encoding: .utf8))
        await #expect(throws: SSHKeyDecryptionError.unsupportedCipher(cipher)) {
            try await decrypt(encrypted, EncryptedKeyFixture.standardPassphrase)
        }
    }
}

/// Prints the key derivation time per round count. Off by default; run with
/// `PASSSTORE_KDF_TIMING=1 swift test --filter KDFTiming` (add `-c release` for release figures,
/// and `PASSSTORE_KDF_TIMING=full` to include the 1024-round ceiling).
@Suite("KDF timing", .enabled(if: ProcessInfo.processInfo.environment["PASSSTORE_KDF_TIMING"] != nil))
struct KDFTiming {
    @Test func measure() throws {
        var rounds: [UInt32] = [1, 16, 24, 100]
        if ProcessInfo.processInfo.environment["PASSSTORE_KDF_TIMING"] == "full" { rounds.append(OpenSSHPrivateKeyDecryptor.maximumRounds) }
        let password = Array("test-only".utf8)
        let salt = [UInt8](repeating: 7, count: 16)
        for count in rounds {
            let clock = ContinuousClock()
            let elapsed = try clock.measure {
                _ = try BcryptPBKDFTests.derive(password: password, salt: salt, rounds: count, keyLength: 48)
            }
            let milliseconds = Double(elapsed.components.attoseconds) / 1e15 + Double(elapsed.components.seconds) * 1000
            print("bcrypt_pbkdf 48 bytes, \(count) rounds: \(String(format: "%.1f", milliseconds)) ms (\(String(format: "%.2f", milliseconds / Double(count))) ms/round)")
        }
    }
}

extension EncryptedOpenSSHPrivateKey.KDF {
    /// The bcrypt salt, or empty.
    var salt: [UInt8] {
        if case let .bcrypt(salt, _) = self { salt } else { [] }
    }
}
