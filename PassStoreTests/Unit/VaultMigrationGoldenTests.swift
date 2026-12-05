import CommonCrypto
import CryptoKit
import Foundation
import Testing
@testable import PassStore

private final class GoldenBundleToken {}

/// Golden format 1 vaults (design §10): folders as PassStore 1.1–1.4 and this branch's format 1
/// writer leave them, committed in `Golden/vault-v1-golden-fixtures.json` with an invented
/// password and invented contents. Each must open in `V140Reference` and in 2.0, and come out of
/// the upgrade with its contents, and with what 1.x would have dropped kept.
///
/// To regenerate (only when the format 1 writer changes on purpose):
/// `TEST_RUNNER_PASSSTORE_WRITE_GOLDEN_V1=1 xcodebuild test … -only-testing:PassStoreTests/VaultMigrationGoldenTests/regenerate`
@MainActor
struct VaultMigrationGoldenTests {
    typealias V2 = VaultFormatV2
    typealias F = MigrationFixtures

    /// The install that wrote every fixture that records one.
    static let fixtureWriter = "F1F1F1F1-0000-4000-8000-000000000001"

    struct Fixtures: Codable {
        var password: String
        var writer: String
        var fixtures: [Fixture]
    }

    struct Fixture: Codable {
        var name: String
        var about: String
        var titles: [String]
        /// File name → contents, base64.
        var files: [String: String]
        var hasRollback = false
        var keyPairItems = 0
        var hasSharing = false
    }

    private static func load() throws -> Fixtures {
        let url = try #require(Bundle(for: GoldenBundleToken.self).url(forResource: "vault-v1-golden-fixtures", withExtension: "json"))
        return try JSONDecoder().decode(Fixtures.self, from: Data(contentsOf: url))
    }

    private static func volume(_ fixture: Fixture) throws -> SimulatedVaultFileSystem {
        let fileSystem = SimulatedVaultFileSystem()
        for (name, base64) in fixture.files {
            fileSystem.seed(try #require(Data(base64Encoded: base64)), at: F.folder.appendingPathComponent(name))
        }
        return fileSystem
    }

    @Test func everyFixtureOpensInPassStore140() throws {
        let golden = try Self.load()
        #expect(golden.fixtures.map(\.name).sorted() == [
            "main-key-pair-and-sharing", "mirror-only-1.1.1", "package-only", "package-with-mirror",
            "pbkdf2", "with-rollback", "without-counter",
        ])
        for fixture in golden.fixtures {
            let session = try V140Reference.Session(store: F.reference(try Self.volume(fixture)), password: golden.password)
            #expect(Set(session.snapshot.items.map(\.title)) == Set(fixture.titles), "\(fixture.name)")
        }
    }

    @Test func everyFixtureIsUpgradedWithItsContentsKept() throws {
        let golden = try Self.load()
        for fixture in golden.fixtures {
            let suites = F.Suites()
            defer { suites.removeAll() }
            let fileSystem = try Self.volume(fixture)
            let original = F.file("vault.package", in: fileSystem)
            let app = F.makeApp(fileSystem, defaults: suites.fresh(fixture.name), install: golden.writer)
            #expect(app.manager.unlockWithPasswordSynchronously(golden.password), "\(fixture.name)")
            #expect(app.manager.capabilities.format == .format2, "\(fixture.name): \(app.manager.lastErrorMessage ?? "")")
            #expect(F.titles(app) == Set(fixture.titles), "\(fixture.name)")
            #expect(app.memoryStore.items.filter { $0.type == .keyPair }.count == fixture.keyPairItems, "\(fixture.name)")
            #expect((app.memoryStore.makeSnapshot().sharing?.identity != nil) == fixture.hasSharing, "\(fixture.name)")
            #expect((app.manager.rollbackCopyDate() != nil) == fixture.hasRollback, "\(fixture.name)")
            #expect(F.stub(in: fileSystem) != nil, "\(fixture.name)")
            #expect(!F.names(in: fileSystem).contains("vault.meta"), "\(fixture.name)")
            // The pre-v2 copy is a format 1 vault 1.4 still opens, with the same contents. For a
            // vault the unlock re-wrapped first (PBKDF2), it is that re-wrapped package.
            let preV2 = try #require(F.file("vault.package.pre-v2", in: fileSystem), "\(fixture.name)")
            if let original, fixture.name != "pbkdf2" { #expect(preV2 == original, "\(fixture.name)") }
            let copy = SimulatedVaultFileSystem()
            copy.seed(preV2, at: F.folder.appendingPathComponent("vault.package"))
            let session = try V140Reference.Session(store: F.reference(copy), password: golden.password)
            #expect(Set(session.snapshot.items.map(\.title)) == Set(fixture.titles), "\(fixture.name)")
        }
    }

    // MARK: Regenerating

    @Test(.enabled(if: ProcessInfo.processInfo.environment["PASSSTORE_WRITE_GOLDEN_V1"] != nil))
    func regenerate() throws {
        let password = "golden-fixture-password"
        let writer = Self.fixtureWriter
        var fixtures: [Fixture] = []

        func dump(_ fileSystem: SimulatedVaultFileSystem, dropping: Set<String> = []) -> [String: String] {
            fileSystem.files(in: F.folder)
                .filter { !dropping.contains($0.key) && !$0.key.hasPrefix(".") }
                .mapValues { $0.base64EncodedString() }
        }

        func vault(_ setup: (F.App) throws -> Void) throws -> SimulatedVaultFileSystem {
            let suites = F.Suites()
            defer { suites.removeAll() }
            let fileSystem = SimulatedVaultFileSystem()
            let app = F.makeApp(fileSystem, defaults: suites.fresh("golden", writesV2: false), install: writer)
            app.manager.createVaultSynchronously(password: password)
            try setup(app)
            app.manager.lock()
            return fileSystem
        }

        let plain = try vault { app in
            try F.save("Staging database", in: app)
            try F.save("Payments API key", in: app)
        }
        let titles = ["Staging database", "Payments API key"]
        fixtures.append(Fixture(name: "package-with-mirror", about: "vault.package and the 1.1.1 mirror, as every format 1 save writes them", titles: titles, files: dump(plain)))
        // Written by 1.4.0's own save (`V140Reference.save`: its encoding of the package), with the
        // mirror that save adds best effort taken away again.
        let written140 = SimulatedVaultFileSystem()
        try written140.createDirectory(at: F.folder, permissions: 0o700)
        let source = F.reference(plain)
        try F.reference(written140).save(metadata: try source.loadMetadata(), envelope: try source.loadEnvelope())
        fixtures.append(Fixture(name: "package-only", about: "vault.package alone, as PassStore 1.4.0's save encodes it", titles: titles, files: dump(written140, dropping: ["vault.meta", "vault.enc"])))
        fixtures.append(Fixture(name: "mirror-only-1.1.1", about: "only vault.meta and vault.enc, as PassStore 1.1.1 wrote", titles: titles, files: dump(plain, dropping: ["vault.package"])))

        let withRollback = try vault { app in
            try F.save("Staging database", in: app)
            try app.manager.writeRollbackCopy()
            try F.save("Payments API key", in: app)
        }
        var rollback = Fixture(name: "with-rollback", about: "an undo copy of the last import (vault.rollback)", titles: titles, files: dump(withRollback, dropping: ["vault.meta", "vault.enc"]))
        rollback.hasRollback = true
        fixtures.append(rollback)

        // PassStore 1.3 and earlier: no write counter, no writer.
        let packageData = try #require(plain.files(in: F.folder)["vault.package"])
        var package = try #require(try JSONSerialization.jsonObject(with: packageData) as? [String: Any])
        var metadata = try #require(package["metadata"] as? [String: Any])
        metadata.removeValue(forKey: "writeCounter")
        metadata.removeValue(forKey: "lastWriterID")
        package["metadata"] = metadata
        let withoutCounter = try JSONSerialization.data(withJSONObject: package, options: [.sortedKeys])
        fixtures.append(Fixture(name: "without-counter", about: "a package from before PassStore 1.4: no writeCounter, no lastWriterID", titles: titles, files: ["vault.package": withoutCounter.base64EncodedString()]))

        // PassStore 1.0: the key wrapped with PBKDF2-HMAC-SHA256.
        let key = try F.formatV1Key(of: packageData, password: password)
        let envelope = try #require(package["envelope"])
        let salt = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let wrapped = try Self.pbkdf2Wrap(key, password: password, salt: salt, iterations: 1_000)
        metadata["wrappedVaultKey"] = wrapped
        package = ["metadata": metadata, "envelope": envelope]
        let pbkdf2 = try JSONSerialization.data(withJSONObject: package, options: [.sortedKeys])
        fixtures.append(Fixture(name: "pbkdf2", about: "a PassStore 1.0 package: PBKDF2 key wrap, no counter", titles: titles, files: ["vault.package": pbkdf2.base64EncodedString()]))

        // This branch's format 1 writer with what PassStore 1.x drops: a Key Pair item and sharing.
        let modern = try vault { app in
            try F.save("Staging database", in: app)
            var draft = SecretItemDraft.empty
            draft.title = "Deploy key"
            draft.type = .keyPair
            _ = try app.items.saveItem(draft)
            var snapshot = app.memoryStore.makeSnapshot()
            snapshot.sharing = VaultSharingState(identity: try SharingIdentity.generate())
            try app.memoryStore.replaceContents(with: snapshot)
        }
        var keyPair = Fixture(name: "main-key-pair-and-sharing", about: "format 1 written by main with a Key Pair item and a sharing identity", titles: ["Staging database", "Deploy key"], files: dump(modern, dropping: ["vault.meta", "vault.enc"]))
        keyPair.keyPairItems = 1
        keyPair.hasSharing = true
        fixtures.append(keyPair)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let output = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Golden/vault-v1-golden-fixtures.json")
        try encoder.encode(Fixtures(password: password, writer: writer, fixtures: fixtures)).write(to: output)
    }

    private static func pbkdf2Wrap(_ key: Data, password: String, salt: Data, iterations: Int) throws -> [String: Any] {
        var derived = Data(count: 32)
        let passwordBytes = Array(password.utf8)
        let status = derived.withUnsafeMutableBytes { output in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2), passwordBytes, passwordBytes.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                    output.bindMemory(to: UInt8.self).baseAddress, 32
                )
            }
        }
        try #require(status == kCCSuccess)
        let sealed = try AES.GCM.seal(key, using: SymmetricKey(data: derived))
        return [
            "kdfAlgorithm": "pbkdf2-sha256",
            "salt": salt.base64EncodedString(),
            "iterations": iterations,
            "nonce": Data(sealed.nonce).base64EncodedString(),
            "ciphertext": sealed.ciphertext.base64EncodedString(),
            "tag": sealed.tag.base64EncodedString(),
        ]
    }
}
