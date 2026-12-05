import CryptoKit
import Foundation
import Security
import Testing
@testable import PassStore

/// Vault format v2, PR 5: artifact names, the folder classifier (§7.3), the reader, this Mac's
/// record (§5.1–5.2), the per-vault Touch ID item and flag (§2.5), and a session that opens a
/// format 2 vault read-only. Nothing here touches the real Keychain or raises Touch ID: the key
/// store is in memory and every UserDefaults suite is a throwaway.
@MainActor
struct VaultFormatV2ReaderTests {
    typealias V2 = VaultFormatV2

    // MARK: - Harness

    private static func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-v2-reader-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func write(_ data: Data, _ name: String, in directory: URL) throws {
        try data.write(to: directory.appendingPathComponent(name, isDirectory: false))
    }

    private static func read(_ name: String, in directory: URL) throws -> Data {
        try Data(contentsOf: directory.appendingPathComponent(name, isDirectory: false))
    }

    private static func exists(_ name: String, in directory: URL) -> Bool {
        FileManager.default.fileExists(atPath: directory.appendingPathComponent(name, isDirectory: false).path)
    }

    private static func classify(_ directory: URL) -> VaultFolderClassification {
        VaultFolderClassifier(fileSystem: PosixVaultFileSystem(), directory: directory).classify()
    }

    private static func defaults() -> UserDefaults {
        UserDefaults(suiteName: "VaultFormatV2ReaderTests-\(UUID().uuidString)")!.writingFormatOne()
    }

    /// A snapshot with one item, as a format 1 session would hold it.
    private static func snapshotWithItem(_ title: String = "Deploy key") throws -> VaultSnapshot {
        let container = AppContainer(inMemory: true, defaults: defaults())
        container.sessionManager.createVaultSynchronously(password: "snapshot-source")
        var draft = SecretItemDraft.empty
        draft.title = title
        _ = try container.itemRepository.saveItem(draft)
        return container.memoryStore.makeSnapshot()
    }

    private static func payload(_ snapshot: VaultSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(snapshot)
    }

    /// A sealed `vault.v2` holding `snapshot`.
    private static func vaultFile(
        _ vault: V2.UnlockedVault,
        snapshot: VaultSnapshot,
        generation: UInt64 = 1,
        features: [V2.Feature] = []
    ) throws -> Data {
        try V2Fixtures.sealedFile(
            vault,
            plaintext: try payload(snapshot),
            write: V2Fixtures.write(generation: generation, features: features)
        )
    }

    private static func stub(for vaultID: Data) throws -> Data {
        try V2.Stub(vaultID: vaultID, writerID: V2Fixtures.writerA, savedAt: Date(timeIntervalSince1970: 1_764_806_400)).encoded()
    }

    /// A format 1 package, the way the format 1 store writes it (with the 1.1.1 mirror).
    private static func formatV1Package(in directory: URL) throws -> Data {
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        let key = crypto.generateVaultKey()
        let wrapped = try crypto.wrapVaultKey(key, password: "format-one")
        let envelope = try crypto.encryptVault(.empty, using: key)
        let metadata = VaultMetadata(version: 1, wrappedVaultKey: wrapped, biometricUnlockEnabled: false, updatedAt: .now, writeCounter: 3)
        try FileEncryptedVaultStore(baseDirectory: directory).save(metadata: metadata, envelope: envelope)
        return try read(VaultArtifacts.package, in: directory)
    }

    private struct Session {
        let manager: VaultSessionManager
        let settings: AppSettingsStore
        let memoryStore: VaultMemoryStore
        let keys: InMemoryVaultKeyStore
        let localState: VaultFormatV2LocalState
        let items: SecretItemRepository
    }

    private static func makeSession(
        directory: URL,
        defaults: UserDefaults? = nil,
        biometrics: Bool = false
    ) -> Session {
        let defaults = defaults ?? Self.defaults()
        let settings = AppSettingsStore(defaults: defaults)
        settings.biometricsEnabled = biometrics
        let memoryStore = VaultMemoryStore()
        let keys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: biometrics)
        let manager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192),
            vaultStore: FileEncryptedVaultStore(baseDirectory: directory, managedDirectory: directory),
            keyStore: keys,
            memoryStore: memoryStore,
            installIdentifier: V2Fixtures.writerB.uuidString,
            formatV2Policy: V2Fixtures.policy
        )
        return Session(
            manager: manager,
            settings: settings,
            memoryStore: memoryStore,
            keys: keys,
            localState: VaultFormatV2LocalState(defaults: defaults),
            items: SecretItemRepository(store: memoryStore, settings: settings) { .unrestricted }
        )
    }

    /// Every file in `directory` with its bytes, to prove nothing was written.
    private static func folderBytes(_ directory: URL) throws -> [String: Data] {
        var result: [String: Data] = [:]
        for name in try FileManager.default.contentsOfDirectory(atPath: directory.path) {
            result[name] = try read(name, in: directory)
        }
        return result
    }

    // MARK: - Artifact names

    @Test func artifactNamesCoverBothFormats() {
        for name in ["vault.package", "vault.meta", "vault.enc", "vault.rollback", "vault.meta.rollback",
                     "vault.enc.rollback", "vault.v2", "vault.v2.rollback", "vault.v2.rollback.pending",
                     "vault.package.pre-v2", "vault.package.1x-20261204-153000"] {
            #expect(VaultArtifacts.isArtifact(name), "\(name)")
        }
        for name in ["vault.package.1x-", "vault.package.1x-2026120-153000", "vault.package.1x-20261204_153000",
                     "vault.package.1x-20261204-1530001", "vault.package.1x-2026120a-153000", "vault 2.v2",
                     "vault.v3", ".vault.v2.abc.tmp", "notes.txt"] {
            #expect(!VaultArtifacts.isArtifact(name), "\(name)")
        }
        #expect(VaultArtifacts.isTemporaryFile(".vault.v2.\(UUID().uuidString).tmp"))
        #expect(VaultArtifacts.isTemporaryFile(".vault.package.tmp"))
        #expect(FileEncryptedVaultStore.artifactFileNames == VaultArtifacts.fixedNames)
        #expect(VaultArtifacts.artifacts(among: ["vault.package.1x-20261204-153000", "vault.v2", "x", "vault.package"])
            == ["vault.package", "vault.v2", "vault.package.1x-20261204-153000"])
    }

    // MARK: - Folder classifier (§7.3)

    @Test func emptyFolderAndLoneCopiesNeedSetup() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        #expect(Self.classify(directory) == .empty(strayArtifacts: []))

        // A lone rollback copy of either format, half of the mirror, a pre-v2 copy: no vault.
        try Self.write(Data("{}".utf8), "vault.rollback", in: directory)
        try Self.write(Data("PSRBACK\n".utf8), "vault.v2.rollback", in: directory)
        try Self.write(Data("{}".utf8), "vault.meta", in: directory)
        try Self.write(Data("{}".utf8), "vault.package.pre-v2", in: directory)
        try Self.write(Data("x".utf8), ".vault.v2.\(UUID().uuidString).tmp", in: directory)
        #expect(Self.classify(directory) == .empty(strayArtifacts: [
            "vault.meta", "vault.rollback", "vault.v2.rollback", "vault.package.pre-v2"
        ]))
        #expect(!FileEncryptedVaultStore(baseDirectory: directory).hasVault())
    }

    @Test func formatOneLayoutsIncludingTheMirrorOnlyVault() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        _ = try Self.formatV1Package(in: directory)
        #expect(Self.classify(directory) == .formatV1(.package))

        // 1.1.1: only the mirror pair.
        try FileManager.default.removeItem(at: directory.appendingPathComponent("vault.package"))
        #expect(Self.classify(directory) == .formatV1(.mirrorOnly))
        #expect(FileEncryptedVaultStore(baseDirectory: directory).hasVault())
    }

    @Test func aStubWithoutItsDataFileIsReportedAndNeverMigrated() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vaultID = Data(repeating: 0xA5, count: 16)
        try Self.write(try Self.stub(for: vaultID), "vault.package", in: directory)
        #expect(Self.classify(directory) == .formatV2DataMissing(stubVaultID: vaultID))
        #expect(FileEncryptedVaultStore(baseDirectory: directory).hasVault())
    }

    @Test func aFormatTwoVaultAndWhatItsPackageHolds() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let file = try Self.vaultFile(vault, snapshot: .empty)
        let header = try V2Fixtures.openWithPassword(file).header
        try Self.write(file, "vault.v2", in: directory)

        // No package: open, then rewrite the stub.
        guard case let .formatV2(state) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(state.vaultID == vault.key.vaultID && state.keyID == vault.key.keyID && state.keyEpoch == 1)
        #expect(state.package == .absent && state.package.resolve(against: header) == .rewriteStub)
        #expect(state.conflictCopies.isEmpty && !state.hasPendingRollback)

        // The stub: normal.
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)
        guard case let .formatV2(withStub) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(withStub.package == .stub(vaultID: vault.key.vaultID))
        #expect(withStub.package.resolve(against: header) == .none)

        // Another vault's stub: rewrite it.
        #expect(VaultFolderPackageState.stub(vaultID: Data(count: 16)).resolve(against: header) == .rewriteStub)

        // Garbage where the stub should be: set aside.
        try Self.write(Data("not json".utf8), "vault.package", in: directory)
        guard case let .formatV2(garbage) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(garbage.package == .unrecognised && garbage.package.resolve(against: header) == .setAsideForeignPackage)

        try Self.write(Data("x".utf8), "vault.v2.rollback.pending", in: directory)
        guard case let .formatV2(pending) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(pending.hasPendingRollback)
    }

    @Test func aFormatOnePackageBesideFormatTwoIsTheUnfinishedUpgradeOrALaterOneXWrite() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let packageBytes = try Self.formatV1Package(in: directory)
        let digest = Data(SHA256.hash(data: packageBytes))

        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        var write = V2Fixtures.write(generation: 4)
        write.migratedFrom = V2.MigrationRecord(v1WriteCounter: 3, v1PackageDigest: digest, migrationEpoch: 1)
        let file = try V2.sealVault(try Self.payload(.empty), write: write, using: vault).bytes
        try Self.write(file, "vault.v2", in: directory)
        let header = try V2Fixtures.openWithPassword(file).header

        guard case let .formatV2(state) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(state.package == .formatV1(sha256: digest))
        #expect(state.package.resolve(against: header) == .finishMigration)

        // 1.x saved again after the upgrade: a different package.
        _ = try Self.formatV1Package(in: directory)
        guard case let .formatV2(later) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(later.package.resolve(against: header) == .setAsideForeignPackage)
    }

    @Test func anUnreadableFormatTwoFileNeverFallsBackToFormatOne() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        _ = try Self.formatV1Package(in: directory)

        try Self.write(Data("PSVAULT\n".utf8) + Data(repeating: 0, count: 40), "vault.v2", in: directory)
        guard case .formatV2Unreadable = Self.classify(directory) else { Issue.record("fell back"); return }

        // A newer major version is "newer or damaged", still not format 1.
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        var newer = try Self.vaultFile(vault, snapshot: .empty)
        newer[9] = 3
        try Self.write(newer, "vault.v2", in: directory)
        #expect(Self.classify(directory) == .formatV2Unreadable(.newerVersionOrDamaged))

        // A rollback copy under the vault's name.
        let rollback = try V2.sealRollback(
            try Self.payload(.empty),
            write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 0),
            using: vault.key
        ).bytes
        try Self.write(rollback, "vault.v2", in: directory)
        #expect(Self.classify(directory) == .formatV2Unreadable(.wrongFileKind))

        // A header longer than the 64 KiB limit.
        var oversized = try Self.vaultFile(vault, snapshot: .empty)
        oversized.replaceSubrange(12..<16, with: Data.v2BigEndian(UInt32(65_537)))
        try Self.write(oversized, "vault.v2", in: directory)
        #expect(Self.classify(directory) == .formatV2Unreadable(.malformed(.headerLength)))
    }

    @Test func conflictCopiesOfTheSameVaultAreFoundAndNothingElse() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        let other = try V2Fixtures.makeVault()
        defer { vault.key.wipe(); other.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: .empty, generation: 5), "vault.v2", in: directory)
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)

        try Self.write(try Self.vaultFile(vault, snapshot: .empty, generation: 4), "vault 2.v2", in: directory)
        try Self.write(try Self.vaultFile(vault, snapshot: .empty, generation: 6), "vault (conflicted copy 2026-12-04).v2", in: directory)
        try Self.write(try Self.vaultFile(other, snapshot: .empty), "vault 3.v2", in: directory)
        try Self.write(
            try V2.sealRollback(try Self.payload(.empty), write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 0), using: vault.key).bytes,
            "vault 2.v2.rollback",
            in: directory
        )
        try Self.write(Data("PSVAULT\n garbage".utf8), "vault 4.v2", in: directory)
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), ".vault 5.v2", in: directory)
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), "copy of vault.v2", in: directory)
        try FileManager.default.createDirectory(at: directory.appendingPathComponent("vault 6.v2"), withIntermediateDirectories: false)
        try FileManager.default.createSymbolicLink(
            at: directory.appendingPathComponent("vault 7.v2"),
            withDestinationURL: directory.appendingPathComponent("vault 2.v2")
        )

        guard case let .formatV2(state) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(state.conflictCopies == ["vault (conflicted copy 2026-12-04).v2", "vault 2.v2"])
    }

    private final class Outcome<Value>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: Value?
        var value: Value? { lock.withLock { stored } }
        func set(_ value: Value) { lock.withLock { stored = value } }
    }

    /// Runs `body` on another thread and gives up after `seconds`, so a read that blocks fails
    /// the test instead of hanging it (nil). `unblock` is called if it times out.
    private static func promptly<Value>(
        _ seconds: Double = 5,
        unblock: @escaping @Sendable () -> Void = {},
        _ body: @escaping @Sendable () -> Value
    ) -> Value? {
        let outcome = Outcome<Value>()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            outcome.set(body())
            done.signal()
        }
        if done.wait(timeout: .now() + seconds) == .success { return outcome.value }
        unblock()
        _ = done.wait(timeout: .now() + seconds)
        return nil
    }

    /// What a reader makes of `vault.v2`: whether `readData` refused it, the header probe, and
    /// the classification.
    nonisolated private static func readAttempt(_ directory: URL, path: String) -> (refused: Bool, probed: Bool, classification: VaultFolderClassification) {
        let fileSystem = PosixVaultFileSystem()
        let classifier = VaultFolderClassifier(fileSystem: fileSystem, directory: directory)
        let refused = (try? fileSystem.readData(at: URL(fileURLWithPath: path), upToCount: VaultFormatV2.maximumFileLength + 1)) == nil
        return (refused, classifier.probeFormatV2Preamble() != nil, classifier.classify())
    }

    /// `vault.v2` is read at every launch (the Touch ID button) and every unlock. A FIFO there
    /// must not block the main actor waiting for a writer, and a link must not be followed: to
    /// `/dev/zero` it would read 256 MiB of zeros, elsewhere it reads a file outside the folder.
    @Test func vaultFilesAreReadOnlyIfTheyAreRegularFiles() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let file = try Self.vaultFile(vault, snapshot: .empty)
        try Self.write(file, "elsewhere.v2", in: directory)
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)
        let vaultURL = directory.appendingPathComponent("vault.v2", isDirectory: false)
        let vaultPath = vaultURL.path
        let unreadable = VaultFolderClassification.formatV2Unreadable(.malformed(.truncated))

        // A FIFO.
        #expect(mkfifo(vaultPath, 0o600) == 0)
        let fifo = Self.promptly(unblock: {
            // Opening the write end releases a reader blocked in open(2).
            let writer = open(vaultPath, O_WRONLY | O_NONBLOCK)
            if writer >= 0 { close(writer) }
        }) { Self.readAttempt(directory, path: vaultPath) }
        #expect(fifo != nil, "reading a FIFO blocked")
        #expect(fifo?.refused == true && fifo?.probed == false && fifo?.classification == unreadable)
        try FileManager.default.removeItem(at: vaultURL)

        // A link to a valid vault file elsewhere in the folder.
        try FileManager.default.createSymbolicLink(at: vaultURL, withDestinationURL: directory.appendingPathComponent("elsewhere.v2"))
        let link = Self.readAttempt(directory, path: vaultPath)
        #expect(link.refused && !link.probed && link.classification == unreadable)
        try FileManager.default.removeItem(at: vaultURL)

        // A link to a device, and a device itself.
        try FileManager.default.createSymbolicLink(at: vaultURL, withDestinationURL: URL(fileURLWithPath: "/dev/zero"))
        let device = Self.promptly(2) { Self.readAttempt(directory, path: vaultPath) }
        #expect(device != nil, "a link to /dev/zero was read")
        #expect(device?.refused == true && device?.probed == false && device?.classification == unreadable)
        let zero = Self.promptly(2) { Self.readAttempt(directory, path: "/dev/zero") }
        #expect(zero?.refused == true)

        // A regular file still reads, bounded.
        let fileSystem = PosixVaultFileSystem()
        #expect(try fileSystem.readData(at: directory.appendingPathComponent("elsewhere.v2"), upToCount: 8) == file.prefix(8))
        #expect(try fileSystem.readData(at: directory.appendingPathComponent("elsewhere.v2"), upToCount: file.count + 1) == file)
    }

    /// A folder that can be searched but not listed: the names are looked up one by one, so a
    /// format 1 package beside a valid `vault.v2` is never opened instead of it (§7.3).
    @Test func aFolderThatCannotBeListedIsNotEmpty() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let packageBytes = try Self.formatV1Package(in: directory)
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: try Self.snapshotWithItem("Kept")), "vault.v2", in: directory)
        #expect(chmod(directory.path, 0o100) == 0)
        defer { _ = chmod(directory.path, 0o700) }
        #expect(throws: (any Error).self) { _ = try FileManager.default.contentsOfDirectory(atPath: directory.path) }

        guard case let .formatV2(state) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(state.package == .formatV1(sha256: Data(SHA256.hash(data: packageBytes))))

        // The format 1 password does not open the format 1 package; the format 2 one opens
        // format 2, read-only.
        let refusedDefaults = Self.defaults()
        let refused = Self.makeSession(directory: directory, defaults: refusedDefaults)
        #expect(!refused.manager.unlockWithPasswordSynchronously("format-one"))
        #expect(refused.manager.lockState == .locked)
        // A wrong password for format 2, not a damaged file.
        #expect(refusedDefaults.integer(forKey: "security.failedPasswordAttempts") == 1)
        // A new session, so the wrong password's lockout delay does not apply.
        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.memoryStore.items.map(\.title) == ["Kept"])
        #expect(session.manager.access == .readOnly(featureName: "vault format 2", minimumAppVersion: "2.0"))
    }

    @Test func theConflictScanReadsABoundedNumberOfFiles() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let file = try Self.vaultFile(vault, snapshot: .empty)
        try Self.write(file, "vault.v2", in: directory)
        for index in 0..<(VaultFolderClassifier.maximumConflictCandidates + 8) {
            try Self.write(file, String(format: "vault %03d.v2", index), in: directory)
        }
        guard case let .formatV2(state) = Self.classify(directory) else { Issue.record("not v2"); return }
        #expect(state.conflictCopies.count == VaultFolderClassifier.maximumConflictCandidates)
    }

    /// Fuzz-style: the classifier never crashes and never reports format 1 for a folder with a
    /// `vault.v2`, whatever that file holds; the prefix probe agrees with a full parse.
    @Test func classifierAndHeaderProbeAreRobustOnMutatedFiles() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let file = try Self.vaultFile(vault, snapshot: .empty)
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)
        var generator = V2SeededGenerator(seed: 0x5EED_0005)
        for round in 0..<300 {
            var mutated = file
            switch round % 4 {
            case 0:
                let index = Int.random(in: 0..<mutated.count, using: &generator)
                mutated[index] ^= UInt8.random(in: 1...255, using: &generator)
            case 1:
                mutated = mutated.prefix(Int.random(in: 0..<mutated.count, using: &generator))
            case 2:
                let start = Int.random(in: 0..<16, using: &generator)
                mutated.replaceSubrange(start..<(start + 4), with: generator.bytes(4))
            default:
                mutated = Data("PSVAULT\n".utf8) + generator.bytes(Int.random(in: 0..<512, using: &generator))
            }
            try Self.write(mutated, "vault.v2", in: directory)
            switch Self.classify(directory) {
            case let .formatV2(state):
                let parsed = try V2.Container.parse(mutated)
                #expect(state.vaultID == parsed.preamble.vaultID)
                #expect(VaultFolderClassifier.vaultPreamble(fromPrefix: mutated) == parsed.preamble)
            case .formatV2Unreadable:
                #expect((try? V2.Container.parse(mutated)) == nil || V2.kind(of: mutated) == .rollback)
            default:
                Issue.record("round \(round): a folder with vault.v2 classified as something else")
            }
            _ = VaultFolderClassifier.vaultPreamble(fromPrefix: mutated)
        }
    }

    // MARK: - Reader

    @Test func readerOpensAndDerivesAccessFromFeatures() throws {
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let snapshot = try Self.snapshotWithItem("Database")
        let reader = VaultFormatV2Reader(policy: V2Fixtures.policy)

        let plain = try reader.open(try V2.Container.parse(try Self.vaultFile(vault, snapshot: snapshot)), password: V2Fixtures.password)
        #expect(plain.access == .readWrite)
        #expect(plain.snapshot.items.map(\.title) == ["Database"])
        #expect(plain.header.generation == 1)
        if case .proven = plain.slotState {} else { Issue.record("a password open proves the slots") }

        let preserve = V2.Feature(level: 0, name: "vault.labels", minimumAppVersion: "2.1")
        let write = V2.Feature(level: 1, name: "vault.audit-log", minimumAppVersion: "2.2")
        let read = V2.Feature(level: 2, name: "payload.compressed", minimumAppVersion: "2.3")
        let readOnly = try reader.open(
            try V2.Container.parse(try Self.vaultFile(vault, snapshot: snapshot, features: [write, preserve])),
            password: V2Fixtures.password
        )
        #expect(readOnly.access == .readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.2"))

        #expect(throws: VaultCryptoError.vaultNeedsNewerVersion(minimumAppVersion: "2.3")) {
            _ = try reader.open(
                try V2.Container.parse(try Self.vaultFile(vault, snapshot: snapshot, features: [read, write])),
                password: V2Fixtures.password
            )
        }
    }

    @Test func readerRejectsWrongPasswordsTamperingAndForeignPayloads() throws {
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let file = try Self.vaultFile(vault, snapshot: .empty)
        let reader = VaultFormatV2Reader(policy: V2Fixtures.policy)

        #expect(throws: VaultCryptoError.incorrectPassword) {
            _ = try reader.open(try V2.Container.parse(file), password: V2Fixtures.otherPassword)
        }

        // One flipped bit in an authenticated, non-preamble record (savedAt).
        var raw = V2RawFile(file)
        var savedAt = raw.value(of: V2.Tag.savedAt)!
        savedAt[7] ^= 1
        raw.replace(V2.Tag.savedAt, with: savedAt)
        #expect(throws: VaultCryptoError.vaultFileDamaged) {
            _ = try reader.open(try V2.Container.parse(raw.assembled()), password: V2Fixtures.password)
        }

        // One flipped bit in the ciphertext.
        var ciphertext = file
        ciphertext[ciphertext.count - 20] ^= 0x80
        #expect(throws: VaultCryptoError.vaultFileDamaged) {
            _ = try reader.open(try V2.Container.parse(ciphertext), password: V2Fixtures.password)
        }

        // Authentic, but not a snapshot.
        let notSnapshot = try V2Fixtures.sealedFile(vault, plaintext: Data(#"{"hello":1}"#.utf8))
        #expect(throws: VaultCryptoError.vaultFileDamaged) {
            _ = try reader.open(try V2.Container.parse(notSnapshot), password: V2Fixtures.password)
        }

        // KDF parameters a reader refuses before deriving anything.
        let strict = VaultFormatV2Reader(policy: .testing(minimum: V2.KDFParameters(opsLimit: 2, memoryKiB: 8)))
        #expect(throws: VaultCryptoError.unsupportedVaultVersion) {
            _ = try strict.open(try V2.Container.parse(file), password: V2Fixtures.password)
        }
    }

    @Test func readerErrorMapping() {
        #expect(VaultFormatV2Reader.sessionError(VaultFormatV2Error.malformed(.tooLarge)) as? VaultCryptoError == .vaultContentsTooLarge)
        #expect(VaultFormatV2Reader.sessionError(VaultFormatV2Error.malformed(.headerLength)) as? VaultCryptoError == .vaultFileDamaged)
        #expect(VaultFormatV2Reader.sessionError(VaultFormatV2Error.newerVersionOrDamaged) as? VaultCryptoError == .unsupportedVaultVersion)
        #expect(VaultFormatV2Reader.sessionError(VaultFormatV2Error.keyMismatch) as? VaultCryptoError == .vaultFileDamaged)
        #expect(VaultFormatV2Reader.sessionError(VaultFormatV2Error.incorrectPassword) as? VaultCryptoError == .incorrectPassword)
    }

    @Test func readerOpensWithARestoredKeyOnlyIfItIsThisVaultsKey() throws {
        let vault = try V2Fixtures.makeVault()
        let other = try V2Fixtures.makeVault()
        defer { vault.key.wipe(); other.key.wipe() }
        let container = try V2.Container.parse(try Self.vaultFile(vault, snapshot: .empty))
        let reader = VaultFormatV2Reader(policy: V2Fixtures.policy)

        let material = SensitiveBytes(copying: try vault.key.withUnsafeKeyMaterial { Data($0) })
        defer { material.wipe() }
        let opened = try reader.open(container, restoringKey: material, slotProof: vault.slotProof)
        if case .proven = opened.slotState {} else { Issue.record("a matching slot proof proves the slots") }
        let unproven = try reader.open(container, restoringKey: material, slotProof: nil)
        if case .unproven = unproven.slotState {} else { Issue.record("no proof, no proven slots") }

        let wrong = SensitiveBytes(copying: try other.key.withUnsafeKeyMaterial { Data($0) })
        defer { wrong.wipe() }
        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) {
            _ = try reader.open(container, restoringKey: wrong, slotProof: nil)
        }
    }

    /// The decrypted payload has one owner, and the reader wipes it whether decoding succeeds
    /// or not. (A `Data` copy of it would be duplicated, not zeroed, by an overwrite.)
    @Test func theReaderWipesTheDecryptedPayload() throws {
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let reader = VaultFormatV2Reader(policy: V2Fixtures.policy)
        let snapshot = try Self.snapshotWithItem("Wiped")

        let opened = try V2.open(try V2.Container.parse(try Self.vaultFile(vault, snapshot: snapshot)), password: V2Fixtures.password, policy: V2Fixtures.policy)
        let plaintext = opened.plaintext
        #expect(plaintext.count > 0 && !plaintext.isWiped)
        let decoded = try reader.finish(opened)
        #expect(decoded.snapshot.items.map(\.title) == ["Wiped"])
        #expect(plaintext.isWiped && plaintext.count == 0)

        // Refused by a feature before decoding, and authentic but not a snapshot.
        let refusing = V2.Feature(level: 2, name: "payload.compressed", minimumAppVersion: "2.3")
        for file in [
            try Self.vaultFile(vault, snapshot: snapshot, features: [refusing]),
            try V2Fixtures.sealedFile(vault, plaintext: Data(#"{"hello":1}"#.utf8))
        ] {
            let failing = try V2.open(try V2.Container.parse(file), password: V2Fixtures.password, policy: V2Fixtures.policy)
            #expect(throws: VaultCryptoError.self) { _ = try reader.finish(failing) }
            #expect(failing.plaintext.isWiped)
        }
    }

    // MARK: - This Mac's record (§5.1, §5.2)

    private static func header(epoch: UInt32 = 1, keyID: Data = Data(repeating: 1, count: 16), generation: UInt64, salt: UInt8) -> V2.Header {
        V2.Header(
            kind: .vault, formatMinor: 0, vaultID: Data(repeating: 9, count: 16), keyEpoch: epoch, keyID: keyID,
            generation: generation, writerID: Data(repeating: 7, count: 16), savedAtMilliseconds: 1_000,
            features: [], payloadSalt: Data(repeating: salt, count: 32), keySlots: nil, parentWrite: nil,
            previousKeyID: nil, migratedFrom: nil, slotsRemoved: nil, unknownRecords: []
        )
    }

    @Test func freshnessFollowsTheDesignTable() {
        let seen = VaultFormatV2SeenRecord(accepting: Self.header(epoch: 2, generation: 10, salt: 1), at: .now)
        let none: VaultFormatV2SeenRecord? = nil
        #expect(none.freshness(of: Self.header(generation: 1, salt: 1)) == .accept)
        #expect(seen.freshness(of: Self.header(epoch: 2, generation: 10, salt: 1)) == .accept)
        #expect(seen.freshness(of: Self.header(epoch: 2, generation: 11, salt: 5)) == .accept)
        #expect(seen.freshness(of: Self.header(epoch: 3, generation: 1, salt: 5)) == .accept)
        #expect(seen.freshness(of: Self.header(epoch: 2, generation: 10, salt: 2)) == .differentVersion)
        #expect(seen.freshness(of: Self.header(epoch: 2, keyID: Data(repeating: 2, count: 16), generation: 50, salt: 2)) == .differentVersion)
        #expect(seen.freshness(of: Self.header(epoch: 2, generation: 9, salt: 3)) == .olderVersion(seenHere: false))
        #expect(seen.freshness(of: Self.header(epoch: 1, generation: 99, salt: 3)) == .olderKey)

        // An older version this Mac accepted before.
        let earlier = VaultFormatV2SeenRecord(accepting: Self.header(epoch: 2, generation: 9, salt: 3), at: .now)
        let later = VaultFormatV2SeenRecord(accepting: Self.header(epoch: 2, generation: 10, salt: 1), at: .now, previous: earlier)
        #expect(later.freshness(of: Self.header(epoch: 2, generation: 9, salt: 3)) == .olderVersion(seenHere: true))
    }

    @Test func theRecordIsBoundedAndIgnoresWhatItCannotRead() {
        let defaults = Self.defaults()
        let state = VaultFormatV2LocalState(defaults: defaults)
        var record: VaultFormatV2SeenRecord?
        for generation in 1...40 {
            record = VaultFormatV2SeenRecord(accepting: Self.header(generation: UInt64(generation), salt: UInt8(generation)), at: .now, previous: record)
        }
        #expect(record?.recent.count == VaultFormatV2SeenRecord.recentLimit)
        #expect(record?.recent.last?.generation == 40)

        let start = Date(timeIntervalSince1970: 1_000_000)
        for index in 0..<20 {
            var header = Self.header(generation: 1, salt: 1)
            header.vaultID = Data(repeating: UInt8(index), count: 16)
            state.recordAccepted(header, at: start.addingTimeInterval(Double(index)))
        }
        #expect(state.seenRecord(for: Data(repeating: 0, count: 16)) == nil)
        #expect(state.seenRecord(for: Data(repeating: 3, count: 16)) == nil)
        #expect(state.seenRecord(for: Data(repeating: 4, count: 16)) != nil)
        #expect(state.seenRecord(for: Data(repeating: 19, count: 16))?.generation == 1)

        defaults.set(Data("not json".utf8), forKey: VaultFormatV2LocalState.seenKey)
        #expect(state.seenRecord(for: Data(repeating: 19, count: 16)) == nil)
        defaults.set(Data(#"{"zz":{"epoch":0}}"#.utf8), forKey: VaultFormatV2LocalState.seenKey)
        #expect(state.seenRecord(for: Data(repeating: 19, count: 16)) == nil)
    }

    @Test func theTouchIDFlagNamesTheKeyItHolds() throws {
        let state = VaultFormatV2LocalState(defaults: Self.defaults())
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let vaultID = vault.key.vaultID
        #expect(!state.offersTouchID(vaultID: vaultID, keyID: vault.key.keyID))

        state.setTouchIDFlag(vaultID: vaultID, keyID: vault.key.keyID, slotProof: vault.slotProof)
        #expect(state.offersTouchID(vaultID: vaultID, keyID: vault.key.keyID))
        #expect(!state.offersTouchID(vaultID: vaultID, keyID: Data(count: 16)))
        #expect(state.touchIDFlag(for: vaultID)?.slotProof == vault.slotProof)

        state.forget(vaultID: vaultID)
        #expect(state.touchIDFlag(for: vaultID) == nil)
    }

    @Test func theTouchIDFlagsAreBoundedAndTheLeastRecentlyAcceptedVaultGoesFirst() {
        let defaults = Self.defaults()
        let state = VaultFormatV2LocalState(defaults: defaults)
        let keyID = Data(repeating: 1, count: 16)
        let vaultID = { (index: Int) in Data(repeating: UInt8(index), count: 16) }
        // Vaults 0–15 have a record, accepted in order, except vault 0, accepted last of all.
        let start = Date(timeIntervalSince1970: 1_000_000)
        for index in 0..<16 {
            var header = Self.header(generation: 1, salt: 1)
            header.vaultID = vaultID(index)
            state.recordAccepted(header, at: start.addingTimeInterval(index == 0 ? 1_000 : Double(index)))
        }
        for index in 0..<16 { state.setTouchIDFlag(vaultID: vaultID(index), keyID: keyID, slotProof: nil) }
        #expect((0..<16).allSatisfy { state.touchIDFlag(for: vaultID($0)) != nil })

        // A 17th: the least recently accepted vault (1) loses its flag, not the new one. The
        // caller is told, to delete that vault's Keychain item.
        #expect(state.setTouchIDFlag(vaultID: vaultID(16), keyID: keyID, slotProof: nil) == [vaultID(1)])
        // An 18th: a vault with no record goes before any vault with one.
        #expect(state.setTouchIDFlag(vaultID: vaultID(17), keyID: keyID, slotProof: nil) == [vaultID(16)])
        // Setting a flag that is already there drops nothing.
        #expect(state.setTouchIDFlag(vaultID: vaultID(17), keyID: keyID, slotProof: nil).isEmpty)

        #expect(defaults.dictionary(forKey: VaultFormatV2LocalState.touchIDKey)?.count == VaultFormatV2LocalState.maximumTouchIDFlags)
        let kept = (0..<18).filter { state.touchIDFlag(for: vaultID($0)) != nil }
        #expect(kept == [0] + Array(2..<16) + [17])
    }

    @Test func theKeychainItemIsPerVaultInTheDataProtectionKeychain() {
        let store = KeychainVaultKeyStore()
        let vaultID = Data((0..<16).map(UInt8.init))
        #expect(KeychainVaultKeyStore.formatV2Account(vaultID: vaultID) == "v2:000102030405060708090a0b0c0d0e0f")
        let query = store.formatV2ItemQuery(vaultID: vaultID)
        #expect(query[kSecAttrService as String] as? String == "app.makio.PassStore.vaultkey")
        #expect(query[kSecAttrAccount as String] as? String == "v2:000102030405060708090a0b0c0d0e0f")
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #expect(query[kSecValueData as String] == nil && query[kSecReturnData as String] == nil)
    }

    // MARK: - Session

    @Test func aFormatTwoVaultOpensReadOnlyAndNothingIsWritten() async throws {
        let directory = try Self.temporaryDirectory()
        let target = try Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: directory)
            try? FileManager.default.removeItem(at: target)
        }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: try Self.snapshotWithItem("API token")), "vault.v2", in: directory)
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)
        let before = try Self.folderBytes(directory)
        let readOnly = VaultCryptoError.vaultIsReadOnly(featureName: "vault format 2", minimumAppVersion: "2.0")

        let session = Self.makeSession(directory: directory)
        let relocation = VaultRelocationService(
            locationStore: VaultLocationStore(
                defaults: Self.defaults(),
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            ),
            sessionManager: session.manager,
            vaultStore: FileEncryptedVaultStore(baseDirectory: directory, managedDirectory: directory)
        )
        #expect(session.manager.lockState == .locked)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.lockState == .unlocked)
        #expect(session.manager.access == .readOnly(featureName: "vault format 2", minimumAppVersion: "2.0"))
        #expect(session.memoryStore.items.map(\.title) == ["API token"])

        var draft = SecretItemDraft.empty
        draft.title = "Not saved"
        #expect(throws: readOnly) { _ = try session.items.saveItem(draft) }
        #expect(throws: readOnly) { try session.manager.writeRollbackCopy() }
        await #expect(throws: readOnly) {
            try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: "a-new-master-password")
        }
        #expect(throws: readOnly) { try relocation.moveVault(to: target) }
        // These three need the format 1 vault key, which a format 2 session never holds, so
        // they stop there, before anything is read or written.
        #expect(throws: VaultCryptoError.vaultLocked) { try session.manager.saveCurrentVault() }
        #expect(throws: VaultCryptoError.vaultLocked) { try session.manager.overwriteForeignChange() }
        #expect(throws: VaultCryptoError.vaultLocked) { try session.manager.reloadFromDisk() }
        #expect(session.manager.lockState == .unlocked)
        #expect(try Self.folderBytes(directory) == before)

        // And the same once locked.
        session.manager.lock()
        #expect(throws: VaultCryptoError.self) { try session.manager.saveCurrentVault() }
        #expect(throws: VaultCryptoError.self) { try session.manager.overwriteForeignChange() }
        #expect(throws: VaultCryptoError.self) { try session.manager.reloadFromDisk() }
        #expect(throws: VaultCryptoError.self) { try session.manager.writeRollbackCopy() }
        await #expect(throws: VaultCryptoError.self) {
            try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: "a-new-master-password")
        }
        #expect(throws: VaultCryptoError.vaultLocked) { try relocation.moveVault(to: target) }

        #expect(try Self.folderBytes(directory) == before)
        #expect(try FileManager.default.contentsOfDirectory(atPath: target.path).isEmpty)
        #expect(session.localState.seenRecord(for: vault.key.vaultID)?.generation == 1)
    }

    @Test func aReadOnlyFeatureIsTheReasonGivenAndARefusingOneKeepsTheVaultLocked() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let write = V2.Feature(level: 1, name: "vault.audit-log", minimumAppVersion: "2.2")
        try Self.write(try Self.vaultFile(vault, snapshot: .empty, features: [write]), "vault.v2", in: directory)

        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.access == .readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.2"))
        session.manager.lock()

        let read = V2.Feature(level: 2, name: "payload.compressed", minimumAppVersion: "2.3")
        try Self.write(try Self.vaultFile(vault, snapshot: .empty, generation: 2, features: [read]), "vault.v2", in: directory)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.lockState == .locked)
        #expect(session.manager.lastErrorMessage == "This vault needs PassStore 2.3 or later.")
    }

    @Test func folderErrorsAreReportedWithoutFallingBack() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        try Self.write(try Self.stub(for: Data(repeating: 3, count: 16)), "vault.package", in: directory)
        let session = Self.makeSession(directory: directory)
        #expect(session.manager.lockState == .locked)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.lastErrorMessage == VaultCryptoError.vaultDataFileMissing.errorDescription)

        // A damaged vault.v2 next to a format 1 package that opens with the same password: the
        // package is never used.
        let other = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: other) }
        let firstSession = Self.makeSession(directory: other)
        firstSession.manager.createVaultSynchronously(password: V2Fixtures.password)
        firstSession.manager.lock()
        // Major version 2, a header length in range, and records that do not frame.
        var damaged = Data("PSVAULT\n".utf8)
        damaged.append(contentsOf: [0, 2, 0, 0, 0, 0, 0, 64])
        damaged.append(Data(repeating: 1, count: 128))
        try Self.write(damaged, "vault.v2", in: other)
        let session2 = Self.makeSession(directory: other)
        #expect(!session2.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session2.manager.lockState == .locked)
        #expect(session2.manager.lastErrorMessage == VaultCryptoError.vaultFileDamaged.errorDescription)

        // A higher major version is "newer or damaged", and still not a reason to open format 1.
        damaged[9] = 3
        try Self.write(damaged, "vault.v2", in: other)
        #expect(!session2.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session2.manager.lastErrorMessage == VaultCryptoError.unsupportedVaultVersion.errorDescription)
    }

    @Test func formatOneVaultsStillOpenReadWrite() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: "format-one-password")
        session.manager.lock()
        #expect(session.manager.unlockWithPasswordSynchronously("format-one-password"))
        #expect(session.manager.access == .readWrite)
        var draft = SecretItemDraft.empty
        draft.title = "Saved"
        _ = try session.items.saveItem(draft)
        #expect(!Self.exists("vault.v2", in: directory))
    }

    @Test func wrongPasswordsCountTowardsTheLockout() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), "vault.v2", in: directory)
        let defaults = Self.defaults()
        let session = Self.makeSession(directory: directory, defaults: defaults)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.otherPassword))
        #expect(defaults.integer(forKey: "security.failedPasswordAttempts") == 1)
    }

    @Test func touchIDIsStoredPerVaultAndHiddenOnceTheKeyChanges() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: try Self.snapshotWithItem("SSH")), "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory, biometrics: true)
        #expect(!session.manager.isBiometricAvailable)

        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.keys.formatV2KeyCount == 1)
        #expect(session.localState.offersTouchID(vaultID: vault.key.vaultID, keyID: vault.key.keyID))
        session.manager.lock()
        #expect(session.manager.isBiometricAvailable)

        #expect(await session.manager.unlockWithBiometrics())
        #expect(session.memoryStore.items.map(\.title) == ["SSH"])
        session.manager.lock()

        // Another Mac rotated the key: same vault, epoch 2. The button disappears; no prompt.
        let rotated = try V2.rotate(
            vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.otherPassword,
            newEpoch: 2, policy: V2Fixtures.policy
        )
        defer { rotated.vault.key.wipe() }
        try Self.write(try Self.vaultFile(rotated.vault, snapshot: .empty, generation: 2), "vault.v2", in: directory)
        session.manager.refreshAfterVaultFileChange()
        #expect(!session.manager.isBiometricAvailable)
        #expect(await session.manager.unlockWithBiometrics() == false)
        #expect(session.manager.lastErrorMessage == VaultCryptoError.vaultKeyChangedElsewhere.errorDescription)
    }

    @Test func turningTouchIDOffInAFormatTwoSessionRemovesTheItem() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory, biometrics: true)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.keys.formatV2KeyCount == 1)

        session.settings.biometricsEnabled = false
        try session.manager.syncBiometricPreferenceIfUnlocked()
        #expect(session.keys.formatV2KeyCount == 0)
        #expect(session.localState.touchIDFlag(for: vault.key.vaultID) == nil)
    }

    @Test func aStaleKeychainItemIsDeletedBeforeAnythingIsDecrypted() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        let impostor = try V2Fixtures.makeVault()
        defer { vault.key.wipe(); impostor.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory, biometrics: true)
        // The flag names the file's key, but the item holds another one.
        session.localState.setTouchIDFlag(vaultID: vault.key.vaultID, keyID: vault.key.keyID, slotProof: nil)
        try session.keys.saveFormatV2Key(try impostor.key.withUnsafeKeyMaterial { Data($0) }, vaultID: vault.key.vaultID)

        #expect(await session.manager.unlockWithBiometrics() == false)
        #expect(session.manager.lockState == .locked)
        #expect(session.keys.formatV2KeyCount == 0)
        #expect(session.localState.touchIDFlag(for: vault.key.vaultID) == nil)
        #expect(session.manager.lastErrorMessage == VaultCryptoError.vaultKeyChangedElsewhere.errorDescription)
    }

    @Test func anOlderCopyOpensWithAWarningAndLeavesTheRecordAlone() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let older = try Self.vaultFile(vault, snapshot: .empty, generation: 3)
        try Self.write(try Self.vaultFile(vault, snapshot: .empty, generation: 4), "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        session.manager.lock()

        try Self.write(older, "vault.v2", in: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.lastErrorMessage?.hasPrefix("This vault is older than the one this Mac last opened.") == true)
        #expect(session.localState.seenRecord(for: vault.key.vaultID)?.generation == 4)
    }

    @Test func eraseRemovesTheFormatTwoVaultItsCopiesItsItemAndItsRecord() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        try Self.write(try Self.vaultFile(vault, snapshot: .empty), "vault.v2", in: directory)
        try Self.write(try Self.stub(for: vault.key.vaultID), "vault.package", in: directory)
        for name in ["vault.v2.rollback", "vault.v2.rollback.pending", "vault.package.pre-v2", "vault.package.1x-20261204-101010"] {
            try Self.write(Data("x".utf8), name, in: directory)
        }
        try Self.write(Data("keep".utf8), "notes.txt", in: directory)
        let session = Self.makeSession(directory: directory, biometrics: true)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.keys.formatV2KeyCount == 1)

        try session.manager.resetVaultDestroyingAllData()
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path) == ["notes.txt"])
        #expect(session.manager.lockState == .setupRequired)
        #expect(session.keys.formatV2KeyCount == 0)
        #expect(session.localState.seenRecord(for: vault.key.vaultID) == nil)
        #expect(session.localState.touchIDFlag(for: vault.key.vaultID) == nil)
    }

    /// From the lock screen the vaultID is the one the file claims. A file in this folder that
    /// names another vault (B) must not make erasing this one reset what this Mac remembers of B,
    /// which is what notices a rolled-back copy of B. B's Touch ID item may go: B then asks for
    /// its password once.
    @Test func eraseFromTheLockScreenNeverForgetsAnotherVaultsRecord() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let victim = try V2Fixtures.makeVault()
        defer { victim.key.wipe() }
        // Vault B, as this Mac knows it from another folder: a record and a Touch ID item.
        let victimFile = try Self.vaultFile(victim, snapshot: .empty, generation: 7)
        let victimHeader = try V2Fixtures.openWithPassword(victimFile).header
        // This folder's vault.v2 claims to be B (here: a copy of B's file). Never unlocked.
        try Self.write(victimFile, "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory, biometrics: true)
        session.localState.recordAccepted(victimHeader)
        session.localState.setTouchIDFlag(vaultID: victim.key.vaultID, keyID: victim.key.keyID, slotProof: victim.slotProof)
        try session.keys.saveFormatV2Key(try victim.key.withUnsafeKeyMaterial { Data($0) }, vaultID: victim.key.vaultID)
        #expect(session.manager.lockState == .locked)

        try session.manager.resetVaultDestroyingAllData()
        #expect(session.manager.lockState == .setupRequired)
        #expect(!Self.exists("vault.v2", in: directory))
        #expect(session.localState.seenRecord(for: victim.key.vaultID)?.generation == 7)
        #expect(session.keys.formatV2KeyCount == 0)
        #expect(session.localState.touchIDFlag(for: victim.key.vaultID) == nil)
    }

    // MARK: - Relocation

    @Test func relocationCopiesAndRemovesEveryArtifact() throws {
        let origin = try Self.temporaryDirectory()
        let destination = try Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: origin)
            try? FileManager.default.removeItem(at: destination)
        }
        let names = ["vault.v2", "vault.package", "vault.v2.rollback", "vault.package.pre-v2", "vault.package.1x-20261204-101010"]
        for name in names { try Self.write(Data(name.utf8), name, in: origin) }
        try Self.write(Data("keep".utf8), "notes.txt", in: origin)
        let store = FileEncryptedVaultStore(baseDirectory: origin, managedDirectory: origin)

        let copied = try store.copyArtifacts(to: destination)
        #expect(Set(copied.map(\.lastPathComponent)) == Set(names))
        for name in names { #expect(try Self.read(name, in: destination) == Data(name.utf8)) }

        try store.removeArtifacts(in: origin)
        #expect(try FileManager.default.contentsOfDirectory(atPath: origin.path) == ["notes.txt"])

        // With no vault file left, a copy fails as before.
        let empty = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: empty) }
        #expect(throws: VaultCryptoError.metadataMissing) {
            _ = try FileEncryptedVaultStore(baseDirectory: origin).copyArtifacts(to: empty)
        }
    }

    @Test func aFolderWithAFormatTwoVaultIsAVaultForRelocation() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        let locationDefaults = Self.defaults()
        let relocation = VaultRelocationService(
            locationStore: VaultLocationStore(
                defaults: locationDefaults,
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            ),
            sessionManager: session.manager,
            vaultStore: FileEncryptedVaultStore(baseDirectory: directory)
        )
        #expect(!relocation.folderHoldsVault(directory))
        try Self.write(Data("x".utf8), "vault.v2", in: directory)
        #expect(relocation.folderHoldsVault(directory))
    }
}
