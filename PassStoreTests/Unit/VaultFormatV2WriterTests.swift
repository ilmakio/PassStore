import Foundation
import Testing
@testable import PassStore

/// Vault format v2, PR 6: the writer behind `labs.vaultFormatV2`. Creating, saving, the checks
/// before every save (design §3, §5.3), older and parallel versions at unlock and after "Use the
/// Other Version" (§5.2, P1/P3), and the stub-without-data lock screen (P5). Nothing here touches
/// the real Keychain or raises Touch ID; every UserDefaults suite is a throwaway.
@MainActor
struct VaultFormatV2WriterTests {
    typealias V2 = VaultFormatV2

    // MARK: - Harness

    private static func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-v2-writer-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func url(_ name: String, in directory: URL) -> URL {
        directory.appendingPathComponent(name, isDirectory: false)
    }

    private static func read(_ name: String, in directory: URL) throws -> Data {
        try Data(contentsOf: url(name, in: directory))
    }

    private static func write(_ data: Data, _ name: String, in directory: URL) throws {
        try data.write(to: url(name, in: directory))
    }

    private static func exists(_ name: String, in directory: URL) -> Bool {
        FileManager.default.fileExists(atPath: url(name, in: directory).path)
    }

    private static func defaults(writesFormatV2: Bool = true) -> UserDefaults {
        let defaults = UserDefaults(suiteName: "VaultFormatV2WriterTests-\(UUID().uuidString)")!
        defaults.set(writesFormatV2, forKey: AppSettingsStore.vaultFormatV2Key)
        return defaults
    }

    private struct Session {
        let manager: VaultSessionManager
        let settings: AppSettingsStore
        let memoryStore: VaultMemoryStore
        let keys: InMemoryVaultKeyStore
        let localState: VaultFormatV2LocalState
        let items: SecretItemRepository
        let installID: UUID
        let store: FileEncryptedVaultStore
    }

    private static func makeSession(
        directory: URL,
        defaults: UserDefaults? = nil,
        installID: UUID = V2Fixtures.writerB,
        biometrics: Bool = false,
        fileSystem: VaultFileSystem = PosixVaultFileSystem()
    ) -> Session {
        let defaults = defaults ?? Self.defaults()
        let settings = AppSettingsStore(defaults: defaults)
        settings.biometricsEnabled = biometrics
        let memoryStore = VaultMemoryStore()
        let keys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: biometrics)
        let store = FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: directory, managedDirectory: directory)
        let manager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192),
            vaultStore: store,
            keyStore: keys,
            memoryStore: memoryStore,
            installIdentifier: installID.uuidString,
            formatV2Policy: V2Fixtures.policy
        )
        return Session(
            manager: manager,
            settings: settings,
            memoryStore: memoryStore,
            keys: keys,
            localState: VaultFormatV2LocalState(defaults: defaults),
            items: SecretItemRepository(store: memoryStore, settings: settings) { .unrestricted },
            installID: installID,
            store: store
        )
    }

    @discardableResult
    private static func save(_ title: String, in session: Session) throws -> SecretItemEntity {
        var draft = SecretItemDraft.empty
        draft.title = title
        return try session.items.saveItem(draft)
    }

    private static func titles(_ session: Session) -> Set<String> {
        Set(session.memoryStore.items.map(\.title))
    }

    /// `vault.v2`, opened with the password: authenticated header and decoded contents.
    private static func onDisk(_ directory: URL, password: String = V2Fixtures.password) throws -> (header: V2.Header, titles: Set<String>) {
        let opened = try V2Fixtures.openWithPassword(try read("vault.v2", in: directory), password: password)
        defer { opened.key.wipe() }
        let snapshot = try VaultFormatV2Reader.decodeSnapshot(opened.plaintext)
        return (opened.header, Set(snapshot.items.map(\.title)))
    }

    private static func payload(_ snapshot: VaultSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(snapshot)
    }

    // MARK: - Creating

    @Test func theFlagDecidesTheFormatOfANewVault() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let off = Self.makeSession(directory: directory, defaults: Self.defaults(writesFormatV2: false))
        off.manager.createVaultSynchronously(password: V2Fixtures.password)
        #expect(off.manager.lockState == .unlocked)
        #expect(!Self.exists("vault.v2", in: directory))
        try off.manager.resetVaultDestroyingAllData()

        let on = Self.makeSession(directory: directory)
        on.manager.createVaultSynchronously(password: V2Fixtures.password)
        #expect(on.manager.lockState == .unlocked)
        #expect(on.manager.access == .readWrite)
        let (header, _) = try Self.onDisk(directory)
        #expect(header.generation == 1)
        #expect(header.keyEpoch == 1)
        #expect(header.parentWrite == nil)
        #expect(header.writerUUID == on.installID)
        #expect(header.features.isEmpty)
        // vault.package is the stub naming this vault, so PassStore 1.x reports a newer vault.
        let stub = try #require(V2.Stub.decode(try Self.read("vault.package", in: directory)))
        #expect(stub.vaultID == header.vaultID)
        #expect(!Self.exists("vault.meta", in: directory))
        #expect(on.localState.seenRecord(for: header.vaultID)?.generation == 1)
        #expect(on.memoryStore.masterPasswordHistory.map(\.kind) == [.vaultCreated])
    }

    @Test func theAsyncCreationWritesFormatTwoAndStoresTouchIDPerVault() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: true)
        await session.manager.createVault(password: V2Fixtures.password)
        #expect(session.manager.lockState == .unlocked)
        let (header, _) = try Self.onDisk(directory)
        #expect(session.keys.formatV2KeyCount == 1)
        #expect(session.localState.offersTouchID(vaultID: header.vaultID, keyID: header.keyID))
        session.manager.lock()
        #expect(await session.manager.unlockWithBiometrics())
        #expect(session.manager.access == .readWrite)
    }

    // MARK: - Saving

    @Test func savesChainGenerationsAndKeepWhatANewerAppAdded() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        // A vault written by a newer 2.x: a level 0 feature and an unknown non-critical record,
        // both of which this build must carry forward.
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let feature = V2.Feature(level: 0, name: "items.colour-labels", minimumAppVersion: "2.4")
        let unknown = V2.UnknownRecord(tag: 0x0042, value: Data("kept".utf8))
        let file = try V2Fixtures.sealedFile(
            vault,
            plaintext: try Self.payload(.empty),
            write: V2Fixtures.write(generation: 7, features: [feature], preserved: [unknown])
        )
        try Self.write(file, "vault.v2", in: directory)
        let first = try V2.Container.parse(file).preamble

        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.access == .readWrite)
        try Self.save("One", in: session)
        let afterOne = try Self.onDisk(directory)
        try Self.save("Two", in: session)
        let afterTwo = try Self.onDisk(directory)

        #expect(afterOne.header.generation == 8)
        #expect(afterOne.header.parentWrite == V2.WriteIdentity(generation: 7, payloadSalt: first.payloadSalt))
        #expect(afterTwo.header.generation == 9)
        #expect(afterTwo.header.parentWrite == afterOne.header.writeIdentity)
        #expect(afterTwo.titles == ["One", "Two"])
        #expect(afterTwo.header.writerUUID == session.installID)
        #expect(afterTwo.header.features == [feature])
        #expect(afterTwo.header.unknownRecords == [unknown])
        #expect(afterTwo.header.keyID == vault.key.keyID)
        let record = try #require(session.localState.seenRecord(for: vault.key.vaultID))
        #expect(record.generation == 9)
        #expect(record.parentWrite?.generation == 8)
        // The stub was missing; a read-write unlock wrote it.
        #expect(V2.Stub.decode(try Self.read("vault.package", in: directory))?.vaultID == vault.key.vaultID)

        // A fresh session (another launch) opens the result read-write, without any prompt.
        session.manager.lock()
        let again = Self.makeSession(directory: directory)
        #expect(again.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(Self.titles(again) == ["One", "Two"])
    }

    @Test func aLockWritesWhatTheSessionStillOwes() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        session.settings.sidebarTagsOrder = ["deploy", "aws"]
        session.memoryStore.persistSoon()
        session.manager.lock()

        let opened = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        defer { opened.key.wipe() }
        #expect(opened.header.generation == 2)
        #expect(try VaultFormatV2Reader.decodeSnapshot(opened.plaintext).privateSidebarTagsOrder == ["deploy", "aws"])
        #expect(session.localState.seenRecord(for: opened.header.vaultID)?.generation == 2)
    }

    /// Part 7 made the rollback copy and the password change work for a session that writes
    /// format 2 (`VaultFormatV2RotationTests`). With the flag off the session only reads, and
    /// each of them is refused without touching the folder.
    @Test func withTheFlagOffTheRollbackCopyAndThePasswordChangeAreRefused() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let defaults = Self.defaults()
        let session = Self.makeSession(directory: directory, defaults: defaults)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try session.manager.writeRollbackCopy()
        session.manager.lock()
        let before = try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
        let vaultFile = try Self.read("vault.v2", in: directory)
        let rollback = try Self.read("vault.v2.rollback", in: directory)

        defaults.set(false, forKey: AppSettingsStore.vaultFormatV2Key)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(!session.manager.canRotateVaultKey)
        let readOnly = VaultCryptoError.vaultIsReadOnly(featureName: "vault format 2", minimumAppVersion: "2.0")
        #expect(throws: readOnly) { try session.manager.writeRollbackCopy() }
        #expect(throws: readOnly) { try session.manager.restoreRollbackCopy() }
        #expect(throws: readOnly) { try session.manager.discardRollbackCopy() }
        await #expect(throws: readOnly) {
            try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: "another-master-password")
        }
        await #expect(throws: readOnly) { try await session.manager.rotateVaultKey(password: V2Fixtures.password) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted() == before)
        #expect(try Self.read("vault.v2", in: directory) == vaultFile)
        #expect(try Self.read("vault.v2.rollback", in: directory) == rollback)
        #expect(session.manager.lockState == .unlocked)
    }

    @Test func aFormatTwoVaultMovesAndKeepsSaving() throws {
        let directory = try Self.temporaryDirectory()
        let target = try Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: directory)
            try? FileManager.default.removeItem(at: target)
        }
        let defaults = Self.defaults()
        let session = Self.makeSession(directory: directory, defaults: defaults)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Moved", in: session)
        let relocation = VaultRelocationService(
            locationStore: VaultLocationStore(
                defaults: defaults,
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            ),
            sessionManager: session.manager,
            vaultStore: session.store
        )
        try relocation.moveVault(to: target)
        #expect(!Self.exists("vault.v2", in: directory))
        #expect(!Self.exists("vault.package", in: directory))
        let moved = try Self.onDisk(target)
        // The move ends with a save in the new folder, which proves it writable.
        #expect(moved.header.generation == 3)
        #expect(moved.titles == ["Moved"])
        #expect(V2.Stub.decode(try Self.read("vault.package", in: target))?.vaultID == moved.header.vaultID)
        try Self.save("After the move", in: session)
        #expect(try Self.onDisk(target).titles == ["Moved", "After the move"])
    }

    // MARK: - Before every save (§5.3)

    /// Two Macs: A and B, each with its own preferences and install ID, sharing one folder.
    private static func twoMacs(_ directory: URL) throws -> (a: Session, b: Session) {
        let a = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)
        a.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Shared", in: a)
        let b = Self.makeSession(directory: directory, installID: V2Fixtures.writerB)
        #expect(b.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        return (a, b)
    }

    @Test func aSaveStopsWhenAnotherMacWroteAndKeepMyVersionLandsAboveIt() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let (a, b) = try Self.twoMacs(directory)

        try Self.save("From A", in: a)
        let fromA = try Self.read("vault.v2", in: directory)
        let headerA = try Self.onDisk(directory).header

        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("From B", in: b) }
        #expect(b.manager.foreignChange == .changedElsewhere)
        #expect(try Self.read("vault.v2", in: directory) == fromA)

        try b.manager.overwriteForeignChange()
        #expect(b.manager.foreignChange == nil)
        let kept = try Self.onDisk(directory)
        #expect(kept.header.generation == headerA.generation + 1)
        #expect(kept.header.parentWrite == headerA.writeIdentity)
        #expect(kept.header.writerUUID == V2Fixtures.writerB)
        #expect(kept.titles == ["Shared"])
        #expect(b.localState.seenRecord(for: headerA.vaultID)?.generation == kept.header.generation)

        // A now sees a conflict in turn, instead of silently losing B's write.
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("A again", in: a) }
        #expect(a.manager.foreignChange == .changedElsewhere)
    }

    @Test func useTheOtherVersionTakesANewerVersion() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let (a, b) = try Self.twoMacs(directory)
        try Self.save("From A", in: a)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("From B", in: b) }

        try b.manager.reloadFromDisk()
        #expect(b.manager.pendingVersionDecision == nil)
        #expect(b.manager.foreignChange == nil)
        #expect(Self.titles(b) == ["Shared", "From A"])
        let header = try Self.onDisk(directory).header
        #expect(b.localState.seenRecord(for: header.vaultID)?.generation == header.generation)
        try Self.save("From B", in: b)
        #expect(try Self.onDisk(directory).titles == ["Shared", "From A", "From B"])
    }

    @Test func useTheOtherVersionConfirmsAnOlderVersionFirst() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Old", in: session)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("New", in: session)
        let vaultID = try Self.onDisk(directory).header.vaultID

        // A sync service puts the older copy back.
        try Self.write(older, "vault.v2", in: directory)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Newest", in: session) }
        try session.manager.reloadFromDisk()
        let decision = try #require(session.manager.pendingVersionDecision)
        #expect(decision.kind == .olderVersion(seenHere: true))
        #expect(!decision.isAtUnlock)
        #expect(decision.savedOnThisMac)
        #expect(decision.canUseIt)

        // Cancel: the session and this Mac's record are as they were.
        session.manager.declineOfferedVaultVersion()
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(session.manager.lockState == .unlocked)
        // The refused save was rolled back in memory too.
        #expect(Self.titles(session) == ["Old", "New"])
        #expect(session.localState.seenRecord(for: vaultID)?.generation == 3)
        #expect(try Self.read("vault.v2", in: directory) == older)

        try session.manager.reloadFromDisk()
        session.manager.useOfferedVaultVersion()
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(Self.titles(session) == ["Old"])
        #expect(session.localState.seenRecord(for: vaultID)?.generation == 2)
        try Self.save("After", in: session)
        // Above every generation seen, not 3 again: version 3 ("New") exists, and two versions
        // with one generation would look parallel to every Mac that saw both.
        #expect(try Self.onDisk(directory).header.generation == 4)
    }

    @Test func aMissingFileIsReportedAndCanBeSavedAgain() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try FileManager.default.removeItem(at: Self.url("vault.v2", in: directory))

        #expect(throws: VaultCryptoError.vaultFileMissing) { try Self.save("Kept", in: session) }
        #expect(session.manager.foreignChange == .fileMissing)
        #expect(!Self.exists("vault.v2", in: directory))
        #expect(throws: VaultCryptoError.vaultFileMissing) { try session.manager.reloadFromDisk() }

        try session.manager.overwriteForeignChange()
        #expect(session.manager.foreignChange == nil)
        let saved = try Self.onDisk(directory)
        #expect(saved.header.generation == 2)
    }

    @Test func aFileUnderAnotherKeyOrVaultIsNeverWrittenOver() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let opened = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        let vault = try #require(opened.vault)
        defer { vault.key.wipe() }

        // The same vault under a new key (epoch 2): its password was changed elsewhere.
        let rotated = try V2.rotate(
            vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.otherPassword,
            newEpoch: 2, policy: V2Fixtures.policy
        )
        defer { rotated.vault.key.wipe() }
        // Another vault, epoch 1 like this one.
        let stranger = try V2Fixtures.makeVault()
        defer { stranger.key.wipe() }
        for file in [
            try V2Fixtures.sealedFile(rotated.vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 2)),
            try V2Fixtures.sealedFile(stranger, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 1))
        ] {
            try Self.write(file, "vault.v2", in: directory)
            #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try Self.save("Lost", in: session) }
            #expect(session.manager.foreignChange == .keyChangedElsewhere)
            #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try session.manager.overwriteForeignChange() }
            #expect(try Self.read("vault.v2", in: directory) == file)
            session.manager.dismissForeignChangeNotice()
        }

        // A file that does not parse is not "missing", and is not written over either.
        // Major version 2, a header length in range, and records that do not frame.
        var garbage = Data("PSVAULT\n".utf8)
        garbage.append(contentsOf: [0, 2, 0, 0, 0, 0, 0, 64])
        garbage.append(Data(repeating: 1, count: 128))
        try Self.write(garbage, "vault.v2", in: directory)
        #expect(throws: VaultCryptoError.vaultFileDamaged) { try Self.save("Lost", in: session) }
        #expect(throws: VaultCryptoError.vaultFileDamaged) { try session.manager.overwriteForeignChange() }
        #expect(try Self.read("vault.v2", in: directory) == garbage)

        // "Use the Other Version" with a file this session's key cannot open locks.
        try Self.write(
            try V2Fixtures.sealedFile(rotated.vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 2)),
            "vault.v2",
            in: directory
        )
        #expect(throws: VaultCryptoError.vaultChangedElsewhereAndRelocked) { try session.manager.reloadFromDisk() }
        #expect(session.manager.lockState == .locked)
    }

    // MARK: - At unlock (§5.2)

    @Test func anOlderVersionAtUnlockWaitsForTheOwner() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: true)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("Newer", in: session)
        let vaultID = try Self.onDisk(directory).header.vaultID
        session.manager.lock()

        // The write this Mac made last is gone, and the one it replaced is back: what a power cut
        // right after a save can look like, and what a replay does look like.
        try Self.write(older, "vault.v2", in: directory)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.lockState == .locked)
        let decision = try #require(session.manager.pendingVersionDecision)
        #expect(decision.kind == .olderVersion(seenHere: true))
        #expect(decision.isAtUnlock)
        #expect(decision.savedOnThisMac)
        #expect(decision.possiblePowerLoss)
        #expect(decision.message.contains("may have been lost"))
        #expect(session.manager.lastErrorMessage == nil)

        // Lock (the default): nothing moves.
        session.manager.declineOfferedVaultVersion()
        #expect(session.manager.lockState == .locked)
        #expect(session.localState.seenRecord(for: vaultID)?.generation == 2)
        #expect(try Self.read("vault.v2", in: directory) == older)

        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        session.manager.useOfferedVaultVersion()
        #expect(session.manager.lockState == .unlocked)
        #expect(session.manager.access == .readWrite)
        #expect(Self.titles(session).isEmpty)
        #expect(session.localState.seenRecord(for: vaultID)?.generation == 1)
        try Self.save("Again", in: session)
        // Above "Newer" (generation 2), which this Mac has seen: never a second generation 2.
        #expect(try Self.onDisk(directory).header.generation == 3)
    }

    @Test func aParallelVersionAndACopyFromBeforeAKeyChange() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let mine = try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 4))
        let theirs = try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 4))
        try Self.write(mine, "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        session.manager.lock()

        // Same generation, another write: P1.
        try Self.write(theirs, "vault.v2", in: directory)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        let parallel = try #require(session.manager.pendingVersionDecision)
        #expect(parallel.kind == .differentVersion)
        #expect(!parallel.savedOnThisMac)
        #expect(!parallel.possiblePowerLoss)
        session.manager.declineOfferedVaultVersion()

        // This Mac has accepted epoch 2; a copy from epoch 1 can be used only by rotating again
        // (`VaultFormatV2RotationTests`). Declining it leaves everything as it was.
        let rotated = try V2.rotate(
            vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password,
            newEpoch: 2, policy: V2Fixtures.policy
        )
        defer { rotated.vault.key.wipe() }
        try Self.write(
            try V2Fixtures.sealedFile(rotated.vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 5)),
            "vault.v2",
            in: directory
        )
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        session.manager.lock()
        try Self.write(mine, "vault.v2", in: directory)
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        let olderKey = try #require(session.manager.pendingVersionDecision)
        #expect(olderKey.kind == .olderKey)
        #expect(olderKey.rotates)
        session.manager.declineOfferedVaultVersion()
        #expect(session.manager.lockState == .locked)
        #expect(session.localState.seenRecord(for: vault.key.vaultID)?.epoch == 2)
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(try Self.read("vault.v2", in: directory) == mine)
    }

    @Test func withTheFlagOffAnOlderVersionStillOpensReadOnly() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let defaults = Self.defaults()
        let session = Self.makeSession(directory: directory, defaults: defaults)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("Newer", in: session)
        session.manager.lock()
        try Self.write(older, "vault.v2", in: directory)

        defaults.set(false, forKey: AppSettingsStore.vaultFormatV2Key)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(session.manager.access == .readOnly(featureName: "vault format 2", minimumAppVersion: "2.0"))
        #expect(throws: VaultCryptoError.self) { try Self.save("Not saved", in: session) }
        #expect(try Self.read("vault.v2", in: directory) == older)
    }

    @Test func touchIDCannotProveASlotListChangedElsewhere() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: true)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        session.manager.lock()

        // Another Mac re-wrapped the same key under a new slot (same password).
        let opened = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        let vault = try #require(opened.vault)
        defer { vault.key.wipe() }
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        try Self.write(
            try V2Fixtures.sealedFile(rewrapped, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 2)),
            "vault.v2",
            in: directory
        )
        #expect(await session.manager.unlockWithBiometrics() == false)
        #expect(session.manager.lockState == .locked)
        #expect(session.manager.lastErrorMessage == VaultCryptoError.vaultSlotsChangedElsewhere.errorDescription)
        #expect(session.localState.touchIDFlag(for: vault.key.vaultID) == nil)
        #expect(session.keys.formatV2KeyCount == 0)

        // The password proves the new list and stores the key again.
        #expect(await session.manager.unlockWithPassword(V2Fixtures.password))
        #expect(session.manager.access == .readWrite)
        #expect(session.keys.formatV2KeyCount == 1)
    }

    // MARK: - P5 and the folder

    @Test func aStubWithoutItsDataFileOffersTryAgain() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        session.manager.lock()
        let data = try Self.read("vault.v2", in: directory)
        try FileManager.default.removeItem(at: Self.url("vault.v2", in: directory))

        let waiting = Self.makeSession(directory: directory)
        #expect(waiting.manager.lockState == .locked)
        #expect(waiting.manager.isFormatV2DataFileMissing)
        waiting.manager.recheckVaultFolder()
        #expect(waiting.manager.isFormatV2DataFileMissing)

        // The sync service delivers it.
        try Self.write(data, "vault.v2", in: directory)
        waiting.manager.recheckVaultFolder()
        #expect(!waiting.manager.isFormatV2DataFileMissing)
        #expect(waiting.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
    }

    /// Records whether every full read of `vault.v2` (more than its header) happened on the main
    /// thread.
    private nonisolated final class ThreadRecordingFileSystem: PosixVaultFileSystem, @unchecked Sendable {
        private let lock = NSLock()
        private var mainThreadReads = 0
        private var otherReads = 0

        var counts: (main: Int, other: Int) { lock.withLock { (mainThreadReads, otherReads) } }

        override func readData(at url: URL, upToCount count: Int) throws -> Data {
            if url.lastPathComponent == "vault.v2", count > VaultFolderClassifier.headerProbeLength {
                let onMain = Thread.isMainThread
                lock.withLock { if onMain { mainThreadReads += 1 } else { otherReads += 1 } }
            }
            return try super.readData(at: url, upToCount: count)
        }
    }

    @Test func theAsyncUnlocksReadTheVaultFileOffTheMainActor() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let creator = Self.makeSession(directory: directory, biometrics: true)
        creator.manager.createVaultSynchronously(password: V2Fixtures.password)
        creator.manager.lock()

        let fileSystem = ThreadRecordingFileSystem()
        let defaults = Self.defaults()
        let session = Self.makeSession(directory: directory, defaults: defaults, biometrics: true, fileSystem: fileSystem)
        #expect(await session.manager.unlockWithPassword(V2Fixtures.password))
        session.manager.lock()
        #expect(await session.manager.unlockWithBiometrics())
        let counts = fileSystem.counts
        #expect(counts.main == 0)
        #expect(counts.other == 2)
    }

    // MARK: - Pieces

    @Test func theNextWriteCarriesForwardWhatItMustAndNothingElse() throws {
        let writer = VaultFormatV2Writer(installIdentifier: V2Fixtures.writerB.uuidString)
        #expect(writer.writerID == V2Fixtures.writerB)
        #expect(VaultFormatV2Writer(installIdentifier: "not-a-uuid").writerID == VaultFormatV2Writer(installIdentifier: "not-a-uuid").writerID)

        let migrated = V2.MigrationRecord(v1WriteCounter: 9, v1PackageDigest: Data(repeating: 4, count: 32), migrationEpoch: 1)
        let loaded = V2.Header(
            kind: .vault,
            formatMinor: 0,
            vaultID: Data(repeating: 1, count: 16),
            keyEpoch: 3,
            keyID: Data(repeating: 2, count: 16),
            generation: 41,
            writerID: Data(repeating: 9, count: 16),
            savedAtMilliseconds: 1,
            features: [V2.Feature(level: 0, name: "a.b", minimumAppVersion: "2.1")],
            payloadSalt: Data(repeating: 5, count: 32),
            keySlots: nil,
            parentWrite: V2.WriteIdentity(generation: 40, payloadSalt: Data(repeating: 6, count: 32)),
            previousKeyID: Data(repeating: 7, count: 16),
            migratedFrom: migrated,
            slotsRemoved: nil,
            unknownRecords: [V2.UnknownRecord(tag: 0x0100, value: Data([1]))]
        )
        let next = try writer.nextWrite(after: loaded, savedAt: Date(timeIntervalSince1970: 2))
        #expect(next.generation == 42)
        #expect(next.parentWrite == loaded.writeIdentity)
        #expect(next.writerID == V2Fixtures.writerB)
        #expect(next.savedAtMilliseconds == 2_000)
        #expect(next.features == loaded.features)
        #expect(next.migratedFrom == migrated)
        #expect(next.preservedRecords == loaded.unknownRecords)
        #expect(next.previousKeyID == nil)
        #expect(next.slotsRemoved == nil)

        let other = V2.WriteIdentity(generation: 50, payloadSalt: Data(repeating: 8, count: 32))
        let above = try writer.nextWrite(after: loaded, parent: other, generationFloor: 50, savedAt: .now)
        #expect(above.generation == 51)
        #expect(above.parentWrite == other)

        var last = loaded
        last.generation = .max
        #expect(throws: VaultCryptoError.vaultFileDamaged) { _ = try writer.nextWrite(after: last, savedAt: .now) }
    }

    @Test func theWriterInvariantAndTheConflictKinds() throws {
        let vault = try V2Fixtures.makeVault()
        let stranger = try V2Fixtures.makeVault()
        defer { vault.key.wipe(); stranger.key.wipe() }
        let file = try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty))
        let container = try V2.Container.parse(file)
        let header = try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy).header
        let rotated = try V2.rotate(
            vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password, newEpoch: 2, policy: V2Fixtures.policy
        )
        defer { rotated.vault.key.wipe() }
        let newer = try V2.Container.parse(try V2Fixtures.sealedFile(rotated.vault, plaintext: try Self.payload(.empty)))
        let foreign = try V2.Container.parse(try V2Fixtures.sealedFile(stranger, plaintext: try Self.payload(.empty)))
        let sibling = try V2.Container.parse(try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty)))

        typealias W = VaultFormatV2Writer
        #expect(W.conflict(onDisk: container, expected: container.headerBytes, writing: header) == nil)
        #expect(W.conflict(onDisk: nil, expected: nil, writing: header) == nil)
        #expect(W.conflict(onDisk: nil, expected: container.headerBytes, writing: header) == .fileMissing)
        #expect(W.conflict(onDisk: sibling, expected: container.headerBytes, writing: header) == .changedElsewhere)
        #expect(W.conflict(onDisk: container, expected: nil, writing: header) == .changedElsewhere)
        #expect(W.conflict(onDisk: newer, expected: container.headerBytes, writing: header) == .keyChangedElsewhere)
        #expect(W.conflict(onDisk: foreign, expected: container.headerBytes, writing: header) == .keyChangedElsewhere)
        // An older epoch of the same vault is a difference, not a refusal.
        var newerHeader = header
        newerHeader.keyEpoch = 3
        #expect(W.conflict(onDisk: container, expected: Data(), writing: newerHeader) == .changedElsewhere)
    }

    @Test func aSeenRecordFromBeforeParentWriteStillReads() throws {
        let defaults = Self.defaults()
        let vaultID = Data(repeating: 0xAB, count: 16)
        let old = """
        {"\(vaultID.v2LowercaseHex)":{"epoch":1,"keyID":"\(Data(repeating: 1, count: 16).base64EncodedString())",\
        "generation":3,"payloadSalt":"\(Data(repeating: 2, count: 32).base64EncodedString())",\
        "savedAtMilliseconds":5,"acceptedAt":0,"recent":[]}}
        """
        defaults.set(Data(old.utf8), forKey: VaultFormatV2LocalState.seenKey)
        let record = try #require(VaultFormatV2LocalState(defaults: defaults).seenRecord(for: vaultID))
        #expect(record.generation == 3)
        #expect(record.parentWrite == nil)
    }

    // MARK: - Review fixes

    /// A vault in the simulated file system, so a test can make `lstat` fail or act as another
    /// writer between two steps.
    private static let simulatedFolder = URL(fileURLWithPath: "/passstore-simulated/vault", isDirectory: true)

    private static func simulated(_ name: String, in fileSystem: SimulatedVaultFileSystem) -> Data? {
        fileSystem.files(in: simulatedFolder)[name]
    }

    /// Runs `body` once, just before the first step of `kind` whose destination (or path) is
    /// `name` in the simulated folder.
    private static func once(
        before kinds: Set<SimulatedVaultFileSystem.StepKind>,
        named name: String,
        in fileSystem: SimulatedVaultFileSystem,
        _ body: @escaping (SimulatedVaultFileSystem) -> Void
    ) {
        var done = false
        fileSystem.beforeStep = { [unowned fileSystem] step in
            guard !done, kinds.contains(step.kind),
                  URL(fileURLWithPath: step.destination ?? step.path).lastPathComponent == name else { return }
            done = true
            body(fileSystem)
        }
    }

    @Test func keepMyVersionNeverWritesOverASlotListChangedElsewhere() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)

        // Another Mac re-wrapped the same key (a stronger KDF, a new slot): same key, new slots.
        let opened = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        let vault = try #require(opened.vault)
        defer { vault.key.wipe() }
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        let theirs = try V2Fixtures.sealedFile(rewrapped, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 2))
        try Self.write(theirs, "vault.v2", in: directory)

        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Mine", in: session) }
        #expect(throws: VaultCryptoError.vaultSlotsChangedElsewhere) { try session.manager.overwriteForeignChange() }
        #expect(session.manager.foreignChange == .keyChangedElsewhere)
        #expect(try Self.read("vault.v2", in: directory) == theirs)
    }

    @Test func useTheOtherVersionWithChangedSlotsLocks() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let opened = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        let vault = try #require(opened.vault)
        defer { vault.key.wipe() }
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        let theirs = try V2Fixtures.sealedFile(rewrapped, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 2))
        try Self.write(theirs, "vault.v2", in: directory)

        #expect(throws: VaultCryptoError.vaultChangedElsewhereAndRelocked) { try session.manager.reloadFromDisk() }
        #expect(session.manager.lockState == .locked)
        #expect(session.memoryStore.items.isEmpty)
        #expect(try Self.read("vault.v2", in: directory) == theirs)
    }

    @Test func aFileThatCannotBeLookedAtIsNotMissing() throws {
        let fileSystem = SimulatedVaultFileSystem()
        let session = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Before", in: session)
        let before = try #require(Self.simulated("vault.v2", in: fileSystem))

        // The entry is there, but `lstat` fails (a dying disk, a network volume timing out).
        let url = Self.simulatedFolder.appendingPathComponent("vault.v2", isDirectory: false)
        fileSystem.failStatus(at: url, with: EIO)
        #expect(throws: (any Error).self) { try Self.save("After", in: session) }
        #expect(session.manager.foreignChange != .fileMissing)
        // "Save It Again" is not offered for it, and writing anyway does not replace it.
        #expect(throws: (any Error).self) { try session.manager.overwriteForeignChange() }
        #expect(Self.simulated("vault.v2", in: fileSystem) == before)
        #expect(throws: (any Error).self) { try session.manager.reloadFromDisk() }
        #expect(Self.simulated("vault.v2", in: fileSystem) == before)
        #expect(!session.store.formatV2DataFileIsMissing())
    }

    @Test func theRealLstatReportsOnlyAMissingEntryAsMissing() throws {
        let directory = try Self.temporaryDirectory()
        defer {
            try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
            try? FileManager.default.removeItem(at: directory)
        }
        let fileSystem = PosixVaultFileSystem()
        try Self.write(Data("x".utf8), "file", in: directory)
        #expect(try fileSystem.entryStatus(at: Self.url("absent", in: directory)) == nil)
        // ENOTDIR: a path through a regular file.
        #expect(try fileSystem.entryStatus(at: Self.url("file", in: directory).appendingPathComponent("child")) == nil)
        #expect(try fileSystem.entryStatus(at: Self.url("file", in: directory))?.kind == .regularFile)
        // EACCES: a folder that cannot be searched. The entry may well be there.
        let locked = directory.appendingPathComponent("locked", isDirectory: true)
        try FileManager.default.createDirectory(at: locked, withIntermediateDirectories: false)
        try Self.write(Data("y".utf8), "vault.v2", in: locked)
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: locked.path)
        defer { try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: locked.path) }
        #expect(throws: (any Error).self) { try fileSystem.entryStatus(at: Self.url("vault.v2", in: locked)) }
        #expect(fileSystem.linkStatus(at: Self.url("vault.v2", in: locked)) == nil)
    }

    @Test func saveItAgainNeverWritesOverAFileThatAppearedMeanwhile() throws {
        let fileSystem = SimulatedVaultFileSystem()
        let session = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let url = Self.simulatedFolder.appendingPathComponent("vault.v2", isDirectory: false)
        try fileSystem.removeItem(at: url)
        #expect(throws: VaultCryptoError.vaultFileMissing) { try Self.save("Kept", in: session) }

        // The sync service puts a version back between the check and the rename.
        let delivered = Data("a version delivered by the sync service".utf8)
        Self.once(before: [.rename, .renameExclusively], named: "vault.v2", in: fileSystem) { $0.seed(delivered, at: url) }
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try session.manager.overwriteForeignChange() }
        #expect(session.manager.foreignChange == .changedElsewhere)
        #expect(Self.simulated("vault.v2", in: fileSystem) == delivered)
        // No temporary file is left behind.
        #expect(fileSystem.files(in: Self.simulatedFolder).keys.allSatisfy { !$0.hasSuffix(".tmp") })
    }

    @Test func creatingAVaultNeverWritesOverOneThatAppearedMeanwhile() throws {
        let fileSystem = SimulatedVaultFileSystem()
        let url = Self.simulatedFolder.appendingPathComponent("vault.v2", isDirectory: false)
        let other = Data("a vault another Mac created during Argon2id".utf8)
        Self.once(before: [.rename, .renameExclusively], named: "vault.v2", in: fileSystem) { $0.seed(other, at: url) }
        let session = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)

        #expect(session.manager.lockState != .unlocked)
        #expect(session.manager.lastErrorMessage == VaultCryptoError.vaultCreatedElsewhere.errorDescription)
        #expect(Self.simulated("vault.v2", in: fileSystem) == other)
        #expect(Self.simulated("vault.package", in: fileSystem) == nil)
    }

    @Test func theStubNeverReplacesAFormatOnePackageWrittenMeanwhile() throws {
        let fileSystem = SimulatedVaultFileSystem()
        let creator = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        creator.manager.createVaultSynchronously(password: V2Fixtures.password)
        creator.manager.lock()
        let package = Self.simulatedFolder.appendingPathComponent("vault.package", isDirectory: false)
        try fileSystem.removeItem(at: package)

        // PassStore 1.x creates a vault there after the stub's last check, just before its rename.
        let formatOne = Data(#"{"a format 1 package":true}"#.utf8)
        Self.once(before: [.rename, .renameExclusively], named: "vault.package", in: fileSystem) { $0.seed(formatOne, at: package) }
        let session = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(Self.simulated("vault.package", in: fileSystem) == formatOne)
    }

    @Test func theStubIsWrittenOnlyOverWhatTheUnlockSaw() throws {
        let fileSystem = SimulatedVaultFileSystem()
        let creator = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        creator.manager.createVaultSynchronously(password: V2Fixtures.password)
        creator.manager.lock()
        let package = Self.simulatedFolder.appendingPathComponent("vault.package", isDirectory: false)
        try fileSystem.removeItem(at: package)

        // Appears once the unlock has listed the folder (so it inspects no package), before the
        // stub is even prepared: the re-read just before the write sees it.
        let session = Self.makeSession(directory: Self.simulatedFolder, fileSystem: fileSystem)
        let formatOne = Data(#"{"a format 1 package":true}"#.utf8)
        var listed = false
        var seeded = false
        fileSystem.beforeStep = { [unowned fileSystem] step in
            if step.kind == .list { listed = true }
            guard listed, !seeded, step.kind == .read,
                  URL(fileURLWithPath: step.path).lastPathComponent == "vault.v2" else { return }
            seeded = true
            fileSystem.seed(formatOne, at: package)
        }
        let before = fileSystem.steps.count
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(seeded)
        #expect(Self.simulated("vault.package", in: fileSystem) == formatOne)
        let stubSteps = fileSystem.steps.dropFirst(before).filter { $0.kind == .createFile && $0.path.contains("vault.package") }
        #expect(stubSteps.isEmpty)
    }

    @Test func useTheOtherVersionTakesAParallelVersionWithoutAskingAgain() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let mine = try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 4))
        let theirs = try V2Fixtures.sealedFile(vault, plaintext: try Self.payload(.empty), write: V2Fixtures.write(generation: 4))
        try Self.write(mine, "vault.v2", in: directory)
        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))

        // Another Mac saved at the same point.
        try Self.write(theirs, "vault.v2", in: directory)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Mine", in: session) }
        try session.manager.reloadFromDisk()
        // The owner chose the other version; only an older one is confirmed (§5.2).
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(session.manager.foreignChange == nil)
        let theirSalt = try V2.Container.parse(theirs).preamble.payloadSalt
        let record = try #require(session.localState.seenRecord(for: vault.key.vaultID))
        #expect(record.payloadSalt == theirSalt)
        try Self.save("After", in: session)
        let saved = try Self.onDisk(directory)
        #expect(saved.header.generation == 5)
        #expect(saved.header.parentWrite == V2.WriteIdentity(generation: 4, payloadSalt: theirSalt))
    }

    @Test func aVersionHeldForADecisionIsDiscardedWhenASessionWouldLock() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("Newer", in: session)
        session.manager.lock()
        try Self.write(older, "vault.v2", in: directory)

        // Idle: kept within the auto-lock interval, discarded after it, key wiped.
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        let idleKey = try #require(session.manager.heldVersionKeyForTests)
        session.manager.lockIfIdle(now: .now)
        #expect(session.manager.pendingVersionDecision != nil)
        #expect(!idleKey.isWiped)
        session.manager.lockIfIdle(now: .now + .seconds(session.settings.autoLockInterval + 1))
        #expect(idleKey.isWiped)
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(session.manager.heldVersionKeyForTests == nil)
        session.manager.useOfferedVaultVersion()
        #expect(session.manager.lockState == .locked)

        // A system lock, even with "lock when the Mac locks" off.
        session.settings.locksOnSystemLock = false
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        let systemKey = try #require(session.manager.heldVersionKeyForTests)
        session.manager.lockForSystemEvent()
        #expect(systemKey.isWiped)
        #expect(session.manager.pendingVersionDecision == nil)

        // Lock.
        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        let lockKey = try #require(session.manager.heldVersionKeyForTests)
        session.manager.lock()
        #expect(lockKey.isWiped)
        #expect(session.manager.pendingVersionDecision == nil)
    }

    @Test func theDefaultButtonNeverTakesAVersionOrDiscardsChanges() throws {
        let header = V2.Header(
            kind: .vault, formatMinor: 0, vaultID: Data(repeating: 1, count: 16), keyEpoch: 1,
            keyID: Data(repeating: 2, count: 16), generation: 3, writerID: Data(repeating: 9, count: 16),
            savedAtMilliseconds: 1, features: [], payloadSalt: Data(repeating: 5, count: 32), keySlots: nil,
            parentWrite: nil, previousKeyID: nil, migratedFrom: nil, slotsRemoved: nil, unknownRecords: []
        )
        for freshness: VaultFormatV2Freshness in [.differentVersion, .olderVersion(seenHere: true), .olderVersion(seenHere: false), .olderKey] {
            for isAtUnlock in [true, false] {
                let decision = VaultVersionDecision(
                    freshness: freshness, header: header, record: nil, writerID: Data(repeating: 9, count: 16), isAtUnlock: isAtUnlock
                )
                let defaults = decision.actions.filter(\.isDefault)
                #expect(defaults.map(\.kind) == [.decline], "\(freshness)")
                #expect(defaults.first?.title == (isAtUnlock ? "Lock" : "Cancel"))
                #expect(decision.actions.first?.kind == .decline)
                #expect(decision.actions.contains { $0.kind == .useThisVersion } == decision.canUseIt)
            }
        }
        // P2: Return keeps the session and its unsaved changes.
        #expect(VaultForeignChange.keyChangedElsewhere.actions.filter(\.isDefault).map(\.kind) == [.decideLater])
        for change: VaultForeignChange in [.changedElsewhere, .fileMissing, .keyChangedElsewhere] {
            #expect(change.actions.allSatisfy { !$0.isDefault || $0.role != .destructive })
            #expect(change.actions.contains { $0.kind == .decideLater && $0.role == .cancel })
        }
        // Neutral: the same alert covers another vault put in this one's place.
        #expect(!VaultForeignChange.keyChangedElsewhere.title.contains("master password was changed"))
    }

}
