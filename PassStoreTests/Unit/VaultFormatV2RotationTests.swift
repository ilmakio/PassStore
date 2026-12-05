import Foundation
import Testing
@testable import PassStore

/// Vault format v2, part 7: the rollback copy (`vault.v2.rollback`), vault-key rotation on every
/// password change and on "Rotate Vault Key…" (design §4), the recovery of an interrupted
/// rotation at unlock, P2 ("Enter New Password…"), a copy from before a key change used by
/// rotating again (§5.2), and the KDF floor (§8). Every step of each write sequence under crashes
/// and failures is in `VaultFormatV2RotationCrashTests`. Nothing here touches the real Keychain.
@MainActor
struct VaultFormatV2RotationTests {
    typealias V2 = VaultFormatV2

    private static let newPassword = "v2-rotated-password"

    // MARK: - Harness

    private static func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-v2-rotation-\(UUID().uuidString)", isDirectory: true)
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

    private struct Session {
        let manager: VaultSessionManager
        let settings: AppSettingsStore
        let memoryStore: VaultMemoryStore
        let keys: InMemoryVaultKeyStore
        let localState: VaultFormatV2LocalState
        let items: SecretItemRepository
        let defaults: UserDefaults
    }

    private static func makeSession(
        directory: URL,
        defaults: UserDefaults? = nil,
        installID: UUID = V2Fixtures.writerB,
        biometrics: Bool = false,
        policy: V2.KDFPolicy = V2Fixtures.policy,
        fileSystem: VaultFileSystem = PosixVaultFileSystem(),
        formatV2Keys: FlakyFormatV2KeyStore? = nil
    ) -> Session {
        let defaults = defaults ?? {
            let defaults = UserDefaults(suiteName: "VaultFormatV2RotationTests-\(UUID().uuidString)")!
            defaults.set(true, forKey: AppSettingsStore.vaultFormatV2Key)
            return defaults
        }()
        let settings = AppSettingsStore(defaults: defaults)
        settings.biometricsEnabled = biometrics
        let memoryStore = VaultMemoryStore()
        let keys = InMemoryVaultKeyStore(isBiometricHardwareAvailable: true)
        let manager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192),
            vaultStore: FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: directory, managedDirectory: directory),
            keyStore: keys,
            memoryStore: memoryStore,
            installIdentifier: installID.uuidString,
            formatV2Policy: policy,
            formatV2KeyStore: formatV2Keys
        )
        return Session(
            manager: manager,
            settings: settings,
            memoryStore: memoryStore,
            keys: keys,
            localState: VaultFormatV2LocalState(defaults: defaults),
            items: SecretItemRepository(store: memoryStore, settings: settings) { .unrestricted },
            defaults: defaults
        )
    }

    /// A wrong password delays the next attempt (part 7 review, F4); a test that tries the right
    /// one at once forgets the failure instead of waiting.
    private static func forgetFailedAttempts(_ session: Session) {
        session.defaults.removeObject(forKey: "security.failedPasswordAttempts")
        session.defaults.removeObject(forKey: "security.lastFailedAttemptAt")
        session.manager.reloadLockoutStateForTests()
    }

    private static func save(_ title: String, in session: Session) throws {
        var draft = SecretItemDraft.empty
        draft.title = title
        _ = try session.items.saveItem(draft)
    }

    private static func titles(_ session: Session) -> Set<String> {
        Set(session.memoryStore.items.map(\.title))
    }

    private static func container(_ name: String = "vault.v2", in directory: URL) throws -> V2.Container {
        try V2.Container.parse(try read(name, in: directory))
    }

    /// `vault.v2` opened with `password`: authenticated header and titles.
    private static func onDisk(_ directory: URL, password: String = V2Fixtures.password) throws -> (header: V2.Header, titles: Set<String>) {
        let opened = try V2Fixtures.openWithPassword(try read("vault.v2", in: directory), password: password)
        defer { opened.key.wipe() }
        let snapshot = try VaultFormatV2Reader.decodeSnapshot(opened.plaintext)
        return (opened.header, Set(snapshot.items.map(\.title)))
    }

    private static func opens(_ directory: URL, with password: String) -> Bool {
        guard let opened = try? V2Fixtures.openWithPassword(try read("vault.v2", in: directory), password: password) else { return false }
        opened.key.wipe()
        return true
    }

    /// A vault with "Before" and a rollback copy of it, then "Imported" saved on top: the state an
    /// import leaves.
    private static func vaultAfterAnImport(_ session: Session) throws {
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try save("Before", in: session)
        try session.manager.writeRollbackCopy()
        try save("Imported", in: session)
    }

    // MARK: - The rollback copy

    @Test func theRollbackCopyIsSealedUnderTheVaultKeyAndRestoresForwards() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        try Self.vaultAfterAnImport(session)
        let imported = try Self.onDisk(directory).header

        let copy = try Self.container("vault.v2.rollback", in: directory)
        #expect(copy.kind == .rollback)
        #expect(copy.preamble.keySlots == nil)
        #expect(copy.preamble.keyID == imported.keyID)
        #expect(session.manager.rollbackCopyDate() != nil)

        try session.manager.restoreRollbackCopy()
        #expect(session.manager.lockState == .locked)
        #expect(!Self.exists("vault.v2.rollback", in: directory))
        let restored = try Self.onDisk(directory)
        #expect(restored.titles == ["Before"])
        // Forward (§5.1): above the imported version, based on it, so no Mac sees an older one.
        #expect(restored.header.generation == imported.generation + 1)
        #expect(restored.header.parentWrite == imported.writeIdentity)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.pendingVersionDecision == nil)
        #expect(Self.titles(session) == ["Before"])
    }

    @Test func aRollbackCopyIsNeverWrittenUnderARetiredKey() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        // Another Mac changed the password: the folder's vault has a new key.
        let other = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)
        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try await other.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)

        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try session.manager.writeRollbackCopy() }
        #expect(session.manager.foreignChange == .keyChangedElsewhere)
        #expect(!Self.exists("vault.v2.rollback", in: directory))
    }

    @Test func aRollbackCopyThatDoesNotOpenChangesNothing() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Mine", in: session)
        let stranger = try V2Fixtures.makeVault()
        defer { stranger.key.wipe() }
        let foreign = try VaultFormatV2RollbackCopy.seal(
            VaultFormatV2RollbackPayload(vault: .empty, settings: session.settings.makeSettingsSnapshot()),
            generation: 1, features: [], savedAt: .now, using: stranger.key
        )
        try Self.write(foreign.bytes, "vault.v2.rollback", in: directory)
        let before = try Self.read("vault.v2", in: directory)

        #expect(throws: VaultCryptoError.rollbackCopyUnusable) { try session.manager.restoreRollbackCopy() }
        #expect(try Self.read("vault.v2", in: directory) == before)
        #expect(session.manager.lockState == .unlocked)
        #expect(Self.titles(session) == ["Mine"])
    }

    // MARK: - Rotation

    @Test func aPasswordChangeRotatesTheKeyAndCarriesTheRollbackCopyOver() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: true)
        try Self.vaultAfterAnImport(session)
        let before = try Self.onDisk(directory).header

        try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)
        #expect(session.manager.lastErrorMessage == nil)
        #expect(!Self.opens(directory, with: V2Fixtures.password))
        let after = try Self.onDisk(directory, password: Self.newPassword)
        #expect(after.header.keyEpoch == before.keyEpoch + 1)
        #expect(after.header.vaultID == before.vaultID)
        #expect(after.header.keyID != before.keyID)
        #expect(after.header.previousKeyID == before.keyID)
        #expect(after.header.generation == before.generation + 1)
        #expect(after.titles == ["Before", "Imported"])
        #expect(session.memoryStore.masterPasswordHistory.map(\.kind).contains(.changed))
        // R5: the copy follows the key; nothing is left staged or journalled.
        #expect(try Self.container("vault.v2.rollback", in: directory).preamble.keyID == after.header.keyID)
        #expect(!Self.exists("vault.v2.rollback.pending", in: directory))
        #expect(session.localState.keyChangeJournal == nil)
        // R6, R8: Touch ID and this Mac's record follow the new key.
        #expect(session.localState.offersTouchID(vaultID: before.vaultID, keyID: after.header.keyID))
        #expect(session.localState.seenRecord(for: before.vaultID)?.epoch == after.header.keyEpoch)
        // The session writes under the new key, and the copy restores with it.
        try Self.save("After", in: session)
        #expect(try Self.onDisk(directory, password: Self.newPassword).header.keyID == after.header.keyID)
        try session.manager.restoreRollbackCopy()
        #expect(try Self.onDisk(directory, password: Self.newPassword).titles == ["Before"])
        #expect(await session.manager.unlockWithBiometrics())
        #expect(session.manager.access == .readWrite)
    }

    @Test func rotateVaultKeyKeepsThePasswordAndRetiresTheKey() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Before", in: session)
        #expect(session.manager.canRotateVaultKey)
        let old = try V2Fixtures.openWithPassword(try Self.read("vault.v2", in: directory))
        let oldVault = try #require(old.vault)
        defer { oldVault.key.wipe() }

        await #expect(throws: VaultCryptoError.incorrectCurrentPassword) {
            try await session.manager.rotateVaultKey(password: "not-the-password")
        }
        #expect(try Self.onDisk(directory).header.keyID == oldVault.key.keyID)
        Self.forgetFailedAttempts(session)

        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        let rotated = try Self.onDisk(directory)
        #expect(rotated.header.keyEpoch == 2)
        #expect(rotated.header.keyID != oldVault.key.keyID)
        #expect(rotated.titles == ["Before"])
        // The old key opens nothing written from now on.
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(try Self.container(in: directory), with: oldVault) }
        // A password change records an entry; a rotation that keeps it does not.
        #expect(!session.memoryStore.masterPasswordHistory.map(\.kind).contains(.changed))
    }

    @Test func aRotationStopsAtAVersionWrittenElsewhereAndChangesNothing() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        try Self.vaultAfterAnImport(session)
        let other = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)
        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try Self.save("Theirs", in: other)
        let theirs = try Self.read("vault.v2", in: directory)
        let rollback = try Self.read("vault.v2.rollback", in: directory)
        let history = session.memoryStore.masterPasswordHistory

        await #expect(throws: VaultCryptoError.vaultChangedElsewhere) {
            try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)
        }
        #expect(session.manager.foreignChange == .changedElsewhere)
        #expect(try Self.read("vault.v2", in: directory) == theirs)
        #expect(try Self.read("vault.v2.rollback", in: directory) == rollback)
        #expect(!Self.exists("vault.v2.rollback.pending", in: directory))
        #expect(session.localState.keyChangeJournal == nil)
        #expect(session.memoryStore.masterPasswordHistory == history)
    }

    @Test func aRollbackCopyThatDoesNotOpenIsDroppedByARotation() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let stranger = try V2Fixtures.makeVault()
        defer { stranger.key.wipe() }
        let foreign = try VaultFormatV2RollbackCopy.seal(
            VaultFormatV2RollbackPayload(vault: .empty, settings: session.settings.makeSettingsSnapshot()),
            generation: 1, features: [], savedAt: .now, using: stranger.key
        )
        try Self.write(foreign.bytes, "vault.v2.rollback", in: directory)

        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        #expect(!Self.exists("vault.v2.rollback", in: directory))
        #expect(session.manager.lastErrorMessage?.contains("no longer possible") == true)
    }

    // MARK: - P2: the key changed on another Mac

    @Test func enterNewPasswordThenKeepMyVersionWritesUnderTheNewKey() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let mac = Self.makeSession(directory: directory)
        mac.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Before", in: mac)
        let other = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)
        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try await other.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)
        try Self.save("Theirs", in: other)
        let theirs = try Self.onDisk(directory, password: Self.newPassword).header

        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try Self.save("Mine", in: mac) }
        #expect(VaultForeignChange.keyChangedElsewhere.actions.map(\.kind).contains(.enterNewPassword))
        await #expect(throws: VaultCryptoError.incorrectPassword) {
            try await mac.manager.adoptFormatV2KeyChangedElsewhere(password: V2Fixtures.password)
        }
        #expect(mac.manager.foreignChange == .keyChangedElsewhere)
        Self.forgetFailedAttempts(mac)

        try await mac.manager.adoptFormatV2KeyChangedElsewhere(password: Self.newPassword)
        // The question every other version written elsewhere raises (P1), nothing written yet.
        #expect(mac.manager.foreignChange == .changedElsewhere)
        #expect(try Self.onDisk(directory, password: Self.newPassword).header == theirs)
        #expect(Self.titles(mac) == ["Before"])
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Still mine", in: mac) }

        try mac.manager.overwriteForeignChange()
        let kept = try Self.onDisk(directory, password: Self.newPassword)
        #expect(kept.titles == ["Before"])
        #expect(kept.header.keyID == theirs.keyID)
        #expect(kept.header.generation > theirs.generation)
        #expect(kept.header.parentWrite == theirs.writeIdentity)
        try Self.save("Mine", in: mac)
        #expect(try Self.onDisk(directory, password: Self.newPassword).titles == ["Before", "Mine"])
    }

    @Test func enterNewPasswordThenUseTheOtherVersion() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let mac = Self.makeSession(directory: directory)
        mac.manager.createVaultSynchronously(password: V2Fixtures.password)
        let other = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)
        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try await other.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)
        try Self.save("Theirs", in: other)

        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try Self.save("Mine", in: mac) }
        try await mac.manager.adoptFormatV2KeyChangedElsewhere(password: Self.newPassword)
        try await mac.manager.reloadFromDiskInBackground()
        #expect(mac.manager.foreignChange == nil)
        #expect(Self.titles(mac) == ["Theirs"])
        try Self.save("After", in: mac)
        #expect(try Self.onDisk(directory, password: Self.newPassword).titles == ["Theirs", "After"])
    }

    @Test func enterNewPasswordRefusesAnotherVault() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let mac = Self.makeSession(directory: directory)
        mac.manager.createVaultSynchronously(password: V2Fixtures.password)
        let stranger = try V2Fixtures.makeVault()
        defer { stranger.key.wipe() }
        let file = try V2Fixtures.sealedFile(stranger, plaintext: try JSONEncoder.vaultEncoder.encode(VaultSnapshot.empty))
        try Self.write(file, "vault.v2", in: directory)

        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try Self.save("Mine", in: mac) }
        await #expect(throws: VaultCryptoError.vaultReplacedInFolder) {
            try await mac.manager.adoptFormatV2KeyChangedElsewhere(password: V2Fixtures.password)
        }
        #expect(throws: VaultCryptoError.vaultKeyChangedElsewhere) { try mac.manager.overwriteForeignChange() }
        #expect(try Self.read("vault.v2", in: directory) == file)
    }

    // MARK: - A copy from before a key change (§5.2)

    @Test func aCopyFromBeforeAKeyChangeIsUsedByRotatingAgainUnderANewPassword() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: true)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Old", in: session)
        let beforeChange = try Self.read("vault.v2", in: directory)
        let oldHeader = try Self.onDisk(directory).header
        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        try Self.save("New", in: session)
        session.manager.lock()

        // A sync service puts the copy from before the change back.
        try Self.write(beforeChange, "vault.v2", in: directory)
        #expect(!(await session.manager.unlockWithPassword(V2Fixtures.password)))
        let decision = try #require(session.manager.pendingVersionDecision)
        #expect(decision.kind == .olderKey)
        #expect(decision.canUseIt)
        #expect(decision.rotates)
        #expect(decision.actions.first?.isDefault == true)
        #expect(decision.actions.last?.title == "Use This Version…")
        // It needs a new password: without one nothing happens.
        session.manager.useOfferedVaultVersion()
        #expect(session.manager.lockState == .locked)
        #expect(session.manager.offeredVersionNeedsNewPassword)
        let chosen = "chosen-after-a-restore"
        try await session.manager.useOfferedVaultVersion(newPassword: chosen)
        #expect(session.manager.lockState == .unlocked)
        #expect(Self.titles(session) == ["Old"])
        let used = try Self.onDisk(directory, password: chosen)
        #expect(!Self.opens(directory, with: V2Fixtures.password))
        #expect(used.titles == ["Old"])
        #expect(used.header.keyEpoch == 3)
        #expect(used.header.previousKeyID == oldHeader.keyID)
        #expect(session.memoryStore.masterPasswordHistory.first?.kind == .changed)
        #expect(session.localState.seenRecord(for: oldHeader.vaultID)?.epoch == 3)
        #expect(session.localState.keyChangeJournal == nil)
        // The write it replaced is the older copy, under its own epoch: a power cut that brings
        // that copy back is offered as one.
        #expect(session.localState.seenRecord(for: oldHeader.vaultID)?.parentWrite == VaultFormatV2SeenRecord.Identity(
            epoch: oldHeader.keyEpoch, generation: oldHeader.generation, payloadSalt: oldHeader.payloadSalt
        ))
        #expect(session.localState.offersTouchID(vaultID: oldHeader.vaultID, keyID: used.header.keyID))
        // The older key is never written with again.
        try Self.save("Later", in: session)
        #expect(try Self.onDisk(directory, password: chosen).header.keyEpoch == 3)
    }

    /// Part 7 review, N1: someone who knows a password the owner replaced, and can write the
    /// folder, puts back a copy from when it was current. The owner types that old password, sees
    /// the older copy and uses it: the vault must not end up under the old password again.
    @Test func usingACopyFromBeforeAPasswordChangeRefusesTheReplacedPassword() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let (first, second, third) = (V2Fixtures.password, "second-master-password", "third-master-password")
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: first)
        try Self.save("Old", in: session)
        let epochOne = try Self.read("vault.v2", in: directory)
        try await session.manager.changeMasterPassword(current: first, to: second)
        try await session.manager.changeMasterPassword(current: second, to: third)
        session.manager.lock()

        try Self.write(epochOne, "vault.v2", in: directory)
        #expect(!session.manager.unlockWithPasswordSynchronously(first))
        #expect(session.manager.pendingVersionDecision?.kind == .olderKey)
        await #expect(throws: VaultCryptoError.retiredPasswordReused) {
            try await session.manager.useOfferedVaultVersion(newPassword: first)
        }
        // Nothing moved, and the copy still waits for another password.
        #expect(try Self.read("vault.v2", in: directory) == epochOne)
        #expect(session.manager.offeredVersionNeedsNewPassword)
        #expect(session.manager.lockState == .locked)
        #expect(VaultCryptoError.retiredPasswordReused.localizedDescription == "This is a password you replaced. Choose a new one.")

        try await session.manager.useOfferedVaultVersion(newPassword: "fourth-master-password")
        #expect(session.manager.lockState == .unlocked)
        #expect(!Self.opens(directory, with: first))
        #expect(Self.opens(directory, with: "fourth-master-password"))
        #expect(try Self.onDisk(directory, password: "fourth-master-password").header.keyEpoch == 4)
    }

    @Test func decliningTheNewPasswordLeavesTheCopyAndTheVaultLocked() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let before = try Self.read("vault.v2", in: directory)
        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        session.manager.lock()
        try Self.write(before, "vault.v2", in: directory)

        #expect(!session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.manager.offeredVersionNeedsNewPassword)
        session.manager.declineOfferedVaultVersion()
        #expect(!session.manager.offeredVersionNeedsNewPassword)
        #expect(session.manager.lockState == .locked)
        #expect(try Self.read("vault.v2", in: directory) == before)
    }

    // MARK: - KDF floor (§8)

    @Test func aSlotBelowTheFloorIsRewrappedAfterAPasswordUnlock() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let creator = Self.makeSession(directory: directory)
        creator.manager.createVaultSynchronously(password: V2Fixtures.password)
        creator.manager.lock()
        let before = try Self.onDisk(directory).header
        let raised = V2.KDFParameters(opsLimit: 2, memoryKiB: 16)

        let session = Self.makeSession(
            directory: directory,
            defaults: creator.defaults,
            biometrics: true,
            policy: .testing(writeParameters: raised)
        )
        #expect(await session.manager.unlockWithPassword(V2Fixtures.password))
        let after = try Self.onDisk(directory).header
        #expect(after.keyID == before.keyID)
        #expect(after.keyEpoch == before.keyEpoch)
        #expect(after.generation == before.generation + 1)
        let slot = try #require(after.keySlots?.passwordSlots.first?.slot)
        #expect(slot.kdf == raised)
        // The Touch ID slot proof describes the new list, so Touch ID still opens read-write.
        session.manager.lock()
        #expect(await session.manager.unlockWithBiometrics())
        #expect(session.manager.access == .readWrite)
        // Nothing more to do at the next password unlock.
        session.manager.lock()
        #expect(await session.manager.unlockWithPassword(V2Fixtures.password))
        #expect(try Self.onDisk(directory).header.generation == after.generation)
    }

    // MARK: - Recovery at unlock (§4)

    private static func stale(_ name: String, in directory: URL) throws {
        try Data("leftover".utf8).write(to: url(name, in: directory))
        try FileManager.default.setAttributes(
            [.modificationDate: Date(timeIntervalSinceNow: -FileEncryptedVaultStore.staleTemporaryFileAge - 60)],
            ofItemAtPath: url(name, in: directory).path
        )
    }

    @Test func theUnlockFinishesAnInterruptedRotationAndRemovesWhatOpensWithARetiredKey() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        try Self.vaultAfterAnImport(session)
        let oldCopy = try Self.read("vault.v2.rollback", in: directory)
        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        let newCopy = try Self.read("vault.v2.rollback", in: directory)
        session.manager.lock()

        // Committed, not moved into place (a crash between R4 and R5).
        try FileManager.default.moveItem(at: Self.url("vault.v2.rollback", in: directory), to: Self.url("vault.v2.rollback.pending", in: directory))
        try Self.write(oldCopy, "vault.v2.rollback", in: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(try Self.read("vault.v2.rollback", in: directory) == newCopy)
        #expect(!Self.exists("vault.v2.rollback.pending", in: directory))
        session.manager.lock()

        // Not committed: the staged copy is under a key the vault does not have.
        try Self.write(oldCopy, "vault.v2.rollback.pending", in: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(!Self.exists("vault.v2.rollback.pending", in: directory))
        #expect(try Self.read("vault.v2.rollback", in: directory) == newCopy)
        session.manager.lock()

        // A copy under the retired key with nothing staged (R5 lost): it goes.
        try Self.write(oldCopy, "vault.v2.rollback", in: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(!Self.exists("vault.v2.rollback", in: directory))
    }

    @Test func theUnlockRemovesOnlyItsOwnOldTemporaryFiles() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        session.manager.lock()
        let uuid = UUID().uuidString
        let ownStale = [".vault.v2.\(uuid).tmp", ".vault.v2.rollback.\(uuid).tmp", ".vault.v2.rollback.pending.\(uuid).tmp"]
        for name in ownStale { try Self.stale(name, in: directory) }
        let kept = [".vault.v2.not-a-uuid.tmp", ".vault.package.\(uuid).tmp", ".vault.v2.other.\(uuid).tmp"]
        for name in kept { try Self.stale(name, in: directory) }
        let fresh = ".vault.v2.\(UUID().uuidString).tmp"
        try Self.write(Data("in progress".utf8), fresh, in: directory)

        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        for name in ownStale { #expect(!Self.exists(name, in: directory), "\(name)") }
        for name in kept + [fresh] { #expect(Self.exists(name, in: directory), "\(name)") }
    }

    @Test func thePreUpgradeCopyGoesOnceTheKeyChangedSinceTheUpgrade() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let vault = try V2Fixtures.makeVault()
        defer { vault.key.wipe() }
        let migrated = V2.MigrationRecord(v1WriteCounter: 3, v1PackageDigest: Data(repeating: 7, count: 32), migrationEpoch: 1)
        var write = V2Fixtures.write(generation: 4)
        write.migratedFrom = migrated
        try Self.write(try V2Fixtures.sealedFile(vault, plaintext: try JSONEncoder.vaultEncoder.encode(VaultSnapshot.empty), write: write), "vault.v2", in: directory)
        try Self.write(Data("format 1 package".utf8), "vault.package.pre-v2", in: directory)

        let session = Self.makeSession(directory: directory)
        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        // Still the key of the upgrade: kept (decision 7).
        #expect(Self.exists("vault.package.pre-v2", in: directory))
        // R7: after a rotation the password of the upgrade may be a retired one.
        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        #expect(!Self.exists("vault.package.pre-v2", in: directory))
    }

    @Test func theLockScreenSaysWhenAKeyChangeDidNotFinish() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        session.manager.lock()
        let header = try Self.onDisk(directory).header
        let journal = VaultFormatV2KeyChangeJournal(
            vaultID: header.vaultID, fromKeyID: header.keyID, toKeyID: Data(repeating: 3, count: 16),
            changesPassword: true, startedAt: .now
        )
        session.localState.beginKeyChange(journal)
        let relaunched = Self.makeSession(directory: directory, defaults: session.defaults)
        #expect(relaunched.manager.lastErrorMessage == journal.notice)

        // Committed (the file has the new key): nothing to say.
        var committed = journal
        committed.fromKeyID = Data(repeating: 4, count: 16)
        committed.toKeyID = header.keyID
        session.localState.beginKeyChange(committed)
        #expect(Self.makeSession(directory: directory, defaults: session.defaults).manager.lastErrorMessage == nil)

        // An unlock ends it.
        #expect(relaunched.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(relaunched.localState.keyChangeJournal == nil)
    }

    // MARK: - Touch ID switched on while unlocked (part 6 follow-up)

    @Test func touchIDIsStoredAsSoonAsItIsSwitchedOn() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory, biometrics: false)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        #expect(session.keys.formatV2KeyCount == 0)
        session.settings.biometricsEnabled = true
        try session.manager.syncBiometricPreferenceIfUnlocked()
        #expect(session.keys.formatV2KeyCount == 1)
        session.manager.lock()
        #expect(session.manager.isBiometricAvailable)
        #expect(await session.manager.unlockWithBiometrics())
        session.settings.biometricsEnabled = false
        try session.manager.syncBiometricPreferenceIfUnlocked()
        #expect(session.keys.formatV2KeyCount == 0)
    }

    // MARK: - Part 6 review: F3 and F2

    @Test func useThisVersionLooksAgainWhenTheFolderChangedMeanwhile() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("Newer", in: session)
        try Self.write(older, "vault.v2", in: directory)

        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Mine", in: session) }
        try session.manager.reloadFromDisk()
        #expect(session.manager.pendingVersionDecision?.kind == .olderVersion(seenHere: true))
        // Before answering, the owner keeps their version after all.
        try session.manager.overwriteForeignChange()
        let kept = try Self.onDisk(directory).header
        // The caller looks again (`reloadFromDiskInBackground`); here it finds this session's own.
        #expect(!session.manager.useOfferedVaultVersion())
        #expect(session.manager.pendingVersionDecision == nil)
        // The folder's version is the one held now, so the next save is not a false conflict.
        try Self.save("After", in: session)
        #expect(session.manager.foreignChange == nil)
        #expect(try Self.onDisk(directory).header.parentWrite == kept.writeIdentity)
    }

    /// Records whether a full read of `vault.v2` happened on the main thread.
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

    @Test func keepMyVersionAndUseTheOtherVersionReadTheVaultFileOffTheMainActor() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileSystem = ThreadRecordingFileSystem()
        let mac = Self.makeSession(directory: directory, fileSystem: fileSystem)
        mac.manager.createVaultSynchronously(password: V2Fixtures.password)
        try Self.save("Mine", in: mac)
        let other = Self.makeSession(directory: directory, installID: V2Fixtures.writerA)

        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try Self.save("Theirs", in: other)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Refused", in: mac) }
        let start = fileSystem.counts
        try await mac.manager.overwriteForeignChangeInBackground()
        #expect(try Self.onDisk(directory).titles == ["Mine"])

        other.manager.lock()
        #expect(other.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        try Self.save("Theirs again", in: other)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Refused again", in: mac) }
        try await mac.manager.reloadFromDiskInBackground()
        #expect(Self.titles(mac) == ["Mine", "Theirs again"])

        let end = fileSystem.counts
        #expect(end.main == start.main)
        #expect(end.other == start.other + 2)
    }

    // MARK: - Part 7 review

    /// N5: "Use the Other Version" that finds the folder changed again reads it off the main
    /// actor, through the caller, not with a blocking read whose errors went nowhere.
    @Test func useTheOtherVersionAfterAnotherChangeDoesNotReadTheVaultOnTheMainActor() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileSystem = ThreadRecordingFileSystem()
        let session = Self.makeSession(directory: directory, fileSystem: fileSystem)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let older = try Self.read("vault.v2", in: directory)
        try Self.save("Newer", in: session)
        try Self.write(older, "vault.v2", in: directory)
        #expect(throws: VaultCryptoError.vaultChangedElsewhere) { try Self.save("Mine", in: session) }
        try await session.manager.reloadFromDiskInBackground()
        #expect(session.manager.pendingVersionDecision?.kind == .olderVersion(seenHere: true))
        try await session.manager.overwriteForeignChangeInBackground()

        let start = fileSystem.counts
        #expect(!session.manager.useOfferedVaultVersion())
        #expect(fileSystem.counts.main == start.main)
        // What the caller then does: off the main actor, and a failure is thrown, not dropped.
        try Self.write(Data("not a vault".utf8), "vault.v2", in: directory)
        await #expect(throws: VaultCryptoError.self) { try await session.manager.reloadFromDiskInBackground() }
        #expect(fileSystem.counts.main == start.main)
    }

    /// N2: the copy's date is when it was taken (its header), not when its file was last written:
    /// a rotation re-seals it.
    @Test func theRollbackCopyDateIsWhenItWasTakenEvenAfterARotation() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        try Self.vaultAfterAnImport(session)
        let taken = try Self.container("vault.v2.rollback", in: directory).decodeHeaderBeforeAuthentication().savedAt
        let fileDate = Date(timeIntervalSince1970: 1_000_000_000)
        try FileManager.default.setAttributes([.modificationDate: fileDate], ofItemAtPath: Self.url("vault.v2.rollback", in: directory).path)
        #expect(session.manager.rollbackCopyDate() == taken)

        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        #expect(try Self.container("vault.v2.rollback", in: directory).preamble.keyID == (try Self.onDisk(directory).header.keyID))
        #expect(session.manager.rollbackCopyDate() == taken)
    }

    /// N4: an import's undo copy written while a rotation is between its Argon2id runs and its
    /// commit would be replaced by the copy the rotation re-sealed before: refused instead.
    @Test(.timeLimit(.minutes(3))) func noRollbackCopyIsWrittenWhileARotationRuns() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        try Self.vaultAfterAnImport(session)

        // `Task.immediate` runs the rotation on this actor up to its first suspension, the Argon2id
        // runs it hands off the main actor, and returns only then: the rotation is provably busy,
        // and cannot commit until this test suspends. Polling `isBusy` instead could miss the whole
        // window when the cooperative pool is saturated, and then spun forever.
        let rotation = Task.immediate { try await session.manager.rotateVaultKey(password: V2Fixtures.password) }
        #expect(session.manager.isBusy)
        #expect(throws: VaultCryptoError.securityOperationInProgress) { try session.manager.writeRollbackCopy() }
        try await rotation.value

        // The copy from before the import made it to the new key, and still undoes it.
        #expect(try Self.container("vault.v2.rollback", in: directory).preamble.keyID == (try Self.onDisk(directory).header.keyID))
        try session.manager.restoreRollbackCopy()
        #expect(try Self.onDisk(directory).titles == ["Before"])
    }

    /// F1: R6 replaces the Touch ID item by deleting it first. When the Keychain refuses both,
    /// the item may still hold the retired key: the owner is told, and the next unlock removes it.
    @Test func aTouchIDItemThatCouldNotBeReplacedIsReportedAndRemovedLater() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let keys = FlakyFormatV2KeyStore()
        let session = Self.makeSession(directory: directory, biometrics: true, formatV2Keys: keys)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let vaultID = try Self.onDisk(directory).header.vaultID
        #expect(keys.item(for: vaultID) != nil)

        keys.fail(saves: true, deletes: true)
        try await session.manager.changeMasterPassword(current: V2Fixtures.password, to: Self.newPassword)
        #expect(session.manager.lastErrorMessage?.contains("may still hold the vault's previous key") == true)
        #expect(!session.settings.biometricsEnabled)
        #expect(session.localState.touchIDFlag(for: vaultID) == nil)
        #expect(keys.item(for: vaultID) != nil)

        // Once the Keychain works again, the next unlock removes the item, Touch ID being off.
        keys.fail(saves: false, deletes: false)
        session.manager.lock()
        #expect(session.manager.unlockWithPasswordSynchronously(Self.newPassword))
        #expect(keys.item(for: vaultID) == nil)
    }

    /// F2: a fresh temporary file under a retired key goes at the next unlock, not ten minutes
    /// later; one under the current key may be a write in progress and stays.
    @Test func theUnlockRemovesAFreshTemporaryFileUnderARetiredKeyAtOnce() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let retired = try Self.read("vault.v2", in: directory)
        try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        let current = try Self.read("vault.v2", in: directory)
        session.manager.lock()
        let retiredTemporary = ".vault.v2.\(UUID().uuidString).tmp"
        let currentTemporary = ".vault.v2.\(UUID().uuidString).tmp"
        try Self.write(retired, retiredTemporary, in: directory)
        try Self.write(current, currentTemporary, in: directory)

        #expect(session.manager.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(!Self.exists(retiredTemporary, in: directory))
        #expect(Self.exists(currentTemporary, in: directory))
    }

    /// F4: a wrong password in "Rotate Vault Key…" or P2's sheet counts like one on the lock
    /// screen, and the delay applies there too.
    @Test func passwordsTypedWhileUnlockedGetTheLockScreenDelay() async throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let session = Self.makeSession(directory: directory)
        session.manager.createVaultSynchronously(password: V2Fixtures.password)
        let attempts = "security.failedPasswordAttempts"

        await #expect(throws: VaultCryptoError.incorrectCurrentPassword) {
            try await session.manager.rotateVaultKey(password: "not-the-password")
        }
        #expect(session.defaults.integer(forKey: attempts) == 1)

        // Five recent failures: thirty seconds to wait, whatever the password.
        session.defaults.set(5, forKey: attempts)
        session.defaults.set(Date(), forKey: "security.lastFailedAttemptAt")
        session.manager.reloadLockoutStateForTests()
        let rotating = await #expect(throws: VaultCryptoError.self) {
            try await session.manager.rotateVaultKey(password: V2Fixtures.password)
        }
        let adopting = await #expect(throws: VaultCryptoError.self) {
            try await session.manager.adoptFormatV2KeyChangedElsewhere(password: V2Fixtures.password)
        }
        for refused in [rotating, adopting] {
            guard case let .tooManyFailedAttempts(seconds)? = refused else {
                Issue.record("not the delay: \(String(describing: refused))")
                continue
            }
            #expect(seconds > 0)
        }
        #expect(try Self.onDisk(directory).header.keyEpoch == 1)
    }

    /// N3: P2's "Lock" discards what cannot be saved any more, so it asks first and offers the
    /// backup; Return cancels.
    @Test func lockingAfterAKeyChangeElsewhereAsksFirst() {
        let p2 = VaultForeignChange.keyChangedElsewhere.actions
        #expect(!p2.contains { $0.kind == .lock })
        #expect(p2.contains { $0.kind == .confirmLock && $0.role == .destructive })
        let confirmation = VaultLockWithoutSavingConfirmation.actions
        #expect(confirmation.filter(\.isDefault).map(\.kind) == [.cancel])
        #expect(confirmation.map(\.kind) == [.cancel, .saveBackupThenLock, .lock])
        #expect(confirmation.first { $0.kind == .lock }?.role == .destructive)
        #expect(VaultLockWithoutSavingConfirmation.message.contains("backup"))
        // The other alerts that lock keep locking at once.
        #expect(VaultForeignChange.fileMissing.actions.contains { $0.kind == .lock })
    }
}
