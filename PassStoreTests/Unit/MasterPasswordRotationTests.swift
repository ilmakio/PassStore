import Foundation
import Testing
@testable import PassStore

private enum RotationTestFailure: Error { case expected }

/// A master password change has to retire the old password everywhere the wrapped vault key is
/// written down — not just in `vault.package`. And moving the vault must neither overwrite vault
/// files that are already in the destination nor quietly leave a copy behind.
@MainActor
struct MasterPasswordRotationTests {

    // MARK: - Harness

    private static let oldPassword = "first-master-password"
    private static let newPassword = "second-master-password"

    /// Same parameters `AppContainer(inMemory: true)` uses, so wrapped keys written by the
    /// container can be checked directly.
    private static let crypto = VaultCryptoService(
        defaultIterations: 20_000,
        defaultOpsLimit: 1,
        defaultMemLimit: 8_192
    )

    private static func makeContainer(
        directory: URL,
        suite: String = UUID().uuidString
    ) -> AppContainer {
        makeContainer(store: FileEncryptedVaultStore(baseDirectory: directory), directory: directory, suite: suite)
    }

    private static func makeContainer(
        store: EncryptedVaultStore,
        directory: URL? = nil,
        suite: String = UUID().uuidString
    ) -> AppContainer {
        let defaultDirectory = directory ?? temporaryDirectory()
        return AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "MasterPasswordRotationTests-\(suite)")!.writingFormatOne(),
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: store,
            locationStore: VaultLocationStore(
                defaults: UserDefaults(suiteName: "MasterPasswordRotationTests-loc-\(suite)")!,
                defaultDirectory: defaultDirectory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            )
        )
    }

    private static func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-rotation-\(UUID().uuidString)", isDirectory: true)
    }

    private static func draft(_ title: String) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        return draft
    }

    private static func titles(in container: AppContainer) throws -> [String] {
        try container.itemRepository.fetchAll(includeArchived: true).map(\.title)
    }

    /// Every wrapped vault key written anywhere in `directory`, hidden temporary files included,
    /// keyed by the file it came from.
    private static func wrappedKeys(in directory: URL) throws -> [(file: String, key: WrappedVaultKey)] {
        let fm = FileManager.default
        var found: [(String, WrappedVaultKey)] = []
        for name in try fm.contentsOfDirectory(atPath: directory.path) {
            let url = directory.appendingPathComponent(name, isDirectory: false)
            var isDirectory: ObjCBool = false
            guard fm.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue,
                  let data = try? Data(contentsOf: url),
                  let json = try? JSONSerialization.jsonObject(with: data) else { continue }
            for object in wrappedKeyObjects(in: json) {
                let encoded = try JSONSerialization.data(withJSONObject: object)
                found.append((name, try JSONDecoder().decode(WrappedVaultKey.self, from: encoded)))
            }
        }
        return found
    }

    private static func wrappedKeyObjects(in json: Any) -> [Any] {
        if let dictionary = json as? [String: Any] {
            var result: [Any] = []
            for (key, value) in dictionary {
                if key == "wrappedVaultKey" { result.append(value) } else {
                    result.append(contentsOf: wrappedKeyObjects(in: value))
                }
            }
            return result
        }
        if let array = json as? [Any] { return array.flatMap(wrappedKeyObjects(in:)) }
        return []
    }

    private static func opens(_ key: WrappedVaultKey, with password: String) -> Bool {
        (try? crypto.unwrapVaultKey(key, password: password)) != nil
    }

    private static func setImmutable(_ immutable: Bool, _ url: URL) throws {
        try FileManager.default.setAttributes([.immutable: immutable], ofItemAtPath: url.path)
    }

    // MARK: - Nothing on disk opens with the old password

    @Test func afterAChangeNoFileInTheFolderOpensWithTheOldPassword() async throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()

        // A temporary file an interrupted write left behind holds the whole package.
        let leftover = directory.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        try FileManager.default.copyItem(at: directory.appendingPathComponent("vault.package"), to: leftover)
        // Left by an earlier crash, not a write still in progress.
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -3_600)], ofItemAtPath: leftover.path)

        let before = try Self.wrappedKeys(in: directory)
        #expect(Set(before.map(\.file)).isSuperset(of: ["vault.package", "vault.meta", "vault.rollback"]))
        #expect(before.allSatisfy { Self.opens($0.key, with: Self.oldPassword) })

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)

        let after = try Self.wrappedKeys(in: directory)
        #expect(Set(after.map(\.file)) == ["vault.package", "vault.meta", "vault.rollback"])
        for entry in after {
            #expect(!Self.opens(entry.key, with: Self.oldPassword), "\(entry.file) still opens with the old password")
            #expect(Self.opens(entry.key, with: Self.newPassword), "\(entry.file) does not open with the new password")
        }
        #expect(!FileManager.default.fileExists(atPath: leftover.path))
        // The rollback copy survived the change and is still offered.
        #expect(container.sessionManager.rollbackCopyDate() != nil)
    }

    @Test func restoringTheRollbackCopyAfterAChangeKeepsTheNewPassword() async throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()
        _ = try container.itemRepository.saveItem(Self.draft("Imported"))

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        try container.sessionManager.restoreRollbackCopy()
        #expect(container.sessionManager.lockState == .locked)

        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
        let titles = try Self.titles(in: container)
        #expect(titles.contains("Before Import"))
        #expect(!titles.contains("Imported"))

        // Checked last: a wrong guess arms the retry delay.
        container.sessionManager.lock()
        #expect(!container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
    }

    /// A rollback copy written before this fix, or by a build that did not rewrap it, still
    /// carries the old wrapper. Restoring it must not bring the old password back either.
    @Test func restoringAnUnrewrappedRollbackCopyStillKeepsTheNewPassword() async throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()
        let rollbackURL = directory.appendingPathComponent("vault.rollback")
        let staleRollback = try Data(contentsOf: rollbackURL)

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        try staleRollback.write(to: rollbackURL)
        #expect(try Self.wrappedKeys(in: directory).contains {
            $0.file == "vault.rollback" && Self.opens($0.key, with: Self.oldPassword)
        })

        try container.sessionManager.restoreRollbackCopy()
        let onDisk = try Self.wrappedKeys(in: directory).filter { $0.file == "vault.package" || $0.file == "vault.meta" }
        #expect(!onDisk.isEmpty)
        #expect(onDisk.allSatisfy { Self.opens($0.key, with: Self.newPassword) })
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
        #expect(try Self.titles(in: container).contains("Before Import"))
    }

    /// The pre-release 1.2 two-file rollback copy is brought over to the current format and the
    /// new password, rather than deleted: it may hold the only copy of what an import replaced.
    @Test func aPreReleaseRollbackPairIsCarriedOverByAChange() async throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Before Import"))
        let fm = FileManager.default
        try fm.copyItem(at: directory.appendingPathComponent("vault.meta"), to: directory.appendingPathComponent("vault.meta.rollback"))
        try fm.copyItem(at: directory.appendingPathComponent("vault.enc"), to: directory.appendingPathComponent("vault.enc.rollback"))
        _ = try container.itemRepository.saveItem(Self.draft("Imported"))
        #expect(container.sessionManager.rollbackCopyDate() != nil)

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)

        #expect(!fm.fileExists(atPath: directory.appendingPathComponent("vault.meta.rollback").path))
        #expect(!fm.fileExists(atPath: directory.appendingPathComponent("vault.enc.rollback").path))
        #expect(try Self.wrappedKeys(in: directory).allSatisfy { !Self.opens($0.key, with: Self.oldPassword) })
        #expect(container.sessionManager.rollbackCopyDate() != nil)
        try container.sessionManager.restoreRollbackCopy()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
        let titles = try Self.titles(in: container)
        #expect(titles.contains("Before Import") && !titles.contains("Imported"))
    }

    // MARK: - The compatibility mirror

    /// A mirror that cannot be written during a change is covered step by step, with injected
    /// failures, by `VaultSessionCrashTests`. Here: the stale mirror, and anything removable in
    /// its place, goes before the new password is committed, so the pair is written fresh.
    @Test func aMirrorThatCannotBeWrittenIsRemovedInsteadOfLeftStale() async throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)

        // A directory in the way of `vault.enc` used to make the rename onto it fail after
        // `vault.meta` had already been replaced: a half-updated pair.
        let fm = FileManager.default
        let envelopeMirror = directory.appendingPathComponent("vault.enc")
        try fm.removeItem(at: envelopeMirror)
        try fm.createDirectory(at: envelopeMirror, withIntermediateDirectories: false)

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)

        var isDirectory: ObjCBool = false
        #expect(!(fm.fileExists(atPath: envelopeMirror.path, isDirectory: &isDirectory) && isDirectory.boolValue))
        let mirrored = try Self.wrappedKeys(in: directory).filter { $0.file == "vault.meta" }
        #expect(mirrored.allSatisfy { Self.opens($0.key, with: Self.newPassword) })
        #expect(try Self.wrappedKeys(in: directory).allSatisfy { !Self.opens($0.key, with: Self.oldPassword) })
        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
    }

    @Test func aMirrorThatCanBeNeitherWrittenNorRemovedUndoesTheChange() async throws {
        let directory = Self.temporaryDirectory()
        let metadataMirror = directory.appendingPathComponent("vault.meta")
        defer {
            try? Self.setImmutable(false, metadataMirror)
            try? FileManager.default.removeItem(at: directory)
        }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Kept"))
        let history = container.memoryStore.masterPasswordHistory
        try Self.setImmutable(true, metadataMirror)

        await #expect(throws: (any Error).self) {
            try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        #expect(container.sessionManager.lockState == .unlocked)
        #expect(container.memoryStore.masterPasswordHistory == history)
        // Disk agrees with itself again: every wrapper is the old one.
        let keys = try Self.wrappedKeys(in: directory)
        #expect(keys.contains { $0.file == "vault.package" })
        #expect(keys.allSatisfy { Self.opens($0.key, with: Self.oldPassword) })

        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        #expect(try Self.titles(in: container).contains("Kept"))
    }

    /// The exception above is only for a mirror that would keep a *different* wrapper. An
    /// ordinary save still treats the mirror as best effort.
    @Test func aStuckMirrorDoesNotFailAnOrdinarySave() throws {
        let directory = Self.temporaryDirectory()
        let metadataMirror = directory.appendingPathComponent("vault.meta")
        defer {
            try? Self.setImmutable(false, metadataMirror)
            try? FileManager.default.removeItem(at: directory)
        }
        let container = Self.makeContainer(directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        try Self.setImmutable(true, metadataMirror)

        _ = try container.itemRepository.saveItem(Self.draft("Saved Anyway"))

        let reopened = Self.makeContainer(directory: directory, suite: "reopened")
        #expect(reopened.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        #expect(try Self.titles(in: reopened).contains("Saved Anyway"))
    }

    // MARK: - Rollback copy failure paths

    @Test func aRollbackCopyThatCannotBeRewrittenIsDiscarded() async throws {
        let store = RollbackRewrapFailureStore(discardFails: false)
        let container = Self.makeContainer(store: store)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        try container.sessionManager.writeRollbackCopy()

        try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)

        #expect(container.sessionManager.rollbackCopyDate() == nil)
        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
    }

    @Test func aRollbackCopyThatCanBeNeitherRewrittenNorDiscardedUndoesTheChange() async throws {
        let store = RollbackRewrapFailureStore(discardFails: true)
        let container = Self.makeContainer(store: store)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()
        let history = container.memoryStore.masterPasswordHistory

        await #expect(throws: RotationTestFailure.self) {
            try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        #expect(container.sessionManager.lockState == .unlocked)
        #expect(container.memoryStore.masterPasswordHistory == history)
        #expect(Self.opens(try store.loadMetadata().wrappedVaultKey, with: Self.oldPassword))

        // The rollback copy is still whole, and still matches the password in use.
        #expect(container.sessionManager.rollbackCopyDate() != nil)
        store.discardFails = false
        try container.sessionManager.restoreRollbackCopy()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        #expect(try Self.titles(in: container).contains("Before Import"))
    }

    // MARK: - Folder permissions

    @Test func aChosenFolderThatRefusesChmodDoesNotFailTheSave() throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FileEncryptedVaultStore(
            fileSystem: ChmodRefusingFileSystem(),
            baseDirectory: directory,
            managedDirectory: Self.temporaryDirectory()
        )
        let container = Self.makeContainer(store: store, directory: directory)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        #expect(container.sessionManager.lockState == .unlocked)

        _ = try container.itemRepository.saveItem(Self.draft("Synced"))
        #expect(FileManager.default.fileExists(atPath: directory.appendingPathComponent("vault.package").path))
    }

    @Test func theAppsOwnFolderStillRequiresOwnerOnlyPermissions() throws {
        let directory = Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FileEncryptedVaultStore(
            fileSystem: ChmodRefusingFileSystem(),
            baseDirectory: directory,
            managedDirectory: directory
        )
        let metadata = VaultMetadata(
            version: 1,
            wrappedVaultKey: try Self.crypto.wrapVaultKey(Self.crypto.generateVaultKey(), password: Self.oldPassword),
            biometricUnlockEnabled: false,
            updatedAt: .now
        )
        let envelope = VaultEnvelope(version: 1, nonce: "", ciphertext: "", tag: "", createdAt: .now)
        #expect(throws: RotationTestFailure.self) {
            try store.save(metadata: metadata, envelope: envelope)
        }
    }

    // MARK: - Moving the vault

    @Test func movingRefusesAFolderHoldingAnOlderFormatVault() throws {
        let origin = Self.temporaryDirectory()
        let occupied = Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: origin)
            try? FileManager.default.removeItem(at: occupied)
        }
        let fm = FileManager.default
        try fm.createDirectory(at: occupied, withIntermediateDirectories: true)
        let meta = Data("their-metadata".utf8)
        let enc = Data("their-envelope".utf8)
        try meta.write(to: occupied.appendingPathComponent("vault.meta"))
        try enc.write(to: occupied.appendingPathComponent("vault.enc"))

        let container = Self.makeContainer(directory: origin)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)

        #expect(throws: VaultCryptoError.vaultAlreadyPresentInFolder) {
            try container.relocation.moveVault(to: occupied)
        }
        #expect(try Data(contentsOf: occupied.appendingPathComponent("vault.meta")) == meta)
        #expect(try Data(contentsOf: occupied.appendingPathComponent("vault.enc")) == enc)
        #expect(!fm.fileExists(atPath: occupied.appendingPathComponent("vault.package").path))
        #expect(fm.fileExists(atPath: origin.appendingPathComponent("vault.package").path))
    }

    @Test func movingRefusesAFolderHoldingALoneRollbackCopy() throws {
        let origin = Self.temporaryDirectory()
        let occupied = Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: origin)
            try? FileManager.default.removeItem(at: occupied)
        }
        let fm = FileManager.default
        try fm.createDirectory(at: occupied, withIntermediateDirectories: true)
        let rollback = Data("someone-elses-rollback".utf8)
        try rollback.write(to: occupied.appendingPathComponent("vault.rollback"))

        let container = Self.makeContainer(directory: origin)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)

        #expect(throws: VaultCryptoError.vaultFilesPresentInFolder) {
            try container.relocation.moveVault(to: occupied)
        }
        #expect(try Data(contentsOf: occupied.appendingPathComponent("vault.rollback")) == rollback)
        #expect(!fm.fileExists(atPath: occupied.appendingPathComponent("vault.package").path))
    }

    @Test func movingBackRefusesADefaultFolderThatStillHoldsVaultFiles() throws {
        let home = Self.temporaryDirectory()
        let chosen = Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: home)
            try? FileManager.default.removeItem(at: chosen)
        }
        let container = Self.makeContainer(directory: home)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        try container.relocation.moveVault(to: chosen)

        let stray = home.appendingPathComponent("vault.rollback")
        try Data("stray-rollback".utf8).write(to: stray)

        #expect(throws: VaultCryptoError.vaultFilesPresentInFolder) {
            try container.relocation.moveVaultToDefaultLocation()
        }
        #expect(container.relocation.isUsingCustomDirectory)
        #expect(try Data(contentsOf: stray) == Data("stray-rollback".utf8))
    }

    @Test func movingClearsLeftoverTemporaryFilesFromTheOldFolder() throws {
        let origin = Self.temporaryDirectory()
        let destination = Self.temporaryDirectory()
        defer {
            try? FileManager.default.removeItem(at: origin)
            try? FileManager.default.removeItem(at: destination)
        }
        let container = Self.makeContainer(directory: origin)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        let leftover = origin.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        try FileManager.default.copyItem(at: origin.appendingPathComponent("vault.package"), to: leftover)

        try container.relocation.moveVault(to: destination)

        #expect(try FileManager.default.contentsOfDirectory(atPath: origin.path).isEmpty)
    }

    @Test func aFailedCleanupOfTheOldFolderIsReportedAfterAWorkingMove() throws {
        let origin = Self.temporaryDirectory()
        let destination = Self.temporaryDirectory()
        let stuck = origin.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        defer {
            try? Self.setImmutable(false, stuck)
            try? FileManager.default.removeItem(at: origin)
            try? FileManager.default.removeItem(at: destination)
        }
        let container = Self.makeContainer(directory: origin)
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        _ = try container.itemRepository.saveItem(Self.draft("Travelling"))
        try FileManager.default.copyItem(at: origin.appendingPathComponent("vault.package"), to: stuck)
        try Self.setImmutable(true, stuck)

        #expect(throws: VaultCryptoError.previousVaultFolderNotCleared(origin.path)) {
            try container.relocation.moveVault(to: destination)
        }

        // The move itself stands: the vault lives and works in the new folder.
        #expect(container.relocation.isUsingCustomDirectory)
        #expect(FileManager.default.fileExists(atPath: destination.appendingPathComponent("vault.package").path))
        let reopened = Self.makeContainer(directory: destination, suite: "reopened")
        #expect(reopened.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        #expect(try Self.titles(in: reopened).contains("Travelling"))
    }
}

// MARK: - Failure injection

/// Refuses to change the mode of a directory, as a folder on a volume that does not support it
/// would.
private final class ChmodRefusingFileSystem: PosixVaultFileSystem, @unchecked Sendable {
    override func setPermissions(_ permissions: mode_t, at url: URL) throws {
        if isDirectory(at: url) {
            throw RotationTestFailure.expected
        }
        try super.setPermissions(permissions, at: url)
    }
}

@MainActor
private final class RollbackRewrapFailureStore: EncryptedVaultStore {
    private let base = InMemoryEncryptedVaultStore()
    var discardFails: Bool

    init(discardFails: Bool) {
        self.discardFails = discardFails
    }

    func hasVault() -> Bool { base.hasVault() }
    func loadMetadata() throws -> VaultMetadata { try base.loadMetadata() }
    func loadEnvelope() throws -> VaultEnvelope { try base.loadEnvelope() }
    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws { try base.save(metadata: metadata, envelope: envelope) }
    func resetSecureVault() throws { try base.resetSecureVault() }
    func resetLegacyArtifacts() throws { try base.resetLegacyArtifacts() }
    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws {
        try base.writeRollbackCopy(settingsEnvelope: settingsEnvelope)
    }
    func rollbackCopyDate() -> Date? { base.rollbackCopyDate() }
    func loadRollbackCopy() throws -> RollbackCopy { try base.loadRollbackCopy() }
    func discardRollbackCopy() throws {
        if discardFails { throw RotationTestFailure.expected }
        try base.discardRollbackCopy()
    }
    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws {
        throw VaultCryptoError.rollbackCopyCannotBeRewritten
    }
}
