import Foundation
import Testing
@testable import PassStore

/// The same disturbances as `VaultStoreCrashTests`, driven through the session, so the store
/// calls happen in the order the app really makes them and the session's own error handling runs
/// on every failure. After each one, a freshly built app opens the folder — and its unlock runs
/// the store's housekeeping, which the checks then cover too.
@MainActor
struct VaultSessionCrashTests {

    private struct LockedAfterFailedRepair: Error {}

    // MARK: - Harness

    private static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault", isDirectory: true)
    private static let oldPassword = "first-master-password"
    private static let newPassword = "second-master-password"
    /// Same parameters `AppContainer(inMemory: true)` uses.
    private static let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)

    /// Preferences suites of one test. Every app built in it gets a clean domain under a few
    /// reused names, so hundreds of runs do not leave hundreds of suites behind, and tests that
    /// interleave on the main actor never share one.
    private final class Suites {
        let scope = UUID().uuidString
        private(set) var names: Set<String> = []

        func name(_ role: String) -> String {
            let name = "VaultSessionCrashTests-\(scope)-\(role)"
            names.insert(name)
            return name
        }

        func removeAll() {
            for name in names { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }
        }
    }

    private static func makeContainer(_ fileSystem: SimulatedVaultFileSystem, role: String, in suites: Suites) -> AppContainer {
        let suite = suites.name(role)
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        _ = defaults.writingFormatOne()
        let locationSuite = suites.name(role + "-location")
        let locationDefaults = UserDefaults(suiteName: locationSuite)!
        locationDefaults.removePersistentDomain(forName: locationSuite)
        return AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: folder, managedDirectory: folder),
            locationStore: VaultLocationStore(
                defaults: locationDefaults,
                defaultDirectory: folder,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            )
        )
    }

    private static func draft(_ title: String) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        return draft
    }

    private static func titles(in container: AppContainer) throws -> Set<String> {
        Set(try container.itemRepository.fetchAll(includeArchived: true).map(\.title))
    }

    private static func opens(_ key: WrappedVaultKey, with password: String) -> Bool {
        (try? crypto.unwrapVaultKey(key, password: password)) != nil
    }

    /// The password the package on disk opens with, after recording a problem if it is not
    /// exactly one of the two.
    private static func packagePassword(_ outcome: CrashMatrix.Outcome) -> String? {
        let package: (metadata: VaultMetadata, envelope: VaultEnvelope)?
        do {
            package = try VaultFolderInspection.open(folder, in: outcome.restarted)
        } catch {
            Issue.record("\(outcome): the vault no longer opens: \(error)")
            return nil
        }
        guard let package else {
            Issue.record("\(outcome): no vault left")
            return nil
        }
        let candidates = [oldPassword, newPassword].filter { opens(package.metadata.wrappedVaultKey, with: $0) }
        guard candidates.count == 1 else {
            Issue.record("\(outcome): the package opens with \(candidates.count) of the two passwords")
            return nil
        }
        return candidates[0]
    }

    /// Unlocks a freshly built app on the restarted folder and returns its item titles.
    private static func reopen(_ outcome: CrashMatrix.Outcome, with password: String, in suites: Suites) -> (AppContainer, Set<String>)? {
        reopen(outcome.restarted, outcome, with: password, in: suites)
    }

    private static func reopen(
        _ fileSystem: SimulatedVaultFileSystem,
        _ outcome: CustomStringConvertible,
        with password: String,
        in suites: Suites
    ) -> (AppContainer, Set<String>)? {
        let container = makeContainer(fileSystem, role: "reopened", in: suites)
        guard container.sessionManager.unlockWithPasswordSynchronously(password) else {
            Issue.record("\(outcome): unlocking with the password the package holds failed: \(container.sessionManager.lastErrorMessage ?? "")")
            return nil
        }
        do {
            return (container, try titles(in: container))
        } catch {
            Issue.record("\(outcome): \(error)")
            return nil
        }
    }

    /// A vault with an item, a rollback copy taken as before an import, and the imported item.
    private static func folderAfterAnImport(in suites: Suites) throws -> SimulatedVaultFileSystem.Snapshot {
        let fileSystem = SimulatedVaultFileSystem()
        let container = makeContainer(fileSystem, role: "setup", in: suites)
        container.sessionManager.createVaultSynchronously(password: oldPassword)
        _ = try container.itemRepository.saveItem(draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()
        _ = try container.itemRepository.saveItem(draft("Imported"))
        return fileSystem.snapshot
    }

    /// The same, after a password change, with the rollback copy put back as it was under the
    /// old password.
    private static func folderWithAnUnrewrappedRollbackCopy(in suites: Suites) async throws -> SimulatedVaultFileSystem.Snapshot {
        let fileSystem = SimulatedVaultFileSystem()
        let container = makeContainer(fileSystem, role: "setup", in: suites)
        container.sessionManager.createVaultSynchronously(password: oldPassword)
        _ = try container.itemRepository.saveItem(draft("Before Import"))
        try container.sessionManager.writeRollbackCopy()
        let stale = try #require(fileSystem.files(in: folder)["vault.rollback"])
        _ = try container.itemRepository.saveItem(draft("Imported"))
        try await container.sessionManager.changeMasterPassword(current: oldPassword, to: newPassword)
        fileSystem.seed(stale, at: folder.appendingPathComponent("vault.rollback"))
        return fileSystem.snapshot
    }

    // MARK: - Creating the vault

    @Test func everyStepOfCreatingAVaultLeavesNoVaultOrOneThatOpens() async throws {
        let suites = Suites()
        defer { suites.removeAll() }

        try await CrashMatrix.run(from: SimulatedVaultFileSystem().snapshot) { fileSystem in
            let container = Self.makeContainer(fileSystem, role: "live", in: suites)
            container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
            if container.sessionManager.lockState != .unlocked {
                throw SimulatedVaultFileSystem.Fault.injected
            }
        } verify: { outcome in
            let store = FileEncryptedVaultStore(fileSystem: outcome.restarted, baseDirectory: Self.folder, managedDirectory: Self.folder)
            if !outcome.wasDisturbed { #expect(store.hasVault()) }
            guard store.hasVault() else { return }
            guard Self.packagePassword(outcome) == Self.oldPassword else {
                Issue.record("\(outcome): a vault was left that does not open with its password")
                return
            }
            _ = Self.reopen(outcome, with: Self.oldPassword, in: suites)
        }
    }

    // MARK: - Master password change

    @Test func everyStepOfAPasswordChangeLeavesAVaultThatOpensWithExactlyOnePassword() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try Self.folderAfterAnImport(in: suites)

        try await CrashMatrix.run(from: initial) { fileSystem in
            let container = Self.makeContainer(fileSystem, role: "live", in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
            do {
                try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
            } catch {
                // The session locks when it cannot put the previous password back either; disk
                // may then hold either one.
                if container.sessionManager.lockState != .unlocked { throw LockedAfterFailedRepair() }
                throw error
            }
        } verify: { outcome in
            guard let password = Self.packagePassword(outcome) else { return }
            if !outcome.wasDisturbed { #expect(password == Self.newPassword, "\(outcome)") }
            // Every failure the store can raise is either before the commit (nothing to repair)
            // or swallowed after it, so the session never needs a repair write here, let alone
            // one that fails and locks the vault.
            if !outcome.crashed, outcome.error is LockedAfterFailedRepair {
                Issue.record("\(outcome): the session locked after a failed repair")
            }
            if outcome.reportedFailure {
                #expect(password == Self.oldPassword, "\(outcome): the change reported failure but took effect")
            }

            // Once the package holds the new password, no vault file opens with the old one; only
            // the rollback copy's prepared original, a temporary file, may until it is removed.
            if password == Self.newPassword {
                for entry in (try? VaultFolderInspection.wrappedKeys(in: Self.folder, of: outcome.restarted)) ?? []
                where !entry.file.hasPrefix(".vault.rollback.") {
                    #expect(!Self.opens(entry.key, with: Self.oldPassword), "\(outcome): \(entry.file) still opens with the old password")
                }
            }

            guard let (container, titles) = Self.reopen(outcome, with: password, in: suites) else { return }
            #expect(titles.isSuperset(of: ["Before Import", "Imported"]), "\(outcome): lost items, found \(titles)")

            // After the unlock's housekeeping, every file opens with that password only.
            let afterUnlock = (try? VaultFolderInspection.wrappedKeys(in: Self.folder, of: outcome.restarted)) ?? []
            for entry in afterUnlock {
                #expect(Self.opens(entry.key, with: password), "\(outcome): after unlocking, \(entry.file) does not open with the password in use")
            }
            let leftovers = outcome.restarted.files(in: Self.folder).keys.filter { $0.hasSuffix(".tmp") }
            #expect(leftovers.isEmpty, "\(outcome): temporary files left after unlocking: \(leftovers.sorted())")

            // The undo of the import survived and still restores to the state before it.
            #expect(container.sessionManager.rollbackCopyDate() != nil, "\(outcome): the rollback copy is gone")
            do {
                try container.sessionManager.restoreRollbackCopy()
            } catch {
                Issue.record("\(outcome): the rollback copy does not restore: \(error)")
                return
            }
            #expect(container.sessionManager.unlockWithPasswordSynchronously(password), "\(outcome): restoring changed the password")
            let restored = (try? Self.titles(in: container)) ?? []
            #expect(restored.contains("Before Import") && !restored.contains("Imported"), "\(outcome): restored \(restored)")
        }
    }

    // MARK: - Another writer

    /// Two sessions on one folder: the vault open on two Macs. Returns the folder after an
    /// import, with both sessions unlocked on the same version.
    private static func twoSessions(
        on fileSystem: SimulatedVaultFileSystem,
        in suites: Suites
    ) throws -> (here: AppContainer, there: AppContainer) {
        let here = makeContainer(fileSystem, role: "here", in: suites)
        let there = makeContainer(fileSystem, role: "there", in: suites)
        guard here.sessionManager.unlockWithPasswordSynchronously(oldPassword),
              there.sessionManager.unlockWithPasswordSynchronously(oldPassword) else {
            throw SimulatedVaultFileSystem.Fault.injected
        }
        return (here, there)
    }

    /// The other Mac saved (or changed the password) after this one opened the vault. This
    /// Mac's password change must leave the other version byte-for-byte and raise the conflict —
    /// not "repair" its own in-memory vault over it, and not re-wrap anything under a password the
    /// other Mac just retired.
    @Test(arguments: ["saved", "changedPassword"])
    func aPasswordChangeAfterAnotherWriterLeavesItsVersionAndRaisesTheConflict(_ what: String) async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try Self.folderAfterAnImport(in: suites))
        let (here, there) = try Self.twoSessions(on: fileSystem, in: suites)
        if what == "saved" {
            _ = try there.itemRepository.saveItem(Self.draft("From The Other Mac"))
        } else {
            try await there.sessionManager.changeMasterPassword(current: Self.oldPassword, to: "a-third-master-password")
        }
        let theirs = fileSystem.files(in: Self.folder)

        await #expect(throws: VaultCryptoError.vaultChangedElsewhere) {
            try await here.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        #expect(fileSystem.files(in: Self.folder) == theirs)
        #expect(here.sessionManager.hasForeignChange)
        #expect(here.sessionManager.lockState == .unlocked)
    }

    /// The other Mac saves while this one is in the middle of its password change, after the
    /// change has prepared its files. The change sees it right before its commit point and stops.
    @Test func aSaveFromAnotherWriterDuringAPasswordChangeIsNotOverwritten() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try Self.folderAfterAnImport(in: suites))
        let (here, there) = try Self.twoSessions(on: fileSystem, in: suites)
        var theirs: [String: Data] = [:]
        fileSystem.beforeStep = { step in
            guard step.name == "remove vault/vault.meta", theirs.isEmpty else { return }
            _ = try? there.itemRepository.saveItem(Self.draft("From The Other Mac"))
            theirs = fileSystem.files(in: Self.folder)
        }

        await #expect(throws: VaultCryptoError.vaultChangedElsewhere) {
            try await here.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        fileSystem.beforeStep = nil
        #expect(!theirs.isEmpty)
        #expect(fileSystem.files(in: Self.folder)["vault.package"] == theirs["vault.package"])
        #expect(here.sessionManager.hasForeignChange)
        let outcome = CrashMatrix.Outcome(step: nil, mode: nil, variant: 0, error: nil, restarted: SimulatedVaultFileSystem(fileSystem.snapshot))
        #expect(Self.packagePassword(outcome) == Self.oldPassword)
        let keys = try VaultFolderInspection.wrappedKeys(in: Self.folder, of: fileSystem)
        #expect(keys.allSatisfy { Self.opens($0.key, with: Self.oldPassword) }, "\(keys.map(\.file))")
        guard let (_, titles) = Self.reopen(outcome, with: Self.oldPassword, in: suites) else { return }
        #expect(titles.contains("From The Other Mac"))
    }

    /// A read that fails once while the other Mac has changed the password must not be taken for
    /// "no vault yet" — that skipped the conflict check, and the next read then made the other
    /// Mac's new wrapper look like this session's own change to revert.
    @Test func aFailedReadNeverLetsAPasswordChangeOverwriteAnotherWriter() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try Self.folderAfterAnImport(in: suites)
        let theirPassword = "a-third-master-password"
        var theyChanged = false

        try await CrashMatrix.run(from: initial, modes: [.failure]) { fileSystem in
            theyChanged = false
            let (here, there) = try Self.twoSessions(on: fileSystem, in: suites)
            try await there.sessionManager.changeMasterPassword(current: Self.oldPassword, to: theirPassword)
            theyChanged = true
            try await here.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        } verify: { outcome in
            guard theyChanged else { return }
            guard let package = try? VaultFolderInspection.open(Self.folder, in: outcome.restarted) else {
                Issue.record("\(outcome): the vault no longer opens")
                return
            }
            #expect(Self.opens(package.metadata.wrappedVaultKey, with: theirPassword), "\(outcome): the other Mac's password change was overwritten")
            #expect(!Self.opens(package.metadata.wrappedVaultKey, with: Self.newPassword), "\(outcome)")
        }
    }

    /// After the change has committed, a failing read of the rollback copy (a sync client
    /// replacing or evicting it) must not get the copy deleted.
    @Test func aFailedReadAfterTheCommitKeepsTheUndoCopy() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try Self.folderAfterAnImport(in: suites)
        let change: (SimulatedVaultFileSystem) async throws -> Void = { fileSystem in
            let container = Self.makeContainer(fileSystem, role: "live", in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
            try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        let steps = try await CrashMatrix.run(from: initial, modes: [], operation: change) { _ in }
        let commit = try #require(steps.first { $0.name == "rename vault/.vault.package.*.tmp → vault/vault.package" })
        let laterRead = try #require(steps.first { $0.index > commit.index && $0.name == "read vault/vault.rollback" })

        let fileSystem = SimulatedVaultFileSystem(initial, interruption: .failure(atStep: laterRead.index))
        try await change(fileSystem)
        let outcome = CrashMatrix.Outcome(step: laterRead, mode: .failure, variant: 0, error: nil, restarted: SimulatedVaultFileSystem(fileSystem.snapshot))
        #expect(Self.packagePassword(outcome) == Self.newPassword)
        guard let (container, _) = Self.reopen(outcome, with: Self.newPassword, in: suites) else { return }
        #expect(container.sessionManager.rollbackCopyDate() != nil, "the undo copy was deleted")
        try container.sessionManager.restoreRollbackCopy()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword))
        #expect(!(try Self.titles(in: container)).contains("Imported"))
    }

    /// The case that used to lose the undo copy: the disk is full, and deleting files frees
    /// nothing (local snapshots). The change is refused before anything is touched, and says why.
    @Test func aPasswordChangeOnAFullDiskChangesNothingAndSaysWhy() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try Self.folderAfterAnImport(in: suites)
        let before = SimulatedVaultFileSystem(initial).files(in: Self.folder)

        let fileSystem = SimulatedVaultFileSystem(initial, interruption: .diskFull(fromStep: 0))
        let container = Self.makeContainer(fileSystem, role: "live", in: suites)
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        await #expect(throws: VaultCryptoError.rollbackCopyBlocksPasswordChange) {
            try await container.sessionManager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        }
        #expect(container.sessionManager.lockState == .unlocked)
        #expect(fileSystem.files(in: Self.folder) == before)
    }

    // MARK: - Restoring the rollback copy

    @Test func everyStepOfRestoringTheRollbackCopyLeavesTheImportOrTheCopy() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try Self.folderAfterAnImport(in: suites)

        try await CrashMatrix.run(from: initial) { fileSystem in
            let container = Self.makeContainer(fileSystem, role: "live", in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
            try container.sessionManager.restoreRollbackCopy()
        } verify: { outcome in
            guard let password = Self.packagePassword(outcome) else { return }
            #expect(password == Self.oldPassword, "\(outcome)")
            guard let (container, titles) = Self.reopen(outcome, with: password, in: suites) else { return }
            #expect(titles.contains("Before Import"), "\(outcome): lost items, found \(titles)")
            let restored = !titles.contains("Imported")
            if !outcome.wasDisturbed { #expect(restored, "\(outcome)") }
            // Until the import is undone, the way to undo it is still there.
            if !restored {
                #expect(container.sessionManager.rollbackCopyDate() != nil, "\(outcome): the import stayed and its undo is gone")
            }
        }
    }

    /// A copy taken under the old password by a build that did not rewrap it.
    @Test func restoringAnUnrewrappedRollbackCopyNeverBringsTheOldPasswordBack() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let initial = try await Self.folderWithAnUnrewrappedRollbackCopy(in: suites)

        try await CrashMatrix.run(from: initial) { fileSystem in
            let container = Self.makeContainer(fileSystem, role: "live", in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.newPassword) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
            try container.sessionManager.restoreRollbackCopy()
        } verify: { outcome in
            guard let password = Self.packagePassword(outcome) else { return }
            #expect(password == Self.newPassword, "\(outcome): the vault opens with the retired password again")
            let mirror = outcome.restarted.files(in: Self.folder)["vault.meta"]
                .flatMap { try? JSONDecoder().decode(VaultMetadata.self, from: $0) }
            if let mirror {
                #expect(!Self.opens(mirror.wrappedVaultKey, with: Self.oldPassword), "\(outcome): the mirror opens with the retired password")
            }
            guard let (_, titles) = Self.reopen(outcome, with: password, in: suites) else { return }
            #expect(titles.contains("Before Import"), "\(outcome): lost items, found \(titles)")
        }
    }

    /// One changed character, or a copy that belongs to another vault (files swapped in a synced
    /// folder): the copy does not decrypt with this vault's key, so nothing may be written.
    @Test(arguments: ["damaged", "foreign"])
    func aRollbackCopyThatDoesNotDecryptChangesNothing(_ kind: String) async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let fileSystem = SimulatedVaultFileSystem(try Self.folderAfterAnImport(in: suites))
        let rollbackURL = Self.folder.appendingPathComponent("vault.rollback")
        let unusable: Data
        if kind == "damaged" {
            let original = try #require(fileSystem.files(in: Self.folder)["vault.rollback"])
            var json = try #require(try JSONSerialization.jsonObject(with: original) as? [String: Any])
            var envelope = try #require(json["envelope"] as? [String: Any])
            var ciphertext = Array(try #require(envelope["ciphertext"] as? String))
            ciphertext[ciphertext.count / 2] = ciphertext[ciphertext.count / 2] == "A" ? "B" : "A"
            envelope["ciphertext"] = String(ciphertext)
            json["envelope"] = envelope
            unusable = try JSONSerialization.data(withJSONObject: json)
        } else {
            let other = SimulatedVaultFileSystem()
            let otherContainer = Self.makeContainer(other, role: "other", in: suites)
            otherContainer.sessionManager.createVaultSynchronously(password: Self.oldPassword)
            _ = try otherContainer.itemRepository.saveItem(Self.draft("Someone Else's"))
            try otherContainer.sessionManager.writeRollbackCopy()
            unusable = try #require(other.files(in: Self.folder)["vault.rollback"])
        }
        fileSystem.seed(unusable, at: rollbackURL)
        let container = Self.makeContainer(fileSystem, role: "live", in: suites)
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        let before = fileSystem.files(in: Self.folder)
        let stepsBefore = fileSystem.steps.count

        #expect(throws: VaultCryptoError.rollbackCopyUnusable) {
            try container.sessionManager.restoreRollbackCopy()
        }
        let written = fileSystem.steps.dropFirst(stepsBefore).filter { $0.kind != .read && $0.kind != .list }
        #expect(written.isEmpty, "restoring wrote something: \(written)")
        #expect(fileSystem.files(in: Self.folder) == before)
        #expect(container.sessionManager.lockState == .unlocked)
        #expect(try Self.titles(in: container).isSuperset(of: ["Before Import", "Imported"]))
    }

    // MARK: - Locking

    /// A lock — on sleep or screen lock too — must not keep the key in memory while a slow
    /// volume finishes the write it still owes. That write is encrypted first and performed after
    /// the plaintext and the key are gone.
    @Test func theWriteOwedAtLockHappensAfterThePlaintextIsGone() throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let store = WatchingStore()
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: suites.name("lock"))!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: store
        )
        container.sessionManager.createVaultSynchronously(password: Self.oldPassword)
        let item = try container.itemRepository.saveItem(Self.draft("Touched"))
        store.onSave = { [weak container] in store.unlockedDuringSave.append(container?.memoryStore.isUnlocked ?? true) }

        try container.itemRepository.recordItemAccess(item)
        container.sessionManager.lock()

        #expect(store.unlockedDuringSave == [false])
        #expect(container.sessionManager.unlockWithPasswordSynchronously(Self.oldPassword))
        #expect(try container.itemRepository.fetchAll(includeArchived: true).first?.lastAccessedAt != nil)
    }
}

@MainActor
private final class WatchingStore: EncryptedVaultStore {
    private let base = InMemoryEncryptedVaultStore()
    var onSave: (() -> Void)?
    var unlockedDuringSave: [Bool] = []

    func hasVault() -> Bool { base.hasVault() }
    func loadMetadata() throws -> VaultMetadata { try base.loadMetadata() }
    func loadEnvelope() throws -> VaultEnvelope { try base.loadEnvelope() }
    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        onSave?()
        try base.save(metadata: metadata, envelope: envelope)
    }
    func resetSecureVault() throws { try base.resetSecureVault() }
    func resetLegacyArtifacts() throws { try base.resetLegacyArtifacts() }
    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws { try base.writeRollbackCopy(settingsEnvelope: settingsEnvelope) }
    func rollbackCopyDate() -> Date? { base.rollbackCopyDate() }
    func loadRollbackCopy() throws -> RollbackCopy { try base.loadRollbackCopy() }
    func discardRollbackCopy() throws { try base.discardRollbackCopy() }
    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws { try base.rewrapRollbackCopy(with: wrappedVaultKey) }
}
