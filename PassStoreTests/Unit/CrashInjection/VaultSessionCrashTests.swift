import Foundation
import Testing
@testable import PassStore

/// The same interruptions as `VaultStoreCrashTests`, driven through the session, so the store
/// calls happen in the order the app really makes them and the session's own error handling runs
/// on every injected failure. After each one, a freshly built app opens the folder.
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
        let container = makeContainer(outcome.restarted, role: "reopened", in: suites)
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
            if !outcome.wasInterrupted { #expect(password == Self.newPassword, "\(outcome)") }
            if outcome.reportedFailure, !(outcome.error is LockedAfterFailedRepair) {
                #expect(password == Self.oldPassword, "\(outcome): the change reported failure but took effect")
            }

            // Once the package holds the new password, nothing in the folder opens with the old one.
            if password == Self.newPassword {
                for entry in (try? VaultFolderInspection.wrappedKeys(in: Self.folder, of: outcome.restarted)) ?? [] {
                    #expect(!Self.opens(entry.key, with: Self.oldPassword), "\(outcome): \(entry.file) still opens with the old password")
                }
            }

            guard let (container, titles) = Self.reopen(outcome, with: password, in: suites) else { return }
            #expect(titles.isSuperset(of: ["Before Import", "Imported"]), "\(outcome): lost items, found \(titles)")

            // The undo of the import survived and still restores to the state before it. A copy
            // that fails to be rewritten is discarded on purpose — a lost undo is the lesser harm
            // than a copy under the retired password — so only a crash must keep it.
            if outcome.mode != .failure {
                #expect(container.sessionManager.rollbackCopyDate() != nil, "\(outcome): the rollback copy is gone")
            }
            guard container.sessionManager.rollbackCopyDate() != nil else { return }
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
            if !outcome.wasInterrupted { #expect(restored, "\(outcome)") }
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
}
