import Foundation
import Testing
@testable import PassStore

/// Design §10 for the write sequences of vault format v2, part 7: the rollback copy written and
/// restored, a key rotation by a password change and by "Rotate Vault Key…", the KDF re-wrap after
/// a password unlock, and the recovery of an interrupted rotation, including a second crash
/// during that recovery. After each step under every `CrashMatrix` disturbance a freshly built
/// app, with the preferences the disturbed process left, must find:
///
/// - a vault that opens with exactly one of the known passwords, without a false alarm;
/// - everything committed before the operation;
/// - once a rotation has committed, and the next unlock has run its recovery, no file in the
///   folder under the retired key and no vault file that opens with the retired password (the
///   format 2 counterpart of `MasterPasswordRotationTests.wrappedKeys`; a pre-v2 copy only comes
///   with the migration);
/// - an undo copy of the last import that still restores.
@MainActor
struct VaultFormatV2RotationCrashTests {
    typealias V2 = VaultFormatV2

    private static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault-v2-rotation", isDirectory: true)
    private static let oldPassword = V2Fixtures.password
    private static let newPassword = "v2-rotated-password"
    private static let raisedKDF = V2.KDFParameters(opsLimit: 2, memoryKiB: 16)

    /// Preference suites of one test, reused across runs. The restarted app inherits the disturbed
    /// process's record, Touch ID flags and key change journal.
    private final class Suites {
        let scope = UUID().uuidString
        private(set) var names: Set<String> = []

        func fresh(_ role: String, from source: UserDefaults? = nil) -> UserDefaults {
            let name = "VaultFormatV2RotationCrashTests-\(scope)-\(role)"
            names.insert(name)
            let defaults = UserDefaults(suiteName: name)!
            defaults.removePersistentDomain(forName: name)
            defaults.set(true, forKey: AppSettingsStore.vaultFormatV2Key)
            for key in [VaultFormatV2LocalState.seenKey, VaultFormatV2LocalState.touchIDKey, VaultFormatV2LocalState.keyChangeKey] {
                if let value = source?.object(forKey: key) { defaults.set(value, forKey: key) }
            }
            return defaults
        }

        func removeAll() {
            for name in names { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }
        }
    }

    private struct App {
        let manager: VaultSessionManager
        let memoryStore: VaultMemoryStore
        let items: SecretItemRepository
    }

    private static func makeApp(
        _ fileSystem: SimulatedVaultFileSystem,
        defaults: UserDefaults,
        policy: V2.KDFPolicy = V2Fixtures.policy
    ) -> App {
        let settings = AppSettingsStore(defaults: defaults)
        settings.biometricsEnabled = false
        let memoryStore = VaultMemoryStore()
        let manager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192),
            vaultStore: FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: folder, managedDirectory: folder),
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            memoryStore: memoryStore,
            // One Mac throughout: the disturbed process and the one that reopens the folder.
            installIdentifier: V2Fixtures.writerB.uuidString,
            formatV2Policy: policy
        )
        return App(manager: manager, memoryStore: memoryStore, items: SecretItemRepository(store: memoryStore, settings: settings))
    }

    private static func save(_ title: String, in app: App) throws {
        var draft = SecretItemDraft.empty
        draft.title = title
        _ = try app.items.saveItem(draft)
    }

    private static func titles(_ app: App) -> Set<String> {
        Set(app.memoryStore.items.map(\.title))
    }

    /// The disturbance hit the unlock itself, so the operation never got to the folder.
    private struct UnlockFailed: Error {}

    private static func file(_ name: String, in fileSystem: SimulatedVaultFileSystem) -> Data? {
        fileSystem.files(in: folder)[name]
    }

    private static func preamble(_ name: String, in fileSystem: SimulatedVaultFileSystem) -> V2.Preamble? {
        file(name, in: fileSystem).flatMap { try? V2.Container.parse($0).preamble }
    }

    /// "Before", an undo copy of it, then "Imported": what an import leaves. Locked.
    private static func vaultAfterAnImport(in suites: Suites) throws -> (SimulatedVaultFileSystem.Snapshot, UserDefaults, Data) {
        let defaults = suites.fresh("setup")
        let fileSystem = SimulatedVaultFileSystem()
        let app = makeApp(fileSystem, defaults: defaults)
        app.manager.createVaultSynchronously(password: oldPassword)
        try save("Before", in: app)
        try app.manager.writeRollbackCopy()
        try save("Imported", in: app)
        app.manager.lock()
        let keyID = try #require(preamble("vault.v2", in: fileSystem)?.keyID)
        return (fileSystem.snapshot, defaults, keyID)
    }

    /// Which of `passwords` open `vault.v2`.
    private static func passwords(opening fileSystem: SimulatedVaultFileSystem, among passwords: [String]) -> [String] {
        guard let data = file("vault.v2", in: fileSystem) else { return [] }
        return Array(Set(passwords)).sorted().filter { password in
            guard let opened = try? V2Fixtures.openWithPassword(data, password: password) else { return false }
            opened.key.wipe()
            return true
        }
    }

    /// Unlocks a freshly built app on `fileSystem`. An older version is accepted only when it is
    /// offered as a possible power loss where the record can be ahead of the file: after folder
    /// flushes failed, or after a power cut during the recovery of a crashed process, whose unlock
    /// accepted a write that was not durable yet.
    private static func reopen(
        _ fileSystem: SimulatedVaultFileSystem,
        _ label: String,
        mode: CrashMatrix.Mode?,
        recordMayBeAhead: Bool = false,
        password: String,
        defaults: UserDefaults,
        policy: V2.KDFPolicy = V2Fixtures.policy
    ) -> App? {
        let app = makeApp(fileSystem, defaults: defaults, policy: policy)
        if !app.manager.unlockWithPasswordSynchronously(password) {
            guard let decision = app.manager.pendingVersionDecision else {
                Issue.record("\(label): the vault does not open: \(app.manager.lastErrorMessage ?? "")")
                return nil
            }
            guard decision.possiblePowerLoss, mode == .directoryFlushFailure || recordMayBeAhead, decision.canUseIt else {
                Issue.record("\(label): a false alarm at unlock: \(decision.kind)")
                return nil
            }
            app.manager.useOfferedVaultVersion()
        }
        guard app.manager.lockState == .unlocked, app.manager.access == .readWrite else {
            Issue.record("\(label): not unlocked read-write: \(app.manager.lastErrorMessage ?? "")")
            return nil
        }
        return app
    }

    /// After the recovery of an unlock: every format 2 file in the folder, hidden temporary files
    /// included, is under the key of `vault.v2`, and no vault file opens with `password` (the
    /// one of the known passwords that does not open `vault.v2`).
    private static func expectNothingRetired(
        in fileSystem: SimulatedVaultFileSystem,
        password: String?,
        _ label: String
    ) {
        let current = preamble("vault.v2", in: fileSystem)?.keyID
        for (name, data) in fileSystem.files(in: folder) {
            guard let container = try? V2.Container.parse(data) else { continue }
            #expect(container.preamble.keyID == current, "\(label): \(name) is under another key")
            if let password, container.kind == .vault,
               let opened = try? V2.open(container, password: password, policy: V2Fixtures.policy) {
                opened.key.wipe()
                Issue.record("\(label): \(name) opens with a retired password")
            }
        }
    }

    /// What recovery at the next unlock has to deal with.
    private static func needsRecovery(_ fileSystem: SimulatedVaultFileSystem) -> Bool {
        let names = fileSystem.files(in: folder).keys
        if names.contains(where: VaultArtifacts.isFormatV2TemporaryFile) || names.contains("vault.v2.rollback.pending") { return true }
        guard let vault = preamble("vault.v2", in: fileSystem), let copy = preamble("vault.v2.rollback", in: fileSystem) else { return false }
        return copy.keyID != vault.keyID
    }

    // MARK: - Rotation

    @Test func everyStepOfAPasswordChangeLeavesAVaultThatOpensWithExactlyOnePassword() async throws {
        try await runRotationMatrix(changesPassword: true)
    }

    @Test func everyStepOfRotatingTheVaultKeyLeavesAVaultThatOpensAndNothingUnderTheOldKey() async throws {
        try await runRotationMatrix(changesPassword: false)
    }

    private func runRotationMatrix(changesPassword: Bool) async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults, initialKeyID) = try Self.vaultAfterAnImport(in: suites)
        let passwords = [Self.oldPassword, changesPassword ? Self.newPassword : Self.oldPassword]

        /// One folder after a disturbance: checks it, and returns it ready for a recovery run.
        func check(
            _ restarted: SimulatedVaultFileSystem,
            _ label: String,
            mode: CrashMatrix.Mode?,
            crashed: Bool,
            recordMayBeAhead: Bool = false,
            inheriting live: UserDefaults
        ) {
            let opening = Self.passwords(opening: restarted, among: passwords)
            guard opening.count == 1, let current = opening.first else {
                Issue.record("\(label): opens with \(opening.count) of the known passwords")
                return
            }
            // A rotation that committed and was lost to a power cut after failed folder flushes
            // can be followed by the owner using the older copy, which rotates again (§5.2): then
            // the key changed while the password did not.
            let committed = changesPassword
                ? current == Self.newPassword
                : Self.preamble("vault.v2", in: restarted)?.keyID != initialKeyID

            // The lock screen tells an unfinished change (the file still has the key it started
            // from) from a finished one (R2).
            let lockScreen = Self.makeApp(SimulatedVaultFileSystem(restarted.snapshot), defaults: suites.fresh("lock-screen", from: live))
            let journal = VaultFormatV2LocalState(defaults: live).keyChangeJournal
            let unfinished = journal.map { $0.fromKeyID == Self.preamble("vault.v2", in: restarted)?.keyID } ?? false
            #expect(lockScreen.manager.lastErrorMessage == (unfinished ? journal?.notice : nil), "\(label)")
            if !crashed { #expect(journal == nil, "\(label): the journal outlived the operation") }

            let reopenedSystem = SimulatedVaultFileSystem(restarted.snapshot)
            let reopenedDefaults = suites.fresh("reopened", from: live)
            guard let app = Self.reopen(
                reopenedSystem, label, mode: mode, recordMayBeAhead: recordMayBeAhead, password: current, defaults: reopenedDefaults
            ) else { return }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(label): \(Self.titles(app))")
            #expect(app.memoryStore.masterPasswordHistory.contains { $0.kind == .changed } == (changesPassword && committed), "\(label)")
            Self.expectNothingRetired(in: reopenedSystem, password: passwords.first { $0 != current }, label)
            // The undo copy survived, under the key of the vault, and restores.
            let vaultKeyID = Self.preamble("vault.v2", in: reopenedSystem)?.keyID
            #expect(Self.preamble("vault.v2.rollback", in: reopenedSystem)?.keyID == vaultKeyID, "\(label): the undo copy is gone or stale")
            #expect(Self.file("vault.v2.rollback.pending", in: reopenedSystem) == nil, "\(label)")
            do {
                try app.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(label): the undo copy does not restore: \(error)")
                return
            }
            guard let restored = Self.reopen(reopenedSystem, label, mode: nil, password: current, defaults: reopenedDefaults) else { return }
            #expect(Self.titles(restored) == ["Before"], "\(label)")
        }

        var live = setupDefaults
        let rotate: (SimulatedVaultFileSystem) async throws -> Void = { fileSystem in
            live = suites.fresh("live", from: setupDefaults)
            let app = Self.makeApp(fileSystem, defaults: live)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
            if changesPassword {
                try await app.manager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
            } else {
                try await app.manager.rotateVaultKey(password: Self.oldPassword)
            }
        }

        var secondRuns = 0
        let steps = try await CrashMatrix.run(from: initial, operation: rotate) { outcome in
            let label = "\(outcome)"
            let committed = Self.preamble("vault.v2", in: outcome.restarted)?.keyID != initialKeyID
            if !outcome.wasDisturbed {
                #expect(committed, "the rotation did not commit")
                // Nothing was left for a recovery.
                #expect(!Self.needsRecovery(outcome.restarted))
                Self.expectNothingRetired(in: outcome.restarted, password: changesPassword ? Self.oldPassword : nil, label)
            }
            if outcome.reportedFailure { #expect(!committed, "\(label): reported a failure after committing") }
            let restarted = outcome.restarted.snapshot
            let liveAfter = live
            check(SimulatedVaultFileSystem(restarted), label, mode: outcome.mode, crashed: outcome.crashed, inheriting: liveAfter)

            // A second crash during the recovery: the next unlock, interrupted in turn.
            guard outcome.crashed, Self.needsRecovery(SimulatedVaultFileSystem(restarted)),
                  let current = Self.passwords(opening: SimulatedVaultFileSystem(restarted), among: passwords).first else { return }
            secondRuns += 1
            var recoveryDefaults = liveAfter
            try await CrashMatrix.run(from: restarted, modes: CrashMatrix.Mode.crashes) { fileSystem in
                recoveryDefaults = suites.fresh("recovery", from: liveAfter)
                let app = Self.makeApp(fileSystem, defaults: recoveryDefaults)
                if !app.manager.unlockWithPasswordSynchronously(current) {
                    guard let decision = app.manager.pendingVersionDecision, decision.possiblePowerLoss,
                          outcome.mode == .directoryFlushFailure else {
                        throw SimulatedVaultFileSystem.Fault.processGone
                    }
                    app.manager.useOfferedVaultVersion()
                }
            } verify: { second in
                check(
                    second.restarted, "\(label), then \(second)", mode: outcome.mode, crashed: true,
                    recordMayBeAhead: second.mode == .powerLoss, inheriting: recoveryDefaults
                )
            }
        }
        #expect(secondRuns > 0)
        // R3 before R4: the staged copy is durable before the vault file that needs it.
        let names = steps.map(\.name)
        let staged = try #require(names.firstIndex { $0.hasPrefix("rename") && $0.hasSuffix("/vault.v2.rollback.pending") })
        let commit = try #require(names.firstIndex { $0.hasPrefix("rename") && $0.hasSuffix("/vault.v2") })
        #expect(staged < commit)
        #expect(names[staged..<commit].contains { $0.hasPrefix("synchronizeDirectory") })
    }

    // MARK: - The rollback copy

    @Test func everyStepOfWritingTheRollbackCopyLeavesTheVaultAndAWholeCopy() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults, _) = try Self.vaultAfterAnImport(in: suites)

        var live = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            live = suites.fresh("live", from: setupDefaults)
            let app = Self.makeApp(fileSystem, defaults: live)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
            try app.manager.writeRollbackCopy()
        } verify: { outcome in
            let system = SimulatedVaultFileSystem(outcome.restarted.snapshot)
            let defaults = suites.fresh("reopened", from: live)
            guard let app = Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults) else { return }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(outcome)")
            // The previous copy or the new one, whole: it restores either way.
            do {
                try app.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(outcome): no usable undo copy: \(error)")
                return
            }
            guard let restored = Self.reopen(system, "\(outcome)", mode: nil, password: Self.oldPassword, defaults: defaults) else { return }
            let titles = Self.titles(restored)
            #expect(titles == ["Before"] || titles == ["Before", "Imported"], "\(outcome): \(titles)")
            if !outcome.wasDisturbed { #expect(titles == ["Before", "Imported"]) }
        }
    }

    @Test func everyStepOfRestoringTheRollbackCopyLeavesTheImportOrTheCopyAndRunsAgain() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults, _) = try Self.vaultAfterAnImport(in: suites)

        var live = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            live = suites.fresh("live", from: setupDefaults)
            let app = Self.makeApp(fileSystem, defaults: live)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
            try app.manager.restoreRollbackCopy()
        } verify: { outcome in
            let system = SimulatedVaultFileSystem(outcome.restarted.snapshot)
            let defaults = suites.fresh("reopened", from: live)
            guard let app = Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults) else { return }
            let titles = Self.titles(app)
            #expect(titles == ["Before"] || titles == ["Before", "Imported"], "\(outcome): \(titles)")
            let copyLeft = Self.file("vault.v2.rollback", in: system) != nil
            if !outcome.wasDisturbed {
                #expect(titles == ["Before"])
                #expect(!copyLeft)
            }
            // Never the import kept and its undo lost.
            if titles == ["Before", "Imported"] { #expect(copyLeft, "\(outcome): the undo copy went without restoring") }
            // Restoring again, where the copy is still there, gives the same result.
            guard copyLeft else { return }
            do {
                try app.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(outcome): restoring again failed: \(error)")
                return
            }
            guard let again = Self.reopen(system, "\(outcome)", mode: nil, password: Self.oldPassword, defaults: defaults) else { return }
            #expect(Self.titles(again) == ["Before"], "\(outcome)")
        }
    }

    // MARK: - KDF re-wrap (§8)

    @Test func everyStepOfAKDFRewrapLeavesAVaultThatOpensWithThePassword() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults, keyID) = try Self.vaultAfterAnImport(in: suites)
        let raised = V2.KDFPolicy.testing(writeParameters: Self.raisedKDF)

        var live = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            live = suites.fresh("live", from: setupDefaults)
            let app = Self.makeApp(fileSystem, defaults: live, policy: raised)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
        } verify: { outcome in
            let system = SimulatedVaultFileSystem(outcome.restarted.snapshot)
            let header = try V2Fixtures.openWithPassword(try #require(Self.file("vault.v2", in: system)))
            header.key.wipe()
            let kdf = header.header.keySlots?.passwordSlots.first?.slot.kdf
            #expect(header.header.keyID == keyID, "\(outcome): the key changed")
            #expect(kdf == Self.raisedKDF || kdf == V2Fixtures.policy.writeParameters, "\(outcome)")
            if !outcome.wasDisturbed { #expect(kdf == Self.raisedKDF) }
            let defaults = suites.fresh("reopened", from: live)
            guard let app = Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults, policy: raised) else { return }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(outcome)")
        }
    }
}
