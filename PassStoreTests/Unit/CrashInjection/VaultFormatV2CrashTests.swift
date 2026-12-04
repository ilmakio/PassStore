import Foundation
import Testing
@testable import PassStore

/// The format 2 writer (design §3) under every disturbance `CrashMatrix` knows: creating a vault
/// and saving one. After each, a freshly built app opens the folder with the preferences the
/// disturbed process left behind, so this Mac's record of the versions it accepted (§5.1) is
/// checked along with the files: a save must never leave a record ahead of the file, which the
/// next unlock would report as an older version.
@MainActor
struct VaultFormatV2CrashTests {

    private static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault-v2", isDirectory: true)
    private static let password = "format-two-master-password"

    /// Preferences suites of one test, reused across runs so hundreds of runs do not leave
    /// hundreds of suites behind. Every suite gets the format 2 flag.
    private final class Suites {
        let scope = UUID().uuidString
        private(set) var names: Set<String> = []

        /// A clean suite, with this Mac's seen record copied from `recordFrom` when given.
        func fresh(_ role: String, recordFrom source: UserDefaults? = nil) -> UserDefaults {
            let name = "VaultFormatV2CrashTests-\(scope)-\(role)"
            names.insert(name)
            let defaults = UserDefaults(suiteName: name)!
            defaults.removePersistentDomain(forName: name)
            defaults.set(true, forKey: AppSettingsStore.vaultFormatV2Key)
            if let record = source?.data(forKey: VaultFormatV2LocalState.seenKey) {
                defaults.set(record, forKey: VaultFormatV2LocalState.seenKey)
            }
            return defaults
        }

        /// The location preferences, which hold the install ID: one per test, so the process the
        /// matrix disturbed and the one that reopens the folder are the same Mac.
        private(set) lazy var location: UserDefaults = fresh("location")

        func removeAll() {
            for name in names { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }
        }
    }

    private static func makeContainer(_ fileSystem: SimulatedVaultFileSystem, defaults: UserDefaults, in suites: Suites) -> AppContainer {
        AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: folder, managedDirectory: folder),
            locationStore: VaultLocationStore(
                defaults: suites.location,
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

    /// Unlocks a freshly built app on the restarted folder, with `defaults` as its preferences.
    /// An older version is accepted only when it is offered as a possible power loss, the one
    /// case in which the design lets the record be ahead of the file.
    private static func reopen(
        _ outcome: CrashMatrix.Outcome,
        defaults: UserDefaults,
        in suites: Suites
    ) -> AppContainer? {
        let container = makeContainer(outcome.restarted, defaults: defaults, in: suites)
        let session = container.sessionManager
        if !session.unlockWithPasswordSynchronously(password) {
            guard let decision = session.pendingVersionDecision else {
                Issue.record("\(outcome): the vault does not open: \(session.lastErrorMessage ?? "")")
                return nil
            }
            guard decision.possiblePowerLoss, outcome.mode == .directoryFlushFailure else {
                Issue.record("\(outcome): a false alarm at unlock: \(decision.kind)")
                return nil
            }
            session.useOfferedVaultVersion()
        }
        guard session.lockState == .unlocked, session.access == .readWrite else {
            Issue.record("\(outcome): not unlocked read-write")
            return nil
        }
        return container
    }

    // MARK: - Creating

    @Test func everyStepOfCreatingAFormatTwoVaultLeavesNoVaultOrOneThatOpens() async throws {
        let suites = Suites()
        defer { suites.removeAll() }

        try await CrashMatrix.run(from: SimulatedVaultFileSystem().snapshot) { fileSystem in
            let container = Self.makeContainer(fileSystem, defaults: suites.fresh("live"), in: suites)
            container.sessionManager.createVaultSynchronously(password: Self.password)
            if container.sessionManager.lockState != .unlocked {
                throw SimulatedVaultFileSystem.Fault.injected
            }
        } verify: { outcome in
            let files = outcome.restarted.files(in: Self.folder)
            if !outcome.wasDisturbed {
                #expect(files["vault.v2"] != nil)
                #expect(files["vault.package"].flatMap(VaultFormatV2.Stub.decode) != nil)
            }
            // Never a format 1 vault, and never the stub without the data it points to.
            #expect(files["vault.meta"] == nil, "\(outcome)")
            if files["vault.package"] != nil {
                #expect(files["vault.v2"] != nil, "\(outcome): the stub was left without vault.v2")
            }
            guard files["vault.v2"] != nil else { return }
            // A new Mac's view: no record yet.
            guard let container = Self.reopen(outcome, defaults: suites.fresh("reopened"), in: suites) else { return }
            // A crash between the data file and its stub: the unlock puts the stub back.
            #expect(Self.stubVaultID(in: outcome.restarted) != nil, "\(outcome): no stub after the restart")
            do {
                _ = try container.itemRepository.saveItem(Self.draft("First"))
            } catch {
                Issue.record("\(outcome): the reopened vault does not save: \(error)")
            }
        }
    }

    // MARK: - Saving

    @Test func everyStepOfASaveLeavesEitherVersionAndNoFalseAlarm() async throws {
        let suites = Suites()
        defer { suites.removeAll() }

        let setupDefaults = suites.fresh("setup")
        let setupSystem = SimulatedVaultFileSystem()
        let setup = Self.makeContainer(setupSystem, defaults: setupDefaults, in: suites)
        setup.sessionManager.createVaultSynchronously(password: Self.password)
        _ = try setup.itemRepository.saveItem(Self.draft("Before"))
        setup.sessionManager.lock()
        let initial = setupSystem.snapshot

        // The preferences of the process the matrix just ran, for the restart to inherit.
        var liveDefaults = setupDefaults
        let steps = try await CrashMatrix.run(from: initial) { fileSystem in
            liveDefaults = suites.fresh("live", recordFrom: setupDefaults)
            let container = Self.makeContainer(fileSystem, defaults: liveDefaults, in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.password) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
            _ = try container.itemRepository.saveItem(Self.draft("After"))
        } verify: { outcome in
            let defaults = suites.fresh("reopened", recordFrom: liveDefaults)
            guard let container = Self.reopen(outcome, defaults: defaults, in: suites) else { return }
            let titles: Set<String>
            do {
                titles = try Self.titles(in: container)
            } catch {
                Issue.record("\(outcome): \(error)")
                return
            }
            #expect(titles == ["Before"] || titles == ["Before", "After"], "\(outcome): \(titles)")
            if !outcome.wasDisturbed {
                #expect(titles == ["Before", "After"])
                #expect(container.sessionManager.pendingVersionDecision == nil)
            }
            // A save that reported failure did not replace the file.
            if outcome.reportedFailure { #expect(titles == ["Before"], "\(outcome)") }
        }
        // The new file is flushed before it is renamed into place, and the folder after.
        let names = steps.map(\.name)
        let rename = try #require(names.lastIndex { $0.hasPrefix("rename") })
        #expect(names[..<rename].contains { $0.hasPrefix("synchronizeFile") })
        #expect(names[rename...].contains { $0.hasPrefix("synchronizeDirectory") })
    }

    // MARK: - Conflicts and the stub (review of PR 6)

    /// The disturbance hit the unlock itself, so the operation never got to the folder.
    private struct UnlockFailed: Error {}

    private static var vaultURL: URL { folder.appendingPathComponent("vault.v2", isDirectory: false) }
    private static var packageURL: URL { folder.appendingPathComponent("vault.package", isDirectory: false) }

    private static func stubVaultID(in fileSystem: SimulatedVaultFileSystem) -> Data? {
        fileSystem.files(in: folder)["vault.package"].flatMap(VaultFormatV2.Stub.decode)?.vaultID
    }

    /// A locked vault holding "Before", and the preferences of the Mac that made it.
    private static func vaultWithOneItem(in suites: Suites) throws -> (SimulatedVaultFileSystem.Snapshot, UserDefaults) {
        let defaults = suites.fresh("setup")
        let fileSystem = SimulatedVaultFileSystem()
        let setup = makeContainer(fileSystem, defaults: defaults, in: suites)
        setup.sessionManager.createVaultSynchronously(password: password)
        _ = try setup.itemRepository.saveItem(draft("Before"))
        setup.sessionManager.lock()
        return (fileSystem.snapshot, defaults)
    }

    /// `vault.v2` as another Mac leaves it after saving "Theirs" on top of `initial`.
    private static func theirVersion(from initial: SimulatedVaultFileSystem.Snapshot, in suites: Suites) throws -> Data {
        let fileSystem = SimulatedVaultFileSystem(initial)
        let other = makeContainer(fileSystem, defaults: suites.fresh("other-mac"), in: suites)
        guard other.sessionManager.unlockWithPasswordSynchronously(password) else { throw SimulatedVaultFileSystem.Fault.injected }
        _ = try other.itemRepository.saveItem(draft("Theirs"))
        return try #require(fileSystem.files(in: folder)["vault.v2"])
    }

    /// The titles a freshly built app finds, or nil (with an issue recorded) if it cannot open
    /// the folder without a false alarm.
    private static func reopenedTitles(_ outcome: CrashMatrix.Outcome, recordFrom live: UserDefaults, in suites: Suites) -> Set<String>? {
        guard let container = reopen(outcome, defaults: suites.fresh("reopened", recordFrom: live), in: suites) else { return nil }
        do {
            return try titles(in: container)
        } catch {
            Issue.record("\(outcome): \(error)")
            return nil
        }
    }

    @Test func everyStepOfKeepMyVersionLeavesEitherVersionAndNoFalseAlarm() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults) = try Self.vaultWithOneItem(in: suites)
        let theirs = try Self.theirVersion(from: initial, in: suites)

        var liveDefaults = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            liveDefaults = suites.fresh("live", recordFrom: setupDefaults)
            let container = Self.makeContainer(fileSystem, defaults: liveDefaults, in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.password) else { throw UnlockFailed() }
            // Another Mac saves while this one is unlocked; this Mac's save is refused.
            fileSystem.seed(theirs, at: Self.vaultURL)
            _ = try? container.itemRepository.saveItem(Self.draft("Mine"))
            try container.sessionManager.overwriteForeignChange()
        } verify: { outcome in
            guard let titles = Self.reopenedTitles(outcome, recordFrom: liveDefaults, in: suites) else { return }
            if outcome.error is UnlockFailed {
                #expect(titles == ["Before"], "\(outcome)")
                return
            }
            // Theirs, or this Mac's version written above it (the refused "Mine" was rolled back).
            #expect(titles == ["Before", "Theirs"] || titles == ["Before"], "\(outcome): \(titles)")
            if !outcome.wasDisturbed { #expect(titles == ["Before"]) }
            if outcome.reportedFailure { #expect(titles == ["Before", "Theirs"], "\(outcome)") }
        }
    }

    @Test func everyStepOfSaveItAgainLeavesNoFileOrTheSavedOne() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults) = try Self.vaultWithOneItem(in: suites)

        var liveDefaults = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            liveDefaults = suites.fresh("live", recordFrom: setupDefaults)
            let container = Self.makeContainer(fileSystem, defaults: liveDefaults, in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.password) else { throw UnlockFailed() }
            fileSystem.evict(Self.vaultURL)
            _ = try? container.itemRepository.saveItem(Self.draft("Mine"))
            try container.sessionManager.overwriteForeignChange()
        } verify: { outcome in
            guard outcome.restarted.files(in: Self.folder)["vault.v2"] != nil else {
                // Still missing: the lock screen waits for it (P5) rather than offering setup.
                let container = Self.makeContainer(outcome.restarted, defaults: suites.fresh("reopened"), in: suites)
                #expect(container.sessionManager.lockState == .locked, "\(outcome)")
                #expect(container.sessionManager.isFormatV2DataFileMissing, "\(outcome)")
                if !outcome.wasDisturbed { Issue.record("Save It Again wrote nothing") }
                return
            }
            if outcome.reportedFailure, !(outcome.error is UnlockFailed) {
                Issue.record("\(outcome): a failed Save It Again left a file")
            }
            guard let titles = Self.reopenedTitles(outcome, recordFrom: liveDefaults, in: suites) else { return }
            #expect(titles == ["Before"], "\(outcome): \(titles)")
        }
    }

    @Test func everyStepOfUseTheOtherVersionAndTheNextSaveLeavesNoFalseAlarm() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (initial, setupDefaults) = try Self.vaultWithOneItem(in: suites)
        let theirs = try Self.theirVersion(from: initial, in: suites)

        var liveDefaults = setupDefaults
        try await CrashMatrix.run(from: initial) { fileSystem in
            liveDefaults = suites.fresh("live", recordFrom: setupDefaults)
            let container = Self.makeContainer(fileSystem, defaults: liveDefaults, in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.password) else { throw UnlockFailed() }
            fileSystem.seed(theirs, at: Self.vaultURL)
            _ = try? container.itemRepository.saveItem(Self.draft("Mine"))
            try container.sessionManager.reloadFromDisk()
            guard container.sessionManager.pendingVersionDecision == nil else {
                Issue.record("A newer version was offered for confirmation")
                return
            }
            _ = try container.itemRepository.saveItem(Self.draft("After"))
        } verify: { outcome in
            guard let titles = Self.reopenedTitles(outcome, recordFrom: liveDefaults, in: suites) else { return }
            if outcome.error is UnlockFailed {
                #expect(titles == ["Before"], "\(outcome)")
                return
            }
            #expect(titles == ["Before", "Theirs"] || titles == ["Before", "Theirs", "After"], "\(outcome): \(titles)")
            if !outcome.wasDisturbed { #expect(titles == ["Before", "Theirs", "After"]) }
            if outcome.reportedFailure { #expect(titles == ["Before", "Theirs"], "\(outcome)") }
        }
    }

    @Test func everyStepOfTheStubRewriteAtUnlockRecoversEvenAfterASecondCrash() async throws {
        let suites = Suites()
        defer { suites.removeAll() }
        let (created, setupDefaults) = try Self.vaultWithOneItem(in: suites)
        let withoutStub = SimulatedVaultFileSystem(created)
        withoutStub.evict(Self.packageURL)
        let initial = withoutStub.snapshot
        let vaultFile = try #require(withoutStub.files(in: Self.folder)["vault.v2"])

        let unlock: (SimulatedVaultFileSystem) async throws -> Void = { fileSystem in
            let container = Self.makeContainer(fileSystem, defaults: suites.fresh("live", recordFrom: setupDefaults), in: suites)
            guard container.sessionManager.unlockWithPasswordSynchronously(Self.password) else {
                throw SimulatedVaultFileSystem.Fault.processGone
            }
        }
        // After any disturbance: the data file is untouched, the vault opens without an alarm,
        // and that unlock leaves the stub in place.
        let check: (CrashMatrix.Outcome) -> Void = { outcome in
            #expect(outcome.restarted.files(in: Self.folder)["vault.v2"] == vaultFile, "\(outcome)")
            let package = outcome.restarted.files(in: Self.folder)["vault.package"]
            #expect(package == nil || Self.stubVaultID(in: outcome.restarted) != nil, "\(outcome): vault.package is not the stub")
            guard let titles = Self.reopenedTitles(outcome, recordFrom: setupDefaults, in: suites) else { return }
            #expect(titles == ["Before"], "\(outcome)")
            #expect(Self.stubVaultID(in: outcome.restarted) != nil, "\(outcome): no stub after the restart")
        }

        var secondRuns = 0
        try await CrashMatrix.run(from: initial, operation: unlock) { outcome in
            // A second crash during the recovery: the next unlock, interrupted in turn.
            if outcome.crashed, Self.stubVaultID(in: outcome.restarted) == nil {
                secondRuns += 1
                try await CrashMatrix.run(from: outcome.restarted.snapshot, modes: CrashMatrix.Mode.crashes, operation: unlock, verify: check)
            }
            check(outcome)
        }
        #expect(secondRuns > 0)
    }

}
