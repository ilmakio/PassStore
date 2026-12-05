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
///
/// The volume stamps files with the real time (`Snapshot.withLiveClock()`), so a crash leaves
/// fresh temporary files: the unlock removes at once only those under a retired key, and the rest
/// once they are past the housekeeping age, which `expectNothingLeftOnceStale` checks.
@MainActor
struct VaultFormatV2RotationCrashTests {
    typealias V2 = VaultFormatV2

    private static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault-v2-rotation", isDirectory: true)
    private static let oldPassword = V2Fixtures.password
    private static let newPassword = "v2-rotated-password"
    /// What the owner chooses when they use a copy from before a key change (§5.2).
    private static let chosenPassword = "v2-chosen-for-an-older-copy"
    /// `AppSettingsStore`'s preference for Touch ID, which the restarted app inherits.
    fileprivate static let biometricsKey = "settings.biometricsEnabled"
    private static let raisedKDF = V2.KDFParameters(opsLimit: 2, memoryKiB: 16)

    /// Fresh preferences for each app a test builds, kept in memory (`InMemoryUserDefaults`). The
    /// restarted app inherits the disturbed process's record, Touch ID flags and key change journal.
    private final class Suites {
        /// What a restarted app inherits: all that `fresh(_:from:)` copies.
        static let inherited = [
            VaultFormatV2LocalState.seenKey, VaultFormatV2LocalState.touchIDKey, VaultFormatV2LocalState.keyChangeKey,
            VaultFormatV2RotationCrashTests.biometricsKey,
        ]

        func fresh(_ role: String, from source: UserDefaults? = nil) -> UserDefaults {
            let defaults = InMemoryUserDefaults()
            defaults.set(true, forKey: AppSettingsStore.vaultFormatV2Key)
            for key in Self.inherited {
                if let value = source?.object(forKey: key) { defaults.set(value, forKey: key) }
            }
            return defaults
        }
    }

    /// Which logical write of a crash matrix produced each file, temporary file name, stored
    /// preference and Touch ID key, so that `RestartedState` can compare states by what was
    /// written rather than by the random bytes it was written with.
    ///
    /// Every run of an operation from one state takes the same steps until it is disturbed: the
    /// harness checks that (`CrashMatrix`). Up to the first call that throws a disturbance, each
    /// run so writes the same things in the same order, differing only in the random values drawn
    /// (keys, salts, nonces, temporary file names) and the clock. A value is named here after its
    /// context (the matrix, or the state a recovery matrix runs from), its channel and its place
    /// in that order; after a disturbance threw, the disturbance is part of the name. Two
    /// restarted states that agree on these names were left by the same writes. The same bytes
    /// written under two names are compared as bytes.
    private final class Provenance {
        private enum Entry: Equatable {
            case token(String)
            case ambiguous
        }

        private var values: [Data: Entry] = [:]
        private var paths: [String: Entry] = [:]
        private var contexts: [RestartedState: Int] = [:]

        /// A name for the context of a recovery matrix from `state`.
        func context(from state: RestartedState) -> String {
            if let index = contexts[state] { return "recovery\(index)" }
            contexts[state] = contexts.count
            return "recovery\(contexts.count - 1)"
        }

        private static func register<Key: Hashable>(_ key: Key, as token: String, in entries: inout [Key: Entry]) {
            if let entry = entries[key], entry != .token(token) {
                entries[key] = .ambiguous
            } else {
                entries[key] = .token(token)
            }
        }

        /// From now on, what `fileSystem`, `defaults` and `keys` store is registered as written in
        /// `context`.
        func follow(
            _ fileSystem: SimulatedVaultFileSystem,
            defaults: UserDefaults,
            keys: FlakyFormatV2KeyStore?,
            context: String
        ) {
            var counts: [String: Int] = [:]
            let name: (String) -> String = { [weak fileSystem] channel in
                counts[channel, default: 0] += 1
                guard let fileSystem else { return "" }
                let token = "\(context)/\(channel)\(counts[channel]!)@\(fileSystem.steps.count)"
                return fileSystem.fault.map { "\(token) after \($0)" } ?? token
            }
            fileSystem.didCreateFile = { [unowned self] _, path in Self.register(path, as: name("file"), in: &paths) }
            fileSystem.didWrite = { [unowned self] _, _, contents in Self.register(contents, as: name("write"), in: &values) }
            (defaults as! InMemoryUserDefaults).didSet = { [unowned self] _, encoded in
                Self.register(encoded, as: name("setting"), in: &values)
            }
            keys?.didSave = { [unowned self] key in Self.register(key, as: name("key"), in: &values) }
        }

        func canonical(_ value: Data) -> Data {
            guard case let .token(token) = values[value] else { return value }
            return Data("<\(token)>".utf8)
        }

        func canonical(path: String) -> String {
            guard case let .token(token) = paths[path] else { return path }
            return (path as NSString).deletingLastPathComponent + "/<\(token)>"
        }

        func isWritten(_ value: Data) -> Bool {
            if case .token = values[value] { return true }
            return false
        }
    }

    /// Everything a check of a restarted folder (and a recovery matrix from it) depends on besides
    /// the constants of its matrix: the folder, with what is not yet durable and which files are
    /// past the housekeeping age now, how the disturbance is judged, the preferences the
    /// restarted app inherits, and the Touch ID items, each written value by the write that
    /// produced it (`Provenance`). Crashes at different steps often leave the same state (every
    /// read between two writes, for one), and checking it again under the same conditions proves
    /// nothing new, so each is checked, and recovered from, once.
    private struct RestartedState: Hashable {
        let volume: SimulatedVaultFileSystem.Snapshot
        let flushesFailed: Bool
        let crashed: Bool
        let recordMayBeAhead: Bool
        let inherited: [String: Data]
        let keychain: [Data: Data]?

        init(
            _ fileSystem: SimulatedVaultFileSystem,
            mode: CrashMatrix.Mode?,
            crashed: Bool,
            recordMayBeAhead: Bool,
            inheriting defaults: UserDefaults,
            keys: FlakyFormatV2KeyStore?,
            provenance: Provenance
        ) {
            // The store only asks of a file date whether it is past the housekeeping age.
            let now = Date()
            volume = fileSystem.snapshot.mapped(
                dates: { now.timeIntervalSince($0) >= FileEncryptedVaultStore.staleTemporaryFileAge ? .distantPast : .distantFuture },
                contents: provenance.canonical,
                paths: provenance.canonical(path:)
            )
            // `reopen` and the recovery runs only tell this mode from the others.
            flushesFailed = mode == .directoryFlushFailure
            self.crashed = crashed
            self.recordMayBeAhead = recordMayBeAhead
            var inherited = (defaults as! InMemoryUserDefaults).encodedValues(for: Suites.inherited)
            // The seen record's `acceptedAt` is only read to tell which vault was accepted least
            // recently: of one that was not written in this matrix, keep only that order.
            if let data = inherited[VaultFormatV2LocalState.seenKey], !provenance.isWritten(data),
               let stored = defaults.data(forKey: VaultFormatV2LocalState.seenKey),
               var records = try? JSONSerialization.jsonObject(with: stored) as? [String: [String: Any]] {
                let dates = Set(records.values.compactMap { $0["acceptedAt"] as? Double }).sorted()
                for (vault, record) in records {
                    records[vault]?["acceptedAt"] = (record["acceptedAt"] as? Double).flatMap(dates.firstIndex(of:))
                }
                inherited[VaultFormatV2LocalState.seenKey] = try? JSONSerialization.data(withJSONObject: records, options: .sortedKeys)
            }
            self.inherited = inherited.mapValues(provenance.canonical)
            keychain = keys?.storedItems.mapValues(provenance.canonical)
        }
    }

    private struct App {
        let manager: VaultSessionManager
        let memoryStore: VaultMemoryStore
        let items: SecretItemRepository
    }

    /// `keys`: Touch ID items for format 2, with Touch ID as `defaults` has it (off when unset).
    /// Without, Touch ID is off.
    private static func makeApp(
        _ fileSystem: SimulatedVaultFileSystem,
        defaults: UserDefaults,
        policy: V2.KDFPolicy = V2Fixtures.policy,
        keys: FlakyFormatV2KeyStore? = nil
    ) -> App {
        let settings = AppSettingsStore(defaults: defaults)
        if keys == nil { settings.biometricsEnabled = false }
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
            formatV2Policy: policy,
            formatV2KeyStore: keys
        )
        return App(manager: manager, memoryStore: memoryStore, items: SecretItemRepository(store: memoryStore, settings: settings) { .unrestricted })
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

    /// "Before", an undo copy of it, then "Imported": what an import leaves. Locked. With `keys`,
    /// Touch ID is on and its item for the vault is there.
    private static func vaultAfterAnImport(
        in suites: Suites,
        on volume: SimulatedVaultFileSystem.Snapshot = SimulatedVaultFileSystem().snapshot.withLiveClock(),
        keys: FlakyFormatV2KeyStore? = nil
    ) throws -> (SimulatedVaultFileSystem.Snapshot, UserDefaults, Data) {
        let defaults = suites.fresh("setup")
        if keys != nil { defaults.set(true, forKey: VaultFormatV2RotationCrashTests.biometricsKey) }
        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = makeApp(fileSystem, defaults: defaults, keys: keys)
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
    /// accepted a write that was not durable yet. A copy from before a key change is then used
    /// under `chosenPassword`, as the owner must choose a new one (§5.2).
    ///
    /// - Returns: the app, and the password the vault opens with now.
    private static func reopen(
        _ fileSystem: SimulatedVaultFileSystem,
        _ label: String,
        mode: CrashMatrix.Mode?,
        recordMayBeAhead: Bool = false,
        password: String,
        defaults: UserDefaults,
        policy: V2.KDFPolicy = V2Fixtures.policy,
        keys: FlakyFormatV2KeyStore? = nil
    ) async -> (app: App, password: String)? {
        // Each check reopens the folder several times, synchronously: let other main-actor tests
        // have a turn in between (see `CrashMatrix`).
        await Task.yield()
        let app = makeApp(fileSystem, defaults: defaults, policy: policy, keys: keys)
        var password = password
        if !app.manager.unlockWithPasswordSynchronously(password) {
            guard let decision = app.manager.pendingVersionDecision else {
                Issue.record("\(label): the vault does not open: \(app.manager.lastErrorMessage ?? "")")
                return nil
            }
            guard decision.possiblePowerLoss, mode == .directoryFlushFailure || recordMayBeAhead, decision.canUseIt else {
                Issue.record("\(label): a false alarm at unlock: \(decision.kind)")
                return nil
            }
            if decision.rotates {
                // The password just typed opens the copy, so it is refused as the new one.
                await #expect(throws: VaultCryptoError.retiredPasswordReused, "\(label)") {
                    try await app.manager.useOfferedVaultVersion(newPassword: password)
                }
                do {
                    try await app.manager.useOfferedVaultVersion(newPassword: chosenPassword)
                } catch {
                    Issue.record("\(label): the older copy could not be used: \(error)")
                    return nil
                }
                password = chosenPassword
            } else {
                app.manager.useOfferedVaultVersion()
            }
        }
        guard app.manager.lockState == .unlocked, app.manager.access == .readWrite else {
            Issue.record("\(label): not unlocked read-write: \(app.manager.lastErrorMessage ?? "")")
            return nil
        }
        return (app, password)
    }

    /// After the recovery of an unlock: every format 2 file in the folder, hidden temporary files
    /// included, is under the key of `vault.v2`, and no vault file opens with one of `passwords`
    /// (the known passwords that do not open `vault.v2`).
    ///
    /// A fresh temporary file under another key of the same or a later epoch is left alone by the
    /// unlock, as it may be another Mac's write in progress (a rotation interrupted during a
    /// recovery leaves one of the same epoch): unless `strict`, it is not counted, and it goes once
    /// stale. One under an earlier epoch, a retired key, always counts.
    private static func expectNothingRetired(
        in fileSystem: SimulatedVaultFileSystem,
        passwords: [String],
        strict: Bool = false,
        _ label: String
    ) {
        guard let vault = preamble("vault.v2", in: fileSystem) else { return }
        for (name, data) in fileSystem.files(in: folder) {
            guard let container = try? V2.Container.parse(data) else { continue }
            if !strict, VaultArtifacts.isFormatV2TemporaryFile(name), container.preamble.vaultID == vault.vaultID,
               container.preamble.keyEpoch >= vault.keyEpoch { continue }
            #expect(container.preamble.keyID == vault.keyID, "\(label): \(name) is under another key")
            for password in passwords where container.kind == .vault {
                guard let opened = try? V2.open(container, password: password, policy: V2Fixtures.policy) else { continue }
                opened.key.wipe()
                Issue.record("\(label): \(name) opens with a retired password")
            }
        }
    }

    /// The same folder once its temporary files are past the housekeeping age: the next unlock
    /// leaves no temporary file, and nothing under another key or opening with `passwords`.
    private static func expectNothingLeftOnceStale(
        _ fileSystem: SimulatedVaultFileSystem,
        password: String,
        passwords: [String],
        defaults: UserDefaults,
        keys: FlakyFormatV2KeyStore? = nil,
        _ label: String
    ) {
        let later = SimulatedVaultFileSystem(fileSystem.snapshot.aged(by: FileEncryptedVaultStore.staleTemporaryFileAge + 60))
        let app = makeApp(later, defaults: defaults, keys: keys?.copy())
        guard app.manager.unlockWithPasswordSynchronously(password) else {
            Issue.record("\(label), later: the vault does not open: \(app.manager.lastErrorMessage ?? "")")
            return
        }
        let leftovers = later.files(in: folder).keys.filter(VaultArtifacts.isFormatV2TemporaryFile)
        #expect(leftovers.isEmpty, "\(label), later: \(leftovers.sorted())")
        expectNothingRetired(in: later, passwords: passwords, strict: true, "\(label), later")
    }

    /// Whether the folder holds a file whose date the store looks at: a temporary file, or a
    /// staged rollback copy.
    private static func fileDatesMatter(in fileSystem: SimulatedVaultFileSystem) -> Bool {
        fileSystem.files(in: folder).keys.contains { VaultArtifacts.isTemporaryFile($0) || $0 == "vault.v2.rollback.pending" }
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

    /// Touch ID on, and the Keychain refusing both the save of the new key and the delete of the
    /// old item during R6 (part 7 review, N6, F1): the owner is told the old key may still be in
    /// the Keychain, and after the next unlock the item holds no key but the current one.
    @Test func everyStepOfAPasswordChangeWithTouchIDAndAFailingKeychainLeavesNoRetiredKeyBehind() async throws {
        try await runRotationMatrix(changesPassword: true, touchID: true)
    }

    private func runRotationMatrix(changesPassword: Bool, touchID: Bool = false) async throws {
        let suites = Suites()
        let setupKeys = touchID ? FlakyFormatV2KeyStore() : nil
        let (initial, setupDefaults, initialKeyID) = try Self.vaultAfterAnImport(in: suites, keys: setupKeys)
        if let setupKeys { #expect(setupKeys.itemCount == 1) }
        let passwords = [Self.oldPassword, changesPassword ? Self.newPassword : Self.oldPassword, Self.chosenPassword]
        let provenance = Provenance()
        /// States already checked, and those a recovery matrix already ran from (`RestartedState`).
        var checked: Set<RestartedState> = []
        var recovered: Set<RestartedState> = []

        /// One folder after a disturbance: checks it, and returns it ready for a recovery run.
        func check(
            _ restarted: SimulatedVaultFileSystem,
            _ label: String,
            mode: CrashMatrix.Mode?,
            crashed: Bool,
            recordMayBeAhead: Bool = false,
            inheriting live: UserDefaults,
            keys: FlakyFormatV2KeyStore?
        ) async {
            let state = RestartedState(
                restarted, mode: mode, crashed: crashed, recordMayBeAhead: recordMayBeAhead, inheriting: live, keys: keys,
                provenance: provenance
            )
            guard checked.insert(state).inserted else { return }
            let opening = Self.passwords(opening: restarted, among: passwords)
            guard opening.count == 1, var current = opening.first else {
                Issue.record("\(label): opens with \(opening.count) of the known passwords")
                return
            }

            // The lock screen tells an unfinished change (the file still has the key it started
            // from) from a finished one (R2).
            let lockScreen = Self.makeApp(SimulatedVaultFileSystem(restarted.snapshot), defaults: suites.fresh("lock-screen", from: live))
            let journal = VaultFormatV2LocalState(defaults: live).keyChangeJournal
            let unfinished = journal.map { $0.fromKeyID == Self.preamble("vault.v2", in: restarted)?.keyID } ?? false
            #expect(lockScreen.manager.lastErrorMessage == (unfinished ? journal?.notice : nil), "\(label)")
            if !crashed { #expect(journal == nil, "\(label): the journal outlived the operation") }

            let reopenedSystem = SimulatedVaultFileSystem(restarted.snapshot)
            let reopenedDefaults = suites.fresh("reopened", from: live)
            let reopenedKeys = keys?.copy()
            guard let reopened = await Self.reopen(
                reopenedSystem, label, mode: mode, recordMayBeAhead: recordMayBeAhead, password: current,
                defaults: reopenedDefaults, keys: reopenedKeys
            ) else { return }
            let app = reopened.app
            let now = reopened.password
            // A rotation that committed and was lost to a power cut after failed folder flushes
            // can be followed by the owner using the older copy, under a password they choose
            // (§5.2), here or in the recovery run before: a password change either way.
            current = now
            let rechosen = current == Self.chosenPassword
            let committed = changesPassword ? current == Self.newPassword : Self.preamble("vault.v2", in: reopenedSystem)?.keyID != initialKeyID
            let retired = passwords.filter { $0 != current }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(label): \(Self.titles(app))")
            #expect(
                app.memoryStore.masterPasswordHistory.contains { $0.kind == .changed } == (changesPassword && committed || rechosen),
                "\(label)"
            )
            Self.expectNothingRetired(in: reopenedSystem, passwords: retired, label)
            if let reopenedKeys { Self.expectNoRetiredTouchIDKey(in: reopenedKeys, folder: reopenedSystem, password: current, label) }
            // The undo copy survived, under the key of the vault, and restores.
            let vaultKeyID = Self.preamble("vault.v2", in: reopenedSystem)?.keyID
            #expect(Self.preamble("vault.v2.rollback", in: reopenedSystem)?.keyID == vaultKeyID, "\(label): the undo copy is gone or stale")
            #expect(Self.file("vault.v2.rollback.pending", in: reopenedSystem) == nil, "\(label)")
            app.manager.lock()
            await Task.yield()
            // File dates only matter to temporary files, and to a staged copy without a vault
            // file. Without either, the folder behaves the same once old, and the next unlock
            // below stands for the later one.
            let ageMatters = Self.fileDatesMatter(in: reopenedSystem)
            if ageMatters {
                Self.expectNothingLeftOnceStale(
                    reopenedSystem, password: current, passwords: retired, defaults: suites.fresh("later", from: reopenedDefaults),
                    keys: reopenedKeys, label
                )
                await Task.yield()
            }
            let restoring = Self.makeApp(reopenedSystem, defaults: reopenedDefaults, keys: reopenedKeys)
            guard restoring.manager.unlockWithPasswordSynchronously(current) else {
                Issue.record("\(label): the vault does not open again")
                return
            }
            if !ageMatters {
                let leftovers = reopenedSystem.files(in: Self.folder).keys.filter(VaultArtifacts.isFormatV2TemporaryFile)
                #expect(leftovers.isEmpty, "\(label), again: \(leftovers.sorted())")
                Self.expectNothingRetired(in: reopenedSystem, passwords: retired, strict: true, "\(label), again")
            }
            do {
                try restoring.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(label): the undo copy does not restore: \(error)")
                return
            }
            guard let restored = await Self.reopen(
                reopenedSystem, label, mode: nil, password: current, defaults: reopenedDefaults, keys: reopenedKeys
            )?.app else { return }
            #expect(Self.titles(restored) == ["Before"], "\(label)")
        }

        var live = setupDefaults
        var liveKeys = setupKeys
        var notice: String?
        let rotate: (SimulatedVaultFileSystem) async throws -> Void = { fileSystem in
            live = suites.fresh("live", from: setupDefaults)
            liveKeys = setupKeys?.copy()
            notice = nil
            provenance.follow(fileSystem, defaults: live, keys: liveKeys, context: "rotation")
            let app = Self.makeApp(fileSystem, defaults: live, keys: liveKeys)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
            // R6 meets a Keychain that refuses everything.
            liveKeys?.fail(saves: true, deletes: true)
            defer { notice = app.manager.lastErrorMessage }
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
                Self.expectNothingRetired(
                    in: outcome.restarted, passwords: changesPassword ? [Self.oldPassword] : [], strict: true, label
                )
            }
            if outcome.reportedFailure { #expect(!committed, "\(label): reported a failure after committing") }
            // F1: the process that committed and lived on says the old key may still be there.
            if touchID, committed, !outcome.crashed {
                #expect(notice?.contains("may still hold the vault's previous key") == true, "\(label): \(notice ?? "no notice")")
            }
            let restarted = outcome.restarted.snapshot
            let liveAfter = live
            let keysAfter = liveKeys
            await check(SimulatedVaultFileSystem(restarted), label, mode: outcome.mode, crashed: outcome.crashed, inheriting: liveAfter, keys: keysAfter)

            // A second crash during the recovery: the next unlock, interrupted in turn.
            guard outcome.crashed, Self.needsRecovery(SimulatedVaultFileSystem(restarted)),
                  let current = Self.passwords(opening: SimulatedVaultFileSystem(restarted), among: passwords).first else { return }
            let start = RestartedState(
                SimulatedVaultFileSystem(restarted), mode: outcome.mode, crashed: true, recordMayBeAhead: false,
                inheriting: liveAfter, keys: keysAfter, provenance: provenance
            )
            guard recovered.insert(start).inserted else { return }
            let context = provenance.context(from: start)
            secondRuns += 1
            var recoveryDefaults = liveAfter
            var recoveryKeys = keysAfter
            try await CrashMatrix.run(from: restarted, modes: CrashMatrix.Mode.crashes) { fileSystem in
                recoveryDefaults = suites.fresh("recovery", from: liveAfter)
                recoveryKeys = keysAfter?.copy()
                provenance.follow(fileSystem, defaults: recoveryDefaults, keys: recoveryKeys, context: context)
                let app = Self.makeApp(fileSystem, defaults: recoveryDefaults, keys: recoveryKeys)
                if !app.manager.unlockWithPasswordSynchronously(current) {
                    guard let decision = app.manager.pendingVersionDecision, decision.possiblePowerLoss,
                          outcome.mode == .directoryFlushFailure else {
                        throw SimulatedVaultFileSystem.Fault.processGone
                    }
                    if decision.rotates {
                        try await app.manager.useOfferedVaultVersion(newPassword: Self.chosenPassword)
                    } else {
                        app.manager.useOfferedVaultVersion()
                    }
                }
            } verify: { second in
                await check(
                    second.restarted, "\(label), then \(second)", mode: outcome.mode, crashed: true,
                    recordMayBeAhead: second.mode == .powerLoss, inheriting: recoveryDefaults, keys: recoveryKeys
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

    /// The Touch ID item of the vault, if any, holds the key `vault.v2` opens with under
    /// `password`: never a retired one.
    private static func expectNoRetiredTouchIDKey(
        in keys: FlakyFormatV2KeyStore,
        folder fileSystem: SimulatedVaultFileSystem,
        password: String,
        _ label: String
    ) {
        guard let data = file("vault.v2", in: fileSystem),
              let opened = try? V2Fixtures.openWithPassword(data, password: password) else {
            Issue.record("\(label): vault.v2 does not open")
            return
        }
        defer { opened.key.wipe() }
        guard let item = keys.item(for: opened.header.vaultID) else { return }
        let current = try? opened.key.withUnsafeKeyMaterial { Data($0) }
        #expect(item == current, "\(label): the Touch ID item holds a retired key")
    }

    // MARK: - A volume that cannot flush a folder (part 7 review, S1)

    /// Some SMB and AFP shares cannot flush a directory at all. That must not stop R5 and R7, at
    /// the rotation or at the next unlock: otherwise the undo copy stays under the retired key,
    /// readable with the old password, its replacement stays staged for good, and restoring fails.
    @Test func onAVolumeThatCannotFlushFoldersARotationStillMovesTheUndoCopyToTheNewKey() async throws {
        let suites = Suites()
        let volume = SimulatedVaultFileSystem().snapshot.withLiveClock().withoutDirectoryFlushes()
        let (initial, setupDefaults, initialKeyID) = try Self.vaultAfterAnImport(in: suites, on: volume)

        // Undisturbed: done at the rotation itself.
        let fileSystem = SimulatedVaultFileSystem(initial)
        let live = suites.fresh("live", from: setupDefaults)
        let app = Self.makeApp(fileSystem, defaults: live)
        #expect(app.manager.unlockWithPasswordSynchronously(Self.oldPassword))
        try await app.manager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        let rotated = try #require(Self.preamble("vault.v2", in: fileSystem))
        #expect(rotated.keyID != initialKeyID)
        #expect(Self.preamble("vault.v2.rollback", in: fileSystem)?.keyID == rotated.keyID)
        #expect(Self.file("vault.v2.rollback.pending", in: fileSystem) == nil)
        Self.expectNothingRetired(in: fileSystem, passwords: [Self.oldPassword], strict: true, "rotation")

        // A process that dies at any step: the next unlock, on the same volume, finishes the job.
        var crashDefaults = setupDefaults
        try await CrashMatrix.run(from: initial, modes: [.processDeath]) { fileSystem in
            crashDefaults = suites.fresh("crash", from: setupDefaults)
            let app = Self.makeApp(fileSystem, defaults: crashDefaults)
            guard app.manager.unlockWithPasswordSynchronously(Self.oldPassword) else { throw UnlockFailed() }
            try await app.manager.changeMasterPassword(current: Self.oldPassword, to: Self.newPassword)
        } verify: { outcome in
            let label = "\(outcome)"
            let current = Self.passwords(opening: outcome.restarted, among: [Self.oldPassword, Self.newPassword])
            guard current.count == 1, let password = current.first else {
                Issue.record("\(label): opens with \(current.count) of the known passwords")
                return
            }
            let system = SimulatedVaultFileSystem(outcome.restarted.snapshot)
            guard let reopened = await Self.reopen(
                system, label, mode: outcome.mode, password: password, defaults: suites.fresh("reopened", from: crashDefaults)
            )?.app else { return }
            let vault = Self.preamble("vault.v2", in: system)?.keyID
            #expect(Self.preamble("vault.v2.rollback", in: system)?.keyID == vault, "\(label): the undo copy is under another key")
            #expect(Self.file("vault.v2.rollback.pending", in: system) == nil, "\(label): the staged copy is still there")
            Self.expectNothingRetired(in: system, passwords: [Self.oldPassword, Self.newPassword].filter { $0 != password }, label)
            do {
                try reopened.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(label): the undo copy does not restore: \(error)")
            }
        }
    }

    // MARK: - The rollback copy

    @Test func everyStepOfWritingTheRollbackCopyLeavesTheVaultAndAWholeCopy() async throws {
        let suites = Suites()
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
            guard let app = await Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults)?.app else { return }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(outcome)")
            // The previous copy or the new one, whole: it restores either way.
            do {
                try app.manager.restoreRollbackCopy()
            } catch {
                Issue.record("\(outcome): no usable undo copy: \(error)")
                return
            }
            guard let restored = await Self.reopen(system, "\(outcome)", mode: nil, password: Self.oldPassword, defaults: defaults)?.app else { return }
            let titles = Self.titles(restored)
            #expect(titles == ["Before"] || titles == ["Before", "Imported"], "\(outcome): \(titles)")
            if !outcome.wasDisturbed { #expect(titles == ["Before", "Imported"]) }
        }
    }

    @Test func everyStepOfRestoringTheRollbackCopyLeavesTheImportOrTheCopyAndRunsAgain() async throws {
        let suites = Suites()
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
            guard let app = await Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults)?.app else { return }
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
            guard let again = await Self.reopen(system, "\(outcome)", mode: nil, password: Self.oldPassword, defaults: defaults)?.app else { return }
            #expect(Self.titles(again) == ["Before"], "\(outcome)")
        }
    }

    // MARK: - KDF re-wrap (§8)

    @Test func everyStepOfAKDFRewrapLeavesAVaultThatOpensWithThePassword() async throws {
        let suites = Suites()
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
            guard let app = await Self.reopen(system, "\(outcome)", mode: outcome.mode, password: Self.oldPassword, defaults: defaults, policy: raised)?.app else { return }
            #expect(Self.titles(app) == ["Before", "Imported"], "\(outcome)")
        }
    }
}
