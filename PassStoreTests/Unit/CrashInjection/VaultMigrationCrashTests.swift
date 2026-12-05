import Foundation
import Testing
@testable import PassStore

/// Design §10 for the upgrade from format 1 (§7.2), automatic and from P6. After each step under
/// every `CrashMatrix` disturbance, a freshly built app with the preferences the disturbed process
/// left must find:
///
/// - a vault that opens with the master password, with everything committed before;
/// - once it is format 2 and that unlock has run its recovery (M4–M5): this vault's stub in
///   `vault.package`, no format 1 file but the pre-v2 copy, no staged rollback copy, and no file
///   but the pre-v2 copy under the format 1 key (it is retired: the upgrade made a new one);
/// - the undo copy of the last import, in whichever format the vault is in;
/// - the same folder after a second unlock (recovery is idempotent), and after a second crash
///   during that recovery.
///
/// Files are stamped at the epoch (no live clock), so every temporary file a crash leaves counts
/// as stale and must be gone after the next unlock.
@MainActor
struct VaultMigrationCrashTests {
    typealias V2 = VaultFormatV2
    typealias F = MigrationFixtures

    private static let formatV1Names: Set<String> = [
        "vault.package", "vault.meta", "vault.enc", "vault.rollback", "vault.meta.rollback", "vault.enc.rollback",
    ]

    /// Opens the folder as a relaunched app would and checks it.
    ///
    /// `recordMayBeAhead`: after failed folder flushes, the record of the upgrade can outlive the
    /// upgrade itself. The format 1 copy then found is reported, and stays format 1.
    private static func check(
        _ restarted: SimulatedVaultFileSystem,
        _ label: String,
        recordMayBeAhead: Bool,
        inheriting live: UserDefaults,
        suites: F.Suites
    ) {
        let defaults = suites.fresh("reopened", inheriting: live)
        let app = F.makeApp(restarted, defaults: defaults)
        guard app.manager.unlockWithPasswordSynchronously(F.password) else {
            Issue.record("\(label): the vault does not open: \(app.manager.lastErrorMessage ?? "")")
            return
        }
        #expect(app.manager.pendingVersionDecision == nil, "\(label)")
        #expect(F.titles(app) == ["Alpha", "Beta"], "\(label): \(F.titles(app))")
        #expect(app.manager.rollbackCopyDate() != nil, "\(label): the undo copy is gone")
        let names = F.names(in: restarted)
        #expect(!names.contains(where: VaultArtifacts.isTemporaryFile), "\(label): \(names.sorted())")
        #expect(!names.contains("vault.v2.rollback.pending"), "\(label)")
        switch app.manager.capabilities.format {
        case .format2:
            expectUpgradeFinished(restarted, label)
        case .format1:
            #expect(recordMayBeAhead, "\(label): not upgraded at the unlock: \(app.manager.lastErrorMessage ?? "")")
            #expect(!names.contains("vault.v2"), "\(label)")
        case nil:
            Issue.record("\(label): locked")
        }
        // Idempotent: a second unlock finds nothing to do.
        app.manager.lock()
        let before = restarted.files(in: F.folder)
        let again = F.makeApp(restarted, defaults: suites.fresh("again", inheriting: defaults))
        #expect(again.manager.unlockWithPasswordSynchronously(F.password), "\(label): second unlock")
        #expect(restarted.files(in: F.folder) == before, "\(label): the second unlock changed the folder")
    }

    private static func expectUpgradeFinished(_ fileSystem: SimulatedVaultFileSystem, _ label: String) {
        let names = F.names(in: fileSystem)
        #expect(names.isSubset(of: ["vault.v2", "vault.package", "vault.package.pre-v2", "vault.v2.rollback"]), "\(label): \(names.sorted())")
        guard let header = try? F.header(in: fileSystem) else {
            Issue.record("\(label): vault.v2 does not open")
            return
        }
        let stub = F.file("vault.package", in: fileSystem).flatMap(V2.Stub.decode)
        #expect(stub?.vaultID == header.vaultID, "\(label): no stub")
        #expect(F.file("vault.v2.rollback", in: fileSystem).flatMap { try? V2.Container.parse($0).preamble.keyID } == header.keyID,
                "\(label): the undo copy is not under the vault's key")
        // The format 1 key is retired: only the pre-v2 copy holds a key wrapped under it.
        let wrapped = (try? VaultFolderInspection.wrappedKeys(in: F.folder, of: fileSystem)) ?? []
        let holders = wrapped.filter { !$0.key.salt.isEmpty }.map(\.file)
        #expect(holders.allSatisfy { $0 == "vault.package.pre-v2" }, "\(label): \(holders)")
    }

    // MARK: Automatic, at a password unlock

    @Test func everyStepOfAnAutomaticUpgradeLeavesAVaultThatOpensAndFinishes() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        let initial = try F.formatV1Vault(in: suites, rollback: true)
        var live = suites.fresh("live")
        var recovered = false

        let steps = try await CrashMatrix.run(from: initial) { fileSystem in
            live = suites.fresh("live")
            let app = F.makeApp(fileSystem, defaults: live)
            _ = app.manager.unlockWithPasswordSynchronously(F.password)
            if !fileSystem.steps.isEmpty, app.manager.lockState == .unlocked, fileSystem.files(in: F.folder)["vault.v2"] != nil {
                #expect(app.manager.capabilities.format == .format2, "\(fileSystem.steps.last.map(String.init(describing:)) ?? ""): \(app.manager.lastErrorMessage ?? "")")
            }
        } verify: { outcome in
            let label = outcome.description
            // The record of the upgrade is written only once `vault.v2` is durable (PR 53 review
            // F2), so not even failed folder flushes leave it ahead of the folder.
            Self.check(
                SimulatedVaultFileSystem(outcome.restarted.snapshot), label,
                recordMayBeAhead: false,
                inheriting: live, suites: suites
            )
            // A second crash, during the recovery of an upgrade that committed and did not finish.
            let names = F.names(in: outcome.restarted)
            guard !recovered, names.contains("vault.v2"), !(F.file("vault.package", in: outcome.restarted).map { V2.Stub.decode($0) != nil } ?? true) else { return }
            recovered = true
            let crashedDefaults = live
            var recoveryDefaults = crashedDefaults
            try await CrashMatrix.run(from: outcome.restarted.snapshot, modes: CrashMatrix.Mode.crashes) { fileSystem in
                recoveryDefaults = suites.fresh("recovery", inheriting: crashedDefaults)
                _ = F.makeApp(fileSystem, defaults: recoveryDefaults).manager.unlockWithPasswordSynchronously(F.password)
            } verify: { second in
                Self.check(
                    SimulatedVaultFileSystem(second.restarted.snapshot), "\(label), then \(second)",
                    recordMayBeAhead: false, inheriting: recoveryDefaults, suites: suites
                )
            }
        }
        #expect(recovered, "no step left an unfinished upgrade")
        // The commit is exclusive, and the stub only follows it.
        let names = steps.map(\.name)
        let commit = try #require(names.firstIndex { $0.hasPrefix("renameExclusively") && $0.hasSuffix("/vault.v2") })
        let stub = try #require(names.lastIndex { $0.hasPrefix("rename") && $0.hasSuffix("/vault.package") })
        #expect(commit < stub)
    }

    // MARK: P6, "Upgrade…"

    @Test func everyStepOfAnUpgradeTheOwnerChoseLeavesAVaultThatOpens() async throws {
        let suites = F.Suites()
        defer { suites.removeAll() }
        // Written by another Mac: asked about, not upgraded by itself.
        let initial = try F.formatV1Vault(in: suites, install: F.otherMac, rollback: true)
        var live = suites.fresh("live")

        try await CrashMatrix.run(from: initial, modes: CrashMatrix.Mode.crashes + [.failure]) { fileSystem in
            live = suites.fresh("live")
            let app = F.makeApp(fileSystem, defaults: live)
            guard app.manager.unlockWithPasswordSynchronously(F.password) else { return }
            #expect(app.manager.formatUpgradeOffer == .askOnce)
            try await app.manager.upgradeVaultFormat(password: F.password)
        } verify: { outcome in
            let restarted = SimulatedVaultFileSystem(outcome.restarted.snapshot)
            let label = outcome.description
            let defaults = suites.fresh("reopened", inheriting: live)
            let app = F.makeApp(restarted, defaults: defaults)
            guard app.manager.unlockWithPasswordSynchronously(F.password) else {
                Issue.record("\(label): the vault does not open: \(app.manager.lastErrorMessage ?? "")")
                return
            }
            #expect(F.titles(app) == ["Alpha", "Beta"], "\(label)")
            #expect(app.manager.rollbackCopyDate() != nil, "\(label): the undo copy is gone")
            if app.manager.capabilities.format == .format2 {
                Self.expectUpgradeFinished(restarted, label)
            } else {
                #expect(!F.names(in: restarted).contains("vault.v2"), "\(label)")
                #expect(!F.names(in: restarted).contains("vault.v2.rollback.pending"), "\(label)")
            }
            if outcome.step == nil {
                #expect(outcome.error == nil)
                #expect(app.manager.capabilities.format == .format2)
            }
        }
    }
}
