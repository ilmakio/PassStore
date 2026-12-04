import Foundation
import Testing
@testable import PassStore

/// Interrupts every step of every write sequence the v1 file store performs — by a crash, a
/// power cut, or a failed call — and checks what a relaunched app finds:
///
/// 1. A vault that opened before still opens, with either the contents it had before the
///    operation or the contents the operation wrote. Never neither, never a mix of the two.
/// 2. A save that reported failure left the previous contents in place, because the caller
///    rolls its own state back when it sees the error.
/// 3. Once a new master password is in the package, no file in the folder opens with the old
///    one. Until then, the rollback copy and temporary files may already open with the new one:
///    that is the safe direction, since it exposes nothing the owner has retired.
@MainActor
struct VaultStoreCrashTests {

    // MARK: - Fixtures

    private nonisolated static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault", isDirectory: true)
    private nonisolated static let movedFolder = URL(fileURLWithPath: "/passstore-simulated-volume/moved", isDirectory: true)

    private nonisolated static let oldPassword = "first-master-password"
    private nonisolated static let newPassword = "second-master-password"
    private nonisolated static let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
    private nonisolated static let vaultKey = crypto.generateVaultKey()
    private nonisolated static let oldKey = try! crypto.wrapVaultKey(vaultKey, password: oldPassword)
    private nonisolated static let newKey = try! crypto.wrapVaultKey(vaultKey, password: newPassword)

    /// One saved state of the vault, recognisable by its label.
    private struct Version {
        let label: String
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
    }

    private static func version(_ label: String, counter: Int, key: WrappedVaultKey = oldKey) -> Version {
        let date = Date(timeIntervalSince1970: TimeInterval(counter * 1_000))
        return Version(
            label: label,
            metadata: VaultMetadata(
                version: 1,
                wrappedVaultKey: key,
                biometricUnlockEnabled: false,
                updatedAt: date,
                writeCounter: counter,
                lastWriterID: "simulated-install"
            ),
            envelope: VaultEnvelope(
                version: 1,
                nonce: label,
                ciphertext: Data(repeating: UInt8(counter), count: 2_048).base64EncodedString(),
                tag: label,
                createdAt: date
            )
        )
    }

    private static let settingsEnvelope = VaultEnvelope(version: 1, nonce: "settings", ciphertext: "", tag: "settings", createdAt: .distantPast)

    private static func store(_ fileSystem: SimulatedVaultFileSystem, in directory: URL = folder) -> FileEncryptedVaultStore {
        FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: directory, managedDirectory: folder)
    }

    private static func save(_ version: Version, to store: FileEncryptedVaultStore) throws {
        try store.save(metadata: version.metadata, envelope: version.envelope)
    }

    /// A folder prepared by running real store operations on a fresh simulated volume.
    private static func prepared(_ build: (FileEncryptedVaultStore, SimulatedVaultFileSystem) throws -> Void) rethrows -> SimulatedVaultFileSystem.Snapshot {
        let fileSystem = SimulatedVaultFileSystem()
        try build(store(fileSystem), fileSystem)
        return fileSystem.snapshot
    }

    // MARK: - Checks

    /// The label of the version a fresh store opens in `directory`, or nil after recording why
    /// it is not one of `candidates`.
    @discardableResult
    private static func expectOpens(
        one candidates: [Version],
        in directory: URL = folder,
        _ outcome: CrashMatrix.Outcome,
        comparingKeys: Bool = true
    ) -> String? {
        let opened: (metadata: VaultMetadata, envelope: VaultEnvelope)?
        do {
            opened = try VaultFolderInspection.open(directory, in: outcome.restarted)
        } catch {
            Issue.record("\(outcome): the vault no longer opens: \(error)")
            return nil
        }
        guard let opened else {
            Issue.record("\(outcome): no vault left in \(directory.lastPathComponent)")
            return nil
        }
        let match = candidates.first { candidate in
            candidate.envelope.tag == opened.envelope.tag
                && candidate.envelope.ciphertext == opened.envelope.ciphertext
                && candidate.metadata.writeCounter == opened.metadata.writeCounter
                && (!comparingKeys || candidate.metadata.wrappedVaultKey == opened.metadata.wrappedVaultKey)
        }
        guard let match else {
            Issue.record("\(outcome): opened a mix — envelope \(opened.envelope.tag), counter \(opened.metadata.writeCounter)")
            return nil
        }
        return match.label
    }

    private static func label(of key: WrappedVaultKey) -> String {
        if key == oldKey { return "old" }
        if key == newKey { return "new" }
        return "unknown"
    }

    /// Invariant 3 above.
    private static func expectOnePasswordPerFolder(_ outcome: CrashMatrix.Outcome, in directory: URL = folder) {
        guard let package = try? VaultFolderInspection.open(directory, in: outcome.restarted) else { return }
        let packageKey = package.metadata.wrappedVaultKey
        let keys: [(file: String, key: WrappedVaultKey)]
        do {
            keys = try VaultFolderInspection.wrappedKeys(in: directory, of: outcome.restarted)
        } catch {
            Issue.record("\(outcome): unreadable wrapped key: \(error)")
            return
        }
        for entry in keys where entry.key != packageKey {
            let aheadOfThePackage = packageKey == oldKey && entry.key == newKey
                && (entry.file == "vault.rollback" || entry.file.hasSuffix(".tmp"))
            #expect(aheadOfThePackage, "\(outcome): \(entry.file) holds the \(label(of: entry.key)) password while the package holds the \(label(of: packageKey)) one")
        }
    }

    // MARK: - The write itself

    /// Every file's contents reach the disk before its name points at them, and the folder is
    /// flushed before the save returns. An ordinary save flushes the folder once, at the end.
    @Test func everyFileIsFlushedBeforeItsRenameAndTheFolderBeforeTheSaveReturns() async throws {
        let initial = try Self.prepared { store, _ in try Self.save(Self.version("A", counter: 1), to: store) }
        let steps = try await CrashMatrix.run(from: initial, modes: []) { fileSystem in
            try Self.save(Self.version("B", counter: 2), to: Self.store(fileSystem))
        } verify: { _ in }

        let renames = steps.filter { $0.kind == .rename }
        #expect(renames.map(\.name) == [
            "rename vault/.vault.package.*.tmp → vault/vault.package",
            "rename vault/.vault.meta.*.tmp → vault/vault.meta",
            "rename vault/.vault.enc.*.tmp → vault/vault.enc",
        ])
        for rename in renames {
            let flushed = steps[..<rename.index].last { $0.kind == .synchronizeFile && $0.path == rename.path }
            #expect(flushed != nil, "\(rename) is not preceded by a flush of its file")
        }
        #expect(steps.last?.name == "synchronizeDirectory passstore-simulated-volume/vault")
    }

    /// With a new wrapper, the package's rename is flushed before the mirror is written again, so
    /// the mirror cannot reach the disk holding the new password while the package does not.
    @Test func aNewWrapperIsFlushedIntoPlaceBeforeTheMirrorIsWritten() async throws {
        let initial = try Self.prepared { store, _ in try Self.save(Self.version("A", counter: 1), to: store) }
        let steps = try await CrashMatrix.run(from: initial, modes: []) { fileSystem in
            try Self.save(Self.version("B", counter: 2, key: Self.newKey), to: Self.store(fileSystem))
        } verify: { _ in }

        let packageRename = try #require(steps.first { $0.name == "rename vault/.vault.package.*.tmp → vault/vault.package" })
        #expect(steps[packageRename.index + 1].kind == .synchronizeDirectory)
        let firstMirrorStep = try #require(steps.first { $0.name.contains("vault.meta.*.tmp") })
        #expect(firstMirrorStep.index > packageRename.index + 1)
        // The old mirror was removed, durably, before the package changed.
        let removals = steps[..<packageRename.index].filter { $0.kind == .remove }.map(\.name)
        #expect(removals == ["remove vault/vault.meta", "remove vault/vault.enc"])
    }

    @Test func aNewVaultFolderSurvivesAPowerCutOnceItsFirstSaveIsDone() async throws {
        let empty = SimulatedVaultFileSystem().snapshot
        let create: (SimulatedVaultFileSystem) async throws -> Void = { fileSystem in
            try Self.save(Self.version("A", counter: 1), to: Self.store(fileSystem))
        }
        let steps = try await CrashMatrix.run(from: empty, modes: [], operation: create) { _ in }
        let packageRename = try #require(steps.first { $0.kind == .rename && $0.name.hasSuffix("vault/vault.package") })

        try await CrashMatrix.run(from: empty, modes: [.powerLoss], operation: create) { outcome in
            // Once the package's rename has been flushed, the vault exists for good — folder and all.
            guard let step = outcome.step, step.index > packageRename.index else { return }
            Self.expectOpens(one: [Self.version("A", counter: 1)], outcome)
        }
    }

    // MARK: - Saving

    @Test func everyStepOfASaveLeavesTheOldOrTheNewVersion() async throws {
        let before = Self.version("A", counter: 1)
        let after = Self.version("B", counter: 2)
        let initial = try Self.prepared { store, _ in try Self.save(before, to: store) }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.save(after, to: Self.store(fileSystem))
        } verify: { outcome in
            let opened = Self.expectOpens(one: [before, after], outcome)
            if !outcome.wasInterrupted { #expect(opened == "B", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "A", "\(outcome): the save reported failure but replaced the vault") }
            Self.expectOnePasswordPerFolder(outcome)
        }
    }

    /// A save over a 1.1.1 vault — only the mirror pair — writes its first package.
    @Test func everyStepOfTheFirstSaveOverAMirrorOnlyVaultLeavesTheOldOrTheNewVersion() async throws {
        let before = Self.version("A", counter: 0)
        let after = Self.version("B", counter: 1)
        let initial = try Self.prepared { store, fileSystem in
            try Self.save(before, to: store)
            try fileSystem.removeItem(at: Self.folder.appendingPathComponent("vault.package"))
            try fileSystem.synchronizeDirectory(at: Self.folder)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.save(after, to: Self.store(fileSystem))
        } verify: { outcome in
            let opened = Self.expectOpens(one: [before, after], outcome)
            if !outcome.wasInterrupted { #expect(opened == "B", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "A", "\(outcome)") }
        }
    }

    /// The store's half of a master password change, in the order the session calls it: the
    /// save carrying the new wrapper, then the rollback copy's rewrap.
    @Test func everyStepOfAPasswordChangeLeavesOnePasswordInTheFolder() async throws {
        let before = Self.version("A", counter: 2)
        let after = Self.version("B", counter: 3, key: Self.newKey)
        let initial = try Self.prepared { store, _ in
            try Self.save(Self.version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(before, to: store)
        }

        try await CrashMatrix.run(from: initial, modes: [.processDeath, .powerLoss]) { fileSystem in
            let store = Self.store(fileSystem)
            try Self.save(after, to: store)
            try store.rewrapRollbackCopy(with: Self.newKey)
        } verify: { outcome in
            let opened = Self.expectOpens(one: [before, after], outcome)
            if !outcome.wasInterrupted { #expect(opened == "B", "\(outcome)") }
            Self.expectOnePasswordPerFolder(outcome)
            // The undo copy of an import is still there, whichever password it is under.
            #expect(Self.store(outcome.restarted).rollbackCopyDate() != nil, "\(outcome): the rollback copy is gone")
        }
    }

    // MARK: - The rollback copy

    @Test func everyStepOfWritingTheRollbackCopyKeepsTheVaultAndAWholeCopy() async throws {
        let older = Self.version("R", counter: 1)
        let current = Self.version("A", counter: 2)
        let initial = try Self.prepared { store, _ in
            try Self.save(older, to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(current, to: store)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
        } verify: { outcome in
            #expect(Self.expectOpens(one: [current], outcome) == "A")
            // Whatever copy is there restores whole: the previous one or the new one.
            let store = Self.store(outcome.restarted)
            #expect(store.rollbackCopyDate() != nil, "\(outcome): the rollback copy is gone")
            do {
                try store.restoreRollbackCopy()
                let restored = Self.expectOpens(one: [older, current], outcome)
                if !outcome.wasInterrupted { #expect(restored == "A", "\(outcome)") }
            } catch {
                Issue.record("\(outcome): the rollback copy does not restore: \(error)")
            }
        }
    }

    @Test func everyStepOfRestoringTheRollbackCopyLeavesTheImportOrTheCopy() async throws {
        let beforeImport = Self.version("A", counter: 1)
        let imported = Self.version("B", counter: 2)
        let initial = try Self.prepared { store, _ in
            try Self.save(beforeImport, to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(imported, to: store)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).restoreRollbackCopy()
        } verify: { outcome in
            let opened = Self.expectOpens(one: [beforeImport, imported], outcome)
            if !outcome.wasInterrupted { #expect(opened == "A", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "B", "\(outcome)") }
            // The store never discards the copy itself; the session does once it is done.
            #expect(Self.store(outcome.restarted).rollbackCopyDate() != nil, "\(outcome)")
        }
    }

    /// A rollback copy written before the master password changed, by a build that did not
    /// rewrap it, still carries the old wrapper. Restoring it must never put that wrapper in the
    /// package — not even for the moment before the session writes its own.
    @Test func restoringAnUnrewrappedRollbackCopyNeverPutsTheOldPasswordInThePackage() async throws {
        let beforeImport = Self.version("A", counter: 1)
        let imported = Self.version("B", counter: 2, key: Self.newKey)
        let initial = try Self.prepared { store, fileSystem in
            try Self.save(beforeImport, to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            let rollbackURL = Self.folder.appendingPathComponent("vault.rollback")
            let stale = fileSystem.files(in: Self.folder)["vault.rollback"]!
            try Self.save(imported, to: store)
            try store.rewrapRollbackCopy(with: Self.newKey)
            fileSystem.seed(stale, at: rollbackURL)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).restoreRollbackCopy()
        } verify: { outcome in
            Self.expectOpens(one: [beforeImport, imported], outcome, comparingKeys: false)
            let package = try VaultFolderInspection.open(Self.folder, in: outcome.restarted)
            #expect(package?.metadata.wrappedVaultKey == Self.newKey, "\(outcome): the package opens with the retired password")
            let mirror = outcome.restarted.files(in: Self.folder)["vault.meta"]
                .flatMap { try? JSONDecoder().decode(VaultMetadata.self, from: $0) }
            #expect(mirror == nil || mirror?.wrappedVaultKey == Self.newKey, "\(outcome): the mirror opens with the retired password")
        }
    }

    @Test func everyStepOfDiscardingTheRollbackCopyKeepsTheVault() async throws {
        let current = Self.version("A", counter: 2)
        let initial = try Self.prepared { store, _ in
            try Self.save(Self.version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(current, to: store)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).discardRollbackCopy()
        } verify: { outcome in
            #expect(Self.expectOpens(one: [current], outcome) == "A")
            let store = Self.store(outcome.restarted)
            if !outcome.wasInterrupted { #expect(store.rollbackCopyDate() == nil) }
            if store.rollbackCopyDate() != nil {
                #expect(throws: Never.self, "\(outcome): a copy is offered that does not restore") {
                    try store.restoreRollbackCopy()
                }
            }
        }
    }

    // MARK: - Moving the vault

    @Test func everyStepOfCopyingTheVaultLeavesTheOriginalAndOnlyWholeCopies() async throws {
        let current = Self.version("A", counter: 2)
        let initial = try Self.prepared { store, _ in
            try Self.save(Self.version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(current, to: store)
        }
        let original = SimulatedVaultFileSystem(initial).files(in: Self.folder)

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).copyArtifacts(to: Self.movedFolder)
        } verify: { outcome in
            #expect(outcome.restarted.files(in: Self.folder) == original, "\(outcome): the original folder changed")
            let copies = outcome.restarted.files(in: Self.movedFolder)
            for name in FileEncryptedVaultStore.artifactFileNames {
                guard let copy = copies[name] else { continue }
                #expect(copy == original[name], "\(outcome): \(name) was copied incompletely")
            }
            if !outcome.wasInterrupted {
                #expect(Set(copies.keys) == Set(original.keys))
                #expect(outcome.restarted.permissions(at: Self.movedFolder) == 0o700)
                #expect(copies.keys.allSatisfy { outcome.restarted.permissions(at: Self.movedFolder.appendingPathComponent($0)) == 0o600 })
            }
            if copies["vault.package"] != nil {
                Self.expectOpens(one: [current], in: Self.movedFolder, outcome)
            }
        }
    }

    /// The last step of a move: the copy has been opened and saved to in its new folder, and the
    /// original is deleted. The copy must survive whatever interrupts that.
    @Test func everyStepOfRemovingTheDepartedCopyKeepsTheMovedVault() async throws {
        let current = Self.version("A", counter: 2)
        let saved = Self.version("B", counter: 3)
        let initial = try Self.prepared { store, _ in
            try Self.save(Self.version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(current, to: store)
            try store.copyArtifacts(to: Self.movedFolder)
            store.relocate(to: Self.movedFolder)
            try Self.save(saved, to: store)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            let store = Self.store(fileSystem, in: Self.movedFolder)
            try store.removeArtifacts(in: Self.folder)
        } verify: { outcome in
            #expect(Self.expectOpens(one: [saved], in: Self.movedFolder, outcome) == "B")
            if !outcome.wasInterrupted {
                #expect(outcome.restarted.files(in: Self.folder).isEmpty)
            }
        }
    }
}
