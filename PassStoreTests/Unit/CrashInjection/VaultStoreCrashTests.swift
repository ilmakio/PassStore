import Foundation
import Testing
@testable import PassStore

/// Disturbs every step of every write sequence the v1 file store performs — a crash, a power cut
/// (every state the medium can be left in), a failure once, a full disk, a failing device, a
/// volume whose directory flushes fail — and checks what a relaunched app finds:
///
/// 1. A vault that opened before still opens, with either the contents it had before the
///    operation or the contents the operation wrote. Never neither, never a mix of the two.
/// 2. An operation that reported failure left the previous contents in place, because the
///    caller rolls its own state back when it sees the error.
/// 3. Passwords. Once the new master password is in the package, no vault file opens with the
///    old one; only the prepared original of the rollback copy, a temporary file, may still hold
///    it until the post-commit cleanup or the next unlock removes it. Before that, the rollback
///    copy and temporary files may already hold the new one — the safe direction — but only after
///    a crash: a change that reports failure leaves nothing under the new password (a dying device
///    that also refuses the undo is the one exception). After the next unlock's housekeeping,
///    every file in the folder holds the package's wrapper.
/// 4. The rollback copy — the undo of an import — survives every disturbance with its contents.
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

    /// Vault "A" under the old password, its mirror, and a rollback copy of an earlier "R".
    private static func folderWithARollbackCopy() throws -> SimulatedVaultFileSystem.Snapshot {
        try prepared { store, _ in
            try save(version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: settingsEnvelope)
            try save(version("A", counter: 2), to: store)
        }
    }

    // MARK: - Checks

    /// The label of the version a fresh store opens in `directory`, or nil after recording why
    /// it is not one of `candidates`.
    @discardableResult
    private static func expectOpens(
        one candidates: [Version],
        in directory: URL = folder,
        _ outcome: CrashMatrix.Outcome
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
                && candidate.metadata.wrappedVaultKey == opened.metadata.wrappedVaultKey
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
    private static func expectPasswordsInLine(
        _ outcome: CrashMatrix.Outcome,
        in fileSystem: SimulatedVaultFileSystem? = nil,
        afterHousekeeping: Bool = false
    ) {
        let fileSystem = fileSystem ?? outcome.restarted
        guard let package = try? VaultFolderInspection.open(folder, in: fileSystem) else { return }
        let packageKey = package.metadata.wrappedVaultKey
        let keys: [(file: String, key: WrappedVaultKey)]
        do {
            keys = try VaultFolderInspection.wrappedKeys(in: folder, of: fileSystem)
        } catch {
            Issue.record("\(outcome): unreadable wrapped key: \(error)")
            return
        }
        for entry in keys where entry.key != packageKey {
            let temporary = entry.file.hasSuffix(".tmp")
            let allowed: Bool
            if afterHousekeeping {
                allowed = false
            } else if packageKey == newKey {
                // Only the prepared original of the rollback copy, until its removal.
                allowed = temporary && entry.key == oldKey && entry.file.hasPrefix(".vault.rollback.")
            } else {
                let rollbackAhead = entry.file == "vault.rollback"
                    && (outcome.crashed || outcome.mode == .ioError)
                allowed = entry.key == newKey && (temporary || rollbackAhead)
            }
            #expect(allowed, "\(outcome)\(afterHousekeeping ? " after housekeeping" : ""): \(entry.file) holds the \(label(of: entry.key)) password while the package holds the \(label(of: packageKey)) one")
        }
        if afterHousekeeping {
            let leftovers = fileSystem.files(in: folder).keys.filter { $0.hasSuffix(".tmp") }
            #expect(leftovers.isEmpty, "\(outcome): temporary files left after housekeeping: \(leftovers.sorted())")
        }
    }

    /// The store error behind a `VaultWriteNotStarted`, or the error itself.
    private static func reason(_ error: Error?) -> VaultCryptoError? {
        ((error as? VaultWriteNotStarted)?.reason ?? error) as? VaultCryptoError
    }

    /// The label of the vault the rollback copy restores, read the way the session does.
    private static func rollbackLabel(_ fileSystem: SimulatedVaultFileSystem) -> String? {
        (try? store(fileSystem).loadRollbackCopy())?.envelope.tag
    }

    // MARK: - The write itself

    /// Every file's contents reach the disk before its name points at them, and the folder is
    /// flushed before the save returns. An ordinary save flushes the folder once, at the end.
    @Test func anOrdinarySaveFlushesEachFileBeforeItsRenameAndTheFolderOnceAtTheEnd() async throws {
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
        #expect(steps.filter { $0.kind == .synchronizeDirectory }.count == 1)
        #expect(steps.last?.name == "synchronizeDirectory passstore-simulated-volume/vault")
        #expect(!steps.contains { $0.kind == .remove })
    }

    /// The commit point of a password change is the package's rename, and nothing is written
    /// after it: every file the change needs was prepared and flushed first.
    @Test func aPasswordChangePreparesEverythingBeforeItsCommitPoint() async throws {
        let initial = try Self.folderWithARollbackCopy()
        let steps = try await CrashMatrix.run(from: initial, modes: []) { fileSystem in
            try Self.save(Self.version("B", counter: 3, key: Self.newKey), to: Self.store(fileSystem))
        } verify: { _ in }

        let commit = try #require(steps.first { $0.name == "rename vault/.vault.package.*.tmp → vault/vault.package" })
        let beforeCommit = steps[..<commit.index]
        let afterCommit = steps[(commit.index + 1)...]
        #expect(afterCommit.first?.kind == .synchronizeDirectory)
        #expect(!afterCommit.contains { $0.kind == .createFile || $0.kind == .write })
        // Prepared and flushed: the rollback copy twice (rewrapped, original), package, mirror.
        let created = beforeCommit.filter { $0.kind == .createFile }.map(\.name)
        #expect(created == [
            "createFile vault/.vault.rollback.*.tmp",
            "createFile vault/.vault.rollback.*.tmp",
            "createFile vault/.vault.package.*.tmp",
            "createFile vault/.vault.meta.*.tmp",
            "createFile vault/.vault.enc.*.tmp",
        ])
        let lastPrepared = try #require(beforeCommit.last { $0.kind == .synchronizeFile })
        let firstVisibleChange = try #require(beforeCommit.first { $0.kind == .remove || $0.kind == .rename })
        #expect(firstVisibleChange.index > lastPrepared.index)
        #expect(beforeCommit[(lastPrepared.index + 1)...].first?.kind == .synchronizeDirectory)
        // The mirror goes, then the rollback copy takes the new wrapper, each flushed; then the
        // package is read once more, to be sure nobody else wrote it, right before the commit.
        let visible = beforeCommit[firstVisibleChange.index...].map(\.name)
        #expect(visible == [
            "remove vault/vault.meta",
            "remove vault/vault.enc",
            "synchronizeDirectory passstore-simulated-volume/vault",
            "rename vault/.vault.rollback.*.tmp → vault/vault.rollback",
            "synchronizeDirectory passstore-simulated-volume/vault",
            "read vault/vault.package",
        ])
        // After the commit, the old wrapper's last copy is the first thing to go.
        let firstRemovalAfterCommit = try #require(afterCommit.first { $0.kind == .remove })
        #expect(firstRemovalAfterCommit.name == "remove vault/.vault.rollback.*.tmp")
        #expect(!afterCommit.prefix(while: { $0 != firstRemovalAfterCommit }).contains { $0.kind == .rename })
    }

    @Test func aNewVaultIsEitherAbsentOrWholeAfterAPowerCut() async throws {
        let empty = SimulatedVaultFileSystem().snapshot
        let created = Self.version("A", counter: 1)
        try await CrashMatrix.run(from: empty, modes: [.powerLoss]) { fileSystem in
            try Self.save(created, to: Self.store(fileSystem))
        } verify: { outcome in
            let store = Self.store(outcome.restarted)
            if store.hasVault() || !outcome.wasDisturbed {
                Self.expectOpens(one: [created], outcome)
            }
        }
        // The last step is the folder's full flush: after it, the vault is there for good.
        let steps = try await CrashMatrix.run(from: empty, modes: []) { fileSystem in
            try Self.save(created, to: Self.store(fileSystem))
        } verify: { _ in }
        let final = SimulatedVaultFileSystem(empty, interruption: .powerLoss(afterStep: steps.count - 1))
        try Self.save(created, to: Self.store(final))
        for state in final.restartedStates {
            #expect(Self.store(SimulatedVaultFileSystem(state)).hasVault(), "the first save of a new vault did not survive a power cut")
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
            if !outcome.wasDisturbed { #expect(opened == "B", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "A", "\(outcome): the save reported failure but replaced the vault") }
            Self.expectPasswordsInLine(outcome)
        }
    }

    /// A save over a 1.1.1 vault — only the mirror pair — writes its first package.
    @Test func everyStepOfTheFirstSaveOverAMirrorOnlyVaultLeavesTheOldOrTheNewVersion() async throws {
        let before = Self.version("A", counter: 0)
        let after = Self.version("B", counter: 1)
        let initial = try Self.prepared { store, fileSystem in
            try Self.save(before, to: store)
            try fileSystem.removeItem(at: Self.folder.appendingPathComponent("vault.package"))
            try fileSystem.synchronizeDirectory(at: Self.folder, .full)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.save(after, to: Self.store(fileSystem))
        } verify: { outcome in
            let opened = Self.expectOpens(one: [before, after], outcome)
            if !outcome.wasDisturbed { #expect(opened == "B", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "A", "\(outcome)") }
        }
    }

    /// A package that cannot be read is not written over: it may be a newer version, or a newer
    /// format, another Mac saved. The save says nothing was started, and nothing is touched.
    @Test func aSaveOverAnUnreadablePackageChangesNothing() async throws {
        let leftover = Self.folder.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        let initial = try Self.prepared { store, fileSystem in
            try Self.save(Self.version("A", counter: 1), to: store)
            fileSystem.seed(Data("not a vault package".utf8), at: Self.folder.appendingPathComponent("vault.package"))
            fileSystem.seed(Data("an interrupted write".utf8), at: leftover)
        }
        let before = SimulatedVaultFileSystem(initial).files(in: Self.folder)

        let steps = try await CrashMatrix.run(from: initial, modes: []) { fileSystem in
            #expect(throws: VaultWriteNotStarted.self) {
                try Self.save(Self.version("B", counter: 2), to: Self.store(fileSystem))
            }
        } verify: { outcome in
            #expect(outcome.restarted.files(in: Self.folder) == before)
        }
        #expect(steps.allSatisfy { $0.kind == .read || $0.kind == .list })
    }

    /// The store's half of a master password change, in the order the session calls it: the
    /// save carrying the new wrapper, then the rollback copy's rewrap (by then a no-op).
    @Test func everyStepOfAPasswordChangeLeavesOnePasswordAndTheUndoCopy() async throws {
        let before = Self.version("A", counter: 2)
        let after = Self.version("B", counter: 3, key: Self.newKey)
        let initial = try Self.folderWithARollbackCopy()
        let originalRollback = SimulatedVaultFileSystem(initial).files(in: Self.folder)["vault.rollback"]

        try await CrashMatrix.run(from: initial) { fileSystem in
            let store = Self.store(fileSystem)
            try Self.save(after, to: store)
            // As the session does: only a copy that cannot be rewritten is discarded.
            do {
                try store.rewrapRollbackCopy(with: Self.newKey)
            } catch VaultCryptoError.rollbackCopyCannotBeRewritten {
                try store.discardRollbackCopy()
            } catch {}
        } verify: { outcome in
            let opened = Self.expectOpens(one: [before, after], outcome)
            if !outcome.wasDisturbed { #expect(opened == "B", "\(outcome)") }
            if outcome.reportedFailure { #expect(opened == "A", "\(outcome): the change reported failure but took effect") }
            // Every failure before the commit says so, and nothing anyone opens has changed.
            if outcome.reportedFailure, outcome.mode != .ioError {
                #expect(outcome.error is VaultWriteNotStarted, "\(outcome): failed without saying nothing changed: \(String(describing: outcome.error))")
            }
            if Self.reason(outcome.error) == .rollbackCopyBlocksPasswordChange {
                // Raised before anything is written.
                #expect(outcome.restarted.files(in: Self.folder)["vault.rollback"] == originalRollback, "\(outcome)")
                #expect(outcome.restarted.files(in: Self.folder)["vault.meta"] != nil, "\(outcome): the mirror went although nothing was changed")
            }
            if outcome.mode == .diskFull, let step = outcome.step, step.kind == .createFile || step.kind == .write,
               step.name.contains(".vault.rollback.") {
                #expect(Self.reason(outcome.error) == .rollbackCopyBlocksPasswordChange, "\(outcome): \(String(describing: outcome.error))")
            }
            // Leftover temporary files: none after a run that was not disturbed. After a reported
            // failure, none of the rollback copy — the prepared copies are removed before the error
            // is thrown — unless the device itself refuses removals (`.ioError`). After a crash
            // they may remain; the next unlock removes them (checked below).
            let leftovers = outcome.restarted.files(in: Self.folder).keys.filter { $0.hasSuffix(".tmp") }
            if !outcome.wasDisturbed { #expect(leftovers.isEmpty, "\(outcome): \(leftovers.sorted())") }
            if outcome.reportedFailure, outcome.mode != .ioError {
                #expect(!leftovers.contains { $0.hasPrefix(".vault.rollback.") }, "\(outcome): \(leftovers.sorted())")
            }
            Self.expectPasswordsInLine(outcome)
            #expect(Self.rollbackLabel(outcome.restarted) == "R", "\(outcome): the undo copy of the import is gone or changed")

            // The next unlock's housekeeping puts every file in line with the package.
            Self.store(outcome.restarted).tidyAfterOpening()
            Self.expectPasswordsInLine(outcome, afterHousekeeping: true)
            #expect(Self.rollbackLabel(outcome.restarted) == "R", "\(outcome): housekeeping lost the undo copy")
        }
    }

    /// A crash during the next unlock's housekeeping, after a crash during the change.
    @Test func aSecondCrashDuringHousekeepingStillLeavesOnePasswordAndTheUndoCopy() async throws {
        let before = Self.version("A", counter: 2)
        let after = Self.version("B", counter: 3, key: Self.newKey)
        let initial = try Self.folderWithARollbackCopy()

        try await CrashMatrix.run(from: initial, modes: [.processDeath]) { fileSystem in
            try Self.save(after, to: Self.store(fileSystem))
        } verify: { first in
            try await CrashMatrix.run(from: first.restarted.snapshot, modes: CrashMatrix.Mode.crashes) { fileSystem in
                Self.store(fileSystem).tidyAfterOpening()
            } verify: { second in
                let outcome = CrashMatrix.Outcome(
                    step: first.step,
                    mode: first.mode,
                    variant: second.variant,
                    error: nil,
                    restarted: second.restarted
                )
                Self.expectOpens(one: [before, after], outcome)
                Self.expectPasswordsInLine(outcome)
                #expect(Self.rollbackLabel(second.restarted) == "R", "\(first), then \(second): the undo copy is gone")
            }
        }
    }

    /// A pre-release two-file rollback copy is carried over to the new password, not deleted.
    @Test func everyStepOfAPasswordChangeCarriesAPreReleaseRollbackPairOver() async throws {
        let before = Self.version("A", counter: 2)
        let after = Self.version("B", counter: 3, key: Self.newKey)
        let initial = try Self.prepared { store, fileSystem in
            try Self.save(Self.version("R", counter: 1), to: store)
            let files = fileSystem.files(in: Self.folder)
            fileSystem.seed(files["vault.meta"]!, at: Self.folder.appendingPathComponent("vault.meta.rollback"))
            fileSystem.seed(files["vault.enc"]!, at: Self.folder.appendingPathComponent("vault.enc.rollback"))
            try Self.save(before, to: store)
        }

        try await CrashMatrix.run(from: initial, modes: [.processDeath, .powerLoss, .diskFull]) { fileSystem in
            try Self.save(after, to: Self.store(fileSystem))
        } verify: { outcome in
            Self.expectOpens(one: [before, after], outcome)
            Self.expectPasswordsInLine(outcome)
            #expect(Self.rollbackLabel(outcome.restarted) == "R", "\(outcome): the pre-release undo copy is gone")
            if !outcome.wasDisturbed {
                let files = outcome.restarted.files(in: Self.folder)
                #expect(files["vault.meta.rollback"] == nil && files["vault.enc.rollback"] == nil)
                #expect(files["vault.rollback"] != nil)
            }
        }
    }

    // MARK: - The rollback copy

    @Test func everyStepOfWritingTheRollbackCopyKeepsTheVaultAndAWholeCopy() async throws {
        let initial = try Self.folderWithARollbackCopy()
        let current = Self.version("A", counter: 2)

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
        } verify: { outcome in
            #expect(Self.expectOpens(one: [current], outcome) == "A")
            // Whatever copy is there loads whole: the previous one or the new one.
            let restored = Self.rollbackLabel(outcome.restarted)
            #expect(restored == "R" || restored == "A", "\(outcome): the rollback copy is gone or damaged")
            if !outcome.wasDisturbed { #expect(restored == "A", "\(outcome)") }
            if outcome.reportedFailure { #expect(restored == "R", "\(outcome)") }
        }
    }

    @Test func everyStepOfDiscardingTheRollbackCopyKeepsTheVault() async throws {
        let initial = try Self.folderWithARollbackCopy()
        let current = Self.version("A", counter: 2)

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).discardRollbackCopy()
        } verify: { outcome in
            #expect(Self.expectOpens(one: [current], outcome) == "A")
            let store = Self.store(outcome.restarted)
            if !outcome.wasDisturbed { #expect(store.rollbackCopyDate() == nil) }
            if store.rollbackCopyDate() != nil {
                #expect(Self.rollbackLabel(outcome.restarted) == "R", "\(outcome): a copy is offered that does not load")
            }
        }
    }

    // MARK: - Erasing

    @Test func everyStepOfErasingLeavesTheVaultWholeOrGone() async throws {
        let initial = try Self.folderWithARollbackCopy()
        let current = Self.version("A", counter: 2)

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem).resetSecureVault()
        } verify: { outcome in
            let store = Self.store(outcome.restarted)
            if store.hasVault() {
                #expect(Self.expectOpens(one: [current], outcome) == "A")
            }
            if !outcome.wasDisturbed {
                #expect(outcome.restarted.files(in: Self.folder).isEmpty)
            }
        }
    }

    // MARK: - Moving the vault

    @Test func everyStepOfCopyingTheVaultLeavesTheOriginalAndOnlyWholeCopies() async throws {
        let initial = try Self.folderWithARollbackCopy()
        let current = Self.version("A", counter: 2)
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
            if !outcome.wasDisturbed {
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
        let saved = Self.version("B", counter: 3)
        let initial = try Self.prepared { store, _ in
            try Self.save(Self.version("R", counter: 1), to: store)
            try store.writeRollbackCopy(settingsEnvelope: Self.settingsEnvelope)
            try Self.save(Self.version("A", counter: 2), to: store)
            try store.copyArtifacts(to: Self.movedFolder)
            store.relocate(to: Self.movedFolder)
            try Self.save(saved, to: store)
        }

        try await CrashMatrix.run(from: initial) { fileSystem in
            try Self.store(fileSystem, in: Self.movedFolder).removeArtifacts(in: Self.folder)
        } verify: { outcome in
            #expect(Self.expectOpens(one: [saved], in: Self.movedFolder, outcome) == "B")
            if !outcome.wasDisturbed {
                #expect(outcome.restarted.files(in: Self.folder).isEmpty)
            }
        }
    }
}
