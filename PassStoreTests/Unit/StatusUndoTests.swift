import Foundation
import Testing
@testable import PassStore

private enum StatusUndoTestFailure: Error { case expected }

/// The status bar's Undo used to undo whatever step existed, next to whatever message was showing.
/// "Moved X to Recently Deleted. Undo" could therefore roll back an import from minutes earlier and
/// drop everything done since. These pin the button to the action its message reports, and cover
/// the item actions that now record a step of their own.
@MainActor
struct StatusUndoTests {

    private func makeContainer(_ label: String, vaultStore: EncryptedVaultStore? = nil) -> AppContainer {
        let defaults = UserDefaults(suiteName: "StatusUndo-\(label)-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: vaultStore ?? InMemoryEncryptedVaultStore()
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        return container
    }

    private func draft(
        _ title: String,
        workspaceID: UUID? = nil,
        environment: EnvironmentValue = .preset(.dev),
        isFavorite: Bool = false
    ) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.workspaceID = workspaceID
        draft.environment = environment
        draft.isFavorite = isFavorite
        draft.fieldDrafts = [
            FieldDraft(
                key: "token",
                label: "Token",
                value: "invented-\(title)-value",
                kind: .secret,
                isSensitive: true,
                isMasked: true,
                sortOrder: 0
            )
        ]
        return draft
    }

    private func workspaceDraft(_ name: String) -> WorkspaceDraft {
        WorkspaceDraft(id: nil, name: name, icon: "shippingbox", colorHex: "#4A7AFF", notes: "")
    }

    /// An import that records its own undo step, as the older action the button must not reach.
    private func importCredential(_ host: String, into viewModel: VaultViewModel) throws {
        let parsed = try DeveloperCredentialImporter.parse(
            contents: "machine \(host) login someone password invented-import-token\n",
            fileName: ".netrc"
        )
        viewModel.pendingDeveloperImport = parsed.credentials
        viewModel.pendingDeveloperImportFormat = parsed.format
        viewModel.confirmDeveloperImport()
    }

    private func item(_ title: String, in viewModel: VaultViewModel) throws -> SecretItemEntity {
        try #require(viewModel.items.first { $0.title == title })
    }

    // MARK: - Which step the footer offers

    @Test func theFooterUndoesTheTrashNotAnOlderImport() throws {
        let container = makeContainer("TrashAfterImport")
        _ = try container.itemRepository.saveItem(draft("Kept Secret"))
        let viewModel = VaultViewModel(container: container)

        try importCredential("imported.example.invalid", into: viewModel)
        let importLabel = try #require(viewModel.undoActionLabel)
        #expect(importLabel.hasPrefix("Import from"))
        // Right after the import its own message offers its own undo.
        #expect(viewModel.statusUndoLabel == importLabel)

        viewModel.requestDeletion(of: try item("Kept Secret", in: viewModel))

        #expect(viewModel.lastActionMessage == "Moved “Kept Secret” to Recently Deleted.")
        #expect(viewModel.statusUndoLabel == "Move to Recently Deleted")
        #expect(viewModel.undoActionLabel == "Move to Recently Deleted")

        viewModel.undoStatusAction()

        // The trash is undone and the import is not.
        #expect(viewModel.items.contains { $0.title == "Kept Secret" })
        #expect(viewModel.items.contains { $0.title == "imported.example.invalid" })
        #expect(viewModel.statusUndoLabel == nil)
    }

    @Test func anUnrelatedMessageOffersNoUndoAndLeavesTheOlderStepAlone() throws {
        let container = makeContainer("UnrelatedMessage")
        let viewModel = VaultViewModel(container: container)

        try importCredential("older.example.invalid", into: viewModel)
        let importLabel = try #require(viewModel.undoActionLabel)

        // What any action that reports something without changing the vault does, such as a copy
        // (which would touch the real pasteboard here).
        viewModel.lastActionMessage = "Copied Token from “older.example.invalid”."
        #expect(viewModel.statusUndoLabel == nil)
        viewModel.undoStatusAction()
        #expect(viewModel.items.contains { $0.title == "older.example.invalid" })

        // The button did nothing, so ⌘Z still has the import, named as such, and it still works.
        #expect(viewModel.undoActionLabel == importLabel)
        viewModel.undoLastDestructiveAction()
        #expect(!viewModel.items.contains { $0.title == "older.example.invalid" })
    }

    /// Recovering from the trash records no step but does change the vault, so an older step is
    /// no longer offered rather than undoing the recovery along with it.
    @Test func anUnrelatedChangeExpiresTheOlderStep() throws {
        let container = makeContainer("UnrelatedChange")
        let trashed = try container.itemRepository.saveItem(draft("Old Trash"))
        try container.itemRepository.trashItem(trashed)
        let viewModel = VaultViewModel(container: container)

        try importCredential("older.example.invalid", into: viewModel)
        viewModel.restoreFromTrash(viewModel.deletedItems)
        #expect(viewModel.lastActionMessage == "Recovered “Old Trash”.")

        expectNoUndo(in: viewModel)
        #expect(viewModel.items.contains { $0.title == "older.example.invalid" })
        #expect(viewModel.items.contains { $0.title == "Old Trash" })
    }

    @Test func theFooterUndoGoesAwayWithItsMessage() throws {
        let container = makeContainer("MessageDismissed")
        _ = try container.itemRepository.saveItem(draft("Brief"))
        let viewModel = VaultViewModel(container: container)

        viewModel.archive(try item("Brief", in: viewModel))
        #expect(viewModel.statusUndoLabel == "Archive")

        viewModel.lastActionMessage = nil
        #expect(viewModel.statusUndoLabel == nil)
        #expect(viewModel.undoActionLabel == "Archive")
    }

    // MARK: - Moving to Recently Deleted

    @Test func trashingNoLongerAsksButDestroyingStillDoes() throws {
        let container = makeContainer("TrashNoConfirm")
        _ = try container.itemRepository.saveItem(draft("Quick"))
        let viewModel = VaultViewModel(container: container)

        viewModel.requestDeletion(of: try item("Quick", in: viewModel))
        #expect(viewModel.itemsPendingDeletion.isEmpty)
        #expect(viewModel.deletedItems.map(\.title) == ["Quick"])

        viewModel.requestDeletion(of: viewModel.deletedItems)
        #expect(viewModel.itemsPendingDeletion.map(\.title) == ["Quick"])
        #expect(viewModel.pendingDeletionIsPermanent)
        #expect(viewModel.deletedItems.map(\.title) == ["Quick"])
    }

    @Test func undoingATrashPutsBackWorkspaceStarAndSelection() throws {
        let container = makeContainer("TrashUndo")
        let viewModel = VaultViewModel(container: container)
        let workspace = try #require(viewModel.createWorkspace(workspaceDraft("Project")))
        viewModel.saveItem(draft("Starred", workspaceID: workspace.id, isFavorite: true))
        let starred = try item("Starred", in: viewModel)
        viewModel.selectDestination(.workspace(workspace.id))
        viewModel.selectedItemID = starred.id

        viewModel.requestDeletionOfSelectedItem()
        #expect(viewModel.selectedItemID == nil)
        #expect(!viewModel.items.contains { $0.id == starred.id })

        viewModel.undoStatusAction()

        let restored = try #require(viewModel.items.first { $0.id == starred.id })
        #expect(!restored.isDeleted)
        #expect(restored.workspace?.id == workspace.id)
        #expect(restored.isFavorite)
        #expect(viewModel.selectedDestination == .workspace(workspace.id))
        #expect(viewModel.selectedItemID == starred.id)
        #expect(viewModel.deletedItems.isEmpty)
    }

    @Test func undoingAMultiSelectionTrashBringsTheSelectionBack() throws {
        let container = makeContainer("TrashMultiUndo")
        _ = try container.itemRepository.saveItem(draft("First"))
        _ = try container.itemRepository.saveItem(draft("Second"))
        let viewModel = VaultViewModel(container: container)
        let ids = Set(viewModel.items.map(\.id))
        viewModel.multiSelectedIDs = ids

        viewModel.requestDeletionOfMultiSelection()
        #expect(viewModel.lastActionMessage == "Moved 2 items to Recently Deleted.")
        #expect(viewModel.items.isEmpty)

        viewModel.undoStatusAction()
        #expect(Set(viewModel.items.map(\.id)) == ids)
        #expect(viewModel.multiSelectedIDs == ids)
    }

    @Test func aFailedTrashKeepsTheEarlierStep() throws {
        let store = ToggleSaveStore()
        let container = makeContainer("TrashFailure", vaultStore: store)
        _ = try container.itemRepository.saveItem(draft("Earlier"))
        _ = try container.itemRepository.saveItem(draft("Stubborn"))
        let viewModel = VaultViewModel(container: container)
        viewModel.archive(try item("Earlier", in: viewModel))
        #expect(viewModel.undoActionLabel == "Archive")

        store.rejectsSaves = true
        viewModel.requestDeletion(of: try item("Stubborn", in: viewModel))

        #expect(viewModel.alertMessage == StatusUndoTestFailure.expected.localizedDescription)
        #expect(viewModel.deletedItems.isEmpty)
        #expect(viewModel.undoActionLabel == "Archive")
    }

    // MARK: - Archiving

    @Test func archivingAndUnarchivingCanBeUndone() throws {
        let container = makeContainer("ArchiveUndo")
        _ = try container.itemRepository.saveItem(draft("Shelved"))
        let viewModel = VaultViewModel(container: container)
        let shelved = try item("Shelved", in: viewModel)
        viewModel.selectedItemID = shelved.id

        viewModel.archive(shelved)
        #expect(viewModel.items.first { $0.id == shelved.id }?.isArchived == true)
        #expect(viewModel.statusUndoLabel == "Archive")

        viewModel.undoStatusAction()
        #expect(viewModel.items.first { $0.id == shelved.id }?.isArchived == false)
        #expect(viewModel.selectedItemID == shelved.id)

        viewModel.archive(try item("Shelved", in: viewModel))
        viewModel.selectDestination(.library(.archived))
        viewModel.restore(try item("Shelved", in: viewModel))
        #expect(viewModel.items.first { $0.id == shelved.id }?.isArchived == false)
        #expect(viewModel.statusUndoLabel == "Restore from Archive")

        viewModel.undoStatusAction()
        #expect(viewModel.items.first { $0.id == shelved.id }?.isArchived == true)
    }

    @Test func bulkArchivingCanBeUndoneAndReturnsToWhereTheOwnerWas() throws {
        let container = makeContainer("BulkArchiveUndo")
        _ = try container.itemRepository.saveItem(draft("One"))
        _ = try container.itemRepository.saveItem(draft("Two"))
        let viewModel = VaultViewModel(container: container)
        let ids = Set(viewModel.items.map(\.id))
        viewModel.multiSelectedIDs = ids

        viewModel.bulkArchive()
        #expect(viewModel.selectedDestination == .library(.archived))
        #expect(viewModel.items.allSatisfy { $0.isArchived })
        #expect(viewModel.statusUndoLabel == "Archive")

        viewModel.undoStatusAction()
        #expect(viewModel.items.allSatisfy { !$0.isArchived })
        #expect(viewModel.selectedDestination == .library(.allItems))
        #expect(viewModel.multiSelectedIDs == ids)
    }

    // MARK: - Moving

    @Test func movingToAnotherEnvironmentCanBeUndone() throws {
        let container = makeContainer("EnvironmentMoveUndo")
        let viewModel = VaultViewModel(container: container)
        let workspace = try #require(viewModel.createWorkspace(workspaceDraft("Service")))
        viewModel.saveItem(draft("Database", workspaceID: workspace.id, environment: .preset(.dev)))
        let database = try item("Database", in: viewModel)

        viewModel.moveItems([database.id], toEnvironment: .preset(.prod))
        #expect(viewModel.items.first { $0.id == database.id }?.environmentValue == .preset(.prod))
        #expect(viewModel.statusUndoLabel == "Move to Environment")

        viewModel.undoStatusAction()
        #expect(viewModel.items.first { $0.id == database.id }?.environmentValue == .preset(.dev))
    }

    @Test func aBulkEditCanBeUndone() throws {
        let container = makeContainer("BulkEditUndo")
        let viewModel = VaultViewModel(container: container)
        let workspace = try #require(viewModel.createWorkspace(workspaceDraft("Destination")))
        viewModel.saveItem(draft("Loose One"))
        viewModel.saveItem(draft("Loose Two"))
        viewModel.selectDestination(.library(.allItems))
        let ids = Set(viewModel.items.map(\.id))
        viewModel.multiSelectedIDs = ids

        var edit = BulkEditDraft.empty
        edit.workspaceAction = .move(workspace.id)
        edit.favoriteAction = .enable
        edit.tagsToAdd = ["invented-tag"]
        viewModel.applyBulkEdit(edit)
        #expect(viewModel.items.allSatisfy { $0.workspace?.id == workspace.id && $0.isFavorite })
        #expect(viewModel.lastActionMessage == "Edited 2 items.")
        #expect(viewModel.statusUndoLabel == "Bulk Edit")

        viewModel.undoStatusAction()
        #expect(viewModel.items.allSatisfy { $0.workspace == nil && !$0.isFavorite && $0.tags.isEmpty })
        #expect(viewModel.multiSelectedIDs == ids)
    }

    // MARK: - A step expires once anything else changes the vault

    private func value(of title: String, in viewModel: VaultViewModel) -> String? {
        viewModel.items.first { $0.title == title }?.fields.first?.plainValue
    }

    /// Asserts that neither the footer nor the menu offers an Undo, and that both entry points
    /// leave everything alone.
    private func expectNoUndo(in viewModel: VaultViewModel) {
        #expect(viewModel.statusUndoLabel == nil)
        #expect(viewModel.undoActionLabel == nil)
        let items = viewModel.items.map { "\($0.id)|\($0.updatedAt)|\($0.fields.first?.plainValue ?? "")" }
        let trash = viewModel.deletedItems.map(\.id)
        viewModel.undoStatusAction()
        viewModel.undoLastDestructiveAction()
        #expect(viewModel.items.map { "\($0.id)|\($0.updatedAt)|\($0.fields.first?.plainValue ?? "")" } == items)
        #expect(viewModel.deletedItems.map(\.id) == trash)
    }

    @Test func editingAnotherItemAfterATrashExpiresItsUndo() throws {
        let container = makeContainer("StaleAfterEdit")
        _ = try container.itemRepository.saveItem(draft("Gone"))
        let rotated = try container.itemRepository.saveItem(draft("Rotated"))
        let viewModel = VaultViewModel(container: container)

        viewModel.requestDeletion(of: try item("Gone", in: viewModel))
        #expect(viewModel.statusUndoLabel == "Move to Recently Deleted")

        var edit = draft("Rotated")
        edit.id = rotated.id
        edit.fieldDrafts[0].value = "invented-rotated-value"
        viewModel.saveItem(edit)

        expectNoUndo(in: viewModel)
        // The rotated secret survives, and the trashed item stays where it was put.
        #expect(value(of: "Rotated", in: viewModel) == "invented-rotated-value")
        #expect(viewModel.deletedItems.map(\.title) == ["Gone"])
    }

    @Test func addingAnItemAfterATrashExpiresItsUndo() throws {
        let container = makeContainer("StaleAfterAdd")
        _ = try container.itemRepository.saveItem(draft("Gone"))
        let viewModel = VaultViewModel(container: container)

        viewModel.requestDeletion(of: try item("Gone", in: viewModel))
        viewModel.saveItem(draft("Brand New"))

        expectNoUndo(in: viewModel)
        #expect(viewModel.items.contains { $0.title == "Brand New" })
        #expect(viewModel.deletedItems.map(\.title) == ["Gone"])
    }

    @Test func editingAfterAnImportExpiresTheImportUndo() throws {
        let container = makeContainer("StaleImport")
        let edited = try container.itemRepository.saveItem(draft("Edited Later"))
        let viewModel = VaultViewModel(container: container)

        try importCredential("stale.example.invalid", into: viewModel)
        #expect(viewModel.undoActionLabel != nil)

        var edit = draft("Edited Later")
        edit.id = edited.id
        edit.fieldDrafts[0].value = "invented-later-value"
        viewModel.saveItem(edit)

        expectNoUndo(in: viewModel)
        #expect(viewModel.items.contains { $0.title == "stale.example.invalid" })
        #expect(value(of: "Edited Later", in: viewModel) == "invented-later-value")
    }

    /// Moving to the trash does not touch settings, so its step neither restores them nor expires
    /// when one changes: undoing it brings the item back and leaves the new setting alone.
    @Test func aSettingsChangeAfterATrashIsNotRevertedByItsUndo() throws {
        let container = makeContainer("SettingsAfterTrash")
        _ = try container.itemRepository.saveItem(draft("Gone"))
        let viewModel = VaultViewModel(container: container)
        let originalSetting = container.settings.checksLinkedFilesOnFocus

        viewModel.requestDeletion(of: try item("Gone", in: viewModel))
        container.settings.checksLinkedFilesOnFocus = !originalSetting
        #expect(viewModel.statusUndoLabel == "Move to Recently Deleted")

        viewModel.undoStatusAction()
        #expect(viewModel.items.contains { $0.title == "Gone" })
        #expect(container.settings.checksLinkedFilesOnFocus == !originalSetting)
    }

    /// Restoring a backup does change settings, so its step restores them, and a settings change
    /// afterwards expires it rather than being reverted.
    @Test func aSettingsChangeAfterABackupRestoreExpiresItsUndo() async throws {
        let source = makeContainer("SettingsSource")
        _ = try source.itemRepository.saveItem(draft("From Backup"))
        source.settings.keepsSecretValueHistory = !source.settings.keepsSecretValueHistory
        let data = try source.exportService.exportFullBackupSynchronously(
            backup: ExportedBackupPayload(
                vault: source.memoryStore.makeSnapshot(),
                settings: source.settings.makeSettingsSnapshot()
            ),
            password: "invented-backup-password"
        )

        let container = makeContainer("SettingsTarget")
        _ = try container.itemRepository.saveItem(draft("Original"))
        let viewModel = VaultViewModel(container: container)
        viewModel.stageImport(data: data, fileName: "backup.pstore")
        #expect(await viewModel.prepareImport(password: "invented-backup-password"))
        _ = viewModel.applyStagedImport(mode: .replace)
        #expect(viewModel.undoActionLabel == "Vault Replacement")

        let linkedFileSetting = container.settings.checksLinkedFilesOnFocus
        container.settings.checksLinkedFilesOnFocus = !linkedFileSetting

        expectNoUndo(in: viewModel)
        #expect(container.settings.checksLinkedFilesOnFocus == !linkedFileSetting)
        #expect(viewModel.items.contains { $0.title == "From Backup" })

        // Putting the setting back is the vault exactly as the restore left it again.
        container.settings.checksLinkedFilesOnFocus = linkedFileSetting
        #expect(viewModel.undoActionLabel == "Vault Replacement")
        viewModel.undoLastDestructiveAction()
        #expect(viewModel.items.contains { $0.title == "Original" })
        #expect(!viewModel.items.contains { $0.title == "From Backup" })
    }

    /// Opening items stamps "last used" through the deferred write, which is not an edit: it must
    /// not take Undo away.
    @Test func viewingItemsDoesNotExpireTheStep() throws {
        let container = makeContainer("ViewingKeepsUndo")
        _ = try container.itemRepository.saveItem(draft("Gone"))
        _ = try container.itemRepository.saveItem(draft("Looked At"))
        _ = try container.itemRepository.saveItem(draft("Also Looked At"))
        let viewModel = VaultViewModel(container: container)

        viewModel.requestDeletion(of: try item("Gone", in: viewModel))
        viewModel.select(try item("Looked At", in: viewModel))
        viewModel.select(try item("Also Looked At", in: viewModel))
        viewModel.selectDestination(.library(.favorites))
        viewModel.selectDestination(.library(.allItems))

        #expect(viewModel.statusUndoLabel == "Move to Recently Deleted")
        #expect(viewModel.undoActionLabel == "Move to Recently Deleted")
        viewModel.undoStatusAction()
        #expect(viewModel.items.contains { $0.title == "Gone" })
        #expect(viewModel.deletedItems.isEmpty)
    }

    @Test func aFailedDeveloperImportKeepsTheEarlierStep() throws {
        let store = ToggleSaveStore()
        let container = makeContainer("ImportFailure", vaultStore: store)
        _ = try container.itemRepository.saveItem(draft("Earlier"))
        let viewModel = VaultViewModel(container: container)
        viewModel.archive(try item("Earlier", in: viewModel))
        #expect(viewModel.undoActionLabel == "Archive")

        store.rejectsSaves = true
        try importCredential("refused.example.invalid", into: viewModel)

        #expect(viewModel.alertMessage == StatusUndoTestFailure.expected.localizedDescription)
        #expect(!viewModel.items.contains { $0.title == "refused.example.invalid" })
        #expect(viewModel.undoActionLabel == "Archive")
    }

    @Test func aFailedEmptyTrashKeepsTheEarlierStep() throws {
        let store = ToggleSaveStore()
        let container = makeContainer("EmptyTrashFailure", vaultStore: store)
        _ = try container.itemRepository.saveItem(draft("Binned"))
        let viewModel = VaultViewModel(container: container)
        viewModel.requestDeletion(of: try item("Binned", in: viewModel))
        #expect(viewModel.undoActionLabel == "Move to Recently Deleted")

        store.rejectsSaves = true
        viewModel.emptyTrash()

        #expect(viewModel.deletedItems.map(\.title) == ["Binned"])
        #expect(viewModel.undoActionLabel == "Move to Recently Deleted")
    }
}

@MainActor
private final class ToggleSaveStore: EncryptedVaultStore {
    private let base = InMemoryEncryptedVaultStore()
    var rejectsSaves = false

    func hasVault() -> Bool { base.hasVault() }
    func loadMetadata() throws -> VaultMetadata { try base.loadMetadata() }
    func loadEnvelope() throws -> VaultEnvelope { try base.loadEnvelope() }
    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        if rejectsSaves { throw StatusUndoTestFailure.expected }
        try base.save(metadata: metadata, envelope: envelope)
    }
    func resetSecureVault() throws { try base.resetSecureVault() }
    func resetLegacyArtifacts() throws { try base.resetLegacyArtifacts() }
    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws {
        try base.writeRollbackCopy(settingsEnvelope: settingsEnvelope)
    }
    func rollbackCopyDate() -> Date? { base.rollbackCopyDate() }
    func restoreRollbackCopy() throws -> RollbackSettingsPayload? { try base.restoreRollbackCopy() }
    func discardRollbackCopy() throws { try base.discardRollbackCopy() }
    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws {
        try base.rewrapRollbackCopy(with: wrappedVaultKey)
    }
}
