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
        let trashed = try container.itemRepository.saveItem(draft("Old Trash"))
        try container.itemRepository.trashItem(trashed)
        let viewModel = VaultViewModel(container: container)

        try importCredential("older.example.invalid", into: viewModel)
        let importLabel = try #require(viewModel.undoActionLabel)

        // Recovering from the trash reports something, but records no step of its own.
        viewModel.restoreFromTrash(viewModel.deletedItems)
        #expect(viewModel.lastActionMessage == "Recovered “Old Trash”.")
        #expect(viewModel.statusUndoLabel == nil)
        viewModel.undoStatusAction()

        // The button did nothing, so ⌘Z still has the import, named as such.
        #expect(viewModel.items.contains { $0.title == "older.example.invalid" })
        #expect(viewModel.undoActionLabel == importLabel)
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
}
