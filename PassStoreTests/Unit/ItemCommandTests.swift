import Foundation
import Testing
@testable import PassStore

private enum ItemCommandTestFailure: Error { case expected }

/// The item commands — Edit, Duplicate, Favorite, Archive, Move to Recently Deleted — are shared
/// by the menu bar, the keyboard and the command palette. These pin when each one is offered,
/// what it is called, and that it acts on the whole multi-selection where the list supports that.
@MainActor
struct ItemCommandTests {

    private func makeContainer(_ label: String, vaultStore: EncryptedVaultStore? = nil) -> AppContainer {
        let defaults = UserDefaults(suiteName: "ItemCommands-\(label)-\(UUID().uuidString)")!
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
        type: SecretItemType = .generic,
        isArchived: Bool = false,
        fields: [FieldDraft]? = nil
    ) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.type = type
        draft.isArchived = isArchived
        draft.fieldDrafts = fields ?? [
            FieldDraft(
                key: "token",
                label: "Token",
                value: "tok-\(title)-value-nobody-guesses",
                kind: .secret,
                isSensitive: true,
                isMasked: true
            )
        ]
        return draft
    }

    private func item(_ title: String, in viewModel: VaultViewModel) throws -> SecretItemEntity {
        try #require(
            viewModel.items.first { $0.title == title } ?? viewModel.deletedItems.first { $0.title == title }
        )
    }

    private func makeViewModel(_ label: String, titles: [String] = ["First", "Second"]) throws -> VaultViewModel {
        let container = makeContainer(label)
        for title in titles {
            _ = try container.itemRepository.saveItem(draft(title))
        }
        return VaultViewModel(container: container)
    }

    // MARK: - Availability

    @Test func nothingSelectedDisablesEveryItemCommand() throws {
        let viewModel = try makeViewModel("NoSelection")
        viewModel.select(nil)

        for command in ItemCommand.allCases {
            #expect(!viewModel.canPerform(command), "\(command) should need a selection")
        }
        #expect(!viewModel.editSelectionFromKeyboard())
        #expect(viewModel.activeSheet == nil)
    }

    @Test func aSingleSelectionEnablesEveryItemCommandUnderItsMenuName() throws {
        let viewModel = try makeViewModel("Single")
        viewModel.select(try item("First", in: viewModel))

        for command in ItemCommand.allCases {
            #expect(viewModel.canPerform(command), "\(command) should apply to one selected item")
        }
        #expect(viewModel.title(for: .edit) == "Edit Item")
        #expect(viewModel.title(for: .duplicate) == "Duplicate")
        #expect(viewModel.title(for: .toggleFavorite) == "Add to Favorites")
        #expect(viewModel.title(for: .toggleArchive) == "Archive")
        #expect(viewModel.title(for: .moveToRecentlyDeleted) == "Move to Recently Deleted")
        #expect(viewModel.canEditSingleItem)
    }

    @Test func aLockedVaultDisablesEveryItemCommand() throws {
        let viewModel = try makeViewModel("Locked")
        viewModel.select(try item("First", in: viewModel))

        viewModel.container.sessionManager.lock()

        for command in ItemCommand.allCases {
            #expect(!viewModel.canPerform(command), "\(command) must not run on a locked vault")
            #expect(!viewModel.canPerform(command, fromPalette: true))
        }
        #expect(!viewModel.editSelectionFromKeyboard())
    }

    @Test func setupASheetOrSettingsOnScreenDisableTheItemCommands() throws {
        let viewModel = try makeViewModel("Modal")
        viewModel.select(try item("First", in: viewModel))

        viewModel.isOnboardingPresented = true
        #expect(!viewModel.canPerform(.moveToRecentlyDeleted))
        #expect(!viewModel.canEditSingleItem)
        viewModel.isOnboardingPresented = false

        viewModel.activeSheet = .passwordGenerator
        #expect(!viewModel.canPerform(.duplicate))
        #expect(!viewModel.editSelectionFromKeyboard())
        viewModel.activeSheet = nil

        viewModel.settingsWindowKeyStatusChanged(isKey: true)
        #expect(!viewModel.canPerform(.toggleFavorite))
        viewModel.settingsWindowKeyStatusChanged(isKey: false)

        #expect(viewModel.canPerform(.toggleFavorite))
    }

    /// The palette has its own search field, where ⌘⌫ and friends belong to the text. Its own
    /// rows still have to see the commands, because it is on screen while it lists them.
    @Test func theMenuStandsDownWhileThePaletteIsOpenButThePaletteStillOffersTheCommands() throws {
        let viewModel = try makeViewModel("Palette")
        viewModel.select(try item("First", in: viewModel))
        viewModel.isCommandPalettePresented = true

        #expect(!viewModel.canPerform(.moveToRecentlyDeleted))
        #expect(viewModel.canPerform(.moveToRecentlyDeleted, fromPalette: true))
    }

    // MARK: - Multi-selection

    @Test func aMultiSelectionIsActedOnAsAWhole() throws {
        let viewModel = try makeViewModel("Multi", titles: ["First", "Second", "Third"])
        let first = try item("First", in: viewModel)
        let second = try item("Second", in: viewModel)
        viewModel.multiSelectedIDs = [first.id, second.id]
        viewModel.selectedItemID = first.id

        #expect(viewModel.title(for: .edit) == "Edit 2 Items…")
        #expect(viewModel.title(for: .duplicate) == "Duplicate 2 Items")
        #expect(viewModel.title(for: .toggleArchive) == "Archive 2 Items")
        #expect(viewModel.title(for: .moveToRecentlyDeleted) == "Move 2 Items to Recently Deleted")
        // Return is for opening one item; a bulk edit stays behind the menu command.
        #expect(!viewModel.canEditSingleItem)
        #expect(!viewModel.editSelectionFromKeyboard())

        viewModel.perform(.toggleFavorite)
        #expect(try item("First", in: viewModel).isFavorite)
        #expect(try item("Second", in: viewModel).isFavorite)
        #expect(try !item("Third", in: viewModel).isFavorite)
        #expect(viewModel.title(for: .toggleFavorite) == "Remove from Favorites")

        viewModel.perform(.edit)
        guard case .bulkEdit? = viewModel.activeSheet else {
            Issue.record("Edit on a multi-selection should open the bulk editor")
            return
        }
        viewModel.activeSheet = nil

        // Straight to Recently Deleted, no confirmation, and undoable.
        viewModel.perform(.moveToRecentlyDeleted)
        #expect(viewModel.itemsPendingDeletion.isEmpty)
        #expect(Set(viewModel.deletedItems.map(\.title)) == ["First", "Second"])
        #expect(viewModel.undoActionLabel == "Move to Recently Deleted")
    }

    /// One archived item can be restored from the menu; several cannot, because there is no
    /// bulk restore to hand them to.
    @Test func archivedItemsAreRestoredOneAtATime() throws {
        let container = makeContainer("Archived")
        _ = try container.itemRepository.saveItem(draft("Shelved", isArchived: true))
        _ = try container.itemRepository.saveItem(draft("Also Shelved", isArchived: true))
        let viewModel = VaultViewModel(container: container)
        viewModel.selectDestination(.library(.archived))
        let shelved = try item("Shelved", in: viewModel)
        let alsoShelved = try item("Also Shelved", in: viewModel)

        viewModel.select(shelved)
        #expect(viewModel.canPerform(.toggleArchive))
        #expect(viewModel.title(for: .toggleArchive) == "Restore from Archive")

        viewModel.multiSelectedIDs = [shelved.id, alsoShelved.id]
        #expect(viewModel.multiSelectedItems.count == 2)
        #expect(!viewModel.canPerform(.toggleArchive))
    }

    // MARK: - Single item

    @Test func singleItemCommandsGoThroughTheExistingEntryPoints() throws {
        let viewModel = try makeViewModel("SingleActions", titles: ["Original"])
        viewModel.select(try item("Original", in: viewModel))

        #expect(viewModel.editSelectionFromKeyboard())
        guard case .editItem(let editedID)? = viewModel.activeSheet else {
            Issue.record("Return should open the editor")
            return
        }
        #expect(editedID == (try item("Original", in: viewModel)).id)
        viewModel.activeSheet = nil

        viewModel.perform(.duplicate)
        #expect(viewModel.items.count == 2)

        viewModel.select(try item("Original", in: viewModel))
        viewModel.perform(.toggleFavorite)
        #expect(try item("Original", in: viewModel).isFavorite)

        viewModel.select(try item("Original", in: viewModel))
        viewModel.perform(.moveToRecentlyDeleted)
        #expect(viewModel.itemsPendingDeletion.isEmpty)
        #expect(viewModel.deletedItems.map(\.title) == ["Original"])
    }

    @Test func inRecentlyDeletedOnlyDeletingForeverIsOffered() throws {
        let viewModel = try makeViewModel("Trash", titles: ["Binned"])
        viewModel.requestDeletion(of: try item("Binned", in: viewModel))
        viewModel.selectDestination(.library(.recentlyDeleted))
        viewModel.select(try item("Binned", in: viewModel))

        #expect(!viewModel.canPerform(.edit))
        #expect(!viewModel.canPerform(.duplicate))
        #expect(!viewModel.canPerform(.toggleFavorite))
        #expect(!viewModel.canPerform(.toggleArchive))
        #expect(viewModel.canPerform(.moveToRecentlyDeleted))
        #expect(viewModel.title(for: .moveToRecentlyDeleted) == "Delete Forever…")

        // Destroying something still asks first.
        viewModel.perform(.moveToRecentlyDeleted)
        #expect(viewModel.itemsPendingDeletion.map(\.title) == ["Binned"])
    }

    // MARK: - Copy label

    @Test func theCopyCommandIsNamedAfterTheFieldItCopies() throws {
        let container = makeContainer("CopyLabel")
        _ = try container.itemRepository.saveItem(draft("Postgres", type: .database, fields: [
            FieldDraft(key: "host", label: "Host", value: "db.example.invalid", kind: .text, isSensitive: false),
            FieldDraft(key: "password", label: "Password", value: "pw-nobody-guesses", kind: .secret, isSensitive: true, sortOrder: 1)
        ]))
        _ = try container.itemRepository.saveItem(draft("Stripe", type: .apiCredential, fields: [
            FieldDraft(key: "account", label: "Account", value: "acct", kind: .text, isSensitive: false),
            FieldDraft(key: "api_key", label: "API Key", value: "sk-nobody-guesses", kind: .secret, isSensitive: true, sortOrder: 1)
        ]))
        _ = try container.itemRepository.saveItem(draft("Service Env", type: .envGroup, fields: [
            FieldDraft(key: "SERVICE_URL", label: "SERVICE_URL", value: "https://example.invalid", kind: .text, isSensitive: false)
        ]))
        _ = try container.itemRepository.saveItem(draft("Locked Down", fields: [
            FieldDraft(key: "token", label: "Token", value: "tok-nobody-guesses", kind: .secret, isSensitive: true, isCopyable: false)
        ]))
        let viewModel = VaultViewModel(container: container)

        viewModel.select(nil)
        #expect(viewModel.primaryCopyCommandTitle == "Copy Secret")

        viewModel.select(try item("Postgres", in: viewModel))
        #expect(viewModel.primaryCopyCommandTitle == "Copy Password")

        viewModel.select(try item("Stripe", in: viewModel))
        #expect(viewModel.primaryCopyCommandTitle == "Copy API Key")

        viewModel.select(try item("Service Env", in: viewModel))
        #expect(viewModel.primaryCopyCommandTitle == "Copy SERVICE_URL")

        // Nothing it is allowed to copy: the generic name, not a field it will not copy.
        viewModel.select(try item("Locked Down", in: viewModel))
        #expect(viewModel.primaryCopyCommandTitle == "Copy Secret")
    }

    // MARK: - Command palette

    private func paletteIDs(_ viewModel: VaultViewModel) -> Set<String> {
        viewModel.isCommandPalettePresented = true
        defer { viewModel.isCommandPalettePresented = false }
        return Set(viewModel.makeCommandPaletteEntries().map(\.id))
    }

    @Test func thePaletteOffersItemCommandsOnlyWithASelection() throws {
        let viewModel = try makeViewModel("PaletteItems")

        viewModel.select(nil)
        let withoutSelection = paletteIDs(viewModel)
        for command in ItemCommand.allCases {
            #expect(!withoutSelection.contains("cmd.item.\(command)"))
        }
        #expect(!withoutSelection.contains("cmd.itemHistory"))
        #expect(!withoutSelection.contains("cmd.updateFromLinkedFile"))
        // Vault-wide commands do not depend on a selection.
        #expect(withoutSelection.contains("cmd.scanFolder"))
        #expect(withoutSelection.contains("cmd.importDeveloperTools"))
        #expect(withoutSelection.contains("cmd.importExport"))

        viewModel.select(try item("First", in: viewModel))
        let withSelection = paletteIDs(viewModel)
        for command in ItemCommand.allCases {
            #expect(withSelection.contains("cmd.item.\(command)"))
        }
        #expect(withSelection.contains("cmd.itemHistory"))
        // Not linked to a file, so there is nothing to update from.
        #expect(!withSelection.contains("cmd.updateFromLinkedFile"))
    }

    @Test func thePaletteOffersUpdateFromLinkedFileForALinkedItem() throws {
        let container = makeContainer("PaletteLinked")
        let saved = try container.itemRepository.saveItem(draft("Linked"))
        saved.linkedFile = LinkedFileReference(displayPath: "/tmp/linked.env", syncedDigest: "file", syncedVaultDigest: "vault")
        try container.memoryStore.persist()
        let viewModel = VaultViewModel(container: container)
        viewModel.select(try item("Linked", in: viewModel))

        #expect(paletteIDs(viewModel).contains("cmd.updateFromLinkedFile"))
    }

    @Test func thePaletteUsesTheMenuBarsNames() throws {
        let viewModel = try makeViewModel("PaletteNames")
        viewModel.select(try item("First", in: viewModel))
        viewModel.isCommandPalettePresented = true
        let titles = Dictionary(
            viewModel.makeCommandPaletteEntries().map { ($0.id, $0.title) },
            uniquingKeysWith: { first, _ in first }
        )

        #expect(titles["cmd.importExport"] == "Restore Backup…")
        #expect(titles["cmd.export"] == "Export Backup…")
        #expect(titles["cmd.copyConnection"] == "Copy Connection String")
        #expect(titles["cmd.item.edit"] == "Edit Item")
        #expect(titles["cmd.item.moveToRecentlyDeleted"] == "Move to Recently Deleted")
        #expect(titles["cmd.itemHistory"] == "Item History…")
    }

    // MARK: - Alert titles

    @Test func aFailedSaveSaysWhatFailed() throws {
        let store = RejectingSaveStore()
        let container = makeContainer("SaveFailure", vaultStore: store)
        _ = try container.itemRepository.saveItem(draft("Stubborn"))
        let viewModel = VaultViewModel(container: container)
        viewModel.select(try item("Stubborn", in: viewModel))

        store.rejectsSaves = true
        viewModel.perform(.toggleFavorite)

        #expect(viewModel.alertTitle == "Couldn’t Save Changes")
        #expect(viewModel.alertMessage == ItemCommandTestFailure.expected.localizedDescription)

        // Dismissing the alert takes its title with it, so the next one cannot inherit it.
        viewModel.alertMessage = nil
        #expect(viewModel.alertTitle == nil)
    }

    @Test func aFailedArchiveSaysWhatFailed() throws {
        let store = RejectingSaveStore()
        let container = makeContainer("ArchiveFailure", vaultStore: store)
        _ = try container.itemRepository.saveItem(draft("Stubborn"))
        let viewModel = VaultViewModel(container: container)
        viewModel.select(try item("Stubborn", in: viewModel))

        store.rejectsSaves = true
        viewModel.perform(.toggleArchive)

        #expect(viewModel.alertTitle == "Couldn’t Save Changes")
    }

    @Test func anUnreadableBackupSaysTheRestoreFailed() async throws {
        let viewModel = try makeViewModel("RestoreFailure", titles: [])
        viewModel.stageImport(data: Data("not a backup".utf8), fileName: "broken.pstore")

        let prepared = await viewModel.prepareImport(password: "whatever-password")

        #expect(!prepared)
        #expect(viewModel.alertTitle == "Couldn’t Restore Backup")
        #expect(viewModel.alertMessage != nil)
    }

    @Test func anUnreadableEnvFileSaysTheImportFailed() throws {
        let viewModel = try makeViewModel("EnvFailure", titles: [])
        let missing = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-missing-\(UUID().uuidString)")
            .appendingPathComponent(".env")

        #expect(viewModel.prepareEnvImport(from: .file(missing)) == nil)
        #expect(viewModel.alertTitle == "Couldn’t Import .env File")
    }

    @Test func anAlertWithNoSpecificFailureKeepsTheAppTitle() throws {
        let viewModel = try makeViewModel("Generic", titles: ["Plain"])
        viewModel.select(try item("Plain", in: viewModel))

        viewModel.copyOneTimeCodeOfSelectedItem()

        #expect(viewModel.alertMessage != nil)
        #expect(viewModel.alertTitle == nil)
    }
}

@MainActor
private final class RejectingSaveStore: EncryptedVaultStore {
    private let base = InMemoryEncryptedVaultStore()
    var rejectsSaves = false

    func hasVault() -> Bool { base.hasVault() }
    func loadMetadata() throws -> VaultMetadata { try base.loadMetadata() }
    func loadEnvelope() throws -> VaultEnvelope { try base.loadEnvelope() }
    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        if rejectsSaves { throw ItemCommandTestFailure.expected }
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
