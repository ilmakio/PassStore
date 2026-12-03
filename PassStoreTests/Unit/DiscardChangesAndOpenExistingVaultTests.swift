import Foundation
import Testing
@testable import PassStore

/// Closing an editor asks first only when there is something to lose, judged the way saving
/// would judge it; and setup can adopt a vault that is already in a folder instead of making one.
@MainActor
struct DiscardChangesAndOpenExistingVaultTests {

    // MARK: - Fixtures

    private static func itemDraft() -> SecretItemDraft {
        SecretItemDraft(
            id: UUID(),
            title: "Stripe",
            type: .apiCredential,
            workspaceID: UUID(),
            environment: .preset(.prod),
            notes: "Live keys",
            tags: ["billing", "payments"],
            isFavorite: false,
            fieldDrafts: [
                FieldDraft(key: "api_key", label: "API Key", value: "sk_live_123", kind: .secret, isSensitive: true, sortOrder: 0),
                FieldDraft(key: "account", label: "Account", value: "acct_1", kind: .text, isSensitive: false, sortOrder: 1),
            ]
        )
    }

    private static func changed(_ edit: (inout SecretItemDraft) -> Void) -> Bool {
        let original = itemDraft()
        var draft = original
        edit(&draft)
        return EditorDraftChanges.hasChanges(draft, comparedTo: original)
    }

    // MARK: - Item drafts

    @Test func anUntouchedItemDraftHasNothingToLose() {
        let original = Self.itemDraft()
        #expect(!EditorDraftChanges.hasChanges(original, comparedTo: original))
        #expect(!EditorDraftChanges.hasChanges(SecretItemDraft.empty, comparedTo: .empty))
    }

    @Test func everyKindOfItemEditCounts() {
        #expect(Self.changed { $0.title = "Stripe Live" })
        #expect(Self.changed { $0.notes = "Rotated in March" })
        #expect(Self.changed { $0.tags.append("critical") })
        #expect(Self.changed { $0.tags.removeAll() })
        #expect(Self.changed { $0.isFavorite = true })
        #expect(Self.changed { $0.isArchived = true })
        #expect(Self.changed { $0.environment = .preset(.staging) })
        #expect(Self.changed { $0.environment = .custom("Staging EU") })
        #expect(Self.changed { $0.workspaceID = nil })
        #expect(Self.changed { $0.type = .generic })
        #expect(Self.changed { $0.expiresAt = Date(timeIntervalSince1970: 2_000_000_000) })
        #expect(Self.changed { $0.fieldDrafts[0].value = "sk_live_456" })
        #expect(Self.changed { $0.fieldDrafts[1].label = "Account ID" })
        #expect(Self.changed { $0.fieldDrafts[0].isMasked.toggle() })
        #expect(Self.changed { $0.fieldDrafts.removeLast() })
        #expect(Self.changed {
            $0.fieldDrafts.append(FieldDraft(key: "region", label: "Region", value: "eu", kind: .text, isSensitive: false, sortOrder: 2))
        })
        #expect(Self.changed { $0.fieldDrafts.swapAt(0, 1) })
    }

    @Test func revertingAnItemEditIsCleanAgain() {
        #expect(!Self.changed { draft in
            draft.title = "Something else"
            draft.title = "Stripe"
        })
        #expect(!Self.changed { draft in
            draft.fieldDrafts[0].value = "typed over"
            draft.fieldDrafts[0].value = "sk_live_123"
        })
        #expect(!Self.changed { draft in
            draft.isFavorite.toggle()
            draft.isFavorite.toggle()
        })
    }

    /// A field removed and added back exactly as it was — or rebuilt with a new id by switching
    /// the type away and back — saves to the same thing, since fields are matched by key.
    @Test func aFieldRebuiltWithANewIdIsNotAnEdit() {
        #expect(!Self.changed { draft in
            draft.fieldDrafts = draft.fieldDrafts.map { field in
                var field = field
                field.id = UUID()
                return field
            }
        })
    }

    /// Saving trims the name, notes, field names and tags, and drops blank or repeated tags, so
    /// an edit that only changes those is not an edit. Field values are stored exactly as typed,
    /// so whitespace in a value is.
    @Test func editsThatSavingWouldNormaliseAwayDoNotCount() {
        #expect(!Self.changed { $0.title = "  Stripe  " })
        #expect(!Self.changed { $0.notes = "Live keys\n" })
        #expect(!Self.changed { $0.tags.append("   ") })
        #expect(!Self.changed { $0.tags.append("Billing") })
        #expect(!Self.changed { $0.fieldDrafts[0].label = "API Key " })
        #expect(!Self.changed { $0.fieldDrafts[0].key = " api_key" })

        var blank = SecretItemDraft.empty
        blank.notes = "   "
        blank.title = "\n"
        #expect(!EditorDraftChanges.hasChanges(blank, comparedTo: .empty))

        #expect(Self.changed { $0.fieldDrafts[0].value = "sk_live_123 " })
    }

    // MARK: - Workspace drafts

    @Test func workspaceDraftsFollowTheSameRules() {
        let original = WorkspaceDraft(
            id: UUID(),
            name: "Acme",
            icon: "shippingbox",
            colorHex: "#4A7AFF",
            notes: "",
            environments: [WorkspaceEnvironment(name: "Development", kind: .dev, isEnabled: true, sortOrder: 0)]
        )
        #expect(!EditorDraftChanges.hasChanges(original, comparedTo: original))
        #expect(!EditorDraftChanges.hasChanges(WorkspaceDraft.empty, comparedTo: .empty))

        var renamed = original
        renamed.name = "Acme Corp"
        #expect(EditorDraftChanges.hasChanges(renamed, comparedTo: original))
        renamed.name = "Acme"
        #expect(!EditorDraftChanges.hasChanges(renamed, comparedTo: original))

        var recoloured = original
        recoloured.colorHex = "#FF0000"
        #expect(EditorDraftChanges.hasChanges(recoloured, comparedTo: original))

        var withEnvironment = original
        withEnvironment.environments.append(
            WorkspaceEnvironment(name: "Production", kind: .prod, isEnabled: true, sortOrder: 1)
        )
        #expect(EditorDraftChanges.hasChanges(withEnvironment, comparedTo: original))
    }

    // MARK: - Bulk edit and pending text

    @Test func aBulkEditCountsOnceItWouldDoSomething() {
        #expect(!EditorDraftChanges.hasChanges(BulkEditDraft.empty, pendingTag: ""))
        #expect(!EditorDraftChanges.hasChanges(BulkEditDraft.empty, pendingTag: "  \n"))
        #expect(EditorDraftChanges.hasChanges(BulkEditDraft.empty, pendingTag: "urgent"))

        var draft = BulkEditDraft.empty
        draft.favoriteAction = .enable
        #expect(EditorDraftChanges.hasChanges(draft, pendingTag: ""))
        draft.favoriteAction = .keep
        #expect(!EditorDraftChanges.hasChanges(draft, pendingTag: ""))
    }

    @Test func pendingTextIsWorkOnlyWhenItIsMoreThanWhitespace() {
        #expect(!EditorDraftChanges.hasPendingText(""))
        #expect(!EditorDraftChanges.hasPendingText(" \t\n"))
        #expect(EditorDraftChanges.hasPendingText("API_KEY=abc"))
    }

    // MARK: - Locking with an editor open

    /// Locking closes an editor by clearing the presented sheet, which is not one of the routes
    /// that ask about unsaved changes: the sheet goes at once and its plaintext draft with it.
    @Test func lockingClosesAnOpenEditorWithoutAsking() throws {
        let fresh = Self.temporaryDirectory()
        let container = Self.makeContainer(directory: fresh)
        let viewModel = VaultViewModel(container: container)
        container.sessionManager.createVaultSynchronously(password: "lock-test")
        var draft = SecretItemDraft.empty
        draft.title = "Open In Editor"
        let item = try container.itemRepository.saveItem(draft)
        viewModel.reload()

        viewModel.activeSheet = .editItem(item.id)
        container.sessionManager.lock()

        #expect(container.sessionManager.lockState == .locked)
        #expect(viewModel.activeSheet == nil)
        #expect(viewModel.items.isEmpty)
    }

    // MARK: - Opening an existing vault from setup

    /// A folder-backed vault with a cheap KDF and no Keychain, and a location store whose
    /// bookmarks are plain paths — the same harness as `VaultLocationTests`.
    private static func makeContainer(directory: URL, suite: String = UUID().uuidString) -> AppContainer {
        AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "OpenExistingVaultTests-\(suite)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: FileEncryptedVaultStore(baseDirectory: directory),
            locationStore: VaultLocationStore(
                defaults: UserDefaults(suiteName: "OpenExistingVaultTests-loc-\(suite)")!,
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            )
        )
    }

    private static func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-open-existing-\(UUID().uuidString)", isDirectory: true)
    }

    private static func holdsAnyVault(_ folder: URL) -> Bool {
        FileEncryptedVaultStore(baseDirectory: folder).hasVault()
    }

    @Test func setupCanOpenAVaultThatIsAlreadyInAFolder() throws {
        let fresh = Self.temporaryDirectory()
        let shared = Self.temporaryDirectory()

        let otherMac = Self.makeContainer(directory: shared, suite: "other-mac")
        otherMac.sessionManager.createVaultSynchronously(password: "shared-password")
        var draft = SecretItemDraft.empty
        draft.title = "Shared Secret"
        _ = try otherMac.itemRepository.saveItem(draft)
        otherMac.sessionManager.lock()

        let container = Self.makeContainer(directory: fresh)
        let viewModel = VaultViewModel(container: container)
        #expect(container.sessionManager.lockState == .setupRequired)

        #expect(viewModel.openVault(inChosenFolder: shared))

        // Locked on that vault, so the lock screen asks for its own password.
        #expect(container.sessionManager.lockState == .locked)
        #expect(container.relocation.isUsingCustomDirectory)
        #expect(viewModel.alertMessage == nil)
        // And nothing was made in the default folder on the way.
        #expect(!Self.holdsAnyVault(fresh))

        #expect(container.sessionManager.unlockWithPasswordSynchronously("shared-password"))
        let titles = try container.itemRepository.fetchAll(includeArchived: true).map(\.title)
        #expect(titles.contains("Shared Secret"))
    }

    @Test func setupReportsAFolderWithNoVaultAndStaysInSetup() throws {
        let fresh = Self.temporaryDirectory()
        let empty = Self.temporaryDirectory()
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)

        let container = Self.makeContainer(directory: fresh)
        let viewModel = VaultViewModel(container: container)

        #expect(!viewModel.openVault(inChosenFolder: empty))

        #expect(viewModel.alertMessage == VaultCryptoError.noVaultInFolder.localizedDescription)
        #expect(container.sessionManager.lockState == .setupRequired)
        #expect(!container.relocation.isUsingCustomDirectory)
        #expect(!Self.holdsAnyVault(fresh))
        #expect(!Self.holdsAnyVault(empty))
    }

    @Test func aCancelledFolderPickerChangesNothing() {
        let fresh = Self.temporaryDirectory()
        let container = Self.makeContainer(directory: fresh)
        let viewModel = VaultViewModel(container: container)

        #expect(!viewModel.openVault(inChosenFolder: nil))

        #expect(viewModel.alertMessage == nil)
        #expect(container.sessionManager.lockState == .setupRequired)
        #expect(!container.relocation.isUsingCustomDirectory)
        #expect(!Self.holdsAnyVault(fresh))
    }
}
