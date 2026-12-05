import AppKit
import Foundation
import Testing
import UniformTypeIdentifiers
@testable import PassStore

/// Drag and drop in the main window: files dropped on it go to the flow that already handles
/// their kind, items dragged to the sidebar move through the existing move operations, and a
/// drag never puts anything about the vault where another app could read it.
/// Serialized: the drag session is process-wide state, as it is in the app.
@MainActor
@Suite(.serialized)
struct MainWindowDropTests {

    // MARK: - Fixtures

    private func makeContainer(_ label: String, formatV2: Bool = false) -> AppContainer {
        // Opening a share needs a format 2 vault.
        if formatV2 { return FormatTestContainers.formatV2("MainWindowDrops-\(label)") }
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "MainWindowDrops-\(label)-\(UUID().uuidString)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        return container
    }

    private func workspaceDraft(_ name: String, environments: [String] = []) -> WorkspaceDraft {
        WorkspaceDraft(
            id: nil,
            name: name,
            icon: "shippingbox",
            colorHex: "#4A7AFF",
            notes: "",
            environments: environments.enumerated().map {
                WorkspaceEnvironment(name: $0.element, kind: .custom, sortOrder: $0.offset)
            }
        )
    }

    private func itemDraft(_ title: String, workspaceID: UUID?, environment: String) -> SecretItemDraft {
        SecretItemDraft(
            id: nil,
            title: title,
            type: .generic,
            workspaceID: workspaceID,
            environment: .custom(environment),
            notes: "",
            tags: [],
            isFavorite: false,
            fieldDrafts: [
                FieldDraft(key: "TOKEN", label: "Token", value: "value-of-\(title)", kind: .secret, isSensitive: true, sortOrder: 0)
            ],
            templateID: nil
        )
    }

    /// A temporary folder of its own per test, removed afterwards.
    private final class TemporaryFolder {
        let url: URL

        init() throws {
            url = FileManager.default.temporaryDirectory
                .appendingPathComponent("MainWindowDropTests-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        }

        func file(_ name: String, contents: Data) throws -> URL {
            let fileURL = url.appendingPathComponent(name)
            try contents.write(to: fileURL)
            return fileURL
        }

        deinit { try? FileManager.default.removeItem(at: url) }
    }

    private struct Fixture {
        let container: AppContainer
        let viewModel: VaultViewModel
        let acme: WorkspaceEntity
        let globex: WorkspaceEntity
    }

    private func makeFixture(_ label: String, formatV2: Bool = false) throws -> Fixture {
        let container = makeContainer(label, formatV2: formatV2)
        let viewModel = VaultViewModel(container: container)
        let acme = try #require(viewModel.createWorkspace(workspaceDraft("Acme", environments: ["Dev", "Prod"])))
        let globex = try #require(viewModel.createWorkspace(workspaceDraft("Globex", environments: ["Staging"])))
        viewModel.reload()
        return Fixture(container: container, viewModel: viewModel, acme: acme, globex: globex)
    }

    /// Waits for the work a file drop hands to a background read.
    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<400 where !condition() {
            try? await Task.sleep(for: .milliseconds(10))
        }
    }

    // MARK: - Routing files by kind

    @Test func filesAreRoutedByWhatTheyAre() throws {
        let folder = try TemporaryFolder()
        let subfolder = folder.url.appendingPathComponent("project", isDirectory: true)
        try FileManager.default.createDirectory(at: subfolder, withIntermediateDirectories: true)

        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/Backup.pstore")) == .backup)
        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/Backup.PSTORE")) == .backup)
        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/from-alice.pshare")) == .sharedSecrets)
        // The `.env` import takes any file, as its own picker and drop zone do.
        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/.env")) == .envFile)
        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/.env.production")) == .envFile)
        #expect(DroppedFileKind.of(URL(fileURLWithPath: "/tmp/settings.env")) == .envFile)
        if case .unsupported = DroppedFileKind.of(subfolder) {} else {
            Issue.record("A folder is not a .env file")
        }
        if case .unsupported = DroppedFileKind.of(URL(fileURLWithPath: "/tmp/alice.pspub")) {} else {
            Issue.record("A sharing key is not a .env file")
        }
    }

    @Test func aEnvFileDroppedOnAWorkspaceOpensTheImportInThatWorkspace() async throws {
        let fixture = try makeFixture("EnvOnWorkspace")
        let viewModel = fixture.viewModel
        let folder = try TemporaryFolder()
        let file = try folder.file(".env", contents: Data("API_KEY=abc\nDEBUG=1\n".utf8))

        let outcome = await viewModel.handleDroppedFiles([file], on: .workspace(fixture.globex.id))

        #expect(outcome == .openedEnvImport)
        guard case let .importDroppedEnvFile(dropped) = viewModel.activeSheet else {
            Issue.record("Expected the .env import sheet")
            return
        }
        #expect(dropped.workspaceID == fixture.globex.id)
        #expect(dropped.file.url == file)
        #expect(dropped.file.contents == "API_KEY=abc\nDEBUG=1\n")
        let draft = viewModel.draftForDroppedEnvFile(dropped)
        #expect(draft.type == .envGroup)
        #expect(draft.workspaceID == fixture.globex.id)
        #expect(draft.environment.title == "Staging")
        // Nothing is created by the drop: Save in the sheet does that.
        #expect(viewModel.items.isEmpty)
    }

    @Test func aEnvFileDroppedOnAnEnvironmentRowPicksThatEnvironmentToo() async throws {
        let fixture = try makeFixture("EnvOnEnvironment")
        let folder = try TemporaryFolder()
        let file = try folder.file(".env.prod", contents: Data("A=1\n".utf8))

        await fixture.viewModel.handleDroppedFiles([file], on: .workspaceEnvironment(fixture.acme.id, "prod"))

        guard case let .importDroppedEnvFile(dropped) = fixture.viewModel.activeSheet else {
            Issue.record("Expected the .env import sheet")
            return
        }
        let draft = fixture.viewModel.draftForDroppedEnvFile(dropped)
        #expect(draft.workspaceID == fixture.acme.id)
        #expect(draft.environment.title == "Prod")
    }

    @Test func aEnvFileDroppedOnTheListGoesWhereANewSecretWould() async throws {
        let fixture = try makeFixture("EnvOnList")
        fixture.viewModel.selectDestination(.workspace(fixture.acme.id))
        let folder = try TemporaryFolder()
        let file = try folder.file("service.env", contents: Data("A=1\n".utf8))

        await fixture.viewModel.handleDroppedFiles([file], on: .window)

        guard case let .importDroppedEnvFile(dropped) = fixture.viewModel.activeSheet else {
            Issue.record("Expected the .env import sheet")
            return
        }
        #expect(dropped.workspaceID == nil)
        #expect(fixture.viewModel.draftForDroppedEnvFile(dropped).workspaceID == fixture.acme.id)
    }

    /// The same reading path as the picker, with the same cap: too big is refused with the
    /// picker's own error, and no sheet opens.
    @Test func anOversizedEnvFileIsRefusedByTheSameCapAsThePicker() async throws {
        let fixture = try makeFixture("TooLarge")
        let folder = try TemporaryFolder()
        let file = try folder.file(".env", contents: Data(count: LinkedFileService.maximumReadableFileSize + 1))

        let outcome = await fixture.viewModel.handleDroppedFiles([file], on: .window)

        #expect(outcome == .refused)
        #expect(fixture.viewModel.activeSheet == nil)
        #expect(fixture.viewModel.alertTitle == "Couldn’t Import .env File")
        #expect(fixture.viewModel.alertMessage == LinkedFileError.fileTooLarge.localizedDescription)
    }

    @Test func severalFilesAreRefusedWithTheReasonNotPartlyImported() async throws {
        let fixture = try makeFixture("Several")
        let folder = try TemporaryFolder()
        let first = try folder.file(".env", contents: Data("A=1\n".utf8))
        let second = try folder.file(".env.local", contents: Data("B=2\n".utf8))

        let outcome = await fixture.viewModel.handleDroppedFiles([first, second], on: .workspace(fixture.acme.id))

        #expect(outcome == .refused)
        #expect(fixture.viewModel.activeSheet == nil)
        #expect(fixture.viewModel.alertTitle == "Drop One File at a Time")
        #expect(fixture.viewModel.alertMessage?.contains("“.env”") == true)
        #expect(fixture.viewModel.alertMessage?.contains("“.env.local”") == true)
    }

    @Test func aBackupOpensTheRestoreSheetWithTheFileChosen() async throws {
        let fixture = try makeFixture("Backup")
        let folder = try TemporaryFolder()
        let file = try folder.file("PassStore-Backup.pstore", contents: Data("{}".utf8))

        let outcome = await fixture.viewModel.handleDroppedFiles([file], on: .workspace(fixture.acme.id))

        #expect(outcome == .openedBackupImport)
        #expect(fixture.viewModel.activeSheet?.id == VaultSheet.importEncryptedExport.id)
        await waitUntil { fixture.viewModel.importExportSelectedFileName != nil }
        #expect(fixture.viewModel.importExportSelectedFileName == "PassStore-Backup.pstore")
        // Still only chosen: the password and the preview come next, as from the menu.
        #expect(fixture.viewModel.importPreview == nil)
    }

    @Test func aSharedFileOpensOpenSharedSecretsWithTheFileStaged() async throws {
        let fixture = try makeFixture("Share", formatV2: true)
        let folder = try TemporaryFolder()
        let file = try folder.file("from-alice.pshare", contents: Data([0x50, 0x53, 0x48]))

        let outcome = await fixture.viewModel.handleDroppedFiles([file], on: .window)

        #expect(outcome == .openedSharedSecrets)
        #expect(fixture.viewModel.activeSheet?.id == VaultSheet.openSharedSecrets.id)
        #expect(fixture.viewModel.sharing.stagedShareName == "from-alice.pshare")
    }

    @Test func aSharedFileDroppedOnAFormat1VaultSaysWhySharingIsOff() async throws {
        let fixture = try makeFixture("ShareFormat1")
        let folder = try TemporaryFolder()
        let file = try folder.file("from-alice.pshare", contents: Data([0x50, 0x53, 0x48]))

        let outcome = await fixture.viewModel.handleDroppedFiles([file], on: .window)

        #expect(outcome == .refused)
        #expect(fixture.viewModel.activeSheet == nil)
        #expect(fixture.viewModel.sharing.stagedShareName == nil)
        #expect(fixture.viewModel.alertTitle == "Sharing Needs the New Vault Format")
    }

    @Test func nothingIsAcceptedWhileLockedDuringSetupOrBehindASheet() async throws {
        let fixture = try makeFixture("Refusals")
        let viewModel = fixture.viewModel
        let folder = try TemporaryFolder()
        let file = try folder.file(".env", contents: Data("A=1\n".utf8))

        viewModel.isOnboardingPresented = true
        #expect(!viewModel.acceptsMainWindowDrops)
        #expect(await viewModel.handleDroppedFiles([file], on: .window) == .refused)
        viewModel.isOnboardingPresented = false

        viewModel.activeSheet = .passwordGenerator
        #expect(await viewModel.handleDroppedFiles([file], on: .window) == .refused)
        #expect(viewModel.activeSheet?.id == VaultSheet.passwordGenerator.id)
        viewModel.activeSheet = nil

        fixture.container.sessionManager.lock()
        #expect(!viewModel.acceptsMainWindowDrops)
        #expect(await viewModel.handleDroppedFiles([file], on: .window) == .refused)
        #expect(viewModel.activeSheet == nil)
        #expect(viewModel.alertMessage == nil)
    }

    /// The dropped file's contents ride in the sheet, and locking clears the sheet.
    @Test func lockingDiscardsADroppedFileWaitingInItsSheet() async throws {
        let fixture = try makeFixture("LockAfterDrop")
        let folder = try TemporaryFolder()
        let file = try folder.file(".env", contents: Data("A=1\n".utf8))
        await fixture.viewModel.handleDroppedFiles([file], on: .window)
        #expect(fixture.viewModel.activeSheet != nil)

        fixture.container.sessionManager.lock()

        #expect(fixture.viewModel.activeSheet == nil)
    }

    // MARK: - Moving items by drag

    @Test func droppingItemsOnAnotherWorkspaceMovesThemAsOneUndoableStep() throws {
        let fixture = try makeFixture("MoveWorkspace")
        let viewModel = fixture.viewModel
        let first = try fixture.container.itemRepository.saveItem(itemDraft("Stripe", workspaceID: fixture.acme.id, environment: "Dev"))
        let second = try fixture.container.itemRepository.saveItem(itemDraft("Sentry", workspaceID: fixture.acme.id, environment: "Prod"))
        viewModel.reload()

        let ids = [first.id, second.id]
        #expect(viewModel.itemDropAction(for: ids, on: .workspace(fixture.globex.id)) == .moveToWorkspace(ids, fixture.globex.id, nil))
        #expect(viewModel.performItemDrop(ids, on: .workspace(fixture.globex.id)))

        for id in ids {
            #expect(viewModel.items.first { $0.id == id }?.workspace?.id == fixture.globex.id)
        }
        // Environments come along, as moving with Edit Items does.
        #expect(viewModel.items.first { $0.id == second.id }?.environmentValue.title == "Prod")
        #expect(viewModel.undoActionLabel == "Move to Workspace")

        viewModel.undoLastDestructiveAction()
        for id in ids {
            #expect(viewModel.items.first { $0.id == id }?.workspace?.id == fixture.acme.id)
        }
    }

    @Test func droppingOnAnotherWorkspacesEnvironmentMovesIntoBoth() throws {
        let fixture = try makeFixture("MoveWorkspaceEnvironment")
        let viewModel = fixture.viewModel
        let item = try fixture.container.itemRepository.saveItem(itemDraft("Stripe", workspaceID: fixture.acme.id, environment: "Dev"))
        viewModel.reload()

        #expect(viewModel.performItemDrop([item.id], on: .workspaceEnvironment(fixture.globex.id, "Staging")))

        let moved = try #require(viewModel.items.first { $0.id == item.id })
        #expect(moved.workspace?.id == fixture.globex.id)
        #expect(moved.environmentValue.title == "Staging")
        #expect(viewModel.undoActionLabel == "Move to Workspace")
    }

    /// Within one workspace, an environment row uses the menus' own "Move to Environment".
    @Test func droppingOnAnEnvironmentOfTheSameWorkspaceUsesMoveToEnvironment() throws {
        let fixture = try makeFixture("MoveEnvironment")
        let viewModel = fixture.viewModel
        let item = try fixture.container.itemRepository.saveItem(itemDraft("Stripe", workspaceID: fixture.acme.id, environment: "Dev"))
        viewModel.reload()

        let action = viewModel.itemDropAction(for: [item.id], on: .workspaceEnvironment(fixture.acme.id, "Prod"))
        guard case let .moveToEnvironment(ids, environment) = action else {
            Issue.record("Expected Move to Environment, got \(String(describing: action))")
            return
        }
        #expect(ids == [item.id])
        #expect(environment.title == "Prod")

        #expect(viewModel.performItemDrop([item.id], on: .workspaceEnvironment(fixture.acme.id, "Prod")))
        #expect(viewModel.items.first { $0.id == item.id }?.environmentValue.title == "Prod")
        #expect(viewModel.undoActionLabel == "Move to Environment")
        viewModel.undoLastDestructiveAction()
        #expect(viewModel.items.first { $0.id == item.id }?.environmentValue.title == "Dev")
    }

    @Test func targetsThatWouldNotMoveAnythingRefuseTheDrop() throws {
        let fixture = try makeFixture("Refused")
        let viewModel = fixture.viewModel
        let item = try fixture.container.itemRepository.saveItem(itemDraft("Stripe", workspaceID: fixture.acme.id, environment: "Dev"))
        let trashed = try fixture.container.itemRepository.saveItem(itemDraft("Old", workspaceID: fixture.acme.id, environment: "Dev"))
        viewModel.reload()
        viewModel.select(viewModel.items.first { $0.id == trashed.id })
        viewModel.perform(.moveToRecentlyDeleted)
        let revision = fixture.container.memoryStore.contentRevision

        // Its own workspace, its own environment, an environment that workspace does not offer,
        // the list itself, and anything in Recently Deleted.
        #expect(viewModel.itemDropAction(for: [item.id], on: .workspace(fixture.acme.id)) == nil)
        #expect(viewModel.itemDropAction(for: [item.id], on: .workspaceEnvironment(fixture.acme.id, "Dev")) == nil)
        #expect(viewModel.itemDropAction(for: [item.id], on: .workspaceEnvironment(fixture.acme.id, "Staging")) == nil)
        #expect(viewModel.itemDropAction(for: [item.id], on: .window) == nil)
        #expect(viewModel.itemDropAction(for: [trashed.id], on: .workspace(fixture.globex.id)) == nil)
        #expect(viewModel.itemDropAction(for: [UUID()], on: .workspace(fixture.globex.id)) == nil)
        #expect(!viewModel.performItemDrop([item.id], on: .workspace(fixture.acme.id)))
        #expect(fixture.container.memoryStore.contentRevision == revision)

        fixture.container.sessionManager.lock()
        #expect(viewModel.itemDropAction(for: [item.id], on: .workspace(fixture.globex.id)) == nil)
    }

    @Test func aDragCarriesTheMultiSelectionWhenItStartsInsideIt() throws {
        let fixture = try makeFixture("DraggedIDs")
        let viewModel = fixture.viewModel
        let a = try fixture.container.itemRepository.saveItem(itemDraft("A", workspaceID: fixture.acme.id, environment: "Dev"))
        let b = try fixture.container.itemRepository.saveItem(itemDraft("B", workspaceID: fixture.acme.id, environment: "Dev"))
        let c = try fixture.container.itemRepository.saveItem(itemDraft("C", workspaceID: fixture.acme.id, environment: "Dev"))
        viewModel.reload()
        let itemA = try #require(viewModel.items.first { $0.id == a.id })
        let itemB = try #require(viewModel.items.first { $0.id == b.id })
        let itemC = try #require(viewModel.items.first { $0.id == c.id })

        viewModel.select(itemA)
        viewModel.toggleMultiSelect(itemB)
        #expect(Set(viewModel.draggedItemIDs(startingAt: itemB)) == [a.id, b.id])
        // A row outside the selection drags on its own.
        #expect(viewModel.draggedItemIDs(startingAt: itemC) == [c.id])
    }

    // MARK: - What a drag exposes

    /// The provider handed to the system has one representation: the private type, holding a
    /// random token. No text, no URL, no file and no file promise — nothing another app accepts —
    /// and not even the ids, which only this process can look up from the token.
    @Test func theDragPayloadIsAPrivateTokenAndOnlyThisProcessKnowsTheIds() async throws {
        let ids = [UUID(), UUID()]
        let provider = ItemDragSession.itemProvider(for: ids)
        defer { ItemDragSession.end() }

        #expect(provider.registeredTypeIdentifiers == [ItemDragSession.typeIdentifier])
        #expect(provider.registeredTypeIdentifiers(fileOptions: [.openInPlace]).isEmpty)
        #expect(!provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier))
        #expect(!provider.hasItemConformingToTypeIdentifier(UTType.text.identifier))
        #expect(!provider.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier))
        #expect(!provider.hasItemConformingToTypeIdentifier(UTType.url.identifier))
        #expect(!provider.canLoadObject(ofClass: NSString.self))
        #expect(!provider.canLoadObject(ofClass: NSURL.self))
        #expect(provider.suggestedName == nil)
        // Not a type the system knows anything about, so nothing maps it to text or a file.
        if let type = UTType(ItemDragSession.typeIdentifier) {
            #expect(!type.conforms(to: .text))
            #expect(!type.conforms(to: .url))
            #expect(!type.isPublic)
        }

        let data: Data? = await withCheckedContinuation { continuation in
            _ = provider.loadDataRepresentation(forTypeIdentifier: ItemDragSession.typeIdentifier) { data, _ in
                continuation.resume(returning: data)
            }
        }
        let token = try #require(data.map { String(decoding: $0, as: UTF8.self) })
        for id in ids {
            #expect(!token.contains(id.uuidString))
        }
        #expect(ItemDragSession.itemIDs(forToken: token) == ids)
        #expect(ItemDragSession.itemIDs(forToken: UUID().uuidString) == nil)
    }

    /// Only a drag started in this process, carrying the private type, is read as items.
    @Test func onlyALocalDragWithThePrivateTypeIsReadAsItems() {
        let ids = [UUID()]
        _ = ItemDragSession.itemProvider(for: ids)
        defer { ItemDragSession.end() }

        #expect(ItemDragSession.itemIDs(pasteboardTypes: [ItemDragSession.pasteboardType], hasLocalSource: true) == ids)
        // The same type name from another app's drag.
        #expect(ItemDragSession.itemIDs(pasteboardTypes: [ItemDragSession.pasteboardType], hasLocalSource: false) == nil)
        // A file, or text, dragged from inside the app.
        #expect(ItemDragSession.itemIDs(pasteboardTypes: [.fileURL], hasLocalSource: true) == nil)
        #expect(ItemDragSession.itemIDs(pasteboardTypes: [.string], hasLocalSource: true) == nil)

        // A newer drag replaces the older one entirely.
        let newer = [UUID(), UUID()]
        _ = ItemDragSession.itemProvider(for: newer)
        #expect(ItemDragSession.itemIDs(pasteboardTypes: [ItemDragSession.pasteboardType], hasLocalSource: true) == newer)

        ItemDragSession.end()
        #expect(ItemDragSession.itemIDs(pasteboardTypes: [ItemDragSession.pasteboardType], hasLocalSource: true) == nil)
    }
}
