import Foundation

// MARK: - What can be dropped, and where

/// Where in the main window something was dropped.
enum MainWindowDropTarget: Equatable {
    /// The item list, or anywhere else in the window that is not a sidebar workspace row.
    case window
    case workspace(UUID)
    /// One of a workspace's environments, as listed under it in the sidebar.
    case workspaceEnvironment(UUID, String)

    var workspaceID: UUID? {
        switch self {
        case .window: nil
        case let .workspace(id), let .workspaceEnvironment(id, _): id
        }
    }
}

/// Which existing flow a dropped file belongs to, decided from the file alone.
enum DroppedFileKind: Equatable {
    /// Anything else: the `.env` import reads any file, as its open panel and drop zone do.
    case envFile
    /// A `.pstore` backup.
    case backup
    /// A `.pshare` file of secrets shared with you.
    case sharedSecrets
    /// Something no flow here takes, with the reason to show.
    case unsupported(String)

    static func of(_ url: URL) -> DroppedFileKind {
        if url.hasDirectoryPath || (try? url.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory == true {
            return .unsupported("Folders can’t be imported by dropping them. To start a workspace from a project folder, use File › New Workspace from Folder….")
        }
        switch url.pathExtension.lowercased() {
        case "pstore": return .backup
        case "pshare": return .sharedSecrets
        case "pspub":
            return .unsupported("This is somebody’s sharing key. Add it as a contact in Settings › Data › Sharing.")
        default: return .envFile
        }
    }
}

/// A `.env` dropped on the window, read and waiting in the new-item sheet.
///
/// It holds the file's contents, so it only ever lives in `activeSheet` — which locking clears.
struct DroppedEnvFile: Identifiable {
    let id = UUID()
    let file: VaultViewModel.PickedEnvFile
    /// The workspace the file was dropped on, if it was dropped on one.
    let workspaceID: UUID?
    /// The environment row it was dropped on, if any.
    let environment: EnvironmentValue?
}

/// What a file drop did, for the caller and for tests.
enum MainWindowDropOutcome: Equatable {
    case openedEnvImport
    case openedBackupImport
    case openedSharedSecrets
    case refused
}

/// What dropping dragged items on a sidebar row would do. Nil means the row refuses them.
enum ItemDropAction: Equatable {
    /// Into another environment of the workspace they are already in — `moveItems(_:toEnvironment:)`.
    case moveToEnvironment([UUID], EnvironmentValue)
    /// Into another workspace, and into one of its environments when one is named.
    case moveToWorkspace([UUID], UUID, EnvironmentValue?)
}

extension VaultViewModel {
    /// Whether the main window takes drops at all. Nothing is accepted on a locked vault, during
    /// setup, or with a sheet or the palette in front of the list.
    var acceptsMainWindowDrops: Bool {
        container.sessionManager.lockState == .unlocked
            && !isOnboardingPresented
            && activeSheet == nil
            && !isCommandPalettePresented
    }

    // MARK: Files

    /// Routes dropped files to the flow that already handles each kind, with its preview and
    /// confirmation. Nothing is written by the drop itself.
    ///
    /// One file at a time. Several dropped together are refused with the reason, rather than one
    /// picked and the others quietly ignored.
    @discardableResult
    func handleDroppedFiles(_ urls: [URL], on target: MainWindowDropTarget) async -> MainWindowDropOutcome {
        guard acceptsMainWindowDrops, let url = urls.first else { return .refused }
        guard urls.count == 1 else {
            let names = urls.prefix(4).map { "“\($0.lastPathComponent)”" }.joined(separator: ", ")
            let more = urls.count > 4 ? " and \(urls.count - 4) more" : ""
            presentFailure(
                "Drop One File at a Time",
                message: "PassStore imports one file per drop, so nothing was imported from \(names)\(more). Drop them one by one."
            )
            return .refused
        }

        switch DroppedFileKind.of(url) {
        case .backup:
            // The same steps as File › Restore Backup… and choosing this file in its picker.
            activeSheet = .importEncryptedExport
            applyImportFilePickerResult(.success([url]))
            return .openedBackupImport
        case .sharedSecrets:
            sharing.beginOpenSharedSecrets()
            guard activeSheet != nil else { return .refused }
            await sharing.stageShareFile(at: url)
            return .openedSharedSecrets
        case .envFile:
            // The picker's reading path, with its size cap; a failure is reported there.
            guard let picked = await readEnvFileOffMain(at: url) else { return .refused }
            // Reading is asynchronous: the vault may have locked, or a sheet opened, meanwhile.
            guard acceptsMainWindowDrops else { return .refused }
            activeSheet = .importDroppedEnvFile(DroppedEnvFile(
                file: picked,
                workspaceID: target.workspaceID,
                environment: droppedEnvironment(for: target)
            ))
            return .openedEnvImport
        case let .unsupported(reason):
            presentFailure("Can’t Open “\(url.lastPathComponent)” Here", message: reason)
            return .refused
        }
    }

    /// The new-item draft a dropped `.env` starts from: the `.env` template, in the workspace
    /// and environment it was dropped on, or wherever a new secret would go otherwise.
    func draftForDroppedEnvFile(_ dropped: DroppedEnvFile) -> SecretItemDraft {
        var draft = newItemDraft(template: defaultTemplate(for: .envGroup))
        if let workspaceID = dropped.workspaceID, workspace(for: workspaceID) != nil {
            draft.workspaceID = workspaceID
            if let environment = dropped.environment {
                draft.environment = environment
            } else if let first = offeredEnvironments(inWorkspace: workspaceID).first(where: \.isEnabled) {
                // As "New Secret Here…" on a workspace: its first environment.
                draft.environment = first.environmentValue
            }
        }
        return draft
    }

    private func droppedEnvironment(for target: MainWindowDropTarget) -> EnvironmentValue? {
        guard case let .workspaceEnvironment(id, title) = target else { return nil }
        return offeredEnvironment(inWorkspace: id, titled: title)?.environmentValue
    }

    private func offeredEnvironment(inWorkspace id: UUID, titled title: String) -> ResolvedWorkspaceEnvironment? {
        let key = WorkspaceEnvironment.matchKey(for: title)
        return offeredEnvironments(inWorkspace: id).first { $0.matchKey == key }
    }

    // MARK: Items

    /// What dropping `itemIDs` on `target` would do, or nil when the target refuses them.
    ///
    /// The rules are the menus' own: an environment row takes items only into an environment
    /// that workspace offers, and a drop that would leave every item where it already is is not
    /// a move. Items in Recently Deleted are not in `items` and never move.
    func itemDropAction(for itemIDs: [UUID], on target: MainWindowDropTarget) -> ItemDropAction? {
        guard acceptsMainWindowDrops else { return nil }
        let sources = itemIDs.compactMap { id in items.first { $0.id == id } }
        guard !sources.isEmpty else { return nil }
        let ids = sources.map(\.id)

        switch target {
        case .window:
            return nil
        case let .workspace(workspaceID):
            guard workspace(for: workspaceID) != nil,
                  sources.contains(where: { $0.workspace?.id != workspaceID }) else { return nil }
            return .moveToWorkspace(ids, workspaceID, nil)
        case let .workspaceEnvironment(workspaceID, title):
            guard workspace(for: workspaceID) != nil,
                  let environment = offeredEnvironment(inWorkspace: workspaceID, titled: title)?.environmentValue
            else { return nil }
            let key = WorkspaceEnvironment.matchKey(for: environment.title)
            let needsMoving = sources.contains {
                $0.workspace?.id != workspaceID
                    || WorkspaceEnvironment.matchKey(for: $0.environmentValue.title) != key
            }
            guard needsMoving else { return nil }
            if sources.allSatisfy({ $0.workspace?.id == workspaceID }) {
                guard environmentDestinations(forItemIDs: ids).contains(where: {
                    WorkspaceEnvironment.matchKey(for: $0.title) == key
                }) else { return nil }
                return .moveToEnvironment(ids, environment)
            }
            return .moveToWorkspace(ids, workspaceID, environment)
        }
    }

    /// Performs a drop of items on a sidebar row through the existing move operations, which
    /// record the undo step. Returns false, and changes nothing, when the target refuses them.
    @discardableResult
    func performItemDrop(_ itemIDs: [UUID], on target: MainWindowDropTarget) -> Bool {
        guard let action = itemDropAction(for: itemIDs, on: target) else { return false }
        switch action {
        case let .moveToEnvironment(ids, environment):
            moveItems(ids, toEnvironment: environment)
        case let .moveToWorkspace(ids, workspaceID, environment):
            moveItems(ids, toWorkspace: workspaceID, environment: environment)
        }
        return true
    }

    /// The items a drag that starts on `item`'s row carries: the whole multi-selection when the
    /// row is part of it, otherwise just that row.
    func draggedItemIDs(startingAt item: SecretItemEntity) -> [UUID] {
        guard multiSelectedIDs.count > 1, multiSelectedIDs.contains(item.id) else { return [item.id] }
        return filteredItems.map(\.id).filter { multiSelectedIDs.contains($0) }
    }
}
