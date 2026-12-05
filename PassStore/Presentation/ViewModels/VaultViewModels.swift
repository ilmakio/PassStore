import AppKit
import CryptoKit
import Foundation
import Observation

@MainActor
@Observable
final class VaultViewModel {
    let container: AppContainer

    /// Encrypted payload produced by the export sheet; consumed when the sheet dismisses, then drives `.fileExporter`.
    @ObservationIgnored private var pendingExportData: Data?

    var exportFileDocument: JSONExportDocument?
    /// The pending export is "Export for PassStore 1.x": named apart, and not counted as a backup,
    /// because it leaves out what 1.x cannot hold.
    private(set) var exportIsForPassStore1 = false
    var exportDefaultFilename: String { exportIsForPassStore1 ? "PassStore-1.x-Backup" : "PassStore-Backup" }
    var isPresentingExportFileExporter = false

    var importExportSelectedFileName: String?
    @ObservationIgnored private var pendingImportFileData: Data?

    var workspaces: [WorkspaceEntity] = []
    var items: [SecretItemEntity] = []
    /// The trash, newest first.
    ///
    /// Held apart from `items` rather than filtered out of it at every call site. Search, the
    /// sidebar counts, the command palette, the menu bar and the health report all read `items`,
    /// and every one of them would have had to remember to exclude the deleted — which is the kind
    /// of thing that is remembered in nine places and forgotten in the tenth.
    var deletedItems: [SecretItemEntity] = []
    var templates: [SecretFieldTemplateEntity] = []

    var selectedDestination: VaultDestination = .library(.allItems)
    var selectedItemID: UUID?
    var multiSelectedIDs: Set<UUID> = []
    /// Stable origin for repeated Shift-clicks. `selectedItemID` follows the active edge of
    /// the range, so using it as the anchor would make each click start a different range.
    @ObservationIgnored private var selectionAnchorID: UUID?
    var searchText = ""
    var selectedType: SecretItemType?
    var activeSheet: VaultSheet?
    var alertMessage: String? {
        didSet {
            if alertMessage == nil {
                alertTitle = nil
            } else {
                // Shown on the window the owner is looking at: an error from a Settings pane
                // belongs on the Settings window, not on a main window behind it or closed.
                alertPresentsInSettings = isSettingsWindowKey
            }
        }
    }
    /// What failed, shown as the alert's title. Nil keeps the plain "PassStore" title.
    var alertTitle: String?
    /// Whether the current alert is shown by the Settings window rather than the main one.
    var alertPresentsInSettings = false
    /// The Settings tab entry points open on.
    var settingsTab: SettingsTab = .general
    /// Whether the Settings window is the one in front: the last of the app's two windows to
    /// become key, and still open. Item commands and the list's keys stand down while it is, so
    /// nothing typed into a Settings field reaches the vault's selection.
    var isSettingsWindowKey = false
    /// Opens or fronts the Settings window. Installed by the app; a no-op in tests.
    @ObservationIgnored var opensSettingsWindow: () -> Void = {}

    /// Set by the sidebar's Delete Workspace action; drives the confirmation alert in `AppView`.
    var workspacePendingDeletion: WorkspaceEntity?
    /// Items awaiting delete confirmation. Deleting a secret is irreversible, so every entry
    /// point (context menu, multi-selection, detail toolbar, palette) funnels through here.
    var itemsPendingDeletion: [SecretItemEntity] = []
    /// Incremented by the Find command; `ItemListView` moves focus to the search field on change.
    var searchFocusRequests = 0

    var isCommandPalettePresented = false
    var commandPaletteQuery = ""
    /// Shared so the View menu and the split view's own toggle drive the same state.
    var isSidebarVisible = true
    /// Mirrors `AppView`'s setup flow, so the item commands stand down while it is on screen.
    var isOnboardingPresented = false
    /// Cancels installation of async crypto results after lock, dismissal or a newer request.
    @ObservationIgnored private var transientOperationGeneration: UInt64 = 0
    /// Sharing with a recipient: the sharing key, contacts, and sending and opening shares.
    @ObservationIgnored private(set) lazy var sharing = SharingViewModel(vault: self)
    @ObservationIgnored private(set) lazy var backup = BackupViewModel(vault: self)

    init(container: AppContainer) {
        self.container = container
        let existingLockHandler = container.sessionManager.onLock
        container.sessionManager.onLock = { [weak self] in
            existingLockHandler?()
            self?.clearUnlockedState()
        }
        let existingWillLockHandler = container.sessionManager.onWillLock
        container.sessionManager.onWillLock = { [weak self] in
            existingWillLockHandler?()
            self?.rememberPlace()
        }
        placeBeforeLock = Self.persistedPlace(in: container.settings)
        reload()
        applyUITestLaunchOverrides()
    }

    var selectedItem: SecretItemEntity? {
        items.first(where: { $0.id == selectedItemID })
            // Standing in the trash, the selected row is a deleted item and must still resolve.
            ?? deletedItems.first(where: { $0.id == selectedItemID })
    }

    var selectedFields: [FieldResolvedValue] {
        guard let selectedItem else { return [] }
        return resolvedFields(for: selectedItem)
    }

    var visibleSelectedFields: [FieldResolvedValue] {
        Self.visibleFields(in: selectedFields)
    }

    /// What the detail pane lists: every field with a value, plus any field that differs from the
    /// linked file.
    ///
    /// A variable whose value has been emptied is normally hidden, but if the file still sets it
    /// then hiding it is what makes the difference unresolvable — there is nothing to click.
    var detailSelectedFields: [FieldResolvedValue] {
        guard let selectedItemID, let drift = envFieldDrift[selectedItemID], !drift.isEmpty else {
            return visibleSelectedFields
        }
        return selectedFields.filter {
            !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || drift[$0.key] != nil
        }
    }

    var selectedNotes: String? {
        guard let notes = selectedItem?.notes.trimmingCharacters(in: .whitespacesAndNewlines), !notes.isEmpty else {
            return nil
        }
        return notes
    }

    var availableTags: [String] {
        Array(Set(items.flatMap(\.tags))).sorted()
    }

    var availableEnvironments: [String] {
        Array(Set(items.map { $0.environmentValue.title })).sorted()
    }

    var orderedTypes: [SecretItemType] {
        let customOrder = container.settings.sidebarTypesOrder
        if customOrder.isEmpty { return SecretItemType.allCases }
        let mapped = customOrder.compactMap { SecretItemType(rawValue: $0) }
        let remaining = SecretItemType.allCases.filter { !mapped.contains($0) }
        return mapped + remaining
    }

    var orderedTags: [String] {
        let customOrder = container.settings.sidebarTagsOrder
        let current = availableTags
        if customOrder.isEmpty { return current }
        let ordered = customOrder.filter { current.contains($0) }
        let newTags = current.filter { !customOrder.contains($0) }.sorted()
        return ordered + newTags
    }

    var orderedEnvironments: [String] {
        let customOrder = container.settings.sidebarEnvironmentsOrder
        let current = availableEnvironments
        if customOrder.isEmpty { return current }
        let ordered = customOrder.filter { current.contains($0) }
        let newEnvs = current.filter { !customOrder.contains($0) }.sorted()
        return ordered + newEnvs
    }

    func reorderWorkspaces(newIDs: [UUID]) {
        do {
            try container.workspaceRepository.reorderWorkspaces(newIDs)
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    func reorderSidebarTags(_ ids: [String]) {
        let previous = container.settings.sidebarTagsOrder
        container.settings.sidebarTagsOrder = ids
        do {
            try container.sessionManager.saveCurrentVault()
        } catch {
            container.settings.sidebarTagsOrder = previous
            handleMutationFailure(error)
        }
    }

    func reorderSidebarEnvironments(_ ids: [String]) {
        let previous = container.settings.sidebarEnvironmentsOrder
        container.settings.sidebarEnvironmentsOrder = ids
        do {
            try container.sessionManager.saveCurrentVault()
        } catch {
            container.settings.sidebarEnvironmentsOrder = previous
            handleMutationFailure(error)
        }
    }

    func requestWorkspaceDeletion(id: UUID) {
        workspacePendingDeletion = workspace(for: id)
    }

    /// Deletes the workspace and un-assigns (never deletes) the items that belonged to it.
    func confirmWorkspaceDeletion() {
        guard let workspace = workspacePendingDeletion else { return }
        workspacePendingDeletion = nil
        // Covers both the workspace itself and any of its environments.
        let wasSelected = selectedDestination.workspaceID == workspace.id
        do {
            try container.workspaceRepository.deleteWorkspace(workspace)
            if wasSelected {
                selectedDestination = .library(.allItems)
            }
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    func itemCount(in section: LibrarySection) -> Int {
        guard section != .recentlyDeleted else { return deletedItems.count }
        return items.count { Self.matches(section: section, item: $0) }
    }

    /// Which library rows the sidebar draws.
    ///
    /// The trash earns its row by having something in it. An always-present empty one is a
    /// permanent reminder of a feature most vaults never use — but it stays while you are standing
    /// in it, because a row disappearing from under the selection is worse than an empty row.
    var visibleLibrarySections: [LibrarySection] {
        LibrarySection.allCases.filter { section in
            section != .recentlyDeleted || !deletedItems.isEmpty || isViewingTrash
        }
    }

    func itemCount(inWorkspace id: UUID) -> Int {
        items.filter { $0.workspace?.id == id && !$0.isArchived }.count
    }

    // MARK: - Workspace environments

    /// One pass over the vault per generation: for every workspace, which environments its items
    /// use and how many sit in each.
    ///
    /// The sidebar asks for a badge per environment per workspace on every render, and resolving a
    /// workspace's environments needs the titles its items carry. Answering either by filtering the
    /// whole item list turned one render into a quadratic walk of the vault.
    @ObservationIgnored private var environmentUsageCache: (generation: Int, value: [UUID: WorkspaceEnvironmentUsage])?

    /// Resolution is a pure function of the usage above and the workspace's declarations, and both
    /// are fixed within a generation — so it is memoised per workspace rather than recomputed for
    /// every sidebar row that asks.
    @ObservationIgnored private var resolvedEnvironmentsCache: (generation: Int, value: [UUID: [ResolvedWorkspaceEnvironment]])?

    private var environmentUsage: [UUID: WorkspaceEnvironmentUsage] {
        if let cached = environmentUsageCache, cached.generation == vaultGeneration {
            return cached.value
        }
        var usage: [UUID: WorkspaceEnvironmentUsage] = [:]
        for item in items where !item.isArchived {
            guard let workspaceID = item.workspace?.id else { continue }
            usage[workspaceID, default: WorkspaceEnvironmentUsage()].record(item.environmentValue.title)
        }
        environmentUsageCache = (vaultGeneration, usage)
        return usage
    }

    func environmentUsage(inWorkspace id: UUID) -> WorkspaceEnvironmentUsage {
        environmentUsage[id] ?? WorkspaceEnvironmentUsage()
    }

    /// Environment titles the workspace's items actually use, each once, in first-seen order.
    func presentEnvironmentTitles(inWorkspace id: UUID) -> [String] {
        environmentUsage(inWorkspace: id).titles
    }

    /// Every environment of a workspace: what it declares, plus what its items already use.
    func environments(inWorkspace id: UUID) -> [ResolvedWorkspaceEnvironment] {
        if let cached = resolvedEnvironmentsCache,
           cached.generation == vaultGeneration,
           let resolved = cached.value[id] {
            return resolved
        }
        guard let workspace = workspace(for: id) else { return [] }
        let resolved = WorkspaceEnvironment.resolvedList(
            declared: workspace.environments,
            presentTitles: presentEnvironmentTitles(inWorkspace: id)
        )
        if resolvedEnvironmentsCache?.generation == vaultGeneration {
            resolvedEnvironmentsCache?.value[id] = resolved
        } else {
            resolvedEnvironmentsCache = (vaultGeneration, [id: resolved])
        }
        return resolved
    }

    /// The environments the sidebar and the chip bar offer.
    ///
    /// A switched-off environment that still holds items stays in the list. Hiding it would hide
    /// working credentials behind a layout preference, which is not a trade a password manager
    /// gets to make; it is shown as switched off instead.
    func offeredEnvironments(inWorkspace id: UUID) -> [ResolvedWorkspaceEnvironment] {
        environments(inWorkspace: id).filter {
            $0.isEnabled || itemCount(inWorkspace: id, environmentMatchKey: $0.matchKey) > 0
        }
    }

    func itemCount(inWorkspace id: UUID, environmentMatchKey key: String) -> Int {
        environmentUsage(inWorkspace: id).count(forMatchKey: key)
    }

    func itemCount(inWorkspace id: UUID, environmentTitle title: String) -> Int {
        itemCount(inWorkspace: id, environmentMatchKey: WorkspaceEnvironment.matchKey(for: title))
    }

    /// Whether this workspace has enough of an environment structure to be worth expanding.
    ///
    /// One environment is not a structure: a workspace whose secrets all live in the same place
    /// keeps the plain row it had in 1.2 instead of growing a disclosure triangle that reveals a
    /// single child.
    func hasEnvironmentStructure(inWorkspace id: UUID) -> Bool {
        guard let workspace = workspace(for: id) else { return false }
        if !workspace.environments.isEmpty { return true }
        return environments(inWorkspace: id).count > 1
    }

    /// Adds one or more environments to a workspace, skipping the ones it already has.
    ///
    /// The one-click way out of an empty workspace: "Add Local, Staging and Prod" is what almost
    /// every project wants, and picking them one at a time from a menu is three gestures to
    /// arrive at the same place.
    func addEnvironments(_ values: [EnvironmentValue], toWorkspace id: UUID) {
        guard let workspace = workspace(for: id) else { return }
        var updated = workspace.environments
        for value in values {
            let key = WorkspaceEnvironment.matchKey(for: value.title)
            guard !key.isEmpty, !updated.contains(where: { $0.matchKey == key }) else { continue }
            updated.append(WorkspaceEnvironment.declaration(for: value, sortOrder: updated.count))
        }
        guard updated.count != workspace.environments.count else { return }
        applyEnvironments(updated, inWorkspace: id)
    }

    /// The environments a project that has none should be offered: the lifecycle, minus anything
    /// its secrets already put it in.
    func suggestedEnvironments(forWorkspace id: UUID) -> [EnvironmentValue] {
        let existing = Set(environments(inWorkspace: id).map(\.matchKey))
        return EnvironmentKind.allCases
            .filter { $0 != .custom && $0 != .dev }
            .map { EnvironmentValue.preset($0) }
            .filter { !existing.contains(WorkspaceEnvironment.matchKey(for: $0.title)) }
    }

    /// Whether an environment is drawn in the sidebar and the tab bar. Hiding one never hides its
    /// secrets — see `offeredEnvironments(inWorkspace:)`.
    func setEnvironmentVisible(_ isVisible: Bool, matchKey: String, inWorkspace id: UUID) {
        guard let workspace = workspace(for: id) else { return }
        var updated = workspace.environments
        guard let index = updated.firstIndex(where: { $0.matchKey == matchKey }) else { return }
        updated[index].isEnabled = isVisible
        applyEnvironments(updated, inWorkspace: id)
    }

    /// Reorders the declared environments to the given match keys. Keys that are not declared
    /// are ignored, so dropping an in-use-but-undeclared row on the list cannot reorder nothing.
    func reorderEnvironments(matchKeys: [String], inWorkspace id: UUID) {
        guard let workspace = workspace(for: id) else { return }
        var remaining = workspace.environments
        var reordered: [WorkspaceEnvironment] = []
        for key in matchKeys {
            guard let index = remaining.firstIndex(where: { $0.matchKey == key }) else { continue }
            reordered.append(remaining.remove(at: index))
        }
        reordered.append(contentsOf: remaining)
        applyEnvironments(reordered, inWorkspace: id)
    }

    /// Removes a declaration. The items stay exactly where they are: the environment simply
    /// stops being one the project claims, and reappears as in-use-but-undeclared if it still
    /// holds anything.
    func undeclareEnvironment(matchKey: String, inWorkspace id: UUID) {
        guard let workspace = workspace(for: id) else { return }
        let updated = workspace.environments.filter { $0.matchKey != matchKey }
        guard updated.count != workspace.environments.count else { return }
        applyEnvironments(updated, inWorkspace: id)
    }

    private func applyEnvironments(_ environments: [WorkspaceEnvironment], inWorkspace id: UUID) {
        do {
            try container.workspaceRepository.setEnvironments(environments, onWorkspaceWithID: id)
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    // MARK: - Project folder

    /// What the discovery sheet is working with. Nil when no scan has been run.
    var envDiscovery: EnvDiscoveryState?

    struct EnvDiscoveryState {
        let workspaceID: UUID
        let folderPath: String
        var plans: [EnvFileImportPlan]
        /// True when the walk stopped at its cap, so the sheet can say the list is not
        /// everything rather than implying it is.
        var didReachLimit: Bool
        var isWorking: Bool = false

        var selectedCount: Int { plans.count { $0.isSelected } }
    }

    /// Asks for a folder, with the panel saying plainly what the grant is for.
    ///
    /// A folder grant reaches everything inside it, so it is always an explicit pick: no path
    /// typed into a field and no path riding along in a backup can stand in for one.
    private func pickProjectFolder(message: String, prompt: String) -> LinkedFolderReference? {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = "Unlock the vault before choosing a folder."
            return nil
        }
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.prompt = prompt
        panel.message = message
        guard panel.runModal() == .OK, let url = panel.url else { return nil }

        do {
            return try container.envDiscovery.makeLink(to: url)
        } catch {
            alertMessage = error.localizedDescription
            return nil
        }
    }

    /// Links a folder to a workspace that already exists.
    func linkProjectFolder(toWorkspace id: UUID) {
        guard let workspace = workspace(for: id) else { return }
        guard let folder = pickProjectFolder(
            message: "Choose the folder “\(workspace.name)” lives in. PassStore will be able to read files inside it, and only looks when you ask.",
            prompt: "Link Folder"
        ) else { return }

        do {
            try container.workspaceRepository.setLinkedFolder(folder, onWorkspaceWithID: id)
            reload()
            lastActionMessage = "Linked \(folder.folderName)."
            Task { await scanProjectFolder(inWorkspace: id, presentingSheet: true) }
        } catch {
            handleMutationFailure(error)
        }
    }

    // MARK: - A new workspace, from a folder

    /// A workspace being set up from a folder the owner just picked.
    ///
    /// Everything the creation sheet needs is settled before it opens — the name, the files, the
    /// environment each one suggests — so the sheet is a review of a finished proposal rather
    /// than a form to fill in.
    struct NewWorkspaceFromFolder {
        let folder: LinkedFolderReference
        let folderPath: String
        var name: String
        var icon: String
        var colorHex: String
        var plans: [EnvFileImportPlan]
        var didReachLimit: Bool
        var isWorking: Bool = false

        var selectedPlans: [EnvFileImportPlan] { plans.filter(\.isSelected) }
        var selectedCount: Int { selectedPlans.count }

        /// The environments this workspace will start with: the distinct ones among the files
        /// being imported, in lifecycle order.
        var environmentValues: [EnvironmentValue] {
            WorkspaceEnvironment.canonicallyOrderedValues(from: selectedPlans.map(\.environment.title))
        }

        var canCreate: Bool {
            !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !isWorking
        }
    }

    var newWorkspaceFromFolder: NewWorkspaceFromFolder?

    /// Picks a folder and proposes a whole workspace from it.
    ///
    /// This is the path most projects should take: a repository already knows its own name and
    /// already says which environments it has, in the `.env` files sitting next to its code.
    /// Asking someone to type all of that in and *then* link the folder is asking them to
    /// describe something the folder could have described itself.
    func beginWorkspaceFromFolder() async {
        guard let folder = pickProjectFolder(
            message: "Choose a project folder. PassStore will name the workspace after it and look for the .env files inside — reading nothing until you say which ones to import.",
            prompt: "Choose Folder"
        ) else { return }

        let service = container.envDiscovery
        let linkedPaths = alreadyLinkedFilePaths
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()

        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try service.discover(in: folder, alreadyLinkedPaths: linkedPaths)
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }

            var linked = folder
            linked.bookmark = result.refreshedBookmark ?? folder.bookmark
            if !result.resolvedPath.isEmpty { linked.displayPath = result.resolvedPath }
            linked.lastScannedAt = .now

            newWorkspaceFromFolder = NewWorkspaceFromFolder(
                folder: linked,
                folderPath: linked.displayPath,
                name: linked.folderName,
                icon: "shippingbox",
                colorHex: Self.suggestedWorkspaceColor(existing: workspaces.map(\.colorHex)),
                plans: result.files.map { file in
                    EnvFileImportPlan(
                        file: file,
                        isSelected: !file.isTemplate,
                        environment: file.suggestedEnvironment,
                        parsesIntoFields: true
                    )
                },
                didReachLimit: result.didReachLimit
            )
            activeSheet = .newWorkspaceFromFolder
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }
            alertMessage = error.localizedDescription
        }
    }

    /// A colour the sidebar does not already use, so two projects are told apart at a glance.
    private static func suggestedWorkspaceColor(existing: [String]) -> String {
        let palette = ["#4A7AFF", "#28C76F", "#FF9F43", "#EA5455", "#7367F0", "#00CFE8"]
        let used = Set(existing.map { $0.lowercased() })
        return palette.first { !used.contains($0.lowercased()) } ?? palette[0]
    }

    func setNewWorkspaceName(_ name: String) { newWorkspaceFromFolder?.name = name }
    func setNewWorkspaceIcon(_ icon: String) { newWorkspaceFromFolder?.icon = icon }
    func setNewWorkspaceColor(_ hex: String) { newWorkspaceFromFolder?.colorHex = hex }

    func setNewWorkspaceSelection(_ isSelected: Bool, forFileID id: String) {
        guard let index = newWorkspaceFromFolder?.plans.firstIndex(where: { $0.id == id }) else { return }
        newWorkspaceFromFolder?.plans[index].isSelected = isSelected
    }

    func setNewWorkspaceEnvironment(_ environment: EnvironmentValue, forFileID id: String) {
        guard let index = newWorkspaceFromFolder?.plans.firstIndex(where: { $0.id == id }) else { return }
        newWorkspaceFromFolder?.plans[index].environment = environment
    }

    func setNewWorkspaceParsing(_ parsesIntoFields: Bool, forFileID id: String) {
        guard let index = newWorkspaceFromFolder?.plans.firstIndex(where: { $0.id == id }) else { return }
        newWorkspaceFromFolder?.plans[index].parsesIntoFields = parsesIntoFields
    }

    /// Creates the workspace, its environments and its secrets from the reviewed proposal.
    func createWorkspaceFromFolder() async {
        guard container.sessionManager.lockState == .unlocked,
              let state = newWorkspaceFromFolder else { return }
        let name = state.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }

        newWorkspaceFromFolder?.isWorking = true

        let declarations = state.environmentValues.enumerated().map { offset, value in
            WorkspaceEnvironment.declaration(for: value, sortOrder: offset)
        }

        // The workspace and its folder go in together: a workspace made from a folder it then
        // failed to remember would be a worse outcome than not making it at all.
        let created: WorkspaceEntity
        do {
            created = try container.memoryStore.performTransaction { () -> WorkspaceEntity in
                let workspace = try container.workspaceRepository.saveWorkspace(
                    WorkspaceDraft(
                        name: name,
                        icon: state.icon,
                        colorHex: state.colorHex,
                        notes: "",
                        environments: declarations
                    )
                )
                try container.workspaceRepository.setLinkedFolder(state.folder, onWorkspaceWithID: workspace.id)
                return workspace
            }
        } catch {
            newWorkspaceFromFolder?.isWorking = false
            handleMutationFailure(error)
            return
        }
        reload()

        // Importing opens files, so it happens outside that transaction: one unreadable file
        // must not undo a workspace the owner has already seen created.
        let outcome = await importEnvFiles(
            state.selectedPlans,
            from: state.folder,
            intoWorkspaceWithID: created.id
        )

        newWorkspaceFromFolder = nil
        reload()
        selectDestination(.workspace(created.id))
        lastActionMessage = Self.creationMessage(name: name, outcome: outcome)
    }

    private static func creationMessage(name: String, outcome: EnvImportOutcome) -> String {
        var message = "Created \(name)"
        if outcome.imported > 0 {
            message += " with \(outcome.imported) \(outcome.imported == 1 ? "secret" : "secrets")"
        }
        message += "."
        if !outcome.failures.isEmpty {
            message += " Could not read: \(outcome.failures.joined(separator: ", "))."
        }
        return message
    }

    /// Absolute paths the vault already mirrors, so a scan can mark a file rather than offer to
    /// import a second copy of it.
    private var alreadyLinkedFilePaths: Set<String> {
        Set(
            items.compactMap { $0.linkedFile?.displayPath }
                .filter { !$0.isEmpty }
                .map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path }
        )
    }

    /// Forgets the folder. Secrets already imported from it keep their own per-file links: they
    /// were given bookmarks of their own precisely so unlinking the folder costs nothing.
    func unlinkProjectFolder(fromWorkspace id: UUID) {
        do {
            try container.workspaceRepository.setLinkedFolder(nil, onWorkspaceWithID: id)
            if envDiscovery?.workspaceID == id { envDiscovery = nil }
            reload()
            lastActionMessage = "Folder unlinked."
        } catch {
            handleMutationFailure(error)
        }
    }

    /// Looks for `.env` files in the linked folder. Only ever runs from an explicit action —
    /// never at unlock, and never on a timer.
    func scanProjectFolder(inWorkspace id: UUID, presentingSheet: Bool = false) async {
        guard container.sessionManager.lockState == .unlocked,
              let folder = workspace(for: id)?.linkedFolder else { return }

        let service = container.envDiscovery
        let linkedPaths = alreadyLinkedFilePaths
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()

        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try service.discover(in: folder, alreadyLinkedPaths: linkedPaths)
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration),
                  let current = workspace(for: id) else { return }

            // A moved folder renews its own bookmark; record it so the next scan still works.
            if result.refreshedBookmark != nil || current.linkedFolder?.lastScannedAt == nil {
                var updated = current.linkedFolder ?? folder
                updated.bookmark = result.refreshedBookmark ?? updated.bookmark
                if result.refreshedBookmark != nil { updated.displayPath = result.resolvedPath }
                updated.lastScannedAt = .now
                try? container.workspaceRepository.setLinkedFolder(updated, onWorkspaceWithID: id)
            } else {
                var updated = current.linkedFolder
                updated?.lastScannedAt = .now
                if let updated {
                    try? container.workspaceRepository.setLinkedFolder(updated, onWorkspaceWithID: id)
                }
            }
            reload()

            let declared = environments(inWorkspace: id)
            envDiscovery = EnvDiscoveryState(
                workspaceID: id,
                folderPath: result.resolvedPath,
                plans: result.files.map { file in
                    EnvFileImportPlan(
                        file: file,
                        // Templates and files already mirrored are listed but not pre-selected:
                        // an example file holds no secrets, and importing the same file twice
                        // makes two records that disagree the moment one is edited.
                        isSelected: !file.isTemplate && !file.isAlreadyLinked,
                        environment: Self.environment(for: file, declaredIn: declared),
                        parsesIntoFields: true
                    )
                },
                didReachLimit: result.didReachLimit
            )
            if presentingSheet {
                activeSheet = .envDiscovery(id)
            }
            if result.files.isEmpty {
                lastActionMessage = "No .env files found in \(result.resolvedPath.isEmpty ? "that folder" : (result.resolvedPath as NSString).lastPathComponent)."
            }
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }
            alertMessage = error.localizedDescription
        }
    }

    /// Which environment a discovered file should land in.
    ///
    /// A declaration that names this exact file wins outright: it was set by hand, so it knows the
    /// project's own convention instead of guessing at it from the file name. Failing that, an
    /// environment the project already has beats inventing one that merely reads the same, so
    /// `.env.production` lands in a declared "Production" rather than creating a second "Prod".
    static func environment(
        for file: DiscoveredEnvFile,
        declaredIn environments: [ResolvedWorkspaceEnvironment]
    ) -> EnvironmentValue {
        if let mapped = environments.first(where: {
            guard let mappedName = $0.envFileName else { return false }
            return mappedName.caseInsensitiveCompare(file.fileName) == .orderedSame
        }) {
            return mapped.environmentValue
        }

        let suggestion = file.suggestedEnvironment
        let key = WorkspaceEnvironment.matchKey(for: suggestion.title)
        if let existing = environments.first(where: { $0.matchKey == key }) {
            return existing.environmentValue
        }
        if suggestion.kind != .custom,
           let sameKind = environments.first(where: { $0.kind == suggestion.kind }) {
            return sameKind.environmentValue
        }
        return suggestion
    }

    func setEnvDiscoverySelection(_ isSelected: Bool, forFileID id: String) {
        guard let index = envDiscovery?.plans.firstIndex(where: { $0.id == id }) else { return }
        envDiscovery?.plans[index].isSelected = isSelected
    }

    func setEnvDiscoveryEnvironment(_ environment: EnvironmentValue, forFileID id: String) {
        guard let index = envDiscovery?.plans.firstIndex(where: { $0.id == id }) else { return }
        envDiscovery?.plans[index].environment = environment
    }

    func setEnvDiscoveryParsing(_ parsesIntoFields: Bool, forFileID id: String) {
        guard let index = envDiscovery?.plans.firstIndex(where: { $0.id == id }) else { return }
        envDiscovery?.plans[index].parsesIntoFields = parsesIntoFields
    }

    struct EnvImportOutcome {
        var imported = 0
        var failures: [String] = []
    }

    /// Imports the files the owner ticked, one secret each, linked to the file it came from.
    func importDiscoveredEnvFiles() async {
        guard container.sessionManager.lockState == .unlocked,
              let state = envDiscovery,
              let workspace = workspace(for: state.workspaceID),
              let folder = workspace.linkedFolder else { return }
        let selected = state.plans.filter(\.isSelected)
        guard !selected.isEmpty else { return }

        envDiscovery?.isWorking = true
        let outcome = await importEnvFiles(selected, from: folder, intoWorkspaceWithID: state.workspaceID)
        envDiscovery = nil
        reload()

        if outcome.imported > 0 {
            lastActionMessage = outcome.failures.isEmpty
                ? "Imported \(outcome.imported) \(outcome.imported == 1 ? "file" : "files") from \(folder.folderName)."
                : "Imported \(outcome.imported) of \(selected.count). Could not read: \(outcome.failures.joined(separator: ", "))."
        } else if !outcome.failures.isEmpty {
            presentFailure("Couldn’t Import .env Files", message: "None of the selected files could be read: \(outcome.failures.joined(separator: ", ")).")
        }
    }

    /// Turns reviewed plans into secrets, each mirroring the file it came from.
    ///
    /// Shared by the two ways a `.env` gets in — the sheet on an existing workspace, and setting a
    /// new workspace up from its folder — because they differ only in what is on screen.
    private func importEnvFiles(
        _ plans: [EnvFileImportPlan],
        from folder: LinkedFolderReference,
        intoWorkspaceWithID workspaceID: UUID
    ) async -> EnvImportOutcome {
        let service = container.envDiscovery
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        var outcome = EnvImportOutcome()

        for plan in plans {
            let relativePath = plan.file.relativePath
            let parsesIntoFields = plan.parsesIntoFields
            do {
                let prepared = try await Task.detached(priority: .userInitiated) {
                    try service.prepare(
                        relativePath: relativePath,
                        in: folder,
                        parsedIntoFields: parsesIntoFields
                    )
                }.value
                // Locking mid-import stops the run, but what was already imported still has to be
                // reported, so this leaves the loop rather than the function.
                guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { break }

                var draft = buildEnvImportDraft(
                    from: prepared.contents,
                    suggestedTitle: Self.importedTitle(for: plan.file),
                    parseIntoEntries: parsesIntoFields
                )
                draft.workspaceID = workspaceID
                draft.environment = plan.environment

                let saved = try container.memoryStore.performTransaction { () -> SecretItemEntity in
                    let item = try container.itemRepository.saveItem(draft)
                    try declareEnvironmentIfNeeded(plan.environment, inWorkspaceWithID: workspaceID)

                    // Linked in a second pass, the same way a hand-picked file is: the vault-side
                    // digest can only be taken once the item exists.
                    var link = prepared.fileLink
                    link.syncedDigest = LinkedFileService.digest(prepared.contents)
                    link.syncedVaultDigest = LinkedFileService.digest(envContents(for: item))
                    // Without the per-variable baseline every later difference in these items
                    // would read as "both sides changed" instead of naming the side that moved.
                    link.syncedFieldDigests = EnvImportService.fieldDigests(of: resolvedFields(for: item))
                    link.syncedAt = .now
                    link.requiresInitialSync = false
                    var linkDraft = makeDraft(from: item)
                    linkDraft.linkedFile = link
                    return try container.itemRepository.saveItem(linkDraft)
                }
                linkedFileStatuses[saved.id] = .upToDate
                outcome.imported += 1
            } catch {
                outcome.failures.append(plan.file.fileName)
            }
        }
        return outcome
    }

    /// "Acme API — .env.production" rather than five secrets all called ".env".
    private static func importedTitle(for file: DiscoveredEnvFile) -> String {
        let directory = (file.relativePath as NSString).deletingLastPathComponent
        guard !directory.isEmpty else { return file.fileName }
        return "\(directory)/\(file.fileName)"
    }

    // MARK: - Workspace overview

    /// Secrets in this workspace that mirror a file on disk.
    func linkedFileCount(inWorkspace id: UUID) -> Int {
        items.count { $0.workspace?.id == id && !$0.isArchived && $0.linkedFile != nil }
    }

    /// Of those, the ones whose file and vault copy have drifted apart.
    func outdatedLinkedFileCount(inWorkspace id: UUID) -> Int {
        let outdated = Set(itemsWithOutdatedLinks)
        return items.count { $0.workspace?.id == id && !$0.isArchived && outdated.contains($0.id) }
    }

    func lastUpdatedAt(inWorkspace id: UUID) -> Date? {
        items
            .filter { $0.workspace?.id == id && !$0.isArchived }
            .map(\.updatedAt)
            .max()
    }

    // MARK: - Environment comparison

    /// The last comparison built, kept until the vault changes.
    ///
    /// The sheet reads it from a SwiftUI body, so every keystroke on its filter toggle asked for
    /// the whole thing again — and building it walks the workspace's plaintext.
    @ObservationIgnored private var environmentMatrixCache: (generation: Int, workspaceID: UUID, value: EnvironmentMatrix)?

    /// Builds the key-by-environment comparison for one workspace.
    ///
    /// Values are digested here and never leave this function: what the matrix carries is
    /// presence and sameness, which is enough to answer "what is missing in production?" and
    /// "am I using the same key in local?" without putting a secret on screen.
    ///
    /// Fields are read straight off the entity rather than through `resolvedFields`, which also
    /// materialises and sorts every field's previous values — rotated plaintext secrets that this
    /// comparison has no use for and would only copy into another buffer nobody wipes.
    func environmentMatrix(inWorkspace id: UUID) -> EnvironmentMatrix {
        if let cached = environmentMatrixCache,
           cached.generation == vaultGeneration,
           cached.workspaceID == id {
            return cached.value
        }

        var itemsByEnvironment: [String: [SecretItemEntity]] = [:]
        for item in items where item.workspace?.id == id && !item.isArchived {
            let key = WorkspaceEnvironment.matchKey(for: item.environmentValue.title)
            itemsByEnvironment[key, default: []].append(item)
        }

        let columns: [EnvironmentMatrixInput.Column] = offeredEnvironments(inWorkspace: id).map { environment in
            let environmentItems = itemsByEnvironment[environment.matchKey] ?? []
            let entries: [EnvironmentMatrixInput.Entry] = environmentItems.flatMap { item in
                // Same order the resolved view of a secret uses, so which key a row is spelled
                // after does not depend on how the fields happen to sit in the entity.
                item.fields.sorted {
                    if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                    return $0.id.uuidString < $1.id.uuidString
                }.map { field in
                    EnvironmentMatrixInput.Entry(
                        key: field.fieldKey,
                        valueDigest: Self.digest(field.plainValue),
                        isBlank: field.plainValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                        isSensitive: field.isSensitive,
                        itemID: item.id
                    )
                }
            }
            return EnvironmentMatrixInput.Column(
                matchKey: environment.matchKey,
                title: environment.title,
                systemImage: environment.systemImage,
                itemCount: environmentItems.count,
                entries: entries
            )
        }

        let matrix = EnvironmentMatrix(EnvironmentMatrixInput(columns: columns))
        environmentMatrixCache = (vaultGeneration, id, matrix)
        return matrix
    }

    /// What the comparison found, for a surface that should say so in a sentence.
    func environmentKeySummary(inWorkspace id: UUID) -> EnvironmentMatrix.Summary {
        environmentMatrix(inWorkspace: id).summary
    }

    /// True when there is more than one environment holding something — the only case where a
    /// comparison has anything to say.
    func canCompareEnvironments(inWorkspace id: UUID) -> Bool {
        offeredEnvironments(inWorkspace: id).count(where: {
            itemCount(inWorkspace: id, environmentMatchKey: $0.matchKey) > 0
        }) > 1
    }

    /// Opens the secret behind one cell of the matrix.
    func revealMatrixCell(itemID: UUID) {
        guard let item = items.first(where: { $0.id == itemID }) else { return }
        activeSheet = nil
        revealAndSelectItemFromPalette(item)
    }

    // MARK: - The same secret across environments

    /// One secret as it stands in one environment of its project.
    struct EnvironmentSibling: Identifiable {
        let environment: ResolvedWorkspaceEnvironment
        /// The secret of this name in that environment, or nil where the project has the
        /// environment but nothing in it under this name.
        let item: SecretItemEntity?
        let isCurrent: Bool

        var id: String { environment.matchKey }
        var exists: Bool { item != nil }
    }

    /// Secrets answering to the same name inside one workspace are one secret in several
    /// environments: the database URL for local and the database URL for production are the same
    /// decision made twice, not two unrelated records.
    ///
    /// The name is what links them because it is the only thing they reliably share — they have
    /// different ids, different values, and often different fields. Normalised the way environment
    /// titles are, so a stray capital or trailing space does not split a family in two.
    static func siblingKey(for title: String) -> String {
        title.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// This secret across every environment its project offers: where it exists, and where it does
    /// not. The gaps are the point — "not in Staging" is the answer you came for.
    func environmentSiblings(of item: SecretItemEntity) -> [EnvironmentSibling] {
        guard let workspaceID = item.workspace?.id else { return [] }
        let key = Self.siblingKey(for: item.title)
        guard !key.isEmpty else { return [] }

        var byEnvironment: [String: SecretItemEntity] = [:]
        for candidate in items
        where candidate.workspace?.id == workspaceID
            && (!candidate.isArchived || candidate.id == item.id)
            && Self.siblingKey(for: candidate.title) == key {
            let environmentKey = WorkspaceEnvironment.matchKey(for: candidate.environmentValue.title)
            // The secret in hand always wins its own environment; otherwise first seen. Two of
            // the same name in one environment is a duplicate, and the comparison sheet is where
            // that gets reported.
            if byEnvironment[environmentKey] == nil || candidate.id == item.id {
                byEnvironment[environmentKey] = candidate
            }
        }

        let currentKey = WorkspaceEnvironment.matchKey(for: item.environmentValue.title)
        var offered = offeredEnvironments(inWorkspace: workspaceID)
        // An archived secret does not count towards what an environment offers, so its own
        // environment can be absent from that list. It still has to be able to say where it is.
        if !offered.contains(where: { $0.matchKey == currentKey }) {
            offered.insert(
                ResolvedWorkspaceEnvironment(
                    declaration: WorkspaceEnvironment.declaration(for: item.environmentValue),
                    isDeclared: false
                ),
                at: 0
            )
        }

        return offered.map { environment in
            EnvironmentSibling(
                environment: environment,
                item: byEnvironment[environment.matchKey],
                isCurrent: environment.matchKey == currentKey
            )
        }
    }

    /// Whether the detail pane has an environment switcher to draw: there is somewhere else to go.
    func hasEnvironmentSiblings(of item: SecretItemEntity) -> Bool {
        environmentSiblings(of: item).count > 1
    }

    /// Opens the same secret in another environment.
    func selectEnvironmentSibling(_ sibling: EnvironmentSibling) {
        guard let item = sibling.item, let workspaceID = item.workspace?.id else { return }
        // The list behind the pane has to hold the row that is about to be selected. Scoped to one
        // environment it follows the secret into its own; anywhere else it already holds it — and
        // where it does not, the workspace always does.
        if case .workspaceEnvironment = selectedDestination {
            revealDestinationKeepingSelection(
                .workspaceEnvironment(workspaceID, item.environmentValue.title)
            )
        }
        if !filteredItems.contains(where: { $0.id == item.id }) {
            revealDestinationKeepingSelection(
                item.isArchived ? .library(.archived) : .workspace(workspaceID)
            )
        }
        select(item)
    }

    // MARK: - Copying a secret into another environment

    /// What is about to be copied where, and how much of it comes across.
    ///
    /// The same decision serves both ways in: the plus on a missing environment in a secret's own
    /// header, and "Copy to Environment" on any selection. Filling one in without asking was the
    /// wrong call either way — blank fields are useless when what you wanted was a duplicate, and
    /// a duplicated production key is a finding the key check would report against you.
    struct EnvironmentCopyPlan {
        /// How much of a value comes across when there is no per-field answer.
        enum ValueMode: String, CaseIterable, Identifiable {
            /// A straight duplicate.
            case all
            /// Settings yes, secrets no. The default, and the reason is the same one the key
            /// check uses: a port being identical everywhere is how ports work, an API key being
            /// identical everywhere is a problem.
            case settingsOnly
            /// The shape only — somewhere to type the real values into.
            case none

            var id: String { rawValue }

            var title: String {
                switch self {
                case .all: "Copy every value"
                case .settingsOnly: "Copy settings, leave secrets empty"
                case .none: "Copy the keys only, no values"
                }
            }

            var detail: String {
                switch self {
                case .all: "An exact duplicate, secrets included."
                case .settingsOnly: "Hosts, ports and flags come across. Passwords, tokens and keys arrive empty."
                case .none: "Every field is created empty, ready to fill in."
                }
            }
        }

        /// One field of a single secret, and what happens to it.
        struct Field: Identifiable {
            let id: UUID
            let key: String
            let label: String
            let isSensitive: Bool
            let hasValue: Bool
            var isIncluded: Bool
            var copiesValue: Bool
        }

        let workspaceID: UUID
        let sourceIDs: [UUID]
        /// The secret's name, or "3 secrets" when several are being copied at once.
        let subject: String
        var destination: EnvironmentValue
        var destinationOptions: [EnvironmentValue]
        var mode: ValueMode
        /// Only populated when exactly one secret is being copied — several secrets do not share
        /// a field list to tick through.
        var fields: [Field]
        var isWorking = false

        var isSingle: Bool { sourceIDs.count == 1 }
        var includedFieldCount: Int { isSingle ? fields.count { $0.isIncluded } : 0 }
        var copiedValueCount: Int { isSingle ? fields.count { $0.isIncluded && $0.copiesValue } : 0 }
    }

    var environmentCopy: EnvironmentCopyPlan?

    /// Opens the copy sheet for one or more secrets.
    ///
    /// `destination` is already known when the gesture named it — the plus on a particular
    /// environment, or a menu entry for one — and nil when the sheet has to ask.
    func beginEnvironmentCopy(itemIDs: [UUID], to destination: EnvironmentValue? = nil) {
        let sources = itemIDs.compactMap { id in items.first { $0.id == id } }
        guard let first = sources.first,
              let workspaceID = first.workspace?.id else { return }
        // A copy is built from a draft, which can only hold what this build knows: an item from a
        // newer PassStore would arrive as a generic one without its unknown data. Refused like
        // Duplicate, before the sheet offers anything.
        guard !sources.contains(where: \.hasUnsupportedContent) else {
            presentFailure(
                "Couldn’t Copy",
                message: VaultCryptoError.unsupportedRecordIsReadOnly.localizedDescription
            )
            return
        }

        let currentKeys = Set(sources.map { WorkspaceEnvironment.matchKey(for: $0.environmentValue.title) })
        var options = offeredEnvironments(inWorkspace: workspaceID).map(\.environmentValue)
        // Copying a secret into the environment it is already in makes a duplicate of it there,
        // which is never what this gesture means.
        if sources.count == 1 {
            options = options.filter { !currentKeys.contains(WorkspaceEnvironment.matchKey(for: $0.title)) }
        }
        if let destination,
           !options.contains(where: { $0.title == destination.title }) {
            options.insert(destination, at: 0)
        }
        guard let target = destination ?? options.first else { return }

        let mode = EnvironmentCopyPlan.ValueMode.settingsOnly
        environmentCopy = EnvironmentCopyPlan(
            workspaceID: workspaceID,
            sourceIDs: sources.map(\.id),
            subject: sources.count == 1 ? first.title : "\(sources.count) secrets",
            destination: target,
            destinationOptions: options,
            mode: mode,
            fields: sources.count == 1 ? Self.copyFields(for: first, resolved: resolvedFields(for: first), mode: mode) : []
        )
        activeSheet = .copyToEnvironment
    }

    private static func copyFields(
        for item: SecretItemEntity,
        resolved: [FieldResolvedValue],
        mode: EnvironmentCopyPlan.ValueMode
    ) -> [EnvironmentCopyPlan.Field] {
        resolved.map { field in
            EnvironmentCopyPlan.Field(
                id: field.id,
                key: field.key,
                label: field.label,
                isSensitive: field.isSensitive,
                hasValue: !field.value.isEmpty,
                isIncluded: true,
                copiesValue: Self.copiesValue(isSensitive: field.isSensitive, mode: mode)
            )
        }
    }

    private static func copiesValue(isSensitive: Bool, mode: EnvironmentCopyPlan.ValueMode) -> Bool {
        switch mode {
        case .all: true
        case .settingsOnly: !isSensitive
        case .none: false
        }
    }

    /// Changing the overall answer resets the per-field ones: the presets are how you get most of
    /// the way there, and the ticks are how you finish the job.
    func setEnvironmentCopyMode(_ mode: EnvironmentCopyPlan.ValueMode) {
        guard var plan = environmentCopy else { return }
        plan.mode = mode
        for index in plan.fields.indices {
            plan.fields[index].copiesValue = Self.copiesValue(
                isSensitive: plan.fields[index].isSensitive,
                mode: mode
            )
        }
        environmentCopy = plan
    }

    func setEnvironmentCopyDestination(_ destination: EnvironmentValue) {
        environmentCopy?.destination = destination
    }

    func setEnvironmentCopyField(included: Bool, fieldID: UUID) {
        guard let index = environmentCopy?.fields.firstIndex(where: { $0.id == fieldID }) else { return }
        environmentCopy?.fields[index].isIncluded = included
    }

    func setEnvironmentCopyField(copiesValue: Bool, fieldID: UUID) {
        guard let index = environmentCopy?.fields.firstIndex(where: { $0.id == fieldID }) else { return }
        environmentCopy?.fields[index].copiesValue = copiesValue
    }

    /// The name of a secret already sitting in the destination under this name, if there is one.
    /// Copying on top of it would leave two secrets of the same name in one environment, which is
    /// exactly what the key check reports as "defined twice".
    func environmentCopyConflict() -> String? {
        guard let plan = environmentCopy, plan.isSingle,
              let source = items.first(where: { $0.id == plan.sourceIDs[0] }) else { return nil }
        let key = Self.siblingKey(for: source.title)
        let destinationKey = WorkspaceEnvironment.matchKey(for: plan.destination.title)
        let clash = items.contains {
            $0.workspace?.id == plan.workspaceID
                && !$0.isArchived
                && Self.siblingKey(for: $0.title) == key
                && WorkspaceEnvironment.matchKey(for: $0.environmentValue.title) == destinationKey
        }
        return clash ? source.title : nil
    }

    /// Creates the copies.
    func performEnvironmentCopy() {
        guard container.sessionManager.lockState == .unlocked,
              let plan = environmentCopy, !plan.sourceIDs.isEmpty else { return }
        environmentCopy?.isWorking = true

        var created: [UUID] = []
        do {
            try container.memoryStore.performTransaction {
                for id in plan.sourceIDs {
                    guard let source = items.first(where: { $0.id == id }) else { continue }
                    // Also checked when the plan is built; the copy goes through `saveItem` as a
                    // new item, so the repository's read-only check never sees the source.
                    guard !source.hasUnsupportedContent else {
                        throw VaultCryptoError.unsupportedRecordIsReadOnly
                    }
                    let draft = makeCopyDraft(from: source, plan: plan)
                    let saved = try container.itemRepository.saveItem(draft)
                    created.append(saved.id)
                }
                try declareEnvironmentIfNeeded(plan.destination, inWorkspaceWithID: plan.workspaceID)
            }
        } catch {
            environmentCopy = nil
            handleMutationFailure(error)
            return
        }

        environmentCopy = nil
        reload()
        multiSelectedIDs.removeAll()
        if created.count == 1, let item = items.first(where: { $0.id == created[0] }) {
            selectEnvironmentSibling(
                EnvironmentSibling(
                    environment: ResolvedWorkspaceEnvironment(
                        declaration: WorkspaceEnvironment.declaration(for: plan.destination),
                        isDeclared: false
                    ),
                    item: item,
                    isCurrent: false
                )
            )
        }
        let noun = created.count == 1 ? "secret" : "secrets"
        lastActionMessage = "Copied \(created.count) \(noun) to \(plan.destination.title)."
    }

    private func makeCopyDraft(from item: SecretItemEntity, plan: EnvironmentCopyPlan) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = item.title
        draft.type = item.type
        draft.workspaceID = plan.workspaceID
        draft.environment = plan.destination
        draft.notes = item.notes
        draft.tags = item.tags
        draft.templateID = item.template?.id

        var index = 0
        draft.fieldDrafts = resolvedFields(for: item).compactMap { field in
            let decision: (include: Bool, copies: Bool)
            if plan.isSingle, let match = plan.fields.first(where: { $0.id == field.id }) {
                decision = (match.isIncluded, match.copiesValue)
            } else {
                decision = (true, Self.copiesValue(isSensitive: field.isSensitive, mode: plan.mode))
            }
            guard decision.include else { return nil }
            defer { index += 1 }
            return FieldDraft(
                key: field.key,
                label: field.label,
                value: decision.copies ? field.value : "",
                kind: field.kind,
                isSensitive: field.isSensitive,
                isCopyable: field.isCopyable,
                isMasked: field.isMasked,
                sortOrder: index
            )
        }
        return draft
    }

    /// Moves secrets into another environment, rather than copying them. The secret is the same
    /// one afterwards — same id, same history — it just lives somewhere else now.
    func moveItems(_ itemIDs: [UUID], toEnvironment destination: EnvironmentValue) {
        let sources = itemIDs.compactMap { id in items.first { $0.id == id } }
        guard !sources.isEmpty else { return }
        let destinationKey = WorkspaceEnvironment.matchKey(for: destination.title)
        let moving = sources.filter {
            WorkspaceEnvironment.matchKey(for: $0.environmentValue.title) != destinationKey
        }
        guard !moving.isEmpty else { return }

        let previousUndo = undoStep
        captureUndo("Move to Environment", restoringSelection: true)
        do {
            try container.memoryStore.performTransaction {
                for item in moving {
                    var draft = makeDraft(from: item)
                    draft.id = item.id
                    draft.environment = destination
                    try container.itemRepository.saveItem(draft)
                    try declareEnvironmentIfNeeded(destination, inWorkspaceWithID: item.workspace?.id)
                }
            }
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
            return
        }
        reload()
        let noun = moving.count == 1 ? "secret" : "secrets"
        announceUndoable("Moved \(moving.count) \(noun) to \(destination.title).")
    }

    /// Moves secrets into another workspace, optionally into one of its environments as well —
    /// what dropping them on a workspace, or on one of its environments, in the sidebar does.
    ///
    /// Same rules as moving a multi-selection with Edit Items: the secret keeps its id and
    /// history, and its environment comes along unless `environment` names one. One undo step.
    func moveItems(_ itemIDs: [UUID], toWorkspace workspaceID: UUID, environment: EnvironmentValue? = nil) {
        guard workspace(for: workspaceID) != nil else { return }
        let destinationKey = environment.map { WorkspaceEnvironment.matchKey(for: $0.title) }
        let moving = itemIDs.compactMap { id in items.first { $0.id == id } }.filter { item in
            guard item.workspace?.id == workspaceID else { return true }
            guard let destinationKey else { return false }
            return WorkspaceEnvironment.matchKey(for: item.environmentValue.title) != destinationKey
        }
        guard !moving.isEmpty, let workspaceName = workspace(for: workspaceID)?.name else { return }

        let previousUndo = undoStep
        captureUndo("Move to Workspace", restoringSelection: true)
        do {
            try container.memoryStore.performTransaction {
                for item in moving {
                    var draft = makeDraft(from: item)
                    draft.id = item.id
                    draft.workspaceID = workspaceID
                    if let environment {
                        draft.environment = environment
                        try declareEnvironmentIfNeeded(environment, inWorkspaceWithID: workspaceID)
                    }
                    try container.itemRepository.saveItem(draft)
                }
            }
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
            return
        }
        // Rows that moved out of the list being viewed leave the selection in `reload`.
        reload()
        let noun = moving.count == 1 ? "secret" : "secrets"
        let place = environment.map { "\(workspaceName) › \($0.title)" } ?? workspaceName
        announceUndoable("Moved \(moving.count) \(noun) to \(place).")
    }

    /// Environments a selection can be sent to: the ones its workspace offers, minus the one it is
    /// already in. Nil when the selection spans workspaces, where there is no shared answer.
    func environmentDestinations(forItemIDs itemIDs: [UUID]) -> [EnvironmentValue] {
        let sources = itemIDs.compactMap { id in items.first { $0.id == id } }
        guard let first = sources.first, let workspaceID = first.workspace?.id else { return [] }
        guard sources.allSatisfy({ $0.workspace?.id == workspaceID }) else { return [] }

        let occupied = Set(sources.map { WorkspaceEnvironment.matchKey(for: $0.environmentValue.title) })
        let offered = offeredEnvironments(inWorkspace: workspaceID).map(\.environmentValue)
        guard sources.count == 1 else { return offered }
        return offered.filter { !occupied.contains(WorkspaceEnvironment.matchKey(for: $0.title)) }
    }

    // MARK: - Environment bar

    /// The workspace whose environments the item list should offer as tabs, or nil when the
    /// current destination is not a project view. A workspace with nothing to divide gets no bar.
    var environmentBarWorkspaceID: UUID? {
        guard let id = selectedDestination.workspaceID,
              hasEnvironmentStructure(inWorkspace: id) else { return nil }
        return id
    }

    var environmentBarItems: [ResolvedWorkspaceEnvironment] {
        guard let id = environmentBarWorkspaceID else { return [] }
        return offeredEnvironments(inWorkspace: id)
    }

    /// Nil means the workspace as a whole — the "All" tab.
    var selectedEnvironmentMatchKey: String? {
        guard case let .workspaceEnvironment(_, environment) = selectedDestination else { return nil }
        return WorkspaceEnvironment.matchKey(for: environment)
    }

    /// Switches tab. Passing nil goes back to the whole workspace.
    func selectEnvironment(matchKey: String?) {
        guard let id = selectedDestination.workspaceID else { return }
        guard let matchKey,
              let environment = environments(inWorkspace: id).first(where: { $0.matchKey == matchKey }) else {
            selectDestination(.workspace(id))
            return
        }
        selectDestination(.workspaceEnvironment(id, environment.title))
    }

    /// Moves along the bar, wrapping. "All" is part of the cycle: it is where you go to see the
    /// whole project again.
    func cycleEnvironment(by offset: Int) {
        guard environmentBarWorkspaceID != nil else { return }
        let keys: [String?] = [nil] + environmentBarItems.map { $0.matchKey }
        guard keys.count > 1 else { return }
        let current = keys.firstIndex(of: selectedEnvironmentMatchKey) ?? 0
        let next = (((current + offset) % keys.count) + keys.count) % keys.count
        selectEnvironment(matchKey: keys[next])
    }

    func requestSearchFocus() {
        searchFocusRequests += 1
    }

    /// Moves the list selection by `offset` within the currently filtered items (keyboard navigation).
    func moveSelection(by offset: Int) {
        let visible = filteredItems
        guard !visible.isEmpty else { return }
        guard let current = selectedItemID, let index = visible.firstIndex(where: { $0.id == current }) else {
            select(visible.first)
            return
        }
        let next = min(max(index + offset, 0), visible.count - 1)
        // At the edge of the list an arrow press still collapses a multi-selection back to a
        // single row, rather than appearing to do nothing.
        guard next != index || isMultiSelecting else { return }
        select(visible[next])
    }

    var builtInTemplates: [SecretFieldTemplateEntity] {
        templates
            .filter(\.isBuiltIn)
            .sorted(by: templateSortComparator)
    }

    var customTemplates: [SecretFieldTemplateEntity] {
        templates
            .filter { !$0.isBuiltIn }
            .sorted(by: templateSortComparator)
    }

    var featuredTemplates: [SecretFieldTemplateEntity] {
        builtInTemplates.filter { [.generic, .websiteService].contains($0.itemType) }
    }

    var standardBuiltInTemplates: [SecretFieldTemplateEntity] {
        builtInTemplates.filter { ![.generic, .websiteService].contains($0.itemType) }
    }

    // MARK: - Filtered list (memoised)

    /// Identity of one filtered-list result. When this is unchanged, so is the list.
    private struct FilterFingerprint: Equatable {
        let destination: VaultDestination
        let type: SecretItemType?
        let query: String
        let sortOrder: ItemSortOrder
        let generation: Int
    }

    /// Bumped by `reload()`; every mutation path funnels through it.
    @ObservationIgnored private var vaultGeneration = 0
    @ObservationIgnored private var filteredCache: (key: FilterFingerprint, value: [SecretItemEntity])?

    /// The list the middle column shows.
    ///
    /// Memoised because it is read many times per render — the list body, the selection bar,
    /// selection syncing and keyboard navigation all ask for it — and each miss was two
    /// passes plus a sort over the whole vault.
    var filteredItems: [SecretItemEntity] {
        // Touch both so SwiftUI still registers the dependency on a cache hit.
        let all = isViewingTrash ? deletedItems : items
        _ = items
        _ = deletedItems
        let key = FilterFingerprint(
            destination: selectedDestination,
            type: selectedType,
            query: searchText.trimmingCharacters(in: .whitespacesAndNewlines),
            sortOrder: sortOrder,
            generation: vaultGeneration
        )
        if let cached = filteredCache, cached.key == key {
            return cached.value
        }
        let result = all
            .filter(matchesDestination)
            .filter(matchesSearchAndType)
            .sorted(by: sortComparator)
        filteredCache = (key, result)
        return result
    }

    var sortOrder: ItemSortOrder {
        get { container.settings.itemSortOrder }
        set { container.settings.itemSortOrder = newValue }
    }

    var destinationTitle: String {
        switch selectedDestination {
        case let .library(section):
            section.title
        case let .workspace(id):
            workspace(for: id)?.name ?? "Workspace"
        case let .workspaceEnvironment(id, environment):
            workspace(for: id).map { "\($0.name) › \(environment)" } ?? environment
        case let .tag(tag):
            "#\(tag)"
        case let .environment(environment):
            environment
        }
    }

    var hasActiveFilters: Bool {
        !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || selectedType != nil
    }

    func clearFilters() {
        searchText = ""
        setSelectedType(nil)
    }

    // MARK: - Search beyond the current view

    @ObservationIgnored private var matchesOutsideViewCache: (key: FilterFingerprint, value: Int)?

    /// True when the list is narrower than All Items — another destination, or a type filter —
    /// so a search here can miss items that exist.
    var isSearchScopedToView: Bool {
        selectedDestination != .library(.allItems) || selectedType != nil
    }

    /// How many items in All Items match the search but are not in this list.
    ///
    /// "Everywhere" is All Items: archived and deleted items are found only from their own
    /// destinations, as before. Computed once per query, destination or vault change, with the
    /// same matcher the list uses, and only while something is being searched for in a scoped view.
    var searchMatchesOutsideView: Int {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty, isSearchScopedToView else { return 0 }
        let visible = filteredItems
        let key = FilterFingerprint(
            destination: selectedDestination,
            type: selectedType,
            query: query,
            sortOrder: sortOrder,
            generation: vaultGeneration
        )
        if let cached = matchesOutsideViewCache, cached.key == key {
            return cached.value
        }
        let visibleIDs = Set(visible.map(\.id))
        let count = items.reduce(into: 0) { count, item in
            if Self.matches(section: .allItems, item: item),
               !visibleIDs.contains(item.id),
               matchesQuery(item, query: query) {
                count += 1
            }
        }
        matchesOutsideViewCache = (key, count)
        return count
    }

    /// Widens the search to All Items, keeping what was typed.
    func searchAllItems() {
        selectedType = nil
        selectDestination(.library(.allItems))
    }

    /// Shown when the vault has items but this particular destination is empty.
    var emptyDestinationHint: String {
        switch selectedDestination {
        case .library(.allItems):
            "Every item in your vault is archived."
        case .library(.favorites):
            "Star an item to pin it here for quick access."
        case .library(.recent):
            "Items you create or edit will show up here."
        case .library(.archived):
            "Nothing is archived. Archived items stay recoverable."
        case .library(.recentlyDeleted):
            "Nothing has been deleted recently. Items you delete wait here for \(SecretItemRepository.trashRetentionDays) days."
        case .workspace:
            "This workspace has no items yet."
        case let .workspaceEnvironment(_, environment):
            "Nothing in \(environment) yet. Add a secret here, or copy one over from another environment."
        case .tag:
            "No items carry this tag anymore."
        case .environment:
            "No items target this environment anymore."
        }
    }

    var destinationSystemImage: String {
        switch selectedDestination {
        case let .library(section):
            section.systemImage
        case let .workspace(id):
            workspace(for: id)?.icon ?? "folder"
        case let .workspaceEnvironment(id, _):
            workspace(for: id)?.icon ?? "circle.hexagongrid"
        case .tag:
            "tag"
        case .environment:
            "circle.hexagongrid"
        }
    }

    func reload() {
        do {
            vaultGeneration &+= 1
            filteredCache = nil
            workspaces = try container.workspaceRepository.fetchAll(includeArchived: false)
            let allItems = try container.itemRepository.fetchAll(includeArchived: true)
            items = allItems.filter { !$0.isDeleted }
            deletedItems = allItems
                .filter(\.isDeleted)
                .sorted { ($0.deletedAt ?? .distantPast) > ($1.deletedAt ?? .distantPast) }
            templates = try container.templateRepository.fetchAll()
            restorePlaceAfterUnlock()
            normalizeSelection()
            backup.evaluateReminder()
        } catch {
            alertMessage = error.localizedDescription
        }
    }

    /// Repository transactions restore the memory store from a snapshot when persistence
    /// fails. That rebuilds the entity graph, so every UI reference must be refreshed before
    /// the error is shown; otherwise later edits can target detached, stale objects.
    private func handleMutationFailure(_ error: Error) {
        reload()
        // A feature this vault does not allow has its own title, so the alert says why rather
        // than reporting a failed save.
        let title = (error as? VaultFeatureUnavailableError)?.title ?? "Couldn’t Save Changes"
        presentFailure(title, message: error.localizedDescription)
    }

    /// Invalidates the filtered-list cache without re-reading the store.
    ///
    /// Used by mutations that change an entity in place (favourite, last-used) where a full
    /// `reload()` would be pure waste.
    private func invalidateFilteredCache() {
        vaultGeneration &+= 1
        filteredCache = nil
        // Dropped as well as invalidated. Bumping the generation is enough to stop them being
        // read, but this also runs from `clearUnlockedState` on lock, and these hold environment
        // names — which can be a client's or a project's — and digests of field values. Nothing
        // derived from an unlocked vault stays resident once it is locked.
        environmentUsageCache = nil
        resolvedEnvironmentsCache = nil
        environmentMatrixCache = nil
        // Its key holds the search text.
        matchesOutsideViewCache = nil
    }

    /// Removes every reference that can carry vault plaintext outside the memory store.
    ///
    /// This runs directly from the session lock callback, so it also covers a closed main
    /// window, system sleep and resets initiated from the lock screen.
    func clearUnlockedState() {
        transientOperationGeneration &+= 1
        isWorking = false
        pendingExportData = nil
        exportFileDocument = nil
        exportIsForPassStore1 = false
        isPresentingExportFileExporter = false
        locksAfterBackupExport = false
        isEnteringChangedVaultPassword = false
        isConfirmingLockWithoutSaving = false
        pendingImportFileData = nil
        importExportSelectedFileName = nil
        stagedImport = nil
        importPreview = nil
        undoStep = nil
        // Both hold a folder bookmark and the paths found inside it.
        envDiscovery = nil
        newWorkspaceFromFolder = nil
        // Holds field names and, once a value is ticked to come across, plaintext on the way.
        environmentCopy = nil
        // Kept across closing its sheet so jumping to a secret does not mean scanning again — which
        // means locking is what has to end it. It names items and files, and both are the owner's
        // business only.
        clearSecretScanReport()
        backup.handleLock()

        workspaces = []
        items = []
        templates = []
        selectedDestination = .library(.allItems)
        selectedItemID = nil
        multiSelectedIDs.removeAll()
        selectionAnchorID = nil
        searchText = ""
        selectedType = nil
        activeSheet = nil
        alertMessage = nil
        workspacePendingDeletion = nil
        itemsPendingDeletion = []
        isCommandPalettePresented = false
        commandPaletteQuery = ""
        itemsWithOutdatedLinks = []
        linkedFileStatuses = [:]
        envFieldDrift = [:]
        linkedStatusRefreshGeneration &+= 1
        statusMessageDismissal?.cancel()
        statusMessageDismissal = nil
        lastActionMessage = nil
        invalidateFilteredCache()
        lockGeneration &+= 1
        // An erased vault has nothing to go back to.
        if container.sessionManager.lockState == .setupRequired {
            placeBeforeLock = nil
        }
    }

    // MARK: - Keeping your place across a lock

    /// A destination, remembered without its name.
    ///
    /// Tag and environment names are cleared on lock along with titles, so those destinations
    /// are remembered by their position in the list they were picked from, and put back only
    /// if that list is the same length after unlocking.
    private enum RememberedDestination {
        /// A library section or a workspace — already only an id.
        case exact(VaultDestination)
        case workspaceEnvironment(UUID, position: Int?, of: Int)
        case tag(position: Int?, of: Int)
        case environment(position: Int?, of: Int)
    }

    private struct RememberedPlace {
        let destination: RememberedDestination
        let type: SecretItemType?
        let itemID: UUID?
    }

    /// Where the list was when the vault locked. Identifiers only: the search text, the
    /// multi-selection and anything revealed are not kept.
    @ObservationIgnored private var placeBeforeLock: RememberedPlace?

    /// Bumped on every lock, so views holding per-item state (a pinned reveal) start over even
    /// when the same item is selected again after unlocking.
    private(set) var lockGeneration = 0

    /// Notes where the list is, to put it back after the next unlock — and after the next launch,
    /// as far as ids can describe it. Runs as the vault locks, and when the app quits.
    func rememberPlace() {
        guard container.sessionManager.lockState == .unlocked else { return }
        let destination: RememberedDestination
        switch selectedDestination {
        case .library, .workspace:
            destination = .exact(selectedDestination)
        case let .workspaceEnvironment(id, environment):
            let key = WorkspaceEnvironment.matchKey(for: environment)
            let offered = offeredEnvironments(inWorkspace: id)
            destination = .workspaceEnvironment(id, position: offered.firstIndex { $0.matchKey == key }, of: offered.count)
        case let .tag(tag):
            let tags = availableTags
            destination = .tag(position: tags.firstIndex(of: tag), of: tags.count)
        case let .environment(environment):
            let environments = availableEnvironments
            destination = .environment(position: environments.firstIndex(of: environment), of: environments.count)
        }
        placeBeforeLock = RememberedPlace(destination: destination, type: selectedType, itemID: selectedItemID)

        switch selectedDestination {
        case let .library(section):
            container.settings.lastListDestinationToken = "library:\(section.rawValue)"
        case let .workspace(id), let .workspaceEnvironment(id, _):
            container.settings.lastListDestinationToken = "workspace:\(id.uuidString)"
        case .tag, .environment:
            container.settings.lastListDestinationToken = nil
        }
        container.settings.lastSelectedItemID = selectedItemID
    }

    private static func persistedPlace(in settings: AppSettingsStore) -> RememberedPlace? {
        let token = settings.lastListDestinationToken ?? ""
        var destination = VaultDestination.library(.allItems)
        if token.hasPrefix("library:"),
           let section = LibrarySection(rawValue: String(token.dropFirst("library:".count))) {
            destination = .library(section)
        } else if token.hasPrefix("workspace:"),
                  let id = UUID(uuidString: String(token.dropFirst("workspace:".count))) {
            destination = .workspace(id)
        }
        guard destination != .library(.allItems) || settings.lastSelectedItemID != nil else { return nil }
        return RememberedPlace(destination: .exact(destination), type: nil, itemID: settings.lastSelectedItemID)
    }

    /// Puts the list back where it was, once the vault is open again and reloaded.
    ///
    /// Anything that no longer exists falls back through `normalizeSelection`: a deleted
    /// workspace to All Items, an environment that went away to its workspace, an item deleted or
    /// moved out of the destination to no selection.
    private func restorePlaceAfterUnlock() {
        guard let place = placeBeforeLock, container.sessionManager.lockState == .unlocked else { return }
        placeBeforeLock = nil
        // Somewhere was already chosen since unlocking; that wins.
        guard selectedDestination == .library(.allItems), selectedItemID == nil, multiSelectedIDs.isEmpty else {
            return
        }
        selectedDestination = resolve(place.destination)
        selectedType = place.type
        selectedItemID = place.itemID
        selectionAnchorID = place.itemID
    }

    private func resolve(_ destination: RememberedDestination) -> VaultDestination {
        switch destination {
        case let .exact(destination):
            return destination
        case let .workspaceEnvironment(id, position, count):
            let offered = offeredEnvironments(inWorkspace: id)
            guard let position, offered.count == count, offered.indices.contains(position) else {
                return .workspace(id)
            }
            return .workspaceEnvironment(id, offered[position].title)
        case let .tag(position, count):
            let tags = availableTags
            guard let position, tags.count == count, tags.indices.contains(position) else {
                return .library(.allItems)
            }
            return .tag(tags[position])
        case let .environment(position, count):
            let environments = availableEnvironments
            guard let position, environments.count == count, environments.indices.contains(position) else {
                return .library(.allItems)
            }
            return .environment(environments[position])
        }
    }

    func dismissCommandPalette() {
        isCommandPalettePresented = false
        commandPaletteQuery = ""
    }

    func presentCommandPalette() {
        guard container.sessionManager.lockState == .unlocked else { return }
        commandPaletteQuery = ""
        isCommandPalettePresented = true
    }

    /// Switches destination so the item appears in the list, then selects it (palette / quick open).
    func revealAndSelectItemFromPalette(_ item: SecretItemEntity) {
        searchText = ""
        selectedType = nil
        if item.isArchived {
            selectDestination(.library(.archived))
        } else if let workspaceID = item.workspace?.id {
            selectDestination(.workspace(workspaceID))
        } else {
            selectDestination(.library(.allItems))
        }
        if !filteredItems.contains(where: { $0.id == item.id }) {
            selectDestination(.library(item.isArchived ? .archived : .allItems))
        }
        select(item)
    }

    /// Changes what the item list is showing.
    ///
    /// Asking for a project shows the project: keeping whichever secret happened to be selected
    /// meant the detail pane described one item while the sidebar had just been asked about a whole
    /// workspace, or about one of its environments.
    ///
    /// `keepingItemSelection` is for the moves that start *from* a secret — the breadcrumb in its
    /// own detail header, switching it to another environment — where clearing the selection would
    /// close the pane the gesture was made in.
    func selectDestination(_ destination: VaultDestination, keepingItemSelection: Bool = false) {
        selectedDestination = destination
        multiSelectedIDs.removeAll()
        selectionAnchorID = nil
        if destination.workspaceID != nil, !keepingItemSelection {
            selectedItemID = nil
        }
        syncSelectedItem()
    }

    /// Follows a link in a secret's own detail header — its workspace, one of that workspace's
    /// environments — without closing the secret.
    ///
    /// Filters are cleared first, and only then does the destination change: the selection only
    /// survives if the item is actually in the list it lands on, so an active search would
    /// otherwise close the pane the click was made in.
    func revealDestinationKeepingSelection(_ destination: VaultDestination) {
        searchText = ""
        selectedType = nil
        selectDestination(destination, keepingItemSelection: true)
    }

    /// Follows a secret's workspace link all the way to the workspace itself.
    ///
    /// Unlike the environment link next to it, this one *does* close the secret: the workspace has
    /// a page of its own now — what it holds, how its environments compare, what mirrors a file —
    /// and clicking its name while keeping the secret open showed you none of it. Narrowing the
    /// list to the project and opening the project are two different requests, and the name of the
    /// project is the second one.
    func openWorkspace(_ id: UUID) {
        searchText = ""
        selectedType = nil
        selectDestination(.workspace(id))
    }

    /// What a row in the item list should say about where its secret lives.
    ///
    /// Repeating the scope you are already inside is noise: in a workspace the workspace chip is
    /// on every row, and inside one of its environments so is the environment.
    enum ItemRowScope {
        /// Outside any workspace view — name the workspace.
        case workspace
        /// Inside a workspace, across all of its environments — name the environment, which is
        /// what actually distinguishes one row from the next here.
        case environment
        /// Inside one environment of one workspace — neither; both are in the title above.
        case none
    }

    var itemRowScope: ItemRowScope {
        switch selectedDestination {
        case .workspaceEnvironment: .none
        case .workspace: .environment
        case .library, .tag, .environment: .workspace
        }
    }

    /// Updates the sidebar type filter and keeps the list selection consistent with `filteredItems`.
    func setSelectedType(_ type: SecretItemType?) {
        selectedType = type
        syncSelectedItem()
    }

    /// Selects a row and stamps "last used".
    ///
    /// The stamp used to trigger a synchronous full-vault re-encrypt plus a complete
    /// `reload()` — every entity in the vault rebuilt — on every click. The repository now
    /// coalesces the write, and the entity is observable, so nothing has to be reloaded.
    func select(_ item: SecretItemEntity?) {
        multiSelectedIDs.removeAll()
        selectedItemID = item?.id
        selectionAnchorID = item?.id
        guard let item else { return }
        try? container.itemRepository.recordItemAccess(item)
        // Deliberately no cache invalidation: under a last-used sort, re-ordering the list
        // under the pointer on every click would make it impossible to work down a list.
        // The new order lands on the next natural refresh.
    }

    // MARK: - Multi-selection

    /// Everything currently highlighted, whether that is one row or many.
    ///
    /// Read-only: the list draws its own selection rather than handing the job to AppKit, so
    /// nothing writes a selection set back in. Clicks go through `select`, `toggleMultiSelect`
    /// and `extendSelection`.
    var listSelection: Set<UUID> {
        if !multiSelectedIDs.isEmpty { return multiSelectedIDs }
        return selectedItemID.map { [$0] } ?? []
    }

    func isSelected(_ item: SecretItemEntity) -> Bool {
        listSelection.contains(item.id)
    }

    /// The field a one-click copy should reach for.
    ///
    /// Prefers a password, then any other secret, then the first copyable value — which is
    /// what "copy this item" means for the .env and connection-string types that have no
    /// password at all.
    func primaryCopyField(for item: SecretItemEntity) -> FieldResolvedValue? {
        let fields = Self.visibleFields(in: resolvedFields(for: item)).filter(\.isCopyable)
        // A key pair is used by handing out its public half; the private key stays behind its
        // own, deliberate copy action, and is never what a quick copy picks.
        if item.type == .keyPair {
            return fields.first { $0.key == KeyPairItemFields.publicKey }
        }
        if let password = fields.first(where: {
            SecretFieldClassification.isPasswordLike(key: $0.key, label: $0.label)
        }) {
            return password
        }
        return fields.first(where: \.isSensitive) ?? fields.first
    }

    var isMultiSelecting: Bool { !multiSelectedIDs.isEmpty }

    var multiSelectedItems: [SecretItemEntity] {
        filteredItems.filter { multiSelectedIDs.contains($0.id) }
    }

    /// ⇧-click: selects everything between the current anchor and `item`.
    ///
    /// The list draws and handles its own selection, so the range behaviour a Mac list is
    /// expected to have has to be implemented rather than inherited.
    func extendSelection(to item: SecretItemEntity) {
        let visible = filteredItems
        guard let targetIndex = visible.firstIndex(where: { $0.id == item.id }) else { return }

        let anchorID = selectionAnchorID ?? selectedItemID ?? multiSelectedIDs.first
        guard let anchorID, let anchorIndex = visible.firstIndex(where: { $0.id == anchorID }) else {
            select(item)
            return
        }

        let range = anchorIndex <= targetIndex ? anchorIndex...targetIndex : targetIndex...anchorIndex
        multiSelectedIDs = Set(visible[range].map(\.id))
        selectedItemID = item.id
    }

    /// ⌘-click: adds or removes one row.
    ///
    /// Seeded from whatever is highlighted rather than from `multiSelectedIDs` alone. With a
    /// single row selected that set is empty, so ⌘-clicking a second row used to drop the
    /// first one and start a new selection from the row just clicked.
    func toggleMultiSelect(_ item: SecretItemEntity) {
        var selection = multiSelectedIDs.isEmpty ? listSelection : multiSelectedIDs

        if selection.contains(item.id) {
            selection.remove(item.id)
        } else {
            selection.insert(item.id)
        }
        multiSelectedIDs = selection

        if selection.isEmpty {
            selectedItemID = nil
            selectionAnchorID = nil
        } else if selection.contains(item.id) {
            // The row just added becomes the anchor for a following ⇧-click.
            selectedItemID = item.id
            selectionAnchorID = item.id
        } else if let current = selectedItemID, !selection.contains(current) {
            selectedItemID = filteredItems.first { selection.contains($0.id) }?.id
            selectionAnchorID = selectedItemID
        } else if selectionAnchorID == item.id {
            selectionAnchorID = selectedItemID
        }
    }

    func selectAll() {
        multiSelectedIDs = Set(filteredItems.map(\.id))
        selectedItemID = filteredItems.first?.id
        selectionAnchorID = selectedItemID
    }

    /// Drops the whole selection — used by Escape and by the selection bar's dismiss button,
    /// which should both leave nothing highlighted.
    func clearMultiSelection() {
        multiSelectedIDs.removeAll()
        selectedItemID = nil
        selectionAnchorID = nil
    }

    func bulkAddFavorite() {
        do {
            try container.memoryStore.performTransaction {
                for item in multiSelectedItems where !item.isFavorite {
                    var draft = makeDraft(from: item)
                    draft.isFavorite = true
                    try container.itemRepository.saveItem(draft)
                }
            }
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    func bulkRemoveFavorite() {
        do {
            try container.memoryStore.performTransaction {
                for item in multiSelectedItems where item.isFavorite {
                    var draft = makeDraft(from: item)
                    draft.isFavorite = false
                    try container.itemRepository.saveItem(draft)
                }
            }
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    /// Several items as one `.env` document: the same text a single-item copy produces for each,
    /// with the item's name over it so files pasted together can still be told apart.
    func bulkEnvDocument(for items: [SecretItemEntity]) -> String {
        items
            .map { CopyFormatter.envTitleComment($0.title) + "\n" + envDocumentContents(for: $0) }
            .joined(separator: "\n\n")
    }

    func bulkCopyEnv() {
        let selected = multiSelectedItems
        guard !selected.isEmpty else { return }
        let combined = bulkEnvDocument(for: selected)
        let hasSensitive = selected.contains { item in
            Self.visibleFields(in: resolvedFields(for: item)).contains(where: \.isSensitive)
        }
        maybeWarnForSensitiveCopy(isSensitive: hasSensitive)
        container.clipboard.copy(combined, label: ".env")
    }

    func bulkCopyJSON() {
        let selected = multiSelectedItems
        guard !selected.isEmpty else { return }
        var allPayloads: [String: Any] = [:]
        var hasSensitive = false
        for item in selected {
            let fields = Self.visibleFields(in: resolvedFields(for: item))
            if fields.contains(where: \.isSensitive) { hasSensitive = true }
            // Two items can share a title, so disambiguate instead of letting the last one win.
            var key = item.title
            var suffix = 2
            while allPayloads[key] != nil {
                key = "\(item.title) (\(suffix))"
                suffix += 1
            }
            allPayloads[key] = CopyFormatter.keyedValues(fields)
        }
        guard let data = try? JSONSerialization.data(withJSONObject: allPayloads, options: [.prettyPrinted, .sortedKeys]) else { return }
        let json = String(decoding: data, as: UTF8.self)
        maybeWarnForSensitiveCopy(isSensitive: hasSensitive)
        container.clipboard.copy(json, label: "JSON")
    }

    func bulkDuplicate() {
        do {
            try container.memoryStore.performTransaction {
                for item in multiSelectedItems {
                    _ = try container.itemRepository.duplicateItem(item)
                }
            }
            reload()
            multiSelectedIDs.removeAll()
        } catch {
            handleMutationFailure(error)
        }
    }

    /// Archives every selected item with a single reload; the per-item path would otherwise
    /// re-fetch the vault and retarget the sidebar destination once per item.
    func bulkArchive() {
        let selected = multiSelectedItems
        guard !selected.isEmpty else { return }
        let previousUndo = undoStep
        captureUndo("Archive", restoringSelection: true)
        do {
            try container.memoryStore.performTransaction {
                for item in selected {
                    var draft = makeDraft(from: item)
                    draft.id = item.id
                    draft.isArchived = true
                    try container.itemRepository.saveItem(draft)
                }
            }
            multiSelectedIDs.removeAll()
            selectedItemID = nil
            selectedDestination = .library(.archived)
            reload()
            announceUndoable("Archived \(selected.count) \(selected.count == 1 ? "item" : "items").")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    // MARK: - Bulk edit

    /// Applies one set of edits across the whole multi-selection.
    ///
    /// Every item goes through the normal `saveItem` path, so each one gets its own audit
    /// entries and the same normalization a single-item edit would get.
    func applyBulkEdit(_ draft: BulkEditDraft) {
        let targets = multiSelectedItems
        guard !targets.isEmpty, draft.hasChanges else { return }

        let removals = Set(draft.tagsToRemove.map { $0.lowercased() })
        var didArchive = false

        let previousUndo = undoStep
        captureUndo("Bulk Edit", restoringSelection: true)
        do {
            try container.memoryStore.performTransaction {
                for item in targets {
                    var itemDraft = makeDraft(from: item)
                    itemDraft.id = item.id

                    var tags = itemDraft.tags.filter { !removals.contains($0.lowercased()) }
                    tags.append(contentsOf: draft.tagsToAdd)
                    itemDraft.tags = tags

                    switch draft.workspaceAction {
                    case .keep: break
                    case .clear: itemDraft.workspaceID = nil
                    case let .move(id): itemDraft.workspaceID = id
                    }

                    if case let .set(environment) = draft.environmentAction {
                        itemDraft.environment = environment
                    }

                    switch draft.favoriteAction {
                    case .keep: break
                    case .enable: itemDraft.isFavorite = true
                    case .disable: itemDraft.isFavorite = false
                    }

                    switch draft.archiveAction {
                    case .keep: break
                    case .enable:
                        itemDraft.isArchived = true
                        didArchive = true
                    case .disable:
                        itemDraft.isArchived = false
                    }

                    try container.itemRepository.saveItem(itemDraft)
                }
            }
            // Edited items can drop out of the current destination (archived, moved, retagged),
            // so the stale selection is cleared rather than left pointing at rows that vanished.
            multiSelectedIDs.removeAll()
            selectedItemID = nil
            if didArchive {
                selectedDestination = .library(.archived)
            }
            reload()
            announceUndoable("Edited \(targets.count) \(targets.count == 1 ? "item" : "items").")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    /// Tags shared by every selected item — the ones a bulk "remove" can meaningfully offer.
    var commonTagsInMultiSelection: [String] {
        let selected = multiSelectedItems
        guard let first = selected.first else { return [] }
        var shared = Set(first.tags.map { $0.lowercased() })
        for item in selected.dropFirst() {
            shared.formIntersection(item.tags.map { $0.lowercased() })
        }
        return Array(Set(selected.flatMap(\.tags)).filter { shared.contains($0.lowercased()) }).sorted()
    }

    func saveItem(_ draft: SecretItemDraft) {
        _ = saveItemReturningResult(draft)
    }

    @discardableResult
    private func saveItemReturningResult(_ draft: SecretItemDraft) -> SecretItemEntity? {
        do {
            let item = try container.memoryStore.performTransaction { () -> SecretItemEntity in
                let saved = try container.itemRepository.saveItem(draft)
                try declareEnvironmentIfNeeded(saved.environmentValue, inWorkspaceWithID: saved.workspace?.id)
                return saved
            }
            reload()
            selectedItemID = item.id
            selectionAnchorID = item.id
            return items.first(where: { $0.id == item.id }) ?? item
        } catch {
            handleMutationFailure(error)
            return nil
        }
    }

    /// Puts an environment on its workspace the moment a secret is saved into it.
    ///
    /// Using an environment is what adds it — there is no separate step, because being asked to
    /// confirm that the environment you just filed something under is one you meant to have is
    /// not a question with an interesting answer.
    ///
    /// The list is only ever written from here and from the editor, never on read: a vault
    /// written before 1.3 still has its environments worked out from its items, and opening it
    /// rewrites nothing.
    private func declareEnvironmentIfNeeded(
        _ environment: EnvironmentValue,
        inWorkspaceWithID id: UUID?
    ) throws {
        guard let id, let workspace = workspace(for: id) else { return }
        let key = WorkspaceEnvironment.matchKey(for: environment.title)
        guard !key.isEmpty,
              !workspace.environments.contains(where: { $0.matchKey == key }) else { return }
        var updated = workspace.environments
        updated.append(WorkspaceEnvironment.declaration(for: environment, sortOrder: updated.count))
        try container.workspaceRepository.setEnvironments(updated, onWorkspaceWithID: id)
    }

    func saveWorkspace(_ draft: WorkspaceDraft) {
        _ = createWorkspace(draft)
    }

    @discardableResult
    func createWorkspace(_ draft: WorkspaceDraft) -> WorkspaceEntity? {
        do {
            // Renaming a declared environment has to take its items with it, or the old name
            // would survive as an undeclared environment and the list would appear to have
            // split in two. Both halves go in one transaction: a failure rolls the rename back
            // rather than leaving the items behind.
            let renames = environmentRenames(in: draft)
            let workspace = try container.memoryStore.performTransaction { () -> WorkspaceEntity in
                let saved = try container.workspaceRepository.saveWorkspace(draft)
                if !renames.isEmpty {
                    try migrateItems(inWorkspaceWithID: saved.id, applying: renames)
                }
                return saved
            }
            reload()
            return workspace
        } catch {
            handleMutationFailure(error)
            return nil
        }
    }

    /// Declarations the draft keeps by id but renames, as the environment values to move from
    /// and to. Matched on the declaration's id: that is the only thing that survives a rename.
    private func environmentRenames(in draft: WorkspaceDraft) -> [(from: EnvironmentValue, to: EnvironmentValue)] {
        guard let id = draft.id, let workspace = workspace(for: id) else { return [] }
        let updated = WorkspaceEnvironment.sanitizedList(draft.environments)
        let existingByID = Dictionary(
            workspace.environments.map { ($0.id, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        return updated.compactMap { environment in
            guard let previous = existingByID[environment.id],
                  previous.matchKey != environment.matchKey else { return nil }
            return (from: previous.environmentValue, to: environment.environmentValue)
        }
    }

    /// Moves every item of one workspace from one environment to another, through the normal
    /// item save path so each one gets its own audit entry.
    ///
    /// Where each item ends up is decided against the state *before* anything moves. Applying the
    /// renames one after another let a later one pick up items an earlier one had just moved, so
    /// swapping two names emptied one environment into the other instead of exchanging them.
    private func migrateItems(
        inWorkspaceWithID id: UUID,
        applying renames: [(from: EnvironmentValue, to: EnvironmentValue)]
    ) throws {
        var destinations: [String: EnvironmentValue] = [:]
        for rename in renames {
            destinations[WorkspaceEnvironment.matchKey(for: rename.from.title)] = rename.to
        }

        let moves: [(item: SecretItemEntity, destination: EnvironmentValue)] = items.compactMap { item in
            guard item.workspace?.id == id,
                  let destination = destinations[
                    WorkspaceEnvironment.matchKey(for: item.environmentValue.title)
                  ] else { return nil }
            return (item, destination)
        }

        for move in moves {
            var itemDraft = makeDraft(from: move.item)
            itemDraft.id = move.item.id
            itemDraft.environment = move.destination
            try container.itemRepository.saveItem(itemDraft)
        }
    }

    @discardableResult
    func saveTemplate(_ draft: TemplateDraft) -> SecretFieldTemplateEntity? {
        do {
            let template = try container.templateRepository.saveTemplate(draft, isBuiltIn: false)
            reload()
            return template
        } catch {
            handleMutationFailure(error)
            return nil
        }
    }

    func deleteTemplate(_ template: SecretFieldTemplateEntity) {
        do {
            try container.templateRepository.deleteTemplate(template)
            reload()
        } catch {
            handleMutationFailure(error)
        }
    }

    func duplicateSelectedItem() {
        guard let selectedItem else { return }
        duplicate(selectedItem)
    }

    func archiveSelectedItem() {
        guard let selectedItem else { return }
        archive(selectedItem)
    }

    func restoreSelectedItem() {
        guard let selectedItem else { return }
        restore(selectedItem)
    }

    func edit(_ item: SecretItemEntity) {
        selectedItemID = item.id
        selectionAnchorID = item.id
        activeSheet = .editItem(item.id)
    }

    func duplicate(_ item: SecretItemEntity) {
        do {
            let copy = try container.itemRepository.duplicateItem(item)
            reload()
            selectedItemID = copy.id
            selectionAnchorID = copy.id
        } catch {
            handleMutationFailure(error)
        }
    }

    func toggleFavorite(for item: SecretItemEntity) {
        var draft = makeDraft(from: item)
        draft.isFavorite.toggle()
        saveItem(draft)
    }

    func toggleFavoriteForSelectedItem() {
        guard let selectedItem else { return }
        toggleFavorite(for: selectedItem)
    }

    func archive(_ item: SecretItemEntity) {
        updateArchiveState(for: item, isArchived: true)
    }

    func restore(_ item: SecretItemEntity) {
        updateArchiveState(for: item, isArchived: false)
    }

    // MARK: - Deletion confirmation

    /// Moving to Recently Deleted happens straight away: the items stay there for
    /// `trashRetentionDays` and the status bar offers Undo. Only destroying them asks first.
    func requestDeletion(of items: [SecretItemEntity]) {
        guard !items.isEmpty else { return }
        guard items.contains(where: \.isDeleted) else {
            removeItems(items, permanently: false)
            return
        }
        itemsPendingDeletion = items
    }

    func requestDeletion(of item: SecretItemEntity) {
        requestDeletion(of: [item])
    }

    func requestDeletionOfSelectedItem() {
        guard let selectedItem else { return }
        requestDeletion(of: selectedItem)
    }

    func requestDeletionOfMultiSelection() {
        requestDeletion(of: multiSelectedItems)
    }

    func cancelItemDeletion() {
        itemsPendingDeletion = []
    }

    /// True when confirming will destroy the items outright rather than trash them.
    ///
    /// The same command means both things depending on where it is used, which is how the Finder
    /// behaves and what people expect: delete from the vault puts it in the trash, delete from the
    /// trash means it.
    var pendingDeletionIsPermanent: Bool {
        itemsPendingDeletion.contains(where: \.isDeleted)
    }

    func confirmItemDeletion() {
        let targets = itemsPendingDeletion
        guard !targets.isEmpty else { return }
        removeItems(targets, permanently: pendingDeletionIsPermanent)
    }

    private func removeItems(_ targets: [SecretItemEntity], permanently: Bool) {
        let deletedIDs = Set(targets.map(\.id))
        let previousUndo = undoStep
        if !permanently {
            captureUndo("Move to Recently Deleted", restoringSelection: true)
        }
        do {
            try container.memoryStore.performTransaction {
                for item in targets {
                    if permanently {
                        try container.itemRepository.deleteItem(item)
                    } else {
                        try container.itemRepository.trashItem(item)
                    }
                }
            }
            itemsPendingDeletion = []
            multiSelectedIDs.subtract(deletedIDs)
            if let selectedItemID, deletedIDs.contains(selectedItemID) {
                self.selectedItemID = nil
            }
            reload()
            if permanently {
                lastActionMessage = nil
            } else {
                announceUndoable(
                    targets.count == 1
                        ? "Moved “\(targets[0].title)” to Recently Deleted."
                        : "Moved \(targets.count) items to Recently Deleted."
                )
            }
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    var itemDeletionTitle: String {
        let permanently = pendingDeletionIsPermanent
        switch itemsPendingDeletion.count {
        case 0:
            return permanently ? "Delete item forever?" : "Delete item?"
        case 1:
            return permanently
                ? "Delete “\(itemsPendingDeletion[0].title)” forever?"
                : "Delete “\(itemsPendingDeletion[0].title)”?"
        default:
            return permanently
                ? "Delete \(itemsPendingDeletion.count) items forever?"
                : "Delete \(itemsPendingDeletion.count) items?"
        }
    }

    var itemDeletionConfirmLabel: String {
        if pendingDeletionIsPermanent {
            return itemsPendingDeletion.count > 1
                ? "Delete \(itemsPendingDeletion.count) Items Forever"
                : "Delete Forever"
        }
        return itemsPendingDeletion.count > 1 ? "Delete \(itemsPendingDeletion.count) Items" : "Delete"
    }

    var itemDeletionMessage: String {
        guard pendingDeletionIsPermanent else {
            let plural = itemsPendingDeletion.count > 1
            return plural
                ? "They move to Recently Deleted, where they stay for \(SecretItemRepository.trashRetentionDays) days before PassStore removes them."
                : "It moves to Recently Deleted, where it stays for \(SecretItemRepository.trashRetentionDays) days before PassStore removes it."
        }
        let secretCount = itemsPendingDeletion.reduce(0) { total, item in
            total + Self.visibleFields(in: resolvedFields(for: item)).filter(\.isSensitive).count
        }
        let base = itemsPendingDeletion.count > 1
            ? "These items and all their fields will be permanently deleted."
            : "This item and all its fields will be permanently deleted."
        guard secretCount > 0 else { return "\(base) This cannot be undone." }
        let noun = secretCount == 1 ? "stored secret" : "stored secrets"
        return "\(base) That includes \(secretCount) \(noun). This cannot be undone."
    }

    // MARK: - Recently Deleted

    var trashCount: Int { deletedItems.count }

    /// Takes items back out of the trash, where they were before.
    func restoreFromTrash(_ items: [SecretItemEntity]) {
        guard !items.isEmpty else { return }
        do {
            try container.memoryStore.performTransaction {
                for item in items {
                    try container.itemRepository.restoreItemFromTrash(item)
                }
            }
            reload()
            lastActionMessage = items.count == 1
                ? "Recovered “\(items[0].title)”."
                : "Recovered \(items.count) items."
        } catch {
            handleMutationFailure(error)
        }
    }

    func restoreSelectedItemFromTrash() {
        guard let selectedItem, selectedItem.isDeleted else { return }
        restoreFromTrash([selectedItem])
    }

    /// Set while the owner is being asked whether to empty the trash.
    var isConfirmingEmptyTrash = false

    func requestEmptyTrash() {
        guard !deletedItems.isEmpty else { return }
        isConfirmingEmptyTrash = true
    }

    /// Destroys everything in the trash now, rather than waiting for the window to close.
    func emptyTrash() {
        isConfirmingEmptyTrash = false
        guard !deletedItems.isEmpty else { return }
        let previousUndo = undoStep
        captureUndo("Empty Recently Deleted")
        let targets = deletedItems
        do {
            try container.memoryStore.performTransaction {
                for item in targets {
                    try container.itemRepository.deleteItem(item)
                }
            }
            selectedItemID = nil
            multiSelectedIDs = []
            reload()
            announceUndoable("Recently Deleted is empty.")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    /// Empties whatever has outstayed the retention window. Called once per unlock.
    func purgeExpiredTrash() {
        guard container.sessionManager.lockState == .unlocked else { return }
        do {
            let purged = try container.itemRepository.purgeExpiredTrash()
            guard purged > 0 else { return }
            reload()
        } catch {
            // Nothing the owner asked for failed, so this stays quiet rather than raising an alert
            // about housekeeping they did not request.
        }
    }

    // MARK: - Vault health

    /// Audits stored secrets for weak, reused and stale entries.
    /// Findings deliberately carry only item titles and field labels — never secret values —
    /// so the report itself is safe to show, screenshot, or read aloud.
    ///
    /// Findings the owner dismissed are moved to `ignoredFindings` rather than dropped, so the
    /// sheet can still say how many are hidden and offer to bring them back.
    func vaultHealthReport() -> VaultHealthReport {
        let active = items.filter { !$0.isArchived && !$0.isDeleted }
        var findings: [VaultHealthFinding] = []

        // Group sensitive values to spot reuse. Hashed so plaintext never lands in the report.
        var occurrencesByDigest: [String: [(item: SecretItemEntity, key: String, label: String)]] = [:]

        for item in active {
            let fields = Self.visibleFields(in: resolvedFields(for: item))
            for field in fields where field.isSensitive {
                let digest = Self.digest(field.value)
                occurrencesByDigest[digest, default: []].append((item, field.key, field.label))

                // Two reasons a value is not worth scoring for strength, both of which would
                // otherwise fill the report with problems nobody can fix. Reuse is still checked
                // above for both, because the same value in two items is a real finding either way.
                //
                // A one-time code seed is machine-generated base32, not a password somebody chose.
                guard field.kind != .totp else { continue }
                // A key pair's private key is machine-generated key material too. Whether it is
                // classical or post-quantum is said in the item's own note, not here: a login key is
                // not exposed to harvest-now-decrypt-later, so a finding about it would be noise.
                if item.type == .keyPair, field.key == KeyPairItemFields.privateKey { continue }
                // A token a service issued is not a password somebody chose either, and telling its
                // holder it is weak asks them to change something they do not control.
                if SecretShape.detect(in: field.value)?.isIssuedCredential == true { continue }

                let strength = PasswordStrength.evaluate(field.value)
                if strength.needsAttention {
                    findings.append(
                        VaultHealthFinding(
                            id: "weak-\(item.id.uuidString)-\(field.key)",
                            kind: .weak,
                            itemID: item.id,
                            itemTitle: item.title,
                            detail: "\(field.label) — \(strength.label.lowercased())",
                            fieldKey: field.key,
                            valueDigest: digest
                        )
                    )
                }
            }
        }

        for (digest, occurrences) in occurrencesByDigest {
            let distinctItems = Set(occurrences.map(\.item.id))
            guard distinctItems.count > 1 else { continue }
            for occurrence in occurrences {
                // Identity, not title, distinguishes the current item. Two records can share
                // a title, and one record can contain the same secret in multiple fields.
                let othersByID = Dictionary(
                    occurrences
                        .filter { $0.item.id != occurrence.item.id }
                        .map { ($0.item.id, $0.item.title) },
                    uniquingKeysWith: { first, _ in first }
                )
                let others = othersByID.values.sorted()
                findings.append(
                    VaultHealthFinding(
                        id: "reused-\(occurrence.item.id.uuidString)-\(occurrence.key)",
                        kind: .reused,
                        itemID: occurrence.item.id,
                        itemTitle: occurrence.item.title,
                        detail: "\(occurrence.label) — also used in \(others.joined(separator: ", "))",
                        fieldKey: occurrence.key,
                        valueDigest: digest
                    )
                )
            }
        }

        // Expiry first: a credential past its date has already stopped working, which is a fact
        // rather than an opinion about how good it is.
        let now = Date()
        for item in active {
            guard let expiry = item.expiresAt else { continue }
            if expiry <= now {
                findings.append(
                    VaultHealthFinding(
                        id: "expired-\(item.id.uuidString)",
                        kind: .expired,
                        itemID: item.id,
                        itemTitle: item.title,
                        detail: "Expired \(Self.expiryRelativeDescription(expiry, from: now))",
                        valueDigest: Self.digest(SecretItemRepository.expiryDigestSource(expiry)),
                        referenceDate: expiry
                    )
                )
            } else if expiry.timeIntervalSince(now) <= VaultHealthFinding.expiryWarningWindow {
                findings.append(
                    VaultHealthFinding(
                        id: "expiring-\(item.id.uuidString)",
                        kind: .expiring,
                        itemID: item.id,
                        itemTitle: item.title,
                        detail: "Expires \(Self.expiryRelativeDescription(expiry, from: now))",
                        valueDigest: Self.digest(SecretItemRepository.expiryDigestSource(expiry)),
                        referenceDate: expiry
                    )
                )
            }
        }

        let staleCutoff = Date().addingTimeInterval(-Self.staleItemInterval)
        for item in active {
            // An item that states when it expires is already being tracked by a date its owner
            // chose. Adding "and it is also old" says nothing they have not been told.
            guard item.expiresAt == nil else { continue }
            // Dated from the password's own rotation when history knows it, so editing a
            // title no longer makes a years-old credential look freshly reviewed.
            let reference = item.healthReferenceDate
            guard reference < staleCutoff else { continue }
            let months = Int(Date().timeIntervalSince(reference) / (30 * 24 * 3600))
            let detail = item.passwordLastChangedAt == nil
                ? "Not updated in about \(months) months"
                : "Password not rotated in about \(months) months"
            findings.append(
                VaultHealthFinding(
                    id: "stale-\(item.id.uuidString)",
                    kind: .stale,
                    itemID: item.id,
                    itemTitle: item.title,
                    detail: detail,
                    referenceDate: reference
                )
            )
        }

        // About the vault rather than any item. Never silenced here: it has its own setting.
        if let backupFinding = backup.healthFinding() {
            findings.append(backupFinding)
        }

        let ignoresByItem = Dictionary(active.map { ($0.id, $0.ignoredHealthIssues) }, uniquingKeysWith: { first, _ in first })
        let isSilenced = { (finding: VaultHealthFinding) in
            (finding.itemID.flatMap { ignoresByItem[$0] } ?? []).contains { finding.isSilenced(by: $0) }
        }

        let sorter: (VaultHealthFinding, VaultHealthFinding) -> Bool = {
            if $0.kind != $1.kind { return $0.kind.severity < $1.kind.severity }
            return $0.itemTitle.localizedCaseInsensitiveCompare($1.itemTitle) == .orderedAscending
        }

        return VaultHealthReport(
            auditedItemCount: active.count,
            findings: findings.filter { !isSilenced($0) }.sorted(by: sorter),
            ignoredFindings: findings.filter(isSilenced).sorted(by: sorter)
        )
    }

    /// Dismisses a finding for the value that produced it. Rotating that secret makes the
    /// finding come back on its own.
    func ignoreHealthFinding(_ finding: VaultHealthFinding) {
        guard let item = items.first(where: { $0.id == finding.itemID }) else { return }
        let record = finding.ignoreRecord
        guard !item.ignoredHealthIssues.contains(where: { $0.id == record.id }) else { return }
        persistIgnoredHealthIssues {
            item.ignoredHealthIssues.append(record)
        }
    }

    func restoreIgnoredFinding(_ finding: VaultHealthFinding) {
        guard let item = items.first(where: { $0.id == finding.itemID }) else { return }
        persistIgnoredHealthIssues {
            item.ignoredHealthIssues.removeAll { finding.isSilenced(by: $0) }
        }
    }

    func restoreAllIgnoredFindings() {
        persistIgnoredHealthIssues {
            for item in items where !item.ignoredHealthIssues.isEmpty {
                item.ignoredHealthIssues = []
            }
        }
    }

    /// Writes the vault directly: dismissals live on the item but are not an edit to it, so
    /// they must not bump `updatedAt` or land in the audit trail.
    private func persistIgnoredHealthIssues(_ mutation: () -> Void) {
        do {
            try container.memoryStore.performTransaction {
                mutation()
                try container.memoryStore.persist()
            }
        } catch {
            reload()
            alertMessage = error.localizedDescription
        }
    }

    /// Items untouched for a year are surfaced as worth rotating or retiring.
    /// "in 12 days" / "3 months ago", which is what somebody wants to know about a key.
    static func expiryRelativeDescription(_ date: Date, from reference: Date = Date()) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .full
        return formatter.localizedString(for: date, relativeTo: reference)
    }

    private static let staleItemInterval: TimeInterval = 365 * 24 * 3600

    /// Must stay the same function the repository uses to prune dismissals — a mismatch
    /// would make every ignore look orphaned and get swept away on the next save.
    private static func digest(_ value: String) -> String {
        SecretItemRepository.digest(value)
    }

    // MARK: - Linked .env files
    //
    // A `.env` is not a one-off import: it changes, and re-importing it by hand meant
    // find file → copy → paste → save, every time. An item now remembers the file it came
    // from and can pull the latest contents in one click — or push its contents back out.

    /// Last computed states are retained for badges; file access itself always runs off-main.
    private(set) var linkedFileStatuses: [UUID: LinkedFileStatus] = [:]
    @ObservationIgnored private var linkedStatusRefreshGeneration: UInt64 = 0

    /// Which variables differ from the file, per item, so the detail pane can mark the one entry
    /// that moved instead of only saying that the file as a whole did.
    ///
    /// States only — never the file's values. See `EnvFieldDrift`.
    private(set) var envFieldDrift: [UUID: [String: EnvFieldDrift]] = [:]

    /// The variables in the file that this item does not hold, in the file's own order.
    func envFieldsOnlyInFile(for item: SecretItemEntity) -> [String] {
        let drift = envFieldDrift[item.id] ?? [:]
        guard let keys = item.envLayout?.keys else {
            return drift.filter { $0.value == .onlyInFile }.keys.sorted()
        }
        let onlyInFile = Set(drift.filter { $0.value == .onlyInFile }.keys)
        let ordered = keys.filter { onlyInFile.contains($0) }
        return ordered + onlyInFile.subtracting(ordered).sorted()
    }

    func envFieldDrift(for item: SecretItemEntity, key: String) -> EnvFieldDrift? {
        envFieldDrift[item.id]?[key]
    }

    /// Both sides are digested at the last successful sync, so a change can be attributed to
    /// the file, to the vault, or to both. A stale bookmark is renewed and persisted here.
    func linkedFileStatus(for item: SecretItemEntity) async -> LinkedFileStatus {
        guard let link = item.linkedFile else {
            linkedFileStatuses[item.id] = .unlinked
            return .unlinked
        }
        let itemID = item.id
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles
        do {
            let result = try await Task.detached(priority: .utility) {
                try service.read(link)
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration),
                  let current = items.first(where: { $0.id == itemID }),
                  var currentLink = current.linkedFile,
                  currentLink.bookmark == link.bookmark,
                  currentLink.parsedIntoFields == link.parsedIntoFields else { return .unavailable }

            if let refreshed = result.refreshedBookmark {
                let previousLink = current.linkedFile
                currentLink.bookmark = refreshed
                currentLink.displayPath = result.resolvedPath
                current.linkedFile = currentLink
                do {
                    try container.memoryStore.persist()
                } catch {
                    current.linkedFile = previousLink
                    throw error
                }
            }

            if currentLink.parsedIntoFields {
                envFieldDrift[itemID] = EnvImportService.drift(
                    between: result.contents,
                    and: resolvedFields(for: current),
                    baseline: currentLink.requiresInitialSync ? nil : currentLink.syncedFieldDigests
                )
            } else {
                envFieldDrift[itemID] = [:]
            }

            let status: LinkedFileStatus
            if currentLink.requiresInitialSync {
                status = .needsInitialSync
            } else {
                let fileDigest = LinkedFileService.digest(result.contents)
                let vaultDigest = LinkedFileService.digest(envContents(for: current))
                let fileMoved = currentLink.syncedDigest != nil && currentLink.syncedDigest != fileDigest
                let vaultMoved = currentLink.syncedVaultDigest != nil && currentLink.syncedVaultDigest != vaultDigest
                switch (fileMoved, vaultMoved) {
                case (false, false): status = .upToDate
                case (true, false): status = .fileChanged
                case (false, true): status = .vaultChanged
                case (true, true): status = .diverged
                }
            }
            linkedFileStatuses[itemID] = status
            return status
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return .unavailable }
            linkedFileStatuses[itemID] = .unavailable
            envFieldDrift[itemID] = nil
            return .unavailable
        }
    }

    /// The `.env` text this item currently represents.
    func envContents(for item: SecretItemEntity) -> String {
        // Empty values and intentional leading/trailing spaces are meaningful in .env files.
        // UI visibility filtering must never decide what is written back to disk.
        let fields = resolvedFields(for: item)
        if item.linkedFile?.parsedIntoFields == false, let blob = fields.first(where: { $0.key == "env" }) {
            return blob.value
        }
        return CopyFormatter.envFileContents(fields: fields)
    }

    /// The `.env` document this item represents, in the shape of the file it came from.
    ///
    /// Deliberately separate from `envContents`, which stays values-only: that one is what the
    /// sync digests are computed from, and a document whose text depends on stored formatting
    /// would have made every already-linked item look like it had changed after an update.
    func envDocumentContents(for item: SecretItemEntity) -> String {
        let fields = resolvedFields(for: item)
        if item.linkedFile?.parsedIntoFields == false, let blob = fields.first(where: { $0.key == "env" }) {
            return blob.value
        }
        if let layout = item.envLayout, !layout.keys.isEmpty {
            // Every field, including the ones whose value is empty: `KEY=` is a line the owner
            // wrote on purpose, and the UI's habit of hiding empty values must not edit their file.
            return CopyFormatter.envFileFromLayout(layout, with: fields)
        }
        return CopyFormatter.envString(for: item, fields: Self.visibleFields(in: fields))
    }

    /// How this item's `.env` comments read, for showing each one beside the variable it is
    /// about. Nil when the item has no stored formatting.
    func envOutline(for item: SecretItemEntity) -> EnvDocumentLayout.Outline? {
        guard let layout = item.envLayout, !layout.keys.isEmpty else { return nil }
        let outline = layout.outline
        return outline.isEmpty ? nil : outline
    }

    /// Pulls the current file contents into the item.
    @discardableResult
    func updateItemFromLinkedFile(_ item: SecretItemEntity) async -> Bool {
        guard let link = item.linkedFile else {
            alertMessage = LinkedFileError.noLink.localizedDescription
            return false
        }
        let itemID = item.id
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles
        var replacedUndoStep: UndoStep?
        var didReplaceUndoStep = false
        do {
            let result = try await Task.detached(priority: .userInitiated) {
                try service.read(link)
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration),
                  let current = items.first(where: { $0.id == itemID }),
                  current.linkedFile?.bookmark == link.bookmark,
                  current.linkedFile?.parsedIntoFields == link.parsedIntoFields else { return false }
            // A pull rewrites every field, so it gets the same undo cover as a bulk edit.
            replacedUndoStep = undoStep
            didReplaceUndoStep = true
            captureUndo("Update from File")

            var draft = makeDraft(from: current)
            draft.id = current.id
            applyEnvImportContent(
                to: &draft,
                raw: result.contents,
                parseIntoEntries: link.parsedIntoFields,
                suggestedTitle: nil
            )

            var updatedLink = link
            updatedLink.bookmark = result.refreshedBookmark ?? link.bookmark
            if result.refreshedBookmark != nil { updatedLink.displayPath = result.resolvedPath }
            updatedLink.syncedDigest = LinkedFileService.digest(result.contents)
            updatedLink.syncedAt = .now
            updatedLink.requiresInitialSync = false
            draft.linkedFile = updatedLink

            let savedID = try container.memoryStore.performTransaction {
                let saved = try container.itemRepository.saveItem(draft)
                // Digest the result rather than the draft: normalisation can change it.
                updatedLink.syncedVaultDigest = LinkedFileService.digest(envContents(for: saved))
                updatedLink.syncedFieldDigests = EnvImportService.fieldDigests(of: resolvedFields(for: saved))
                saved.linkedFile = updatedLink
                try container.memoryStore.persist()
                return saved.id
            }

            reload()
            selectedItemID = savedID
            selectionAnchorID = savedID
            linkedFileStatuses[savedID] = .upToDate
            envFieldDrift[savedID] = [:]
            let savedTitle = items.first(where: { $0.id == savedID })?.title ?? current.title
            announceUndoable("Updated “\(savedTitle)” from \(link.fileName).")
            return true
        } catch {
            // Lock/reset clears the undo snapshot and presentation state. A late file-read
            // failure must not restore either from this suspended operation.
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else {
                return false
            }
            if didReplaceUndoStep { undoStep = replacedUndoStep }
            handleMutationFailure(error)
            alertTitle = "Couldn’t Update from Linked File"
            return false
        }
    }

    /// Writes the item's contents back over the linked file.
    @discardableResult
    func writeLinkedFile(from item: SecretItemEntity, allowingFileChanges: Bool = false) async -> Bool {
        guard let link = item.linkedFile else {
            alertMessage = LinkedFileError.noLink.localizedDescription
            return false
        }
        let itemID = item.id
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles

        // Update the file in place rather than regenerating it. Writing `envContents` over the
        // top replaced the whole document, so every comment, blank line and untracked variable
        // in the owner's `.env` disappeared the first time they pressed Write.
        let vaultContents = envContents(for: item)
        let existing: String?
        do {
            existing = try await Task.detached(priority: .userInitiated) {
                try service.read(link).contents
            }.value
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return false }
            // A parsed link updates the file it is about to write; with nothing to merge into,
            // writing would put the regenerated document there instead and delete every comment
            // and untracked variable in it. A file that cannot be read (non-UTF-8 byte, over
            // the size limit, moved) is not a file this can safely overwrite.
            guard !link.parsedIntoFields else {
                presentFailure("Couldn’t Write Linked File", message: "PassStore could not read \(link.fileName), so it left the file alone. \(error.localizedDescription)")
                return false
            }
            existing = nil
        }
        guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return false }

        let contents: String
        if link.parsedIntoFields, let existing {
            contents = CopyFormatter.envFileByUpdating(existing, with: resolvedFields(for: item))
        } else {
            contents = vaultContents
        }
        let existingDigest = existing.map(LinkedFileService.digest)

        // Unless the owner explicitly accepted the on-disk changes, a file that moved since the
        // last sync is not something to write over.
        if !allowingFileChanges {
            guard let syncedDigest = link.syncedDigest,
                  existingDigest == nil || existingDigest == syncedDigest else {
                handleMutationFailure(LinkedFileError.fileChangedBeforeWrite)
                return false
            }
        }

        let vaultDigest = LinkedFileService.digest(vaultContents)
        let fieldDigests = EnvImportService.fieldDigests(of: resolvedFields(for: item))

        // Nothing to change: writing anyway would move the file's modification date — and
        // rewrite its inode — for a byte-identical result.
        if let existing, let existingDigest, existing == contents {
            do {
                return try recordLinkedFileSync(
                    itemID: itemID,
                    expecting: link,
                    fileDigest: existingDigest,
                    vaultDigest: vaultDigest,
                    fieldDigests: fieldDigests,
                    refreshedBookmark: nil,
                    resolvedPath: link.displayPath,
                    message: "\(link.fileName) is already up to date.",
                    conflictMessage: "This item's link changed while PassStore was reading the file. Review both versions before writing again."
                )
            } catch {
                handleMutationFailure(error)
                return false
            }
        }

        let contentsDigest = LinkedFileService.digest(contents)
        var didWriteFile = false
        do {
            let writeResult = try await Task.detached(priority: .userInitiated) { () -> LinkedFileService.WriteResult in
                // The precondition is the text that was merged into rather than the last synced
                // text: it closes the window between reading the file above and replacing it
                // here. Only an explicit overwrite of a file that could not be read at all is
                // left unguarded — there is nothing to compare against in that case.
                try service.write(
                    contents,
                    to: link,
                    requiringCurrentDigest: existingDigest ?? (allowingFileChanges ? nil : link.syncedDigest)
                )
            }.value
            didWriteFile = true
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else {
                return false
            }
            return try recordLinkedFileSync(
                itemID: itemID,
                expecting: link,
                // The two digests are no longer the same string: the file keeps its comments and
                // untracked variables, so what landed on disk is not what the item alone renders.
                fileDigest: contentsDigest,
                // The exact vault state written, not necessarily the current one: an edit can
                // complete while the file operation is suspended off-main.
                vaultDigest: vaultDigest,
                fieldDigests: fieldDigests,
                refreshedBookmark: writeResult.refreshedBookmark,
                resolvedPath: writeResult.resolvedPath,
                message: "Wrote \(link.fileName).",
                conflictMessage: "The file was written, but this item's link changed while the write was in progress. Review both versions before writing again."
            )
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else {
                return false
            }
            handleMutationFailure(error)
            if didWriteFile {
                alertMessage = "The file was written, but PassStore could not save its sync state (\(error.localizedDescription)). Review both versions before writing again."
            }
            return false
        }
    }

    // MARK: One variable at a time
    //
    // Pulling or pushing a whole file is the wrong size of decision when one variable moved. The
    // detail pane marks the entry that differs, and these apply that single entry: the rest of the
    // item, and every other line in the file, are left exactly as they are.

    /// Takes the file's value for one variable.
    @discardableResult
    func updateFieldFromLinkedFile(key: String, in item: SecretItemEntity) async -> Bool {
        guard let link = item.linkedFile, link.parsedIntoFields else {
            alertMessage = LinkedFileError.noLink.localizedDescription
            return false
        }
        let itemID = item.id
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles

        let contents: String
        do {
            contents = try await Task.detached(priority: .userInitiated) {
                try service.read(link).contents
            }.value
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return false }
            handleMutationFailure(error)
            return false
        }
        guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration),
              let current = items.first(where: { $0.id == itemID }),
              current.linkedFile == link else { return false }
        guard let fileValue = EnvImportService.value(forKey: key, in: contents) else {
            alertMessage = "\(link.fileName) no longer sets \(key)."
            return false
        }

        var draft = makeDraft(from: current)
        draft.id = current.id
        if let index = draft.fieldDrafts.firstIndex(where: { $0.key == key }) {
            guard draft.fieldDrafts[index].value != fileValue else {
                // Already the same value: nothing to save, but the baseline may still be behind.
                recordFieldSync(on: current, expecting: link, key: key, syncedValue: fileValue, fileContents: contents)
                return true
            }
            draft.fieldDrafts[index].value = fileValue
        } else {
            // A variable the file has and the item does not. It arrives with the same treatment an
            // import would give it, rather than as a plain text field.
            let isSensitive = EnvImportService.looksSensitive(key: key)
            draft.fieldDrafts.append(
                FieldDraft(
                    key: key,
                    label: key,
                    value: fileValue,
                    kind: .text,
                    isSensitive: isSensitive,
                    isCopyable: true,
                    isMasked: isSensitive,
                    sortOrder: (draft.fieldDrafts.map(\.sortOrder).max() ?? -1) + 1
                )
            )
        }

        let previousUndo = undoStep
        captureUndo("Update \(key) from File")
        guard let saved = saveItemReturningResult(draft) else {
            undoStep = previousUndo
            return false
        }

        recordFieldSync(on: saved, expecting: link, key: key, syncedValue: fileValue, fileContents: contents)
        announceUndoable("Updated \(key) from \(link.fileName).")
        return true
    }

    /// Writes one variable out to the file, leaving every other line in it as it is.
    @discardableResult
    func writeFieldToLinkedFile(key: String, from item: SecretItemEntity) async -> Bool {
        guard let link = item.linkedFile, link.parsedIntoFields else {
            alertMessage = LinkedFileError.noLink.localizedDescription
            return false
        }
        guard let field = resolvedFields(for: item).first(where: { $0.key == key }) else {
            alertMessage = "This item no longer holds \(key)."
            return false
        }
        let itemID = item.id
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles

        do {
            // Read, merge and write with the text just read as the precondition. Only this one
            // assignment is touched, so a change made elsewhere in the file is kept — and a change
            // arriving between the read and the write makes this fail rather than overwrite it.
            let written = try await Task.detached(priority: .userInitiated) { () -> String in
                let existing = try service.read(link).contents
                let updated = CopyFormatter.envFileByUpdating(existing, with: [field])
                guard updated != existing else { return existing }
                _ = try service.write(
                    updated,
                    to: link,
                    requiringCurrentDigest: LinkedFileService.digest(existing)
                )
                return updated
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration),
                  let current = items.first(where: { $0.id == itemID }),
                  current.linkedFile == link else { return false }

            recordFieldSync(on: current, expecting: link, key: key, syncedValue: field.value, fileContents: written)
            lastActionMessage = "Wrote \(key) to \(link.fileName)."
            return true
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return false }
            handleMutationFailure(error)
            return false
        }
    }

    /// Updates the link after one variable was synced.
    ///
    /// Only that variable's baseline moves. The whole-file digests are accepted as seen solely when
    /// nothing is left differing — otherwise recording the file as synced would quietly swallow the
    /// changes the owner has not looked at yet.
    private func recordFieldSync(
        on item: SecretItemEntity,
        expecting link: LinkedFileReference,
        key: String,
        syncedValue: String,
        fileContents: String
    ) {
        guard var updatedLink = item.linkedFile, updatedLink == link else { return }
        let fields = resolvedFields(for: item)
        var baseline = updatedLink.syncedFieldDigests ?? [:]
        // The value the two sides actually agreed on, not whatever the field holds by the time
        // this runs: an edit can land while the file operation is suspended off-main, and it is
        // the item that moved then, not the file.
        baseline[key] = LinkedFileService.digest(syncedValue)
        updatedLink.syncedFieldDigests = baseline

        let drift = EnvImportService.drift(between: fileContents, and: fields, baseline: baseline)
        if drift.isEmpty {
            updatedLink.syncedDigest = LinkedFileService.digest(fileContents)
            updatedLink.syncedVaultDigest = LinkedFileService.digest(envContents(for: item))
            updatedLink.syncedAt = .now
            updatedLink.requiresInitialSync = false
        }

        let previousLink = item.linkedFile
        item.linkedFile = updatedLink
        do {
            try container.memoryStore.persist()
        } catch {
            item.linkedFile = previousLink
            handleMutationFailure(error)
            return
        }
        invalidateFilteredCache()
        envFieldDrift[item.id] = drift
        if drift.isEmpty { linkedFileStatuses[item.id] = .upToDate }
    }

    /// Records a completed push on the item's link.
    ///
    /// Throws only when the vault cannot be persisted, in which case the link is rolled back to
    /// what it was — the caller knows whether the file itself was already written and frames the
    /// message accordingly.
    @discardableResult
    private func recordLinkedFileSync(
        itemID: UUID,
        expecting link: LinkedFileReference,
        fileDigest: String,
        vaultDigest: String,
        fieldDigests: [String: String],
        refreshedBookmark: Data?,
        resolvedPath: String,
        message: String,
        conflictMessage: String
    ) throws -> Bool {
        guard let current = items.first(where: { $0.id == itemID }),
              current.linkedFile == link else {
            alertMessage = conflictMessage
            return false
        }
        let currentVaultDigest = LinkedFileService.digest(envContents(for: current))
        var updatedLink = link
        if let refreshedBookmark {
            updatedLink.bookmark = refreshedBookmark
            updatedLink.displayPath = resolvedPath
        }
        updatedLink.syncedDigest = fileDigest
        updatedLink.syncedVaultDigest = vaultDigest
        updatedLink.syncedFieldDigests = fieldDigests
        updatedLink.syncedAt = .now
        updatedLink.requiresInitialSync = false
        let previousLink = current.linkedFile
        current.linkedFile = updatedLink
        do {
            try container.memoryStore.persist()
        } catch {
            current.linkedFile = previousLink
            throw error
        }
        invalidateFilteredCache()
        // Compare the vault against the vault. Measuring it against the file digest instead
        // marked every successful write as "this item has changed", because a merged file holds
        // comments and untracked variables the item does not render.
        let isInSync = currentVaultDigest == vaultDigest
        linkedFileStatuses[itemID] = isInSync ? .upToDate : .vaultChanged
        if isInSync { envFieldDrift[itemID] = [:] }
        lastActionMessage = message
        return true
    }

    /// Attaches a file to an item, or replaces the existing link.
    func linkFile(
        at url: URL,
        to item: SecretItemEntity,
        parsedIntoFields: Bool,
        acceptCurrentContentsAsSynced: Bool = false
    ) async {
        let itemID = item.id
        let originalLink = item.linkedFile
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        let service = container.linkedFiles
        do {
            let pair = try await Task.detached(priority: .userInitiated) { () -> (LinkedFileReference, LinkedFileService.ReadResult) in
                let link = try service.makeLink(to: url, parsedIntoFields: parsedIntoFields)
                return (link, try service.read(link))
            }.value
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }
            guard let current = items.first(where: { $0.id == itemID }) else { return }
            guard current.linkedFile == originalLink else {
                alertMessage = "This item's file link changed while PassStore was opening the selected file. Choose the file again if you still want to replace the link."
                return
            }
            var link = pair.0
            link.bookmark = pair.1.refreshedBookmark ?? link.bookmark
            if pair.1.refreshedBookmark != nil { link.displayPath = pair.1.resolvedPath }
            link.syncedDigest = LinkedFileService.digest(pair.1.contents)
            link.syncedVaultDigest = LinkedFileService.digest(envContents(for: current))
            link.syncedAt = .now
            link.requiresInitialSync = !acceptCurrentContentsAsSynced
                && link.syncedDigest != link.syncedVaultDigest
            // A baseline is only meaningful where the two sides agree. When they do not, saying
            // "unknown" is what makes the per-variable state read as "pick a side" rather than as
            // an invented direction.
            link.syncedFieldDigests = link.requiresInitialSync
                ? nil
                : EnvImportService.fieldDigests(of: resolvedFields(for: current))
            var draft = makeDraft(from: current)
            draft.linkedFile = link
            // Linking is also how an item imported before layouts existed picks up the formatting
            // of the file it mirrors. Only the shape is taken — no values, so nothing about the
            // stored variables changes here.
            if parsedIntoFields {
                let layout = EnvImportService.layout(of: pair.1.contents)
                if !layout.isTrivial, !layout.keys.isEmpty {
                    draft.envLayout = layout
                }
            }
            _ = try container.itemRepository.saveItem(draft)
            reload()
            invalidateFilteredCache()
            linkedFileStatuses[itemID] = link.requiresInitialSync ? .needsInitialSync : .upToDate
            lastActionMessage = "Linked to \(link.fileName)."
        } catch {
            guard container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }
            handleMutationFailure(error)
        }
    }

    func unlinkFile(from item: SecretItemEntity) {
        do {
            var draft = makeDraft(from: item)
            draft.linkedFile = nil
            _ = try container.itemRepository.saveItem(draft)
            reload()
            linkedFileStatuses[item.id] = .unlinked
            invalidateFilteredCache()
        } catch {
            handleMutationFailure(error)
        }
    }

    /// Opens a picker and links the chosen file. `showsHiddenFiles` matters: `.env` is hidden.
    func chooseLinkedFile(for item: SecretItemEntity, parsedIntoFields: Bool) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.prompt = "Link"
        panel.message = "Choose the .env file this item mirrors."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await linkFile(at: url, to: item, parsedIntoFields: parsedIntoFields) }
    }

    /// Items whose linked file changed on disk. Recomputed when the window regains focus.
    private(set) var itemsWithOutdatedLinks: [UUID] = []

    /// Rechecks every linked file. Called when the window comes forward, so a `.env` edited
    /// in an editor shows up as "changed" without any polling.
    func refreshLinkedFileStatuses() async {
        guard container.settings.checksLinkedFilesOnFocus,
              container.sessionManager.lockState == .unlocked else { return }
        linkedStatusRefreshGeneration &+= 1
        let refreshGeneration = linkedStatusRefreshGeneration
        let sessionGeneration = container.sessionManager.captureSecurityGeneration()
        var outdated: [UUID] = []
        for item in items where item.linkedFile != nil {
            let status = await linkedFileStatus(for: item)
            if status == .fileChanged || status == .diverged || status == .needsInitialSync {
                outdated.append(item.id)
            }
        }
        guard refreshGeneration == linkedStatusRefreshGeneration,
              container.sessionManager.isSecurityGenerationCurrent(sessionGeneration) else { return }
        itemsWithOutdatedLinks = outdated
    }

    var outdatedLinkedFileCount: Int { itemsWithOutdatedLinks.count }

    // MARK: - Secret value history

    /// Fields on this item that have at least one recorded previous value.
    func fieldsWithHistory(for item: SecretItemEntity) -> [FieldResolvedValue] {
        resolvedFields(for: item).filter { !$0.previousValues.isEmpty }
    }

    var isValueHistoryEnabled: Bool {
        container.settings.keepsSecretValueHistory
    }

    func copyPreviousValue(_ version: SecretValueVersion, label: String) {
        maybeWarnForSensitiveCopy(isSensitive: true)
        container.clipboard.copy(version.value, label: "\(label) (previous)")
    }

    /// Puts an old value back into the field. The value being replaced is itself pushed onto
    /// the history, so restoring is reversible too.
    func restorePreviousValue(_ version: SecretValueVersion, fieldKey: String, in item: SecretItemEntity) {
        var draft = makeDraft(from: item)
        draft.id = item.id
        guard let index = draft.fieldDrafts.firstIndex(where: { $0.key == fieldKey }) else { return }
        guard draft.fieldDrafts[index].value != version.value else { return }
        let previousUndo = undoStep
        captureUndo("Value Restore")
        draft.fieldDrafts[index].value = version.value
        guard saveItemReturningResult(draft) != nil else {
            undoStep = previousUndo
            return
        }
        announceUndoable("Restored the previous value of “\(draft.fieldDrafts[index].label)”.")
    }

    func purgeValueHistory(for item: SecretItemEntity) {
        let previousUndo = undoStep
        do {
            captureUndo("History Purge")
            try container.itemRepository.purgeValueHistory(for: item)
            reload()
            announceUndoable("Previous values for “\(item.title)” deleted.")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    func purgeAllValueHistory() {
        let previousUndo = undoStep
        do {
            captureUndo("History Purge")
            try container.itemRepository.purgeAllValueHistory()
            reload()
            announceUndoable("All stored previous values deleted.")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    /// How many previous values are stored across the whole vault — shown in Settings so the
    /// trade-off is visible rather than implicit.
    var storedPreviousValueCount: Int {
        items.reduce(0) { total, item in
            total + item.fields.reduce(0) { $0 + $1.previousValues.count }
        }
    }

    func selectItem(id: UUID) {
        guard let item = items.first(where: { $0.id == id }) else { return }
        revealAndSelectItemFromPalette(item)
    }

    func openFieldURL(_ field: FieldResolvedValue) {
        guard let url = FieldURLSupport.url(from: field.value) else {
            alertMessage = "“\(field.label)” doesn't contain a web address that can be opened."
            return
        }
        NSWorkspace.shared.open(url)
    }

    func copyGeneratedPassword(_ password: String) {
        guard !password.isEmpty else { return }
        maybeWarnForSensitiveCopy(isSensitive: true)
        container.clipboard.copy(password, label: "Generated password")
    }

    /// Copying a one-time code field means the digits, never the seed.
    ///
    /// The rule lives here rather than in the views so that every route to a copy — the detail
    /// pane, the item list's hover button, ⇧⌘C, the command palette, the menu bar — obeys it
    /// without each of them having to know what a TOTP field is. Pasting the seed where a code
    /// was wanted would hand over permanent access instead of something that expires.
    func copyField(_ field: FieldResolvedValue) {
        guard field.kind != .totp else {
            copyOneTimeCode(field)
            return
        }
        maybeWarnForSensitiveCopy(isSensitive: field.isSensitive)
        container.clipboard.copy(field.value, label: field.label)
    }

    /// Palette actions retain only stable identifiers. Resolving at invocation time avoids
    /// keeping entity graphs and a second plaintext field value alive after the vault locks.
    func copyField(itemID: UUID, fieldID: UUID) {
        guard container.sessionManager.lockState == .unlocked,
              let item = items.first(where: { $0.id == itemID }),
              let field = resolvedFields(for: item).first(where: { $0.id == fieldID }) else { return }
        copyField(field)
    }

    // MARK: - One-time codes

    /// Reads a TOTP field's stored setup key, or nil when it is empty or malformed.
    ///
    /// Parsing on demand rather than caching keeps exactly one copy of the decoded seed alive —
    /// the one inside the returned value — and it dies with the caller's stack frame.
    func oneTimeCodeConfiguration(for field: FieldResolvedValue) -> OneTimeCodeConfiguration? {
        guard field.kind == .totp else { return nil }
        return try? OneTimeCodeParser.parse(field.value)
    }

    /// The item's first usable one-time code, for the menu command and the palette.
    func oneTimeCodeField(for item: SecretItemEntity) -> FieldResolvedValue? {
        resolvedFields(for: item).first { $0.kind == .totp && oneTimeCodeConfiguration(for: $0) != nil }
    }

    var selectedItemHasOneTimeCode: Bool {
        guard let selectedItem else { return false }
        return oneTimeCodeField(for: selectedItem) != nil
    }

    /// Copies the current digits, never the seed they come from.
    ///
    /// The seed is the credential: pasting it where a code was wanted hands over permanent
    /// access instead of a value that expires in half a minute.
    func copyOneTimeCode(_ field: FieldResolvedValue) {
        guard let configuration = oneTimeCodeConfiguration(for: field) else {
            alertMessage = "“\(field.label)” doesn\u{2019}t hold a one-time code PassStore can read."
            return
        }
        maybeWarnForSensitiveCopy(isSensitive: true)
        container.clipboard.copy(
            OneTimeCodeGenerator.code(for: configuration),
            label: field.label
        )
    }

    func copyOneTimeCode(itemID: UUID, fieldID: UUID) {
        guard container.sessionManager.lockState == .unlocked,
              let item = items.first(where: { $0.id == itemID }),
              let field = resolvedFields(for: item).first(where: { $0.id == fieldID }) else { return }
        copyOneTimeCode(field)
    }

    func copyOneTimeCodeOfSelectedItem() {
        guard let selectedItem else { return }
        guard let field = oneTimeCodeField(for: selectedItem) else {
            alertMessage = "“\(selectedItem.title)” has no one-time code."
            return
        }
        copyOneTimeCode(field)
        lastActionMessage = "Copied the one-time code from “\(selectedItem.title)”."
    }

    // MARK: - Vault location

    var vaultLocationPath: String { container.relocation.currentDirectoryPath }
    var isVaultInCustomLocation: Bool { container.relocation.isUsingCustomDirectory }
    var canRelocateVault: Bool { container.relocation.canRelocate }
    var vaultLocationProblemMessage: String? { container.relocation.locationProblem?.message }

    /// Moves this vault into a folder the owner picks — typically one another tool already syncs.
    func moveVaultToChosenFolder() {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = VaultCryptoError.vaultLocked.localizedDescription
            return
        }
        guard let folder = pickVaultFolder(
            prompt: "Move Vault",
            message: "Choose the folder to keep your vault in. PassStore will write vault.package into it, and read it from there from now on."
        ) else { return }

        do {
            try container.relocation.moveVault(to: folder)
            lastActionMessage = "Vault moved to \(container.relocation.currentDirectoryPath)."
        } catch {
            presentFailure("Couldn’t Move Vault", message: error.localizedDescription)
        }
    }

    /// Points PassStore at a vault that is already in a folder — the second Mac.
    ///
    /// Reached from Settings and from the first screen of setup, so a second Mac can open the
    /// shared vault without first creating one of its own to throw away. True once the vault in
    /// the chosen folder is the one PassStore uses, locked and waiting for its own password.
    @discardableResult
    func openVaultInChosenFolder() -> Bool {
        openVault(inChosenFolder: pickVaultFolder(
            prompt: "Open Vault",
            message: "Choose the folder that already holds a PassStore vault. PassStore will lock, so you can unlock that vault with its own master password."
        ))
    }

    /// The half of `openVaultInChosenFolder` after the picker. Nil is a cancelled picker and
    /// changes nothing; a folder with no vault in it is reported and changes nothing either.
    @discardableResult
    func openVault(inChosenFolder folder: URL?) -> Bool {
        guard let folder else { return false }

        do {
            try container.relocation.openVault(in: folder)
            // A different vault, with a different backup history. The vault file carries no
            // stable identifier that is not secret, so the date is cleared rather than keyed.
            container.settings.clearBackupHistory()
            clearUnlockedState()
            lastActionMessage = "PassStore is now using the vault in \(container.relocation.currentDirectoryPath)."
            return true
        } catch {
            presentFailure("Couldn’t Open Vault", message: error.localizedDescription)
            return false
        }
    }

    func moveVaultBackToDefaultLocation() {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = VaultCryptoError.vaultLocked.localizedDescription
            return
        }
        do {
            try container.relocation.moveVaultToDefaultLocation()
            lastActionMessage = "Vault moved back to its default location."
        } catch {
            presentFailure("Couldn’t Move Vault", message: error.localizedDescription)
        }
    }

    private func pickVaultFolder(prompt: String, message: String) -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        panel.showsHiddenFiles = true
        panel.prompt = prompt
        panel.message = message
        guard panel.runModal() == .OK else { return nil }
        return panel.url
    }

    // MARK: - Scanning a folder for leaked secrets

    /// The last scan, or nil when none has been run this session. Never persisted.
    var secretScanReport: SecretScanReport?
    var isScanningForSecrets = false
    @ObservationIgnored private var secretScanTask: Task<Void, Never>?

    /// Every sensitive value the vault holds, flattened for the scanner.
    ///
    /// Built on the main actor because that is where the entity graph lives, then handed over as
    /// plain values. Archived items are included on purpose: a secret you have stopped using is
    /// exactly the one most likely to still be sitting in a file.
    private func secretScanCandidates() -> [SecretScanCandidate] {
        items.flatMap { item in
            resolvedFields(for: item).map { field in
                SecretScanCandidate(
                    itemID: item.id,
                    itemTitle: item.title,
                    fieldKey: field.key,
                    fieldLabel: field.label,
                    value: field.value,
                    isSensitive: field.isSensitive
                )
            }
        }
    }

    /// Asks for a folder and reports which of the vault's secrets are sitting in it in plaintext.
    func scanFolderForLeakedSecrets() {
        guard container.sessionManager.lockState == .unlocked else { return }
        guard let folder = pickScanFolder() else { return }
        scanForLeakedSecrets(in: folder)
    }

    /// Scans a folder PassStore already has access to — a workspace's project folder, say.
    func scanForLeakedSecrets(in folder: URL) {
        guard container.sessionManager.lockState == .unlocked, !isScanningForSecrets else { return }

        let needles = SecretScanner.needles(from: secretScanCandidates())
        guard !needles.isEmpty else {
            alertMessage = "There are no stored secrets long enough to search for yet."
            return
        }

        secretScanReport = nil
        isScanningForSecrets = true
        activeSheet = .secretScan

        let generation = container.sessionManager.captureSecurityGeneration()
        secretScanTask?.cancel()
        secretScanTask = Task { [weak self] in
            // A folder reached through a stored bookmark needs its scoped access held for as long as
            // the walk runs. A folder just chosen in a panel is already granted, and asking again is
            // harmless.
            let heldAccess = folder.startAccessingSecurityScopedResource()
            defer { if heldAccess { folder.stopAccessingSecurityScopedResource() } }

            // Walking a repository is disk-bound and can take a moment; the window has to keep
            // drawing, and the plaintext needles must not be touched from the main actor while it
            // happens.
            let report = await Task.detached(priority: .userInitiated) {
                SecretScanner.scan(root: folder, needles: needles) { Task.isCancelled }
            }.value

            guard let self, !Task.isCancelled else { return }
            // A lock while the scan was running means the results describe a vault this session no
            // longer holds, and they name its items.
            guard self.container.sessionManager.isSecurityGenerationCurrent(generation) else {
                self.isScanningForSecrets = false
                self.secretScanReport = nil
                return
            }
            self.secretScanReport = report
            self.isScanningForSecrets = false
        }
    }

    /// The findings as plain text, for pasting into a ticket or working through in an editor.
    ///
    /// Written straight to the pasteboard rather than through the clipboard service: it holds paths
    /// and item names, no secret values, so the auto-clear that protects a copied password would
    /// only throw away the list you were about to act on.
    func copySecretScanReport() {
        guard let report = secretScanReport, !report.findings.isEmpty else { return }
        var lines = ["Secrets found in \((report.root as NSString).abbreviatingWithTildeInPath)"]
        for finding in report.findings {
            lines.append("\(finding.relativePath):\(finding.line)  —  \(finding.itemTitle) › \(finding.fieldLabel)")
        }
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(lines.joined(separator: "\n"), forType: .string)
        lastActionMessage = "Copied the list of \(report.findings.count) \(report.findings.count == 1 ? "finding" : "findings")."
    }

    /// Copies one file's path. The common next step is opening it in an editor.
    func copyScanFilePath(_ path: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(path, forType: .string)
        lastActionMessage = "Copied the file path."
    }

    func cancelSecretScan() {
        secretScanTask?.cancel()
        secretScanTask = nil
        isScanningForSecrets = false
    }

    var hasSecretScanReport: Bool { secretScanReport != nil }

    /// Brings the last report back without walking the folder again.
    func showLastSecretScanReport() {
        guard secretScanReport != nil else { return }
        activeSheet = .secretScan
    }

    /// Forgets the results. Called on lock rather than on closing the sheet: a list naming which of
    /// your secrets is in which file should not outlive the session, but it should outlive a click
    /// on one of its own rows.
    func clearSecretScanReport() {
        cancelSecretScan()
        secretScanReport = nil
    }

    /// The folder a workspace is already pointed at, when the current destination has one.
    ///
    /// Reuses the permission the owner already granted that workspace, so scanning a project does
    /// not ask for the same folder twice.
    var scannableWorkspaceFolder: URL? {
        guard let workspaceID = selectedDestination.workspaceID,
              let workspace = workspace(for: workspaceID),
              let folder = workspace.linkedFolder else { return nil }
        return try? container.envDiscovery.resolve(folder).url
    }

    private func pickScanFolder() -> URL? {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.prompt = "Scan"
        panel.message = "Choose a folder to check. PassStore reads the files inside it looking for its own secrets, and writes nothing."
        guard panel.runModal() == .OK else { return nil }
        return panel.url
    }

    // MARK: - Changed on another Mac

    /// True while a save has been refused because the vault moved underneath this session.
    var hasForeignVaultChange: Bool { container.sessionManager.hasForeignChange }

    func dismissForeignVaultChangeNotice() {
        container.sessionManager.dismissForeignChangeNotice()
    }

    /// Why the last save was refused, while that is unresolved.
    var foreignVaultChange: VaultForeignChange? { container.sessionManager.foreignChange }

    /// Discards this session's edits and takes the version on disk. A format 2 version older
    /// than the one this Mac last opened is offered for confirmation first
    /// (`vaultVersionDecision`).
    func reloadVaultFromDisk() {
        Task {
            do {
                // The other version is read and decrypted off the main actor.
                try await container.sessionManager.reloadFromDiskInBackground()
                guard container.sessionManager.pendingVersionDecision == nil else { return }
                reload()
                lastActionMessage = "Reloaded the vault from disk."
            } catch is CancellationError {
                // The vault locked, or changed, meanwhile.
            } catch {
                // A failure that locked the vault takes its contents with it; one that did not
                // (a damaged or missing file) leaves the session, and this window, as they were.
                if container.sessionManager.lockState != .unlocked { clearUnlockedState() }
                presentFailure("Couldn’t Reload Vault", message: error.localizedDescription)
            }
        }
    }

    /// "Lock" in the conflict alerts that have no way to save (file missing, key changed).
    /// Unsaved changes are discarded.
    func lockAfterForeignVaultChange() {
        container.sessionManager.lock()
    }

    /// P2's "Lock…" asks first (`VaultLockWithoutSavingConfirmation`).
    var isConfirmingLockWithoutSaving = false

    // MARK: - Older and parallel versions (format 2)

    /// A version of the vault older than, or parallel to, the one this Mac last opened, waiting
    /// for the owner: at unlock, or after "Use the Other Version".
    var vaultVersionDecision: VaultVersionDecision? { container.sessionManager.pendingVersionDecision }

    func useOfferedVaultVersion() {
        let session = container.sessionManager
        // A copy from before a key change needs a new master password first (part 7 review, N1).
        if session.pendingVersionDecision?.rotates == true {
            isChoosingPasswordForOfferedVersion = true
            return
        }
        let wasUnlocked = session.lockState == .unlocked
        guard session.useOfferedVaultVersion() else {
            // The folder changed again meanwhile: read it off the main actor, reporting what
            // that finds like "Use the Other Version" does.
            reloadVaultFromDisk()
            return
        }
        // At unlock, the lock state change reloads this window. After "Use the Other Version"
        // the session stays unlocked, with other contents.
        guard wasUnlocked, session.lockState == .unlocked else { return }
        reload()
        lastActionMessage = "Reloaded the vault from disk."
    }

    func declineOfferedVaultVersion() {
        isChoosingPasswordForOfferedVersion = false
        container.sessionManager.declineOfferedVaultVersion()
    }

    /// Shows the sheet that asks for a new master password before a copy from before a key change
    /// is used (design §5.2).
    var isChoosingPasswordForOfferedVersion = false

    /// While that sheet applies: the copy is still waiting for the new password.
    var offeredVersionNeedsNewPassword: Bool { container.sessionManager.offeredVersionNeedsNewPassword }

    /// Uses the copy under `password`. Nil when the sheet is done (the vault unlocked, or the
    /// attempt failed after the copy was taken, which the lock screen then reports); otherwise
    /// what to show in the sheet, where the owner can try another password.
    func submitNewPasswordForOfferedVersion(_ password: String, confirmation: String) async -> String? {
        guard password == confirmation else { return "The two passwords do not match." }
        do {
            try await container.sessionManager.useOfferedVaultVersion(newPassword: password)
        } catch is CancellationError {
        } catch {
            if container.sessionManager.offeredVersionNeedsNewPassword { return error.localizedDescription }
        }
        isChoosingPasswordForOfferedVersion = false
        return nil
    }

    /// Keeps this session's edits and writes over the version on disk.
    func overwriteVaultOnDisk() {
        Task {
            do {
                // The other version is authenticated off the main actor.
                try await container.sessionManager.overwriteForeignChangeInBackground()
                lastActionMessage = "Your version of the vault was saved."
            } catch is CancellationError {
                // The vault locked, or changed, meanwhile.
            } catch {
                presentFailure("Couldn’t Save Vault", message: error.localizedDescription)
            }
        }
    }

    // MARK: - The key changed on another Mac (P2)

    /// Shows the sheet that asks for the vault's current master password ("Enter New Password…").
    var isEnteringChangedVaultPassword = false

    /// Opens the folder's version with `password`; this session moves to its key and the
    /// conflict alert follows. Nil on success, otherwise what to show in the sheet.
    func submitChangedVaultPassword(_ password: String) async -> String? {
        do {
            try await container.sessionManager.adoptFormatV2KeyChangedElsewhere(password: password)
            isEnteringChangedVaultPassword = false
            return nil
        } catch is CancellationError {
            isEnteringChangedVaultPassword = false
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// Set by "Save My Changes as a Backup…": the vault locks once the backup file is written.
    @ObservationIgnored private var locksAfterBackupExport = false

    /// "Save My Changes as a Backup…": the usual encrypted `.pstore` export, which needs no vault
    /// key, then Lock once it is saved (design §4).
    func saveChangesAsBackupThenLock() {
        locksAfterBackupExport = true
        activeSheet = .export
    }

    // MARK: - Importing from developer tools

    /// What was parsed out of a config file, waiting for a decision. Never persisted.
    var pendingDeveloperImport: [ImportedCredential] = []
    var pendingDeveloperImportFormat: DeveloperCredentialFormat?
    /// Where the imported items should land. Nil means no workspace.
    var developerImportWorkspaceID: UUID?

    /// Why the last file could not be read. Shown in the sheet rather than as an alert, so the
    /// explanation sits next to the list of what is accepted.
    var developerImportProblem: String?
    /// The file that was read, for the preview's subtitle.
    var developerImportFileName: String?

    /// Opens the import sheet, which explains what it can read before asking for a file.
    ///
    /// An `~/.aws/credentials` and a `.netrc` are plaintext credential stores everybody has and
    /// nobody thinks about. Importing them is the first step to being able to delete them — but only
    /// if it is clear what can be handed over, which a file picker with a wall of text in its header
    /// was not.
    func importDeveloperCredentials() {
        guard container.sessionManager.lockState == .unlocked else { return }
        cancelDeveloperImport()
        activeSheet = .developerCredentialImport
    }

    /// Asks for a file and parses it into the pending preview.
    func chooseDeveloperCredentialFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        // These files are all in hidden directories.
        panel.showsHiddenFiles = true
        panel.prompt = "Read"
        panel.message = "Choose a credentials file."
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let contents = try Self.readDeveloperCredentialFile(at: url)
            let parsed = try DeveloperCredentialImporter.parse(contents: contents, fileName: url.lastPathComponent)
            pendingDeveloperImport = parsed.credentials
            pendingDeveloperImportFormat = parsed.format
            developerImportFileName = url.lastPathComponent
            developerImportWorkspaceID = preferredWorkspaceID
            developerImportProblem = nil
        } catch {
            pendingDeveloperImport = []
            pendingDeveloperImportFormat = nil
            developerImportFileName = url.lastPathComponent
            developerImportProblem = error.localizedDescription
        }
    }

    private static func readDeveloperCredentialFile(at url: URL) throws -> String {
        let gotAccess = url.startAccessingSecurityScopedResource()
        defer { if gotAccess { url.stopAccessingSecurityScopedResource() } }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: DeveloperCredentialImporter.maximumFileBytes + 1) ?? Data()
        guard data.count <= DeveloperCredentialImporter.maximumFileBytes else {
            throw TransferError.importFileTooLarge
        }
        guard let contents = String(data: data, encoding: .utf8) else {
            throw DeveloperCredentialImportError.unrecognisedFormat
        }
        return contents
    }

    /// Creates an item per parsed credential. One transaction, one undo step.
    func confirmDeveloperImport() {
        let credentials = pendingDeveloperImport
        guard !credentials.isEmpty else { return }
        let previousUndo = undoStep
        captureUndo("Import from \(pendingDeveloperImportFormat?.title ?? "a File")")

        let workspaceID = developerImportWorkspaceID
        let environment = preferredEnvironment
        do {
            try container.memoryStore.performTransaction {
                for credential in credentials {
                    var draft = SecretItemDraft.empty
                    draft.title = credential.title
                    draft.type = credential.type
                    draft.workspaceID = workspaceID
                    draft.environment = environment
                    draft.notes = credential.notes
                    draft.fieldDrafts = credential.fields.enumerated().map { index, field in
                        FieldDraft(
                            key: field.key,
                            label: field.label,
                            value: field.value,
                            kind: field.kind,
                            isSensitive: field.isSensitive,
                            isCopyable: true,
                            isMasked: field.isSensitive,
                            sortOrder: index
                        )
                    }
                    try container.itemRepository.saveItem(draft)
                }
            }
            let count = credentials.count
            cancelDeveloperImport()
            activeSheet = nil
            reload()
            announceUndoable("Imported \(count) \(count == 1 ? "credential" : "credentials").")
        } catch {
            undoStep = previousUndo
            handleMutationFailure(error)
        }
    }

    func cancelDeveloperImport() {
        pendingDeveloperImport = []
        pendingDeveloperImportFormat = nil
        developerImportWorkspaceID = nil
        developerImportProblem = nil
        developerImportFileName = nil
    }

    /// Copies the selected item's password, or its first secret when it has no password.
    ///
    /// The commonest thing anyone does in this app had no shortcut at all.
    func copyPrimaryFieldOfSelectedItem() {
        guard let selectedItem, let field = primaryCopyField(for: selectedItem) else { return }
        copyField(field)
        lastActionMessage = "Copied \(field.label) from “\(selectedItem.title)”."
    }

    func updateSelectedItemFromLinkedFile() {
        guard let selectedItem else { return }
        Task { await updateItemFromLinkedFile(selectedItem) }
    }

    func copyEnv() {
        guard let selectedItem else { return }
        copyEnv(for: selectedItem)
    }

    func copyEnvValuesOnly() {
        guard let selectedItem else { return }
        copyEnvValuesOnly(for: selectedItem)
    }

    func copyJSON() {
        guard let selectedItem else { return }
        copyJSON(for: selectedItem)
    }

    func copyConnectionString() {
        guard let selectedItem else { return }
        copyConnectionString(for: selectedItem)
    }

    /// Copies the item as the file it came from: the owner's comments, section banners, blank
    /// lines, ordering and quoting, with the values the item holds now.
    func copyEnv(for item: SecretItemEntity) {
        let fields = resolvedFields(for: item)
        maybeWarnForSensitiveCopy(isSensitive: fields.contains(where: \.isSensitive))
        container.clipboard.copy(envDocumentContents(for: item), label: ".env")
    }

    /// Copies the assignments alone — no comments, no blank lines, no banners.
    ///
    /// Both forms are wanted for the same file: this one goes into anything that strips comments
    /// anyway, and `copyEnv` is for putting the file back on another machine.
    func copyEnvValuesOnly(for item: SecretItemEntity) {
        let fields = Self.visibleFields(in: resolvedFields(for: item))
        maybeWarnForSensitiveCopy(isSensitive: fields.contains(where: \.isSensitive))
        container.clipboard.copy(CopyFormatter.envString(for: item, fields: fields), label: ".env")
    }

    func copyJSON(for item: SecretItemEntity) {
        let fields = Self.visibleFields(in: resolvedFields(for: item))
        guard let json = try? CopyFormatter.jsonString(for: item, fields: fields) else { return }
        maybeWarnForSensitiveCopy(isSensitive: fields.contains(where: \.isSensitive))
        container.clipboard.copy(json, label: "JSON")
    }

    func copyConnectionString(for item: SecretItemEntity) {
        let fields = Self.visibleFields(in: resolvedFields(for: item))
        guard let value = try? CopyFormatter.databaseConnectionString(for: item, fields: fields) else { return }
        maybeWarnForSensitiveCopy(isSensitive: fields.contains(where: \.isSensitive))
        container.clipboard.copy(value, label: "Connection String")
    }

    // MARK: - Undo

    /// One reversible step: the whole vault as it was, plus what the action was called.
    private struct UndoStep {
        /// Lets a status message say which step it announces, so its Undo button cannot reach
        /// a different one.
        let id = UUID()
        let snapshot: VaultSnapshot
        let settings: ExportedSettingsPayload
        let label: String
        /// Where the owner was standing, for actions on items: undoing a deletion should put the
        /// row back under the cursor, not just back in the vault.
        let selection: UndoSelection?
        /// What the action left behind, recorded once it completed. Until then, and as soon as
        /// anything else changes the vault, the step does not apply: rolling back to `snapshot`
        /// would take that other change with it.
        var resultingRevision: Int?
        /// The settings the action left behind, kept only when it changed them. An action that
        /// did not touch settings does not restore them, so changing one afterwards neither
        /// expires its step nor gets reverted by it.
        var resultingSettings: Data?
    }

    private struct UndoSelection {
        let destination: VaultDestination
        let selectedItemID: UUID?
        let multiSelectedIDs: Set<UUID>
        let anchorID: UUID?
    }

    /// Single-level undo for actions that destroy or rewrite data in bulk.
    ///
    /// Snapshots are cheap relative to the operations they guard (delete, bulk edit,
    /// restore-from-backup), and one level is enough to cover "that wasn't what I meant"
    /// without turning the vault into a document store.
    @ObservationIgnored private var undoStep: UndoStep?

    var undoActionLabel: String? {
        applicableUndoStep?.label
    }

    /// The current step, provided the vault is still exactly what its action left behind.
    ///
    /// Read on every menu validation, so it compares a counter; settings are compared only for
    /// the rare step whose action changed them (restoring a backup).
    private var applicableUndoStep: UndoStep? {
        // The store's revision is not observable. Writes reload these lists, so reading them lets
        // the footer and the Edit menu redraw when a step expires; undoing re-checks regardless.
        _ = (items, deletedItems, workspaces)
        guard container.sessionManager.lockState == .unlocked,
              let step = undoStep,
              let resultingRevision = step.resultingRevision,
              resultingRevision == container.memoryStore.contentRevision else { return nil }
        if let resultingSettings = step.resultingSettings,
           Self.settingsFingerprint(container.settings.makeSettingsSnapshot()) != resultingSettings {
            return nil
        }
        return step
    }

    private static func settingsFingerprint(_ settings: ExportedSettingsPayload) -> Data? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try? encoder.encode(settings)
    }

    /// The undo step the current status message announces, if it still is the one ⌘Z would undo.
    private var statusUndoStepID: UUID?

    /// What the status bar's Undo button undoes, or nil when it should not offer one.
    ///
    /// It used to offer whatever step existed next to whatever message was showing, so "Moved X
    /// to Recently Deleted. Undo" could roll back an import from earlier instead.
    var statusUndoLabel: String? {
        guard lastActionMessage != nil,
              let statusUndoStepID,
              let step = applicableUndoStep,
              step.id == statusUndoStepID else { return nil }
        return step.label
    }

    func undoStatusAction() {
        guard statusUndoLabel != nil else { return }
        undoLastDestructiveAction()
    }

    /// Shows a status message for the action that just recorded the current undo step, and
    /// records what that action left behind so the step expires once anything else changes.
    ///
    /// Only a step captured for this action and not yet completed is linked: if none was captured,
    /// the message offers no Undo rather than one for an older action.
    private func announceUndoable(_ message: String) {
        lastActionMessage = message
        guard var step = undoStep, step.resultingRevision == nil else { return }
        step.resultingRevision = container.memoryStore.contentRevision
        let settingsAfter = Self.settingsFingerprint(container.settings.makeSettingsSnapshot())
        if settingsAfter != Self.settingsFingerprint(step.settings) {
            step.resultingSettings = settingsAfter
        }
        undoStep = step
        statusUndoStepID = step.id
    }

    /// Captures the current vault before a destructive action.
    private func captureUndo(_ label: String, restoringSelection: Bool = false) {
        guard container.sessionManager.lockState == .unlocked else { return }
        undoStep = UndoStep(
            snapshot: container.memoryStore.makeSnapshot(),
            settings: container.settings.makeSettingsSnapshot(),
            label: label,
            selection: restoringSelection
                ? UndoSelection(
                    destination: selectedDestination,
                    selectedItemID: selectedItemID,
                    multiSelectedIDs: multiSelectedIDs,
                    anchorID: selectionAnchorID
                )
                : nil
        )
    }

    func undoLastDestructiveAction() {
        // A step that no longer applies does nothing: "Undo X" may only ever undo X.
        guard let step = applicableUndoStep else { return }
        let currentSnapshot = container.memoryStore.makeSnapshot()
        let currentSettings = container.settings.makeSettingsSnapshot()
        undoStep = nil
        do {
            try container.memoryStore.replaceContents(with: step.snapshot)
            if step.resultingSettings != nil {
                container.settings.applySettings(from: step.settings)
            }
            try container.sessionManager.syncBiometricPreferenceIfUnlocked()
            reload()
            if let selection = step.selection {
                selectedDestination = selection.destination
                selectedItemID = selection.selectedItemID
                multiSelectedIDs = selection.multiSelectedIDs
                selectionAnchorID = selection.anchorID
                normalizeSelection()
            }
            lastActionMessage = "Undid \(step.label.lowercased())."
        } catch {
            let operationError = error
            do {
                try container.memoryStore.replaceContents(with: currentSnapshot)
                container.settings.applySettings(from: currentSettings)
                try container.sessionManager.syncBiometricPreferenceIfUnlocked()
                // Back to exactly what the action left behind, so the step applies again.
                var recovered = step
                recovered.resultingRevision = container.memoryStore.contentRevision
                undoStep = recovered
                reload()
                presentFailure("Couldn’t Undo", message: operationError.localizedDescription)
            } catch {
                // Kept, but it applies again only if the vault really is back where the action
                // left it; otherwise its revision no longer matches and it is not offered.
                undoStep = step
                reload()
                presentFailure("Couldn’t Undo", message: "Undo failed (\(operationError.localizedDescription)) and PassStore could not fully restore the running vault (\(error.localizedDescription)). Lock and reopen the vault before making more changes.")
            }
        }
    }

    @discardableResult
    func exportSelectedItems(password: String, confirmation: String, forPassStore1: Bool = false) async -> Bool {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = TransferError.missingPassword.localizedDescription
            return false
        }
        guard !password.isEmpty else {
            alertMessage = TransferError.missingPassword.localizedDescription
            return false
        }
        guard password.count >= VaultSessionManager.minimumPasswordLength else {
            alertMessage = TransferError.exportPasswordTooShort(
                VaultSessionManager.minimumPasswordLength
            ).localizedDescription
            return false
        }
        guard password == confirmation else {
            alertMessage = TransferError.exportPasswordMismatch.localizedDescription
            return false
        }
        let operation = beginTransientOperation()
        let securityGeneration = container.sessionManager.captureSecurityGeneration()
        isWorking = true
        defer { finishTransientOperation(operation) }
        do {
            // Wrapping the export key is a full Argon2id pass; on the main actor it froze
            // the sheet for about a second with no indication anything was happening. Do not
            // snapshot plaintext until that suspension point has completed and the vault is
            // confirmed to still be unlocked.
            var material = try await container.exportService.prepareFullBackup(password: password)
            defer { material.securelyClear() }
            guard isTransientOperationCurrent(operation),
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration),
                  !Task.isCancelled else {
                return false
            }
            let backup = ExportedBackupPayload(
                vault: forPassStore1 ? passStore1Snapshot() : container.memoryStore.makeSnapshot(),
                settings: container.settings.makeSettingsSnapshot()
            )
            let data = try container.exportService.finishFullBackupSynchronously(
                backup: backup,
                material: material
            )
            pendingExportData = data
            exportIsForPassStore1 = forPassStore1
            return true
        } catch {
            guard isTransientOperationCurrent(operation),
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else { return false }
            presentFailure("Couldn’t Export Backup", message: error.localizedDescription)
            return false
        }
    }

    /// True while a long crypto operation is running, so sheets can show a spinner.
    var isWorking = false

    /// Run after the export SwiftUI sheet dismisses; presents the system save UI via SwiftUI `fileExporter` (works with App Sandbox write entitlement).
    func completeExportAfterSheetDismissed() {
        guard let data = pendingExportData else {
            locksAfterBackupExport = false
            return
        }
        pendingExportData = nil
        exportFileDocument = JSONExportDocument(data: data)
        isPresentingExportFileExporter = true
    }

    func handleExportFileCompletion(_ result: Result<URL, Error>) {
        exportFileDocument = nil
        isPresentingExportFileExporter = false
        let locksNow = locksAfterBackupExport
        locksAfterBackupExport = false
        switch result {
        case .success:
            // The file is on disk: the only moment a backup has actually been made. One for
            // PassStore 1.x leaves data out, so it is not that backup.
            if !exportIsForPassStore1 { backup.recordSuccessfulExport() }
            if locksNow { container.sessionManager.lock() }
        case let .failure(error):
            let ns = error as NSError
            if ns.domain == NSCocoaErrorDomain, ns.code == NSUserCancelledError { return }
            presentFailure("Couldn’t Export Backup", message: error.localizedDescription)
        }
    }

    func applyImportFilePickerResult(_ result: Result<[URL], Error>) {
        switch result {
        case let .failure(error):
            let ns = error as NSError
            if ns.domain == NSCocoaErrorDomain, ns.code == NSUserCancelledError { return }
            presentFailure("Couldn’t Restore Backup", message: error.localizedDescription)
        case let .success(urls):
            guard let url = urls.first else { return }
            let operation = beginTransientOperation()
            let securityGeneration = container.sessionManager.captureSecurityGeneration()
            isWorking = true
            // A newly selected file invalidates any decrypted preview from the previous
            // selection. Otherwise a failed read could leave the old payload available to
            // `applyStagedImport`, despite the picker showing a different filename.
            stagedImport = nil
            importPreview = nil
            pendingImportFileData = nil
            importExportSelectedFileName = nil
            Task {
                defer { finishTransientOperation(operation) }
                do {
                    let data = try await Task.detached(priority: .userInitiated) {
                        try ExportService.readImportFile(at: url)
                    }.value
                    guard isTransientOperationCurrent(operation),
                          container.sessionManager.isSecurityGenerationCurrent(securityGeneration),
                          !Task.isCancelled else { return }
                    pendingImportFileData = data
                    importExportSelectedFileName = url.lastPathComponent
                } catch {
                    guard isTransientOperationCurrent(operation),
                          container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else { return }
                    presentFailure("Couldn’t Restore Backup", message: error.localizedDescription)
                }
            }
        }
    }

    /// Clears file-picker selection when the import sheet closes.
    func onImportExportSheetDismissed() {
        if isWorking {
            cancelPendingCryptoOperation()
        }
        pendingImportFileData = nil
        importExportSelectedFileName = nil
    }

    // MARK: - Backup import
    //
    // Restoring a backup used to run the moment the password was accepted: a v3 file silently
    // replaced every workspace, item, template and preference in the vault, with no summary,
    // no confirmation and no way back. It is now a two-step flow — decrypt and summarise,
    // then apply the way the owner chooses — and the previous vault is copied aside first.

    /// Decrypted backup waiting for the owner to choose how to apply it.
    @ObservationIgnored private var stagedImport: ImportedPayload?
    /// Summary of `stagedImport`, shown by the preview sheet.
    private(set) var importPreview: ImportPreview?

    /// Stages backup bytes that are already in memory.
    ///
    /// The picker path goes through `applyImportFilePickerResult`; this is the same step for
    /// callers that already hold the data.
    func stageImport(data: Data, fileName: String) {
        cancelPendingCryptoOperation()
        stagedImport = nil
        importPreview = nil
        pendingImportFileData = nil
        importExportSelectedFileName = nil
        guard data.count <= ExportService.maximumImportFileSize else {
            alertMessage = TransferError.importFileTooLarge.localizedDescription
            return
        }
        pendingImportFileData = data
        importExportSelectedFileName = fileName
    }

    /// Decrypts the chosen file and produces a summary. Nothing is written yet.
    @discardableResult
    func prepareImport(password: String) async -> Bool {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = "Unlock the vault before importing."
            return false
        }
        guard !password.isEmpty else {
            alertMessage = TransferError.missingPassword.localizedDescription
            return false
        }
        guard let fileData = pendingImportFileData else {
            alertMessage = TransferError.importFileMissing.localizedDescription
            return false
        }
        guard fileData.count <= ExportService.maximumImportFileSize else {
            alertMessage = TransferError.importFileTooLarge.localizedDescription
            return false
        }

        let operation = beginTransientOperation()
        let securityGeneration = container.sessionManager.captureSecurityGeneration()
        isWorking = true
        defer { finishTransientOperation(operation) }

        do {
            let imported = try await container.exportService.importPayload(from: fileData, password: password)
            guard isTransientOperationCurrent(operation),
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration),
                  !Task.isCancelled else {
                return false
            }
            stagedImport = imported
            importPreview = makePreview(for: imported, fileName: importExportSelectedFileName ?? "backup.pstore")
            return true
        } catch {
            guard isTransientOperationCurrent(operation),
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else { return false }
            presentFailure("Couldn’t Restore Backup", message: error.localizedDescription)
            return false
        }
    }

    func cancelStagedImport() {
        cancelPendingCryptoOperation()
        stagedImport = nil
        importPreview = nil
        pendingImportFileData = nil
        importExportSelectedFileName = nil
    }

    func cancelPendingCryptoOperation() {
        transientOperationGeneration &+= 1
        isWorking = false
    }

    private func beginTransientOperation() -> UInt64 {
        transientOperationGeneration &+= 1
        return transientOperationGeneration
    }

    private func isTransientOperationCurrent(_ generation: UInt64) -> Bool {
        transientOperationGeneration == generation
    }

    private func finishTransientOperation(_ generation: UInt64) {
        guard isTransientOperationCurrent(generation) else { return }
        isWorking = false
    }

    private func makePreview(for imported: ImportedPayload, fileName: String) -> ImportPreview {
        switch imported {
        case let .fullBackup(backup):
            let existing = Dictionary(
                container.memoryStore.makeSnapshot().items.map { ($0.id, $0) },
                uniquingKeysWith: { first, _ in first }
            )
            var identical = 0
            var conflicting = 0
            var identicalIDs: Set<UUID> = []
            for incoming in backup.vault.items {
                guard let current = existing[incoming.id] else { continue }
                if isAlreadyRestored(incoming, as: current) {
                    identical += 1
                    identicalIDs.insert(incoming.id)
                } else {
                    conflicting += 1
                }
            }
            return ImportPreview(
                itemCount: backup.vault.items.count,
                workspaceCount: backup.vault.workspaces.count,
                templateCount: backup.vault.customTemplates.count,
                createdAt: nil,
                fileName: fileName,
                conflictingItemCount: conflicting,
                identicalItemCount: identical,
                isLegacyFormat: false,
                formatAdjustment: formatAdjustment(for: backup.vault, skippedByMerge: identicalIDs)
            )
        case let .legacyItems(payloads):
            let keyPairItems = restoreConvertsKeyPairs
                ? payloads.filter { Self.legacyItemType(of: $0).requiredFormatFeature == .keyPairs }.count
                : 0
            return ImportPreview(
                itemCount: payloads.count,
                workspaceCount: Set(payloads.compactMap(\.workspaceName)).count,
                templateCount: 0,
                createdAt: nil,
                fileName: fileName,
                conflictingItemCount: 0,
                identicalItemCount: 0,
                isLegacyFormat: true,
                formatAdjustment: ImportFormatAdjustment(
                    keyPairItemsReplacing: keyPairItems,
                    keyPairItemsMerging: keyPairItems
                )
            )
        }
    }

    /// Writes the staged backup into the vault.
    @discardableResult
    func applyStagedImport(mode: ImportPreview.Mode) -> ImportOutcome? {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = "Unlock the vault before restoring a backup."
            return nil
        }
        guard let imported = stagedImport else {
            alertMessage = TransferError.importFileMissing.localizedDescription
            return nil
        }

        let originalSnapshot = container.memoryStore.makeSnapshot()
        let originalSettings = container.settings.makeSettingsSnapshot()
        let previousUndo = undoStep
        var mutationStarted = false
        do {
            // Do not start a destructive import unless its durable safety copy completed.
            // Capturing settings with it keeps Restore truthful after a relaunch too.
            try container.sessionManager.writeRollbackCopy()
            captureUndo(mode == .replace ? "Vault Replacement" : "Backup Merge")
            mutationStarted = true
            let outcome: ImportOutcome
            switch imported {
            case let .fullBackup(backup):
                outcome = try applyFullBackup(backup, mode: mode)
            case let .legacyItems(payloads):
                outcome = try applyLegacyItems(payloads, mode: mode)
            }
            stagedImport = nil
            importPreview = nil
            pendingImportFileData = nil
            importExportSelectedFileName = nil
            reload()
            announceUndoable(outcome.summary)
            return outcome
        } catch {
            let operationError = error
            undoStep = previousUndo
            if mutationStarted {
                do {
                    try container.memoryStore.replaceContents(with: originalSnapshot)
                    container.settings.applySettings(from: originalSettings)
                    try container.sessionManager.syncBiometricPreferenceIfUnlocked()
                } catch {
                    reload()
                    presentFailure("Couldn’t Restore Backup", message: "The import failed (\(operationError.localizedDescription)) and PassStore could not fully restore the running vault (\(error.localizedDescription)). The encrypted pre-import copy is still available in Settings.")
                    return nil
                }
            }
            // `replaceContents` and merge restore the prior memory snapshot on write failure;
            // reload so views stop retaining any entity instances mutated before rollback.
            reload()
            presentFailure("Couldn’t Restore Backup", message: operationError.localizedDescription)
            return nil
        }
    }

    /// Writes an opened share (`SharingViewModel.importOpenedShare`) with the same safety net as a
    /// backup merge: the rollback copy first, one undo step, and one atomic write.
    @discardableResult
    func applySharedSecretsImport(summary: String, _ apply: () throws -> Void) -> Bool {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = "Unlock the vault before opening shared secrets."
            return false
        }
        let previousUndo = undoStep
        do {
            try container.sessionManager.writeRollbackCopy()
            captureUndo("Shared Secrets Import")
            try container.memoryStore.performTransaction(apply)
            reload()
            announceUndoable(summary)
            return true
        } catch {
            undoStep = previousUndo
            reload()
            presentFailure("Couldn’t Open Shared Secrets", message: error.localizedDescription)
            return false
        }
    }

    private func applyFullBackup(_ backup: ExportedBackupPayload, mode: ImportPreview.Mode) throws -> ImportOutcome {
        switch mode {
        case .replace:
            // The imported file was protected by a different master password. Its password
            // audit trail therefore does not describe this vault's current credential.
            var replacement = backup.vault
            replacement.masterPasswordHistory = container.memoryStore.masterPasswordHistory
            // A backup from before sharing was used must not cost this vault its sharing key. A
            // format 1 vault never takes the backup's: it may not hold sharing data it does not
            // already have, so it keeps its own.
            if replacement.sharing == nil || restoreKeepsLocalSharing {
                replacement.sharing = container.memoryStore.sharing
            }
            replacement.items = replacement.items.map(admittedItem)
            replacement.customTemplates = replacement.customTemplates.map(admittedTemplate)
            try container.memoryStore.replaceContents(with: replacement)
            container.settings.applySettings(from: backup.settings)
            // The restored preference and the Keychain entry must not disagree: a backup that
            // says "biometrics on" does not by itself put a usable key in this Mac's Keychain.
            try container.sessionManager.syncBiometricPreferenceIfUnlocked()
            return ImportOutcome(
                mode: .replace,
                addedItems: backup.vault.items.count,
                addedWorkspaces: backup.vault.workspaces.count,
                skippedIdentical: 0
            )
        case .merge:
            return try mergeSnapshot(backup.vault)
        }
    }

    /// Builds the complete merged snapshot first and persists it once. This is both atomic at
    /// the repository boundary and idempotent: importing the same backup again cannot create
    /// another conflict copy merely because the first copy received a fresh UUID.
    private func mergeSnapshot(
        _ sourceSnapshot: VaultSnapshot,
        coalescingWorkspaceNames: Bool = false
    ) throws -> ImportOutcome {
        var snapshot = container.memoryStore.normalizedSnapshotCopy(sourceSnapshot)
        // Templates are converted up front; items below, after the check for ones already here.
        snapshot.customTemplates = snapshot.customTemplates.map(admittedTemplate)
        var merged = container.memoryStore.makeSnapshot()
        var addedWorkspaces = 0
        var workspaceRemap: [UUID: UUID] = [:]

        for incoming in snapshot.workspaces {
            if let sameID = merged.workspaces.first(where: { $0.id == incoming.id }) {
                if Self.isSameWorkspace(sameID, incoming)
                    || (sameID.name.hasPrefix("\(incoming.name) (imported")
                        && Self.isSameWorkspaceBody(sameID, incoming)) {
                    workspaceRemap[incoming.id] = sameID.id
                    Self.adoptUnknownMembers(of: incoming, intoWorkspaceWithID: sameID.id, in: &merged)
                    continue
                }
                var attempt = 0
                var importedID = Self.deterministicImportedID(
                    for: incoming,
                    namespace: "workspace-conflict",
                    attempt: attempt
                )
                while let occupied = merged.workspaces.first(where: { $0.id == importedID }) {
                    if Self.isSameWorkspaceBody(occupied, incoming) {
                        workspaceRemap[incoming.id] = occupied.id
                        Self.adoptUnknownMembers(of: incoming, intoWorkspaceWithID: occupied.id, in: &merged)
                        break
                    }
                    attempt += 1
                    importedID = Self.deterministicImportedID(
                        for: incoming,
                        namespace: "workspace-conflict",
                        attempt: attempt
                    )
                }
                if workspaceRemap[incoming.id] != nil { continue }
                let importedName = Self.availableImportedName(
                    for: incoming.name,
                    among: merged.workspaces.map(\.name)
                )
                merged.workspaces.append(Self.copyWorkspace(incoming, id: importedID, name: importedName))
                workspaceRemap[incoming.id] = importedID
                addedWorkspaces += 1
                continue
            }
            if coalescingWorkspaceNames, let sameName = merged.workspaces.first(where: {
                $0.name.localizedCaseInsensitiveCompare(incoming.name) == .orderedSame
            }) {
                workspaceRemap[incoming.id] = sameName.id
                continue
            }
            let hasNameCollision = merged.workspaces.contains {
                $0.name.localizedCaseInsensitiveCompare(incoming.name) == .orderedSame
            }
            let importedName = hasNameCollision
                ? Self.availableImportedName(for: incoming.name, among: merged.workspaces.map(\.name))
                : incoming.name
            merged.workspaces.append(Self.copyWorkspace(incoming, id: incoming.id, name: importedName))
            workspaceRemap[incoming.id] = incoming.id
            addedWorkspaces += 1
        }

        // Custom templates are data too. Keep built-in IDs stable, map an identical custom
        // template by name/content, and preserve every definition and timestamp when adding.
        var templateRemap: [UUID: UUID] = [:]
        let builtInTemplateIDs = Set(container.memoryStore.allTemplates.filter(\.isBuiltIn).map(\.id))
        for incoming in snapshot.customTemplates {
            if builtInTemplateIDs.contains(incoming.id) {
                templateRemap[incoming.id] = incoming.id
                continue
            }
            if let sameID = merged.customTemplates.first(where: { $0.id == incoming.id }) {
                if Self.isSameTemplate(sameID, incoming)
                    || (sameID.name.hasPrefix("\(incoming.name) (imported")
                        && Self.isSameTemplateBody(sameID, incoming)) {
                    templateRemap[incoming.id] = sameID.id
                    Self.adoptUnknownMembers(of: incoming, intoTemplateWithID: sameID.id, in: &merged)
                    continue
                }
                var attempt = 0
                var importedID = Self.deterministicImportedID(
                    for: incoming,
                    namespace: "template-conflict",
                    attempt: attempt
                )
                while let occupied = merged.customTemplates.first(where: { $0.id == importedID }) {
                    if Self.isSameTemplateBody(occupied, incoming) {
                        templateRemap[incoming.id] = occupied.id
                        Self.adoptUnknownMembers(of: incoming, intoTemplateWithID: occupied.id, in: &merged)
                        break
                    }
                    attempt += 1
                    importedID = Self.deterministicImportedID(
                        for: incoming,
                        namespace: "template-conflict",
                        attempt: attempt
                    )
                }
                if templateRemap[incoming.id] != nil { continue }
                let importedName = Self.availableImportedName(
                    for: incoming.name,
                    among: merged.customTemplates.map(\.name)
                )
                merged.customTemplates.append(Self.copyTemplate(incoming, id: importedID, name: importedName))
                templateRemap[incoming.id] = importedID
                continue
            }

            let hasNameCollision = merged.customTemplates.contains {
                $0.name.localizedCaseInsensitiveCompare(incoming.name) == .orderedSame
            }
            let importedName = hasNameCollision
                ? Self.availableImportedName(for: incoming.name, among: merged.customTemplates.map(\.name))
                : incoming.name
            merged.customTemplates.append(Self.copyTemplate(incoming, id: incoming.id, name: importedName))
            templateRemap[incoming.id] = incoming.id
        }

        var added = 0
        var skipped = 0

        for incoming in snapshot.items {
            let remapped = Self.copyItem(
                incoming,
                workspaceID: incoming.workspaceID.flatMap { workspaceRemap[$0] ?? $0 },
                templateID: incoming.templateID.flatMap { templateRemap[$0] ?? $0 }
            )
            if let current = merged.items.first(where: { $0.id == incoming.id }) {
                if isAlreadyRestored(remapped, as: current) {
                    skipped += 1
                    continue
                }
                let admitted = admittedItem(remapped)
                var attempt = 0
                while true {
                    let conflictID = Self.deterministicImportedID(
                        for: admitted,
                        namespace: "item-conflict",
                        attempt: attempt
                    )
                    let conflict = Self.copyItem(
                        admitted,
                        id: conflictID,
                        title: "\(incoming.title) (imported)"
                    )
                    if let occupied = merged.items.first(where: { $0.id == conflictID }) {
                        if Self.isSameContent(occupied, conflict) {
                            skipped += 1
                            break
                        }
                        attempt += 1
                        continue
                    }
                    merged.items.append(conflict)
                    added += 1
                    break
                }
                continue
            }

            // Different stable IDs represent different records, even when every visible value
            // matches. Collapsing by content silently deleted intentional duplicate secrets.
            merged.items.append(admittedItem(remapped))
            added += 1
        }

        // Top-level members a newer PassStore wrote: added where this vault has none, never
        // overwritten, like everything else a merge brings in.
        merged.unknownMembers.merge(snapshot.unknownMembers) { local, _ in local }

        // The backup's master-password history belongs to its export password, not this
        // vault's credential. `merged` started from the current snapshot, so it stays local.
        try container.memoryStore.replaceContents(with: merged)
        return ImportOutcome(mode: .merge, addedItems: added, addedWorkspaces: addedWorkspaces, skippedIdentical: skipped)
    }

    private static func copyItem(
        _ item: SecretItemSnapshot,
        id: UUID? = nil,
        title: String? = nil,
        typeRawValue: String? = nil,
        workspaceID: UUID?? = nil,
        templateID: UUID?? = nil
    ) -> SecretItemSnapshot {
        SecretItemSnapshot(
            id: id ?? item.id,
            title: title ?? item.title,
            typeRawValue: typeRawValue ?? item.typeRawValue,
            environmentRawValue: item.environmentRawValue,
            customEnvironmentName: item.customEnvironmentName,
            notes: item.notes,
            tagsRawValue: item.tagsRawValue,
            isFavorite: item.isFavorite,
            isArchived: item.isArchived,
            createdAt: item.createdAt,
            updatedAt: item.updatedAt,
            lastAccessedAt: item.lastAccessedAt,
            workspaceID: workspaceID ?? item.workspaceID,
            templateID: templateID ?? item.templateID,
            fields: item.fields,
            changeHistory: item.changeHistory,
            ignoredHealthIssues: item.ignoredHealthIssues,
            linkedFile: item.linkedFile,
            envLayout: item.envLayout,
            unknownMembers: item.unknownMembers
        )
    }

    /// Everything but the linked folder, which is deliberately dropped.
    ///
    /// A folder reference is a security-scoped bookmark plus the path it was minted from, and
    /// neither survives the trip: the bookmark belongs to the Mac that made it, and carrying the
    /// path alone would show a project folder in the overview that this machine has no permission
    /// to open. The owner links it again, which is the only way to grant that permission anyway.
    private static func copyWorkspace(_ workspace: WorkspaceSnapshot, id: UUID, name: String) -> WorkspaceSnapshot {
        WorkspaceSnapshot(
            id: id,
            name: name,
            icon: workspace.icon,
            colorHex: workspace.colorHex,
            notes: workspace.notes,
            isArchived: workspace.isArchived,
            createdAt: workspace.createdAt,
            updatedAt: workspace.updatedAt,
            sortOrder: workspace.sortOrder,
            environments: workspace.environments,
            unknownMembers: workspace.unknownMembers
        )
    }

    private static func isSameWorkspace(_ lhs: WorkspaceSnapshot, _ rhs: WorkspaceSnapshot) -> Bool {
        lhs.name == rhs.name && isSameWorkspaceBody(lhs, rhs)
    }

    /// Declared environments are deliberately not part of a workspace's identity.
    ///
    /// A merge adds what the backup has and the vault does not, and overwrites nothing. If the
    /// two sides describe the same workspace, the local declarations are the ones in use and the
    /// backup's list is not a reason to import a second copy of the workspace.
    private static func isSameWorkspaceBody(_ lhs: WorkspaceSnapshot, _ rhs: WorkspaceSnapshot) -> Bool {
        lhs.icon == rhs.icon
            && lhs.colorHex == rhs.colorHex
            && lhs.notes == rhs.notes
            && lhs.isArchived == rhs.isArchived
            && lhs.sortOrder == rhs.sortOrder
    }

    /// Members a newer PassStore wrote on a workspace the merge matched to a local one: added
    /// where the local workspace has none, never overwritten — the rule for the vault's top level.
    ///
    /// They are not part of a workspace's identity, any more than its declared environments: a
    /// backup written by a newer build would otherwise turn every workspace into an "(imported)"
    /// copy and move every item into it as a conflict. Items differ on purpose (their unknown
    /// members are content, so different data arrives as a conflict copy).
    private static func adoptUnknownMembers(
        of incoming: WorkspaceSnapshot,
        intoWorkspaceWithID id: UUID,
        in merged: inout VaultSnapshot
    ) {
        guard !incoming.unknownMembers.isEmpty,
              let index = merged.workspaces.firstIndex(where: { $0.id == id }) else { return }
        let local = merged.workspaces[index]
        merged.workspaces[index] = WorkspaceSnapshot(
            id: local.id,
            name: local.name,
            icon: local.icon,
            colorHex: local.colorHex,
            notes: local.notes,
            isArchived: local.isArchived,
            createdAt: local.createdAt,
            updatedAt: local.updatedAt,
            sortOrder: local.sortOrder,
            environments: local.environments,
            linkedFolder: local.linkedFolder,
            unknownMembers: local.unknownMembers.merging(incoming.unknownMembers) { local, _ in local }
        )
    }

    private static func availableImportedName(for base: String, among existingNames: [String]) -> String {
        let names = Set(existingNames.map { $0.lowercased() })
        var candidate = "\(base) (imported)"
        var suffix = 2
        while names.contains(candidate.lowercased()) {
            candidate = "\(base) (imported \(suffix))"
            suffix += 1
        }
        return candidate
    }

    /// Conflict copies need a stable identity. Content-only de-duplication erased legitimate
    /// records that happened to look the same, while random UUIDs duplicated the same import
    /// on every run. A namespaced digest gives the same source record the same alternate id.
    private static func deterministicImportedID<Value: Encodable>(
        for value: Value,
        namespace: String,
        attempt: Int
    ) -> UUID {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var input = Data("\(namespace)|\(attempt)|".utf8)
        defer { VaultCryptoService.overwrite(&input) }
        if var encoded = try? encoder.encode(value) {
            input.append(encoded)
            VaultCryptoService.overwrite(&encoded)
        }
        var bytes = Array(SHA256.hash(data: input).prefix(16))
        // Mark it as an RFC 4122 name-based UUID and set the standard variant bits.
        bytes[6] = (bytes[6] & 0x0F) | 0x50
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        return UUID(uuid: (
            bytes[0], bytes[1], bytes[2], bytes[3],
            bytes[4], bytes[5], bytes[6], bytes[7],
            bytes[8], bytes[9], bytes[10], bytes[11],
            bytes[12], bytes[13], bytes[14], bytes[15]
        ))
    }

    private static func isSameContent(_ lhs: SecretItemSnapshot, _ rhs: SecretItemSnapshot) -> Bool {
        lhs.title == rhs.title
            && lhs.typeRawValue == rhs.typeRawValue
            && lhs.environmentRawValue == rhs.environmentRawValue
            && lhs.customEnvironmentName == rhs.customEnvironmentName
            && lhs.notes == rhs.notes
            && lhs.tagsRawValue == rhs.tagsRawValue
            && lhs.isFavorite == rhs.isFavorite
            && lhs.isArchived == rhs.isArchived
            && lhs.workspaceID == rhs.workspaceID
            && lhs.templateID == rhs.templateID
            && lhs.linkedFile == rhs.linkedFile
            && lhs.ignoredHealthIssues == rhs.ignoredHealthIssues
            && lhs.changeHistory == rhs.changeHistory
            && lhs.unknownMembers == rhs.unknownMembers
            && Self.isSameFields(lhs.fields, rhs.fields)
    }

    private static func isSameFields(_ lhs: [FieldValueSnapshot], _ rhs: [FieldValueSnapshot]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        return zip(lhs.sorted(by: fieldSnapshotPrecedes), rhs.sorted(by: fieldSnapshotPrecedes)).allSatisfy { left, right in
            left.fieldKey == right.fieldKey
                && left.labelSnapshot == right.labelSnapshot
                && left.kindRawValue == right.kindRawValue
                && left.isSensitive == right.isSensitive
                && left.isCopyable == right.isCopyable
                && left.isMasked == right.isMasked
                && left.sortOrder == right.sortOrder
                && left.plainValue == right.plainValue
                && left.previousValues == right.previousValues
                && left.unknownMembers == right.unknownMembers
        }
    }

    /// Canonical content ordering makes conflict comparison deterministic even when a corrupt
    /// or legacy payload contains two fields with the same `sortOrder`.
    private static func fieldSnapshotPrecedes(_ lhs: FieldValueSnapshot, _ rhs: FieldValueSnapshot) -> Bool {
        if lhs.sortOrder != rhs.sortOrder { return lhs.sortOrder < rhs.sortOrder }
        if lhs.fieldKey != rhs.fieldKey { return lhs.fieldKey < rhs.fieldKey }
        if lhs.labelSnapshot != rhs.labelSnapshot { return lhs.labelSnapshot < rhs.labelSnapshot }
        if lhs.kindRawValue != rhs.kindRawValue { return lhs.kindRawValue < rhs.kindRawValue }
        if lhs.isSensitive != rhs.isSensitive { return !lhs.isSensitive }
        if lhs.isCopyable != rhs.isCopyable { return !lhs.isCopyable }
        if lhs.isMasked != rhs.isMasked { return !lhs.isMasked }
        if lhs.plainValue != rhs.plainValue { return lhs.plainValue < rhs.plainValue }
        if lhs.previousValues.count != rhs.previousValues.count {
            return lhs.previousValues.count < rhs.previousValues.count
        }
        for (left, right) in zip(lhs.previousValues, rhs.previousValues) {
            if left.replacedAt != right.replacedAt { return left.replacedAt < right.replacedAt }
            if left.value != right.value { return left.value < right.value }
            if left.id != right.id { return left.id.uuidString < right.id.uuidString }
        }
        return false
    }

    private static func isSameTemplate(_ lhs: TemplateSnapshot, _ rhs: TemplateSnapshot) -> Bool {
        lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedSame && isSameTemplateBody(lhs, rhs)
    }

    private static func isSameTemplateBody(_ lhs: TemplateSnapshot, _ rhs: TemplateSnapshot) -> Bool {
        guard lhs.itemTypeRawValue == rhs.itemTypeRawValue,
              lhs.fieldDefinitions.count == rhs.fieldDefinitions.count else { return false }
        return zip(
            lhs.fieldDefinitions.sorted(by: templateFieldSnapshotPrecedes),
            rhs.fieldDefinitions.sorted(by: templateFieldSnapshotPrecedes)
        ).allSatisfy { left, right in
            left.key == right.key
                && left.label == right.label
                && left.kindRawValue == right.kindRawValue
                && left.isSensitive == right.isSensitive
                && left.isCopyable == right.isCopyable
                && left.isMaskedByDefault == right.isMaskedByDefault
                && left.sortOrder == right.sortOrder
        }
    }

    /// The template counterpart of `adoptUnknownMembers(of:intoWorkspaceWithID:in:)`, on the
    /// template and on each field definition. Only called once `isSameTemplateBody` matched the
    /// two, so the definitions pair up in the order that comparison used.
    private static func adoptUnknownMembers(
        of incoming: TemplateSnapshot,
        intoTemplateWithID id: UUID,
        in merged: inout VaultSnapshot
    ) {
        guard let index = merged.customTemplates.firstIndex(where: { $0.id == id }) else { return }
        let local = merged.customTemplates[index]
        let incomingDefinitions = incoming.fieldDefinitions.sorted(by: templateFieldSnapshotPrecedes)
        guard !incoming.unknownMembers.isEmpty || incomingDefinitions.contains(where: { !$0.unknownMembers.isEmpty }),
              incomingDefinitions.count == local.fieldDefinitions.count else { return }
        var incomingMembersByLocalID: [UUID: [String: JSONValue]] = [:]
        for (localDefinition, incomingDefinition) in zip(
            local.fieldDefinitions.sorted(by: templateFieldSnapshotPrecedes),
            incomingDefinitions
        ) {
            incomingMembersByLocalID[localDefinition.id] = incomingDefinition.unknownMembers
        }
        var adopted = TemplateSnapshot(
            id: local.id,
            itemTypeRawValue: local.itemTypeRawValue,
            name: local.name,
            createdAt: local.createdAt,
            updatedAt: local.updatedAt,
            fieldDefinitions: local.fieldDefinitions.map { definition in
                var definition = definition
                if let incomingMembers = incomingMembersByLocalID[definition.id] {
                    definition.unknownMembers.merge(incomingMembers) { local, _ in local }
                }
                return definition
            },
            unknownMembers: local.unknownMembers
        )
        adopted.unknownMembers.merge(incoming.unknownMembers) { local, _ in local }
        merged.customTemplates[index] = adopted
    }

    private static func templateFieldSnapshotPrecedes(_ lhs: TemplateFieldSnapshot, _ rhs: TemplateFieldSnapshot) -> Bool {
        if lhs.sortOrder != rhs.sortOrder { return lhs.sortOrder < rhs.sortOrder }
        if lhs.key != rhs.key { return lhs.key < rhs.key }
        if lhs.label != rhs.label { return lhs.label < rhs.label }
        if lhs.kindRawValue != rhs.kindRawValue { return lhs.kindRawValue < rhs.kindRawValue }
        if lhs.isSensitive != rhs.isSensitive { return !lhs.isSensitive }
        if lhs.isCopyable != rhs.isCopyable { return !lhs.isCopyable }
        if lhs.isMaskedByDefault != rhs.isMaskedByDefault { return !lhs.isMaskedByDefault }
        return false
    }

    private static func copyTemplate(
        _ template: TemplateSnapshot,
        id: UUID,
        name: String,
        itemTypeRawValue: String? = nil
    ) -> TemplateSnapshot {
        TemplateSnapshot(
            id: id,
            itemTypeRawValue: itemTypeRawValue ?? template.itemTypeRawValue,
            name: name,
            createdAt: template.createdAt,
            updatedAt: template.updatedAt,
            fieldDefinitions: template.fieldDefinitions,
            unknownMembers: template.unknownMembers
        )
    }

    // MARK: Restoring into a format 1 vault

    /// A format 1 vault takes Key Pair items and templates as Generic Secrets (vault format v2,
    /// decision 6). Backups, legacy exports and merges write whole snapshots, past the item
    /// repository's check, so this is their copy of that rule. See `ImportFormatAdjustment`.
    private var restoreConvertsKeyPairs: Bool {
        capabilities.availability(of: .keyPairs) == .needsFormatUpgrade
    }

    /// A format 1 vault keeps its own sharing key and contacts and never takes a backup's.
    private var restoreKeepsLocalSharing: Bool {
        capabilities.availability(of: .sharing) == .needsFormatUpgrade
    }

    private static func isKeyPairType(_ rawValue: String) -> Bool {
        SecretItemType(rawValue: rawValue)?.requiredFormatFeature == .keyPairs
    }

    /// `item` as this vault takes it. In a format 1 vault a Key Pair item becomes a Generic Secret
    /// with the same fields and values, which is what PassStore 1.x does on its next save. It
    /// leaves the built-in Key Pair template too, which a Generic Secret cannot use; a custom
    /// template it uses is converted with it (`admittedTemplate`).
    private func admittedItem(_ item: SecretItemSnapshot) -> SecretItemSnapshot {
        restoreConvertsKeyPairs ? genericSecretItem(item) : item
    }

    /// `item` as a Generic Secret if it is a Key Pair item, otherwise unchanged.
    private func genericSecretItem(_ item: SecretItemSnapshot) -> SecretItemSnapshot {
        guard Self.isKeyPairType(item.typeRawValue) else { return item }
        let builtInKeyPairTemplates = Set(container.memoryStore.allTemplates
            .filter { $0.isBuiltIn && $0.itemType.requiredFormatFeature == .keyPairs }
            .map(\.id))
        let usesBuiltIn = item.templateID.map(builtInKeyPairTemplates.contains) ?? false
        let templateID: UUID?? = usesBuiltIn ? .some(nil) : .none
        return Self.copyItem(item, typeRawValue: SecretItemType.generic.rawValue, templateID: templateID)
    }

    private func admittedTemplate(_ template: TemplateSnapshot) -> TemplateSnapshot {
        restoreConvertsKeyPairs ? genericSecretTemplate(template) : template
    }

    private func genericSecretTemplate(_ template: TemplateSnapshot) -> TemplateSnapshot {
        guard Self.isKeyPairType(template.itemTypeRawValue) else { return template }
        return Self.copyTemplate(
            template,
            id: template.id,
            name: template.name,
            itemTypeRawValue: SecretItemType.generic.rawValue
        )
    }

    /// Whether a merge skips `incoming` because the vault already holds it, as it is or as this
    /// vault took it the last time the same backup was restored.
    private func isAlreadyRestored(_ incoming: SecretItemSnapshot, as current: SecretItemSnapshot) -> Bool {
        Self.isSameContent(current, incoming) || Self.isSameContent(current, admittedItem(incoming))
    }

    /// What restoring `snapshot` will change or leave out here, for the preview to say.
    private func formatAdjustment(for snapshot: VaultSnapshot, skippedByMerge: Set<UUID>) -> ImportFormatAdjustment {
        var adjustment = ImportFormatAdjustment()
        if restoreConvertsKeyPairs {
            let keyPairItems = snapshot.items.filter { Self.isKeyPairType($0.typeRawValue) }
            adjustment.keyPairItemsReplacing = keyPairItems.count
            adjustment.keyPairItemsMerging = keyPairItems.filter { !skippedByMerge.contains($0.id) }.count
            let keyPairTemplates = snapshot.customTemplates.filter { Self.isKeyPairType($0.itemTypeRawValue) }
            adjustment.keyPairTemplatesReplacing = keyPairTemplates.count
            // A merge skips a template the vault already holds as this restore would write it.
            let local = container.memoryStore.makeSnapshot().customTemplates
            adjustment.keyPairTemplatesMerging = keyPairTemplates.filter { incoming in
                let admitted = admittedTemplate(incoming)
                return !local.contains { $0.id == incoming.id && Self.isSameTemplate($0, admitted) }
            }.count
        }
        if restoreKeepsLocalSharing, let sharing = snapshot.sharing {
            adjustment.leavesOutSharingKey = sharing.identity != nil
            adjustment.leftOutContacts = sharing.contacts.count
        }
        return adjustment
    }

    // MARK: Exporting for PassStore 1.x

    /// The vault as PassStore 1.x restores it from a backup (design §7.4, "Downgrade"): Key Pair
    /// items and templates as Generic Secrets with the same fields and values, and no sharing key
    /// or contacts. Members only a newer version knows stay in the file; 1.x ignores them.
    func passStore1Snapshot() -> VaultSnapshot {
        var snapshot = container.memoryStore.makeSnapshot()
        snapshot.items = snapshot.items.map(genericSecretItem)
        snapshot.customTemplates = snapshot.customTemplates.map(genericSecretTemplate)
        snapshot.sharing = nil
        return snapshot
    }

    /// What `passStore1Snapshot()` changes or leaves out, for the export sheet to say first.
    var passStore1ExportLoss: PassStore1ExportLoss {
        let snapshot = container.memoryStore.makeSnapshot()
        return PassStore1ExportLoss(
            keyPairItems: snapshot.items.filter { Self.isKeyPairType($0.typeRawValue) }.count,
            keyPairTemplates: snapshot.customTemplates.filter { Self.isKeyPairType($0.itemTypeRawValue) }.count,
            hasSharingKey: snapshot.sharing?.identity != nil,
            contacts: snapshot.sharing?.contacts.count ?? 0
        )
    }

    /// The type a legacy JSON export names by its title ("Key Pair").
    private static func legacyItemType(of payload: ExportedItemPayload) -> SecretItemType {
        SecretItemType.allCases.first { $0.title == payload.type } ?? .generic
    }

    private func applyLegacyItems(_ payloads: [ExportedItemPayload], mode: ImportPreview.Mode) throws -> ImportOutcome {
        guard !payloads.isEmpty else {
            throw TransferError.invalidExportFile
        }
        var workspaceIDs: [String: UUID] = [:]
        var legacyWorkspaces: [WorkspaceSnapshot] = []
        for payload in payloads {
            guard let rawName = payload.workspaceName?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !rawName.isEmpty, workspaceIDs[rawName.lowercased()] == nil else { continue }
            let id = UUID()
            workspaceIDs[rawName.lowercased()] = id
            legacyWorkspaces.append(WorkspaceSnapshot(
                id: id,
                name: rawName,
                icon: "shippingbox",
                colorHex: "#4A7AFF",
                notes: "",
                isArchived: false,
                createdAt: payload.createdAt,
                updatedAt: payload.updatedAt
            ))
        }
        let legacyItems = payloads.map { payload -> SecretItemSnapshot in
            let environment = environmentFromExport(payload.environment)
            let type = Self.legacyItemType(of: payload)
            return SecretItemSnapshot(
                id: payload.id,
                title: payload.title,
                typeRawValue: type.rawValue,
                environmentRawValue: environment.kind.rawValue,
                customEnvironmentName: environment.customName,
                notes: payload.notes,
                tagsRawValue: payload.tags.joined(separator: ","),
                isFavorite: payload.isFavorite,
                isArchived: false,
                createdAt: payload.createdAt,
                updatedAt: payload.updatedAt,
                lastAccessedAt: nil,
                workspaceID: payload.workspaceName.flatMap {
                    workspaceIDs[$0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()]
                },
                templateID: nil,
                fields: payload.fields.enumerated().map { index, field in
                    FieldValueSnapshot(
                        id: UUID(),
                        fieldKey: field.key,
                        labelSnapshot: field.label,
                        kindRawValue: field.kind,
                        isSensitive: field.isSensitive,
                        isCopyable: true,
                        isMasked: field.isSensitive,
                        sortOrder: index,
                        plainValue: field.value
                    )
                }
            )
        }
        let legacySnapshot = VaultSnapshot(
            workspaces: legacyWorkspaces,
            items: legacyItems,
            customTemplates: [],
            masterPasswordHistory: container.memoryStore.masterPasswordHistory,
            sharing: container.memoryStore.sharing
        )
        switch mode {
        case .replace:
            var replacement = legacySnapshot
            replacement.items = replacement.items.map(admittedItem)
            try container.memoryStore.replaceContents(with: replacement)
            return ImportOutcome(
                mode: .replace,
                addedItems: legacyItems.count,
                addedWorkspaces: legacyWorkspaces.count,
                skippedIdentical: 0
            )
        case .merge:
            return try mergeSnapshot(legacySnapshot, coalescingWorkspaceNames: true)
        }
    }

    // MARK: Rollback

    /// Date of the pre-import copy on disk, if one exists.
    var rollbackCopyDate: Date? {
        container.sessionManager.rollbackCopyDate()
    }

    /// Puts the pre-import vault back and locks, so the restored file is read from scratch.
    func restoreRollbackCopy() {
        do {
            try container.sessionManager.restoreRollbackCopy()
            lastActionMessage = "Previous vault restored. Unlock to continue."
        } catch {
            handleMutationFailure(error)
        }
    }

    func discardRollbackCopy() {
        do {
            try container.sessionManager.discardRollbackCopy()
        } catch {
            alertMessage = error.localizedDescription
        }
    }

    private func resolveOrCreateWorkspaceID(named name: String?) throws -> UUID? {
        let trimmed = name?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard !trimmed.isEmpty else { return nil }
        let all = try container.workspaceRepository.fetchAll(includeArchived: true)
        if let match = all.first(where: { $0.name.localizedCaseInsensitiveCompare(trimmed) == .orderedSame }) {
            return match.id
        }
        let created = try container.workspaceRepository.saveWorkspace(
            WorkspaceDraft(id: nil, name: trimmed, icon: "shippingbox", colorHex: "#4A7AFF", notes: "")
        )
        return created.id
    }

    private func environmentFromExport(_ title: String) -> EnvironmentValue {
        if let kind = EnvironmentKind.allCases.first(where: { $0.title == title }) {
            return .preset(kind)
        }
        if title == EnvironmentKind.custom.title {
            return .custom("Custom")
        }
        return .custom(title)
    }

    private func makeDraft(fromExportedPayload payload: ExportedItemPayload, workspaceID: UUID?) -> SecretItemDraft {
        let type = SecretItemType.allCases.first { $0.title == payload.type } ?? .generic
        let fieldDrafts = payload.fields.enumerated().map { index, field in
            FieldDraft(
                id: UUID(),
                key: field.key,
                label: field.label,
                value: field.value,
                kind: FieldKind(rawValue: field.kind) ?? .text,
                isSensitive: field.isSensitive,
                isCopyable: true,
                isMasked: field.isSensitive,
                sortOrder: index
            )
        }
        return SecretItemDraft(
            id: nil,
            title: payload.title,
            type: type,
            workspaceID: workspaceID,
            environment: environmentFromExport(payload.environment),
            notes: payload.notes,
            tags: payload.tags,
            isFavorite: payload.isFavorite,
            fieldDrafts: fieldDrafts,
            templateID: nil
        )
    }

    /// A `.env` chosen from disk, with everything the creation flow needs to both fill in the
    /// item and remember where it came from.
    struct PickedEnvFile {
        let url: URL
        let contents: String
        let suggestedTitle: String

        var fileName: String { url.lastPathComponent }
    }

    /// Reads a `.env` file from an open panel. `showsHiddenFiles` matters: `.env` is hidden.
    func readEnvFileForImport() -> PickedEnvFile? {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.prompt = "Import"
        panel.message = "Choose a .env file to import."
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return readEnvFile(at: url)
    }

    func readEnvFile(at url: URL) -> PickedEnvFile? {
        do {
            let string = try LinkedFileService.readPickedFile(at: url)
            return PickedEnvFile(url: url, contents: string, suggestedTitle: importedEnvTitle(from: url))
        } catch {
            presentFailure("Couldn’t Import .env File", message: error.localizedDescription)
            return nil
        }
    }

    /// Production file-import paths use this variant so a slow local/network volume cannot
    /// block the main actor. The synchronous overload remains useful for deterministic tests.
    func readEnvFileOffMain(at url: URL) async -> PickedEnvFile? {
        guard container.sessionManager.lockState == .unlocked else { return nil }
        let securityGeneration = container.sessionManager.captureSecurityGeneration()
        do {
            let string = try await Task.detached(priority: .userInitiated) {
                try LinkedFileService.readPickedFile(at: url)
            }.value
            guard !Task.isCancelled,
                  container.sessionManager.lockState == .unlocked,
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else {
                return nil
            }
            return PickedEnvFile(url: url, contents: string, suggestedTitle: importedEnvTitle(from: url))
        } catch {
            guard container.sessionManager.lockState == .unlocked,
                  container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else {
                return nil
            }
            presentFailure("Couldn’t Import .env File", message: error.localizedDescription)
            return nil
        }
    }

    func readEnvFileForImportOffMain() async -> PickedEnvFile? {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        panel.canChooseDirectories = false
        panel.prompt = "Import"
        panel.message = "Choose a .env file to import."
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return await readEnvFileOffMain(at: url)
    }

    /// Picks a `.env`, creates the item from it and links the two — in one step.
    ///
    /// The long way round still exists (New Secret → .env File → drop the file), but for the
    /// commonest job in the app there is no reason to walk through a template picker.
    @discardableResult
    private func importEnvFileCreatingItemOffMain(parseIntoEntries: Bool = true) async -> SecretItemEntity? {
        guard container.sessionManager.lockState == .unlocked else {
            alertMessage = "Unlock the vault before importing."
            return nil
        }
        guard let picked = await readEnvFileForImportOffMain() else { return nil }

        var draft = buildEnvImportDraft(
            from: picked.contents,
            suggestedTitle: picked.suggestedTitle,
            parseIntoEntries: parseIntoEntries
        )
        draft.workspaceID = preferredWorkspaceID
        return saveNewItem(draft, linkingTo: picked.url, parsedIntoFields: parseIntoEntries)
    }

    /// Synchronous UI action wrapper for Button/Command closures. Keeping the unstructured
    /// task out of large SwiftUI result builders also avoids expensive generic inference.
    func importEnvFileCreatingItem(parseIntoEntries: Bool = true) {
        Task { _ = await importEnvFileCreatingItemOffMain(parseIntoEntries: parseIntoEntries) }
    }

    /// Saves a new item and, when it came from a file, links it to that file straight away.
    ///
    /// Importing used to throw the source URL away, so the item you had just built from a
    /// file had to be linked to that same file by hand, through a second file picker.
    @discardableResult
    func saveNewItem(_ draft: SecretItemDraft, linkingTo url: URL?, parsedIntoFields: Bool) -> SecretItemEntity? {
        do {
            let item = try container.itemRepository.saveItem(draft)
            reload()
            selectedItemID = item.id
            selectionAnchorID = item.id
            if let url {
                Task {
                    await linkFile(
                        at: url,
                        to: item,
                        parsedIntoFields: parsedIntoFields,
                        acceptCurrentContentsAsSynced: true
                    )
                }
                lastActionMessage = "Created “\(item.title)”. Linking to \(url.lastPathComponent)…"
            }
            return items.first(where: { $0.id == item.id }) ?? item
        } catch {
            handleMutationFailure(error)
            return nil
        }
    }

    func prepareEnvImport(from source: EnvImportSource, parseIntoEntries: Bool = true) -> SecretItemDraft? {
        switch source {
        case let .file(url):
            let string: String
            do {
                string = try LinkedFileService.readPickedFile(at: url)
            } catch {
                presentFailure("Couldn’t Import .env File", message: error.localizedDescription)
                return nil
            }
            return buildEnvImportDraft(
                from: string,
                suggestedTitle: importedEnvTitle(from: url),
                parseIntoEntries: parseIntoEntries
            )
        case let .pastedText(text):
            return buildEnvImportDraft(from: text, suggestedTitle: "Imported .env", parseIntoEntries: parseIntoEntries)
        }
    }

    /// Merges imported `.env` text into an in-progress draft (workspace, tags, title left intact when appropriate).
    func applyEnvImportContent(
        to draft: inout SecretItemDraft,
        raw: String,
        parseIntoEntries: Bool,
        suggestedTitle: String?
    ) {
        let trimmedTitle = draft.title.trimmingCharacters(in: .whitespacesAndNewlines)
        let titleForBuild: String
        if let suggestedTitle, !suggestedTitle.isEmpty {
            titleForBuild = suggestedTitle
        } else if trimmedTitle.isEmpty {
            titleForBuild = "Imported .env"
        } else {
            titleForBuild = trimmedTitle
        }

        let built = buildEnvImportDraft(from: raw, suggestedTitle: titleForBuild, parseIntoEntries: parseIntoEntries)
        draft.fieldDrafts = built.fieldDrafts
        draft.envLayout = built.envLayout
        // Notes are left alone. They used to be replaced with the file's comments flattened into
        // one block, so pulling a file could take away notes the owner had written themselves —
        // and comments now stay in the layout, next to the variable each one is about.

        guard trimmedTitle.isEmpty else { return }
        if let suggestedTitle, !suggestedTitle.isEmpty {
            draft.title = suggestedTitle
        } else {
            draft.title = built.title
        }
    }

    func draftForSelectedItem() -> SecretItemDraft {
        selectedItem.map(makeDraft(from:)) ?? newItemDraft()
    }

    /// Editor draft for a specific item, independent of what is selected.
    func draft(forItemID id: UUID) -> SecretItemDraft {
        items.first(where: { $0.id == id }).map(makeDraft(from:)) ?? draftForSelectedItem()
    }

    func item(withID id: UUID) -> SecretItemEntity? {
        items.first(where: { $0.id == id })
    }

    func newItemDraft(template: SecretFieldTemplateEntity? = nil) -> SecretItemDraft {
        let template = template ?? defaultTemplate(for: .generic)
        return SecretItemDraft(
            title: "",
            type: template?.itemType ?? .generic,
            workspaceID: preferredWorkspaceID,
            environment: preferredEnvironment,
            notes: "",
            tags: [],
            isFavorite: false,
            fieldDrafts: (template?.fieldDefinitions.sorted { $0.sortOrder < $1.sortOrder } ?? []).map {
                FieldDraft(
                    key: $0.key,
                    label: $0.label,
                    value: "",
                    kind: $0.kind,
                    isSensitive: $0.isSensitive,
                    isCopyable: $0.isCopyable,
                    isMasked: $0.isMaskedByDefault,
                    sortOrder: $0.sortOrder
                )
            },
            templateID: template?.id
        )
    }

    func defaultTemplate(for type: SecretItemType) -> SecretFieldTemplateEntity? {
        templates.first(where: { $0.itemType == type && $0.isBuiltIn })
            ?? templates.first(where: { $0.itemType == type })
    }

    /// Switches a draft to `template`, keeping anything already filled in.
    ///
    /// What the editor's Kind control calls. It goes through `applyItemTypeChange` for the type
    /// half and then applies the chosen template's own fields, because two templates can share
    /// one item type — a custom template and the built-in it was duplicated from both report
    /// `.customTemplate` — and the type alone would pick the wrong fields.
    func applyTemplateChange(to draft: inout SecretItemDraft, template: SecretFieldTemplateEntity) {
        guard draft.templateID != template.id || draft.type != template.itemType else { return }

        applyItemTypeChange(to: &draft, newType: template.itemType)
        draft.type = template.itemType
        draft.templateID = template.id

        guard !Self.draftHasAnyStoredFieldContent(draft) else { return }
        draft.fieldDrafts = Self.fieldDrafts(for: template.fieldDefinitions, reusing: draft.fieldDrafts)
    }

    /// Updates the draft's item type. When no field has stored content yet, replaces `fieldDrafts`
    /// with the default template for `newType`. When any value or secret reference is present,
    /// only `type` changes so existing data is never cleared.
    func applyItemTypeChange(to draft: inout SecretItemDraft, newType: SecretItemType) {
        guard draft.type != newType else { return }

        if Self.draftHasAnyStoredFieldContent(draft) {
            draft.type = newType
            return
        }

        let template = defaultTemplate(for: newType)
        let defs = template?.fieldDefinitions ?? []

        draft.type = newType
        draft.templateID = template?.id

        guard !defs.isEmpty else { return }
        draft.fieldDrafts = Self.fieldDrafts(for: defs, reusing: draft.fieldDrafts)
    }

    /// The field drafts a set of template definitions produces, carrying over anything the draft
    /// already had under the same storage key.
    ///
    /// The carry-over is what keeps a field's identity — and so its persisted record — stable
    /// across a kind change that happens to keep the same key.
    private static func fieldDrafts(
        for definitions: [SecretFieldDefinitionEntity],
        reusing existing: [FieldDraft]
    ) -> [FieldDraft] {
        let byKey = Dictionary(existing.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first })
        return definitions
            .sorted { $0.sortOrder < $1.sortOrder }
            .enumerated()
            .map { index, def in
                FieldDraft(
                    id: byKey[def.key]?.id ?? UUID(),
                    key: def.key,
                    label: def.label,
                    value: byKey[def.key]?.value ?? "",
                    kind: def.kind,
                    isSensitive: def.isSensitive,
                    isCopyable: def.isCopyable,
                    isMasked: def.isMaskedByDefault,
                    sortOrder: index,
                    secretReference: byKey[def.key]?.secretReference
                )
            }
    }

    private static func draftHasAnyStoredFieldContent(_ draft: SecretItemDraft) -> Bool {
        draft.fieldDrafts.contains { fieldHasStoredContent($0) }
    }

    private static func fieldHasStoredContent(_ field: FieldDraft) -> Bool {
        if field.secretReference != nil { return true }
        // Spaces can be an intentional .env value. Only the truly empty string is safe to
        // replace when switching templates.
        return !field.value.isEmpty
    }

    func draftForWorkspace(_ workspace: WorkspaceEntity?) -> WorkspaceDraft {
        guard let workspace else { return .empty }
        return WorkspaceDraft(
            id: workspace.id,
            name: workspace.name,
            icon: workspace.icon,
            colorHex: workspace.colorHex,
            notes: workspace.notes,
            // The resolved list, not the stored one: an environment its secrets are using is one
            // of this workspace's environments, whether or not a previous version got round to
            // writing it down. The editor shows one list and saving settles it. Stored
            // declarations keep their ids here, which is what lets a rename be told from a
            // removal-and-add.
            environments: environments(inWorkspace: workspace.id).map(\.declaration)
        )
    }

    func draftForTemplate(_ template: SecretFieldTemplateEntity?) -> TemplateDraft {
        guard let template else {
            return TemplateDraft(name: "", itemType: .customTemplate, fieldDefinitions: [])
        }
        return TemplateDraft(
            id: template.isBuiltIn ? nil : template.id,
            name: template.name,
            itemType: template.itemType,
            fieldDefinitions: template.fieldDefinitions.sorted { $0.sortOrder < $1.sortOrder }.map {
                .init(
                    id: $0.id,
                    key: $0.key,
                    label: $0.label,
                    kind: $0.kind,
                    isSensitive: $0.isSensitive,
                    isCopyable: $0.isCopyable,
                    isMaskedByDefault: $0.isMaskedByDefault,
                    sortOrder: $0.sortOrder
                )
            }
        )
    }

    func workspace(for id: UUID?) -> WorkspaceEntity? {
        guard let id else { return nil }
        return workspaces.first(where: { $0.id == id })
    }

    func template(for id: UUID?) -> SecretFieldTemplateEntity? {
        guard let id else { return nil }
        return templates.first(where: { $0.id == id })
    }

    func resolvedFields(for item: SecretItemEntity) -> [FieldResolvedValue] {
        (try? container.itemRepository.resolveFields(for: item)) ?? []
    }

    static func visibleFields(in fields: [FieldResolvedValue]) -> [FieldResolvedValue] {
        fields.filter { !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
    }

    private var preferredWorkspaceID: UUID? {
        selectedDestination.workspaceID ?? selectedItem?.workspace?.id ?? workspaces.first?.id
    }

    /// What a new item's environment starts as.
    ///
    /// Inside one environment of a workspace, that environment. Inside a workspace as a whole,
    /// the first environment the project offers — a new secret in a project that has declared
    /// Local, Dev and Prod belongs in one of those, not in whatever the global default is.
    private var preferredEnvironment: EnvironmentValue {
        switch selectedDestination {
        case let .workspaceEnvironment(_, environment):
            return WorkspaceEnvironment.value(forTitle: environment)
        case let .environment(environment):
            return Self.environmentValue(from: environment)
        case let .workspace(id):
            if let first = offeredEnvironments(inWorkspace: id).first(where: \.isEnabled) {
                return first.environmentValue
            }
            return selectedItem?.environmentValue ?? .preset(.dev)
        case .library, .tag:
            return selectedItem?.environmentValue ?? .preset(.dev)
        }
    }

    private static func environmentValue(from title: String) -> EnvironmentValue {
        if let kind = EnvironmentKind.allCases.first(where: { $0.title == title && $0 != .custom }) {
            return .preset(kind)
        }
        return .custom(title)
    }

    private func makeDraft(from item: SecretItemEntity) -> SecretItemDraft {
        SecretItemDraft(
            id: item.id,
            title: item.title,
            type: item.type,
            workspaceID: item.workspace?.id,
            environment: item.environmentValue,
            notes: item.notes,
            tags: item.tags,
            isFavorite: item.isFavorite,
            isArchived: item.isArchived,
            expiresAt: item.expiresAt,
            fieldDrafts: resolvedFields(for: item).enumerated().map { index, field in
                FieldDraft(
                    id: field.id,
                    key: field.key,
                    label: field.label,
                    value: field.value,
                    kind: field.kind,
                    isSensitive: field.isSensitive,
                    isCopyable: field.isCopyable,
                    isMasked: field.isMasked,
                    sortOrder: index,
                    secretReference: item.fields.first(where: { $0.id == field.id })?.secretReference
                )
            },
            templateID: item.template?.id,
            linkedFile: item.linkedFile,
            envLayout: item.envLayout
        )
    }

    private func normalizeSelection() {
        if let workspaceID = selectedDestination.workspaceID, workspace(for: workspaceID) == nil {
            selectedDestination = .library(.allItems)
        }
        // An environment can stop being reachable — its last item moved away and it was never
        // declared, or it was switched off while empty. Checked against what the sidebar and the
        // chip bar actually offer, not against every environment that resolves: standing in one
        // that neither of them draws left the header naming a scope with no row to go back to.
        // Fall back to the workspace rather than to the whole vault: that is the scope the owner
        // was actually looking at.
        if case let .workspaceEnvironment(id, environment) = selectedDestination {
            let key = WorkspaceEnvironment.matchKey(for: environment)
            if !offeredEnvironments(inWorkspace: id).contains(where: { $0.matchKey == key }) {
                selectedDestination = .workspace(id)
            }
        }
        syncSelectedItem()
    }

    private func syncSelectedItem() {
        let visibleIDs = Set(filteredItems.map(\.id))
        multiSelectedIDs.formIntersection(visibleIDs)
        if let selectedItemID, !visibleIDs.contains(selectedItemID) {
            self.selectedItemID = nil
        }
        if let selectionAnchorID, !visibleIDs.contains(selectionAnchorID) {
            self.selectionAnchorID = nil
        }
        if selectionAnchorID == nil {
            selectionAnchorID = selectedItemID
                ?? filteredItems.first(where: { multiSelectedIDs.contains($0.id) })?.id
        }
        if selectedItemID == nil, multiSelectedIDs.isEmpty {
            selectionAnchorID = nil
        }
    }

    private func applyUITestLaunchOverrides() {
        let arguments = ProcessInfo.processInfo.arguments
        guard arguments.contains("--uitesting") else { return }

        if let destinationArgument = arguments.first(where: { $0.hasPrefix("--ui-select-destination=") }) {
            let token = String(destinationArgument.dropFirst("--ui-select-destination=".count))
            if token == "all-items" {
                selectedDestination = .library(.allItems)
            } else if token.hasPrefix("workspace:") {
                let workspaceToken = String(token.dropFirst("workspace:".count))
                if let workspace = workspaces.first(where: { Self.launchToken(for: $0.name) == workspaceToken }) {
                    selectedDestination = .workspace(workspace.id)
                }
            }
        }

        if let itemArgument = arguments.first(where: { $0.hasPrefix("--ui-select-item=") }) {
            let token = String(itemArgument.dropFirst("--ui-select-item=".count))
            if let item = items.first(where: { Self.launchToken(for: $0.title) == token }) {
                selectedItemID = item.id
            }
        }
    }

    private static func launchToken(for value: String) -> String {
        value
            .folding(options: [.diacriticInsensitive, .caseInsensitive], locale: .current)
            .replacingOccurrences(of: "[^a-zA-Z0-9]+", with: "-", options: .regularExpression)
            .trimmingCharacters(in: CharacterSet(charactersIn: "-"))
            .lowercased()
    }

    /// Archives or restores in place.
    ///
    /// This used to jump the sidebar to Archived (or All Items) afterwards, so archiving one
    /// item while working inside a workspace threw you out of that workspace. The selection
    /// is simply cleared when the item leaves the current destination.
    private func updateArchiveState(for item: SecretItemEntity, isArchived: Bool) {
        var draft = makeDraft(from: item)
        draft.id = item.id
        draft.isArchived = isArchived
        let previousUndo = undoStep
        captureUndo(isArchived ? "Archive" : "Restore from Archive", restoringSelection: true)
        do {
            let saved = try container.itemRepository.saveItem(draft)
            reload()
            if filteredItems.contains(where: { $0.id == saved.id }) {
                selectedItemID = saved.id
                selectionAnchorID = saved.id
            } else {
                selectedItemID = nil
                selectionAnchorID = nil
            }
            // Announced either way now: the message is where its Undo lives.
            announceUndoable(isArchived ? "“\(saved.title)” archived." : "“\(saved.title)” restored.")
        } catch {
            undoStep = previousUndo
            presentFailure("Couldn’t Save Changes", message: error.localizedDescription)
        }
    }

    // MARK: - Transient status message

    /// Short confirmation shown in the list footer — used when something succeeded but the
    /// result moved out of view, which otherwise looks like nothing happened.
    var lastActionMessage: String? {
        didSet {
            // A new message offers no Undo unless `announceUndoable` set it.
            statusUndoStepID = nil
            guard lastActionMessage != nil else { return }
            statusMessageDismissal?.cancel()
            statusMessageDismissal = Task { [weak self] in
                try? await Task.sleep(for: .seconds(4))
                guard !Task.isCancelled else { return }
                self?.lastActionMessage = nil
            }
        }
    }

    @ObservationIgnored private var statusMessageDismissal: Task<Void, Never>?

    private func buildEnvImportDraft(from string: String, suggestedTitle: String, parseIntoEntries: Bool) -> SecretItemDraft {
        if parseIntoEntries {
            makeEnvImportDraft(from: string, suggestedTitle: suggestedTitle)
        } else {
            makeEnvRawTextDraft(from: string, suggestedTitle: suggestedTitle)
        }
    }

    /// Parses `KEY=value` lines into separate fields; if nothing parses, keeps one multiline block.
    private func makeEnvImportDraft(from string: String, suggestedTitle: String) -> SecretItemDraft {
        let parsed = container.envImport.parse(string)
        let layout = EnvImportService.layout(of: string)
        let fieldDrafts: [FieldDraft]
        if parsed.entries.isEmpty {
            fieldDrafts = [
                FieldDraft(
                    key: "env",
                    label: ".env",
                    value: string,
                    kind: .multiline,
                    isSensitive: true,
                    isCopyable: true,
                    isMasked: true,
                    sortOrder: 0
                )
            ]
        } else {
            fieldDrafts = parsed.entries.enumerated().map { index, entry in
                FieldDraft(
                    key: entry.key,
                    label: entry.key,
                    value: entry.value,
                    kind: .text,
                    isSensitive: entry.isSensitive,
                    isCopyable: true,
                    isMasked: entry.isSensitive,
                    sortOrder: index
                )
            }
        }

        return SecretItemDraft(
            title: suggestedTitle,
            type: .envGroup,
            workspaceID: preferredWorkspaceID,
            environment: preferredEnvironment,
            // The file's comments are no longer flattened into one note. They stay in the layout,
            // where each one is still next to the variable it was written about, and the notes
            // box goes back to being for notes.
            notes: "",
            tags: [],
            isFavorite: false,
            fieldDrafts: fieldDrafts,
            templateID: templates.first(where: { $0.itemType == .envGroup })?.id,
            // Nothing to preserve when the file held no assignments — the single blob field is
            // the file — or when it was nothing but plain `KEY=value` lines.
            envLayout: parsed.entries.isEmpty || layout.isTrivial ? nil : layout
        )
    }

    /// Stores the entire file as a single multiline `.env` field (no parsing).
    private func makeEnvRawTextDraft(from string: String, suggestedTitle: String) -> SecretItemDraft {
        SecretItemDraft(
            title: suggestedTitle,
            type: .envGroup,
            workspaceID: preferredWorkspaceID,
            environment: preferredEnvironment,
            notes: "",
            tags: [],
            isFavorite: false,
            fieldDrafts: [
                FieldDraft(
                    key: "env",
                    label: ".env",
                    value: string,
                    kind: .multiline,
                    isSensitive: true,
                    isCopyable: true,
                    isMasked: true,
                    sortOrder: 0
                )
            ],
            templateID: templates.first(where: { $0.itemType == .envGroup })?.id
        )
    }

    private func maybeWarnForSensitiveCopy(isSensitive: Bool) {
        guard isSensitive, container.clipboard.shouldWarnAboutSensitiveCopy else { return }
        container.clipboard.markSensitiveCopyWarningShown()
        alertMessage = "Copied secrets go through the macOS system clipboard and can be read by clipboard managers or other apps while present."
    }

    var isViewingTrash: Bool {
        selectedDestination == .library(.recentlyDeleted)
    }

    private func matchesDestination(_ item: SecretItemEntity) -> Bool {
        switch selectedDestination {
        case let .library(section):
            return Self.matches(section: section, item: item)
        case let .workspace(id):
            // The type filter narrows within the workspace. It used to widen to the whole
            // vault while the header still named the workspace, so the title described a
            // scope the list was not showing.
            return item.workspace?.id == id && !item.isArchived
        case let .workspaceEnvironment(id, environment):
            return item.workspace?.id == id
                && !item.isArchived
                && WorkspaceEnvironment.matchKey(for: item.environmentValue.title)
                    == WorkspaceEnvironment.matchKey(for: environment)
        case let .tag(tag):
            return item.tags.contains(tag) && !item.isArchived
        case let .environment(environment):
            return item.environmentValue.title == environment && !item.isArchived
        }
    }

    /// Shared by the list filter and the sidebar badges so a count can never disagree with
    /// what clicking it shows.
    private static func matches(section: LibrarySection, item: SecretItemEntity) -> Bool {
        // A deleted item belongs to exactly one place. Checked first so no section has to
        // remember to exclude it.
        guard !item.isDeleted else { return section == .recentlyDeleted }
        switch section {
        case .allItems:
            return !item.isArchived
        case .favorites:
            return item.isFavorite && !item.isArchived
        // "Recent" used to be an exact copy of "All Items" with a different sort — same rows,
        // same badge. It now means what it says: things actually opened.
        case .recent:
            return !item.isArchived && item.lastAccessedAt != nil
        case .archived:
            return item.isArchived
        case .recentlyDeleted:
            return false
        }
    }

    private func matchesSearchAndType(_ item: SecretItemEntity) -> Bool {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        let typeMatch = selectedType == nil || item.type == selectedType
        guard !query.isEmpty else { return typeMatch }
        return typeMatch && matchesQuery(item, query: query)
    }

    /// Every whitespace-separated token has to match somewhere, so "postgres prod" narrows
    /// instead of matching either word.
    private func matchesQuery(_ item: SecretItemEntity, query: String) -> Bool {
        let tokens = query.split(whereSeparator: \.isWhitespace).map(String.init)
        guard !tokens.isEmpty else { return true }
        return tokens.allSatisfy { token in
            item.title.localizedCaseInsensitiveContains(token)
                || item.notes.localizedCaseInsensitiveContains(token)
                || item.tags.contains(where: { $0.localizedCaseInsensitiveContains(token) })
                || item.environmentValue.title.localizedCaseInsensitiveContains(token)
                || item.type.title.localizedCaseInsensitiveContains(token)
                || item.workspace?.name.localizedCaseInsensitiveContains(token) == true
                || item.fields.contains { field in
                    if field.labelSnapshot.localizedCaseInsensitiveContains(token) { return true }
                    // Non-sensitive values only: matching on a password or token would let the
                    // search box confirm a secret's contents without ever revealing it.
                    guard !field.isSensitive else { return false }
                    return field.plainValue.localizedCaseInsensitiveContains(token)
                }
        }
    }

    /// "Recent" is the one destination that defines its own order — it exists to answer
    /// "what did I just use?" — so it ignores the chosen sort. Everywhere else the sort is
    /// the owner's choice rather than a hard-coded A-Z.
    var effectiveSortOrder: ItemSortOrder {
        if case .library(.recent) = selectedDestination { return .recentlyUsed }
        return sortOrder
    }

    /// True where the destination fixes the order, so the sort control should say so rather
    /// than claim a setting that is not being applied.
    var isSortOrderFixedByDestination: Bool {
        if case .library(.recent) = selectedDestination { return true }
        return false
    }

    private func sortComparator(lhs: SecretItemEntity, rhs: SecretItemEntity) -> Bool {
        switch effectiveSortOrder {
        case .title:
            break
        case .recentlyUsed:
            // Never used sorts below everything used, rather than pretending it was used at
            // the epoch or at its edit date.
            let lhsDate = lhs.lastAccessedAt
            let rhsDate = rhs.lastAccessedAt
            if lhsDate != rhsDate {
                switch (lhsDate, rhsDate) {
                case let (l?, r?): return l > r
                case (_?, nil): return true
                case (nil, _?): return false
                default: break
                }
            }
        case .recentlyUpdated:
            if lhs.updatedAt != rhs.updatedAt { return lhs.updatedAt > rhs.updatedAt }
        case .newestFirst:
            if lhs.createdAt != rhs.createdAt { return lhs.createdAt > rhs.createdAt }
        }
        return compareByTitleThenWorkspace(lhs: lhs, rhs: rhs)
    }

    private func compareByTitleThenWorkspace(lhs: SecretItemEntity, rhs: SecretItemEntity) -> Bool {
        let titleComparison = lhs.title.localizedCaseInsensitiveCompare(rhs.title)
        if titleComparison != .orderedSame {
            return titleComparison == .orderedAscending
        }

        let lhsWorkspace = lhs.workspace?.name ?? ""
        let rhsWorkspace = rhs.workspace?.name ?? ""
        let workspaceComparison = lhsWorkspace.localizedCaseInsensitiveCompare(rhsWorkspace)
        if workspaceComparison != .orderedSame {
            return workspaceComparison == .orderedAscending
        }

        let environmentComparison = lhs.environmentValue.title.localizedCaseInsensitiveCompare(rhs.environmentValue.title)
        if environmentComparison != .orderedSame {
            return environmentComparison == .orderedAscending
        }

        return lhs.id.uuidString < rhs.id.uuidString
    }

    private func templateSortComparator(lhs: SecretFieldTemplateEntity, rhs: SecretFieldTemplateEntity) -> Bool {
        if lhs.isBuiltIn != rhs.isBuiltIn {
            return lhs.isBuiltIn && !rhs.isBuiltIn
        }
        let lhsPriority = templatePriority(for: lhs.itemType)
        let rhsPriority = templatePriority(for: rhs.itemType)
        if lhsPriority != rhsPriority {
            return lhsPriority < rhsPriority
        }
        return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
    }

    private func templatePriority(for type: SecretItemType) -> Int {
        switch type {
        case .generic:
            0
        case .websiteService:
            1
        case .apiCredential:
            2
        case .database:
            3
        case .serverSSH:
            4
        case .keyPair:
            4
        case .savedCommand:
            5
        case .s3Compatible:
            6
        case .envGroup:
            7
        case .customTemplate:
            8
        }
    }

    func suggestedEnvImportTitle(for url: URL) -> String {
        importedEnvTitle(from: url)
    }

    private func importedEnvTitle(from url: URL) -> String {
        let trimmedName = url.deletingPathExtension().lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedName.isEmpty {
            return trimmedName
        }
        return url.lastPathComponent
    }
}

@MainActor
@Observable
final class MenuBarViewModel {
    let vault: VaultViewModel

    init(vault: VaultViewModel) {
        self.vault = vault
    }

    private var lockState: VaultLockState { vault.container.sessionManager.lockState }
    private var isUnlocked: Bool { lockState == .unlocked }

    var quickItems: [SecretItemEntity] {
        // Belt and braces: the item list is emptied on lock anyway, but a title must never be
        // listed while locked even if that ever stops being true.
        guard isUnlocked else { return [] }
        return vault.items
            .filter { $0.isFavorite && !$0.isArchived }
            .filter { !quickFields(for: $0).isEmpty }
            .sorted {
                let lhsDate = $0.lastAccessedAt ?? $0.updatedAt
                let rhsDate = $1.lastAccessedAt ?? $1.updatedAt
                if lhsDate != rhsDate { return lhsDate > rhsDate }
                return $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
            }
            .prefix(Self.quickItemLimit)
            .map { $0 }
    }

    /// The items used most recently, newest first, from the same "last used" stamp the Recent
    /// list in the main window sorts by. Favourites are left out — every one of them, not only the
    /// ones that made the Favorites cut — so the menu never lists the same item twice and Recent is
    /// always about something you cannot already reach a line higher.
    var recentItems: [SecretItemEntity] {
        guard isUnlocked else { return [] }
        return vault.items
            .filter { !$0.isFavorite && !$0.isArchived && $0.lastAccessedAt != nil }
            .filter { !quickFields(for: $0).isEmpty }
            .sorted {
                let lhsDate = $0.lastAccessedAt ?? .distantPast
                let rhsDate = $1.lastAccessedAt ?? .distantPast
                if lhsDate != rhsDate { return lhsDate > rhsDate }
                return $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
            }
            .prefix(Self.recentItemLimit)
            .map { $0 }
    }

    /// Small on purpose: a menu taller than the screen scrolls, and a menu is for reaching
    /// something quickly. Anything further away is one search away in the command palette.
    static let quickItemLimit = 8
    static let recentItemLimit = 5

    /// What the Favorites section shows: titles and field labels, no values.
    var favoriteEntries: [MenuBarItemEntry] { quickItems.map(entry(for:)) }

    /// What the Recent section shows: titles and field labels, no values.
    var recentEntries: [MenuBarItemEntry] { recentItems.map(entry(for:)) }

    private func entry(for item: SecretItemEntity) -> MenuBarItemEntry {
        MenuBarItemEntry(id: item.id, title: Self.title(for: item), fields: quickFieldEntries(for: item))
    }

    static func title(for item: SecretItemEntity) -> String {
        if let workspace = item.workspace?.name {
            return "\(item.title) (\(workspace))"
        }
        return item.title
    }

    func quickFields(for item: SecretItemEntity) -> [FieldResolvedValue] {
        vault.resolvedFields(for: item)
            .filter(\.isCopyable)
            .filter { !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            // A malformed setup key would copy nothing and raise an alert on a window the menu
            // bar may not even have open, so it is left out rather than offered and broken.
            .filter { $0.kind != .totp || vault.oneTimeCodeConfiguration(for: $0) != nil }
    }

    // MARK: - Locked

    /// The one thing the menu offers while the vault is not open. Nil while it is.
    var lockedEntry: MenuBarLockedEntry? {
        switch lockState {
        case .unlocked:
            return nil
        case .setupRequired:
            return .openToSetUp
        case .locked:
            // Only when Touch ID is both available and turned on. Offering a button that can only
            // fail sends people to the main window anyway, a click later.
            let session = vault.container.sessionManager
            return vault.container.settings.biometricsEnabled && session.isBiometricAvailable
                ? .unlockWithTouchID
                : .openToUnlock
        }
    }

    var canUnlockWithBiometrics: Bool {
        vault.container.sessionManager.canAttemptBiometricUnlock
    }

    func unlockWithBiometrics() async {
        if await vault.container.sessionManager.unlockWithBiometrics() {
            vault.reload()
        }
    }

    /// Touch ID opened a version of the vault older than, or parallel to, the one this Mac last
    /// opened; the main window asks what to do with it.
    var isWaitingForVersionDecision: Bool {
        vault.container.sessionManager.pendingVersionDecision != nil
    }

    // MARK: - Commands

    /// The same rule as ⌘K and the global shortcut: not while locked, and not during setup.
    var canOpenCommandPalette: Bool {
        isUnlocked && !vault.isOnboardingPresented
    }

    var canLock: Bool { isUnlocked }

    /// Brings the main window forward and opens the palette in it — the menu bar's search.
    ///
    /// The palette is presented a run-loop turn later, like the global shortcut does, so the
    /// window has finished ordering in before it takes focus. `schedule` is only replaced in tests.
    func openCommandPalette(
        presentingMainWindow: () -> Void,
        schedule: (@escaping @MainActor () -> Void) -> Void = { work in
            DispatchQueue.main.async { MainActor.assumeIsolated { work() } }
        }
    ) {
        guard canOpenCommandPalette else { return }
        presentingMainWindow()
        schedule { [weak self] in
            guard let self, self.canOpenCommandPalette else { return }
            self.vault.presentCommandPalette()
        }
    }

    func lock() {
        guard canLock else { return }
        vault.container.sessionManager.lock()
    }

    /// What the menu shows for each field: no values, so an open menu holds no plaintext.
    func quickFieldEntries(for item: SecretItemEntity) -> [MenuBarQuickField] {
        quickFields(for: item).map {
            MenuBarQuickField(id: $0.id, label: $0.label, kind: $0.kind, isSensitive: $0.isSensitive)
        }
    }

    /// Copies through the view model rather than straight to the pasteboard.
    ///
    /// Copying from the menu bar used to bypass the first-time "this goes through the system
    /// clipboard" warning, and never stamped "last used" — so the menu bar's own
    /// most-recently-used ordering never actually moved.
    ///
    /// The value is looked up by id at the moment of the click, through the same lock-checked
    /// path as the command palette. The menu used to capture each field's plaintext when it was
    /// built and copy it unchecked, so a menu left open across a lock could still copy a secret.
    func copy(fieldID: UUID, fromItemID itemID: UUID) {
        guard vault.container.sessionManager.lockState == .unlocked,
              let item = vault.items.first(where: { $0.id == itemID }) else { return }
        // Clicks inside an open menu never reach the session's event monitor (menu tracking runs
        // its own event loop), so a copy from here has to count as activity by itself.
        vault.container.sessionManager.touchInteraction()
        vault.copyField(itemID: itemID, fieldID: fieldID)
        try? vault.container.itemRepository.recordItemAccess(item)
    }
}

/// A menu bar row: an item's title and the fields that can be copied from it — never a value.
struct MenuBarItemEntry: Identifiable, Equatable {
    let id: UUID
    let title: String
    let fields: [MenuBarQuickField]
}

/// What the menu offers in place of the item lists while the vault is not open.
enum MenuBarLockedEntry: Equatable {
    case unlockWithTouchID
    case openToUnlock
    case openToSetUp
}

/// A menu bar row's field: enough to label it and copy it by id, and deliberately no value.
struct MenuBarQuickField: Identifiable, Equatable {
    let id: UUID
    let label: String
    let kind: FieldKind
    let isSensitive: Bool
}
