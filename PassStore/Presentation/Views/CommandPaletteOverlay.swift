import AppKit
import SwiftUI

struct CommandPaletteEntry: Identifiable {
    let id: String
    let title: String
    let subtitle: String?
    let keywords: [String]
    let isEnabled: Bool
    /// Nudges frequently useful rows up when scores tie. Higher sorts first.
    var priority: Int = 0
    let perform: () -> Void

    func matches(query: String) -> Bool {
        score(for: query) != nil
    }

    /// Relevance score, or nil when the entry does not match at all.
    ///
    /// The palette used to do one flat `contains` over title + subtitle + keywords, which
    /// meant an item matching on an obscure tag ranked exactly as high as one whose name you
    /// had just typed in full. Prefix and word-start matches now win.
    func score(for query: String) -> Int? {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return priority }

        let lowerTitle = title.lowercased()
        var best: Int?

        func consider(_ candidate: Int) {
            best = max(best ?? Int.min, candidate)
        }

        if lowerTitle == trimmed { consider(1000) }
        if lowerTitle.hasPrefix(trimmed) { consider(800) }
        if lowerTitle.split(separator: " ").contains(where: { $0.hasPrefix(trimmed) }) { consider(600) }
        if lowerTitle.contains(trimmed) { consider(400) }
        if let subtitle, subtitle.lowercased().contains(trimmed) { consider(250) }
        if keywords.contains(where: { $0.lowercased().hasPrefix(trimmed) }) { consider(200) }
        if keywords.contains(where: { $0.lowercased().contains(trimmed) }) { consider(120) }
        // Last resort: letters in order, so "pgpr" still finds "Postgres Prod".
        if Self.matchesSubsequence(trimmed, in: lowerTitle) { consider(60) }

        guard let best else { return nil }
        return best + priority
    }

    private static func matchesSubsequence(_ needle: String, in haystack: String) -> Bool {
        var iterator = haystack.makeIterator()
        for character in needle {
            var found = false
            while let next = iterator.next() {
                if next == character { found = true; break }
            }
            guard found else { return false }
        }
        return true
    }
}

struct CommandPaletteOverlay: View {
    @Bindable var viewModel: VaultViewModel
    @FocusState private var searchFocused: Bool
    @State private var selectedIndex: Int = 0
    @State private var escapeKeyMonitor: Any?

    /// Built once per presentation rather than on every keystroke.
    ///
    /// The entry list contains one row per item plus one per workspace, each with its own
    /// closure — rebuilding all of that on every character typed was pure waste.
    @State private var allEntries: [CommandPaletteEntry] = []

    private var filteredEntries: [CommandPaletteEntry] {
        let query = viewModel.commandPaletteQuery
        return allEntries
            .compactMap { entry -> (entry: CommandPaletteEntry, score: Int)? in
                guard let score = entry.score(for: query) else { return nil }
                return (entry, score)
            }
            .sorted { lhs, rhs in
                if lhs.score != rhs.score { return lhs.score > rhs.score }
                return lhs.entry.title.localizedCaseInsensitiveCompare(rhs.entry.title) == .orderedAscending
            }
            .map(\.entry)
    }

    var body: some View {
        ZStack {
            Button {
                viewModel.dismissCommandPalette()
            } label: {
                Color.black.opacity(0.35)
                    .ignoresSafeArea()
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("command-palette-scrim")
            .accessibilityLabel("Dismiss command palette")

            VStack(spacing: 0) {
                TextField("Search commands and items…", text: $viewModel.commandPaletteQuery)
                    .textFieldStyle(.plain)
                    .font(.body)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 12)
                    .accessibilityIdentifier("command-palette-search")
                    .focused($searchFocused)
                    .onSubmit {
                        runSelectedEntry()
                    }
                    .onKeyPress(.upArrow) {
                        moveSelection(-1)
                        return .handled
                    }
                    .onKeyPress(.downArrow) {
                        moveSelection(1)
                        return .handled
                    }
                    .onKeyPress(.escape) {
                        viewModel.dismissCommandPalette()
                        return .handled
                    }
                    .onChange(of: viewModel.commandPaletteQuery) { _, _ in
                        clampSelection()
                    }

                Divider()

                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            if filteredEntries.isEmpty {
                                Text("No matches")
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 20)
                            } else {
                                ForEach(Array(filteredEntries.enumerated()), id: \.element.id) { index, entry in
                                    paletteRow(entry: entry, index: index)
                                        .id(entry.id)
                                }
                            }
                        }
                        .padding(.vertical, 6)
                    }
                    .frame(maxHeight: 320)
                    .accessibilityIdentifier("command-palette-list")
                    .onChange(of: selectedIndex) { _, newValue in
                        guard newValue >= 0, newValue < filteredEntries.count else { return }
                        proxy.scrollTo(filteredEntries[newValue].id, anchor: .center)
                    }
                }
            }
            .frame(width: 520)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .strokeBorder(.separator.opacity(0.45), lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.2), radius: 24, y: 12)
        }
        .onAppear {
            allEntries = viewModel.makeCommandPaletteEntries()
            clampSelection()
            searchFocused = true
            escapeKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
                guard event.keyCode == 53 else { return event }
                viewModel.dismissCommandPalette()
                return nil
            }
        }
        .onDisappear {
            if let escapeKeyMonitor {
                NSEvent.removeMonitor(escapeKeyMonitor)
            }
            escapeKeyMonitor = nil
            // Entry titles/keywords can contain secret item metadata; actions also capture
            // the view model. Release all of it as soon as the overlay closes.
            allEntries = []
        }
        .onExitCommand {
            viewModel.dismissCommandPalette()
        }
    }

    @ViewBuilder
    private func paletteRow(entry: CommandPaletteEntry, index: Int) -> some View {
        let isSelected = index == selectedIndex
        Button {
            run(entry: entry)
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(entry.title)
                        .foregroundStyle(entry.isEnabled ? .primary : .tertiary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    if let subtitle = entry.subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(isSelected ? Color.vaultAccent.opacity(0.18) : Color.clear)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!entry.isEnabled)
    }

    private func moveSelection(_ delta: Int) {
        let rows = filteredEntries
        guard !rows.isEmpty, rows.contains(where: \.isEnabled) else { return }
        var next = selectedIndex
        var attempts = 0
        repeat {
            next = (next + delta + rows.count) % rows.count
            attempts += 1
            if attempts > rows.count { return }
        } while !rows[next].isEnabled
        selectedIndex = next
    }

    private func clampSelection() {
        let rows = filteredEntries
        guard !rows.isEmpty else {
            selectedIndex = 0
            return
        }
        if let firstEnabled = rows.firstIndex(where: \.isEnabled) {
            if selectedIndex >= rows.count || !rows[selectedIndex].isEnabled {
                selectedIndex = firstEnabled
            }
        } else {
            selectedIndex = 0
        }
    }

    private func runSelectedEntry() {
        guard selectedIndex >= 0, selectedIndex < filteredEntries.count else { return }
        let entry = filteredEntries[selectedIndex]
        run(entry: entry)
    }

    private func run(entry: CommandPaletteEntry) {
        guard entry.isEnabled else { return }
        entry.perform()
    }
}

extension VaultViewModel {
    func makeCommandPaletteEntries() -> [CommandPaletteEntry] {
        let canClipboard = selectedItem != nil && container.sessionManager.lockState == .unlocked
        let canConnectionString = canClipboard && selectedItem?.type == .database

        func wrap(_ action: @escaping () -> Void) -> () -> Void {
            {
                self.dismissCommandPalette()
                action()
            }
        }

        let staticCommands: [CommandPaletteEntry] = [
            .init(
                id: "cmd.newItem",
                title: "New Secret Item…",
                subtitle: "Shortcut: ⌘N",
                keywords: ["new", "add", "create", "item"],
                isEnabled: true,
                perform: wrap { self.activeSheet = .newItemFlow }
            ),
            .init(
                id: "cmd.newWorkspaceFromFolder",
                title: "New Workspace from Folder…",
                subtitle: "Names it after the folder and finds its .env files",
                keywords: ["workspace", "folder", "project", "repository", "repo", "import"],
                isEnabled: container.sessionManager.lockState == .unlocked,
                perform: wrap { Task { await self.beginWorkspaceFromFolder() } }
            ),
            .init(
                id: "cmd.newWorkspace",
                title: "New Empty Workspace…",
                subtitle: nil,
                keywords: ["workspace", "folder"],
                isEnabled: true,
                perform: wrap { self.activeSheet = .newWorkspace }
            ),
            .init(
                id: "cmd.importEnvFile",
                title: "Import .env File…",
                subtitle: "Creates an item linked to that file",
                keywords: ["import", "env", "dotenv", "file", "link"],
                isEnabled: container.sessionManager.lockState == .unlocked,
                priority: 10,
                perform: wrap { self.importEnvFileCreatingItem() }
            ),
            .init(
                id: "cmd.importExport",
                title: "Restore Backup…",
                subtitle: nil,
                keywords: ["import", "restore", "backup", "encrypted", "pstore"],
                isEnabled: true,
                perform: wrap { self.activeSheet = .importEncryptedExport }
            ),
            .init(
                id: "cmd.export",
                title: "Export Backup…",
                subtitle: nil,
                keywords: ["export", "backup", "encrypted", "pstore"],
                isEnabled: true,
                perform: wrap { self.activeSheet = .export }
            ),
            .init(
                id: "cmd.copyEnv",
                title: "Copy as .env",
                subtitle: "Keeps the file's comments and formatting",
                keywords: ["copy", "clipboard", "env", "comments", "original"],
                isEnabled: canClipboard,
                perform: wrap { self.copyEnv() }
            ),
            .init(
                id: "cmd.copyEnvValuesOnly",
                title: "Copy as .env (Values Only)",
                subtitle: "Keys and values, no comments",
                keywords: ["copy", "clipboard", "env", "values", "keys"],
                isEnabled: canClipboard,
                perform: wrap { self.copyEnvValuesOnly() }
            ),
            .init(
                id: "cmd.copyJSON",
                title: "Copy as JSON",
                subtitle: nil,
                keywords: ["copy", "clipboard", "json"],
                isEnabled: canClipboard,
                perform: wrap { self.copyJSON() }
            ),
            .init(
                id: "cmd.copyConnection",
                title: "Copy Connection String",
                subtitle: nil,
                keywords: ["copy", "database", "connection", "uri"],
                isEnabled: canConnectionString,
                perform: wrap { self.copyConnectionString() }
            ),
            .init(
                id: "cmd.generatePassword",
                title: "Password Generator…",
                subtitle: nil,
                keywords: ["generate", "password", "random", "strong", "generator"],
                isEnabled: true,
                perform: wrap { self.activeSheet = .passwordGenerator }
            ),
            .init(
                id: "cmd.generateKeyPair",
                title: "Generate Key Pair…",
                subtitle: "Ed25519 for SSH, or a post-quantum key",
                keywords: ["generate", "key", "pair", "ssh", "ed25519", "post-quantum", "ml-dsa", "ml-kem", "x-wing"],
                isEnabled: canGenerateKeyPair,
                perform: wrap { self.beginKeyPairGeneration() }
            ),
            .init(
                id: "cmd.vaultHealth",
                title: "Vault Health…",
                subtitle: "Find reused, weak and stale secrets",
                keywords: ["check", "health", "audit", "security", "reused", "weak", "stale", "duplicate"],
                isEnabled: container.sessionManager.lockState == .unlocked,
                perform: wrap { self.activeSheet = .vaultHealth }
            ),
            .init(
                id: "cmd.settings",
                title: "Settings…",
                subtitle: nil,
                keywords: ["preferences", "options"],
                isEnabled: true,
                perform: wrap { self.isSettingsPresented = true }
            ),
            .init(
                id: "cmd.lock",
                title: "Lock Vault",
                subtitle: nil,
                keywords: ["lock", "secure"],
                isEnabled: container.sessionManager.lockState == .unlocked,
                perform: wrap { self.container.sessionManager.lock() }
            )
        ]

        var dynamic: [CommandPaletteEntry] = []

        // The menus' item and vault commands, offered only where they would do something: a
        // palette row that can only be greyed out is a row in the way of the one you wanted.
        let itemCommandKeywords: [ItemCommand: [String]] = [
            .edit: ["edit", "change", "modify", "item"],
            .duplicate: ["duplicate", "copy", "clone", "item"],
            .toggleFavorite: ["favorite", "favourite", "star", "pin"],
            .toggleArchive: ["archive", "restore", "hide"],
            .moveToRecentlyDeleted: ["delete", "remove", "trash", "recently deleted"]
        ]
        // Several highlighted rows have no one name to show under the command.
        let itemCommandSubtitle = itemCommandTargets(fromPalette: true).count == 1 ? selectedItem?.title : nil
        for command in ItemCommand.allCases where canPerform(command, fromPalette: true) {
            dynamic.append(
                .init(
                    id: "cmd.item.\(command)",
                    title: title(for: command, fromPalette: true),
                    subtitle: itemCommandSubtitle,
                    keywords: itemCommandKeywords[command] ?? [],
                    isEnabled: true,
                    perform: wrap { self.perform(command) }
                )
            )
        }

        let isUnlocked = container.sessionManager.lockState == .unlocked
        if isUnlocked, let item = selectedItem {
            let itemID = item.id
            dynamic.append(
                .init(
                    id: "cmd.itemHistory",
                    title: "Item History…",
                    subtitle: item.title,
                    keywords: ["history", "changes", "audit", "previous", "versions"],
                    isEnabled: true,
                    perform: wrap { self.activeSheet = .itemHistory(itemID) }
                )
            )
            if item.linkedFile != nil {
                dynamic.append(
                    .init(
                        id: "cmd.updateFromLinkedFile",
                        title: "Update from Linked File",
                        subtitle: item.linkedFile?.fileName,
                        keywords: ["update", "reload", "sync", "pull", "linked", "file", "env"],
                        isEnabled: true,
                        perform: wrap { self.updateSelectedItemFromLinkedFile() }
                    )
                )
            }
        }
        if isUnlocked {
            dynamic.append(
                .init(
                    id: "cmd.scanFolder",
                    title: "Scan a Folder for Secrets…",
                    subtitle: "Find stored secrets written into files",
                    keywords: ["scan", "leak", "leaked", "folder", "search", "secrets"],
                    isEnabled: true,
                    perform: wrap { self.scanFolderForLeakedSecrets() }
                )
            )
            dynamic.append(
                .init(
                    id: "cmd.importDeveloperTools",
                    title: "Import from Developer Tools…",
                    subtitle: nil,
                    keywords: ["import", "developer", "tools", "credentials", "cli"],
                    isEnabled: true,
                    perform: wrap { self.importDeveloperCredentials() }
                )
            )
        }

        for workspace in workspaces.sorted(by: { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }) {
            let workspaceID = workspace.id
            let id = workspaceID.uuidString
            dynamic.append(
                .init(
                    id: "go.workspace.\(id)",
                    title: "Go to \(workspace.name)",
                    subtitle: "Workspace",
                    keywords: ["workspace", "folder", workspace.name],
                    isEnabled: true,
                    perform: wrap {
                        self.selectDestination(.workspace(workspaceID))
                        self.setSelectedType(nil)
                    }
                )
            )

            if canCompareEnvironments(inWorkspace: workspaceID) {
                dynamic.append(
                    .init(
                        id: "compare.workspace.\(id)",
                        title: "Keys Across Environments — \(workspace.name)",
                        subtitle: "What each environment defines, and what it is missing",
                        keywords: ["compare", "diff", "matrix", "missing", "keys", "environments", workspace.name],
                        isEnabled: true,
                        perform: wrap { self.activeSheet = .environmentMatrix(workspaceID) }
                    )
                )
            }

            // One entry per environment, so "acme prod" reaches that project's production
            // secrets directly instead of the workspace and then a second gesture.
            for environment in offeredEnvironments(inWorkspace: workspaceID) {
                let title = environment.title
                dynamic.append(
                    .init(
                        id: "go.workspace.\(id).environment.\(environment.matchKey)",
                        title: "Go to \(workspace.name) › \(title)",
                        subtitle: "Environment",
                        keywords: ["workspace", "environment", workspace.name, title],
                        isEnabled: true,
                        perform: wrap {
                            self.selectDestination(.workspaceEnvironment(workspaceID, title))
                            self.setSelectedType(nil)
                        }
                    )
                )
            }
        }

        for item in items.sorted(by: { lhs, rhs in
            let t = lhs.title.localizedCaseInsensitiveCompare(rhs.title)
            if t != .orderedSame { return t == .orderedAscending }
            return lhs.id.uuidString < rhs.id.uuidString
        }) {
            let itemID = item.id
            let id = itemID.uuidString
            let subtitleParts = [item.type.title, item.workspace?.name].compactMap { $0 }
            dynamic.append(
                .init(
                    id: "open.item.\(id)",
                    title: item.title,
                    subtitle: subtitleParts.joined(separator: " · "),
                    keywords: ["open", "item", item.type.title] + item.tags + [item.environmentValue.title],
                    isEnabled: true,
                    // Items outrank commands: the palette is mostly used to reach a secret.
                    priority: 40,
                    perform: wrap { self.selectItem(id: itemID) }
                )
            )

            // Copying a single field used to mean: open the palette, open the item, move to
            // the detail pane, then copy. The palette can just do it.
            if let primary = primaryCopyField(for: item) {
                let fieldID = primary.id
                dynamic.append(
                    .init(
                        id: "copy.field.\(id).\(primary.key)",
                        title: "Copy \(primary.label) — \(item.title)",
                        subtitle: subtitleParts.joined(separator: " · "),
                        keywords: ["copy", "clipboard", primary.label, item.title] + item.tags,
                        isEnabled: true,
                        priority: 20,
                        perform: wrap { self.copyField(itemID: itemID, fieldID: fieldID) }
                    )
                )
            }

            // A one-time code is wanted at a very specific moment — the login form is already
            // open and waiting — which is exactly when reaching for the palette beats navigating
            // to the item.
            if let code = oneTimeCodeField(for: item) {
                let fieldID = code.id
                dynamic.append(
                    .init(
                        id: "copy.onetimecode.\(id).\(code.key)",
                        title: "Copy One-Time Code — \(item.title)",
                        subtitle: subtitleParts.joined(separator: " · "),
                        keywords: ["copy", "code", "otp", "totp", "2fa", "two-factor", "authenticator", item.title] + item.tags,
                        isEnabled: true,
                        priority: 25,
                        perform: wrap { self.copyOneTimeCode(itemID: itemID, fieldID: fieldID) }
                    )
                )
            }
        }

        return staticCommands + dynamic
    }
}
