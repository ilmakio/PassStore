import Foundation

/// The things you do to the selected item, as one set of commands.
///
/// The menu bar, the keyboard and the command palette all reach the same entry points through
/// here, so each command is available — and named — the same way wherever it is offered. Before
/// this, editing, duplicating, favouriting, archiving and deleting existed only as buttons and
/// context-menu entries, with no shortcut and no way to tell from the menu bar that they existed.
enum ItemCommand: CaseIterable {
    case edit
    case duplicate
    case toggleFavorite
    case toggleArchive
    case moveToRecentlyDeleted
}

extension VaultViewModel {
    /// What an item command would act on: the multi-selection when there is one, otherwise the
    /// selected row.
    ///
    /// Empty whenever acting on the selection would be wrong — a locked vault, setup on screen,
    /// a sheet up in front of the list, or the Settings window in front. The palette passes `fromPalette` because it is itself
    /// on screen while it decides what to offer, and closes before the command runs.
    func itemCommandTargets(fromPalette: Bool = false) -> [SecretItemEntity] {
        guard container.sessionManager.lockState == .unlocked,
              !isOnboardingPresented,
              activeSheet == nil,
              !isSettingsWindowKey,
              fromPalette || !isCommandPalettePresented else { return [] }
        if isMultiSelecting { return multiSelectedItems }
        return selectedItem.map { [$0] } ?? []
    }

    func canPerform(_ command: ItemCommand, fromPalette: Bool = false) -> Bool {
        let targets = itemCommandTargets(fromPalette: fromPalette)
        guard !targets.isEmpty else { return false }
        switch command {
        case .moveToRecentlyDeleted:
            return true
        case .edit, .duplicate, .toggleFavorite:
            // Nothing applies to something in the trash except putting it back or destroying it.
            return !targets.contains(where: \.isDeleted)
        case .toggleArchive:
            guard !targets.contains(where: \.isDeleted) else { return false }
            // Several at once can only be archived: there is no bulk "restore from archive".
            return targets.count == 1 || !targets.contains(where: \.isArchived)
        }
    }

    /// The command's name for the current selection, shared by the menu bar and the palette.
    func title(for command: ItemCommand, fromPalette: Bool = false) -> String {
        let targets = itemCommandTargets(fromPalette: fromPalette)
        let count = targets.count
        let isMultiple = count > 1
        switch command {
        case .edit:
            return isMultiple ? "Edit \(count) Items…" : "Edit Item"
        case .duplicate:
            return isMultiple ? "Duplicate \(count) Items" : "Duplicate"
        case .toggleFavorite:
            let allFavorites = !targets.isEmpty && targets.allSatisfy(\.isFavorite)
            return allFavorites ? "Remove from Favorites" : "Add to Favorites"
        case .toggleArchive:
            if !isMultiple, targets.first?.isArchived == true { return "Restore from Archive" }
            return isMultiple ? "Archive \(count) Items" : "Archive"
        case .moveToRecentlyDeleted:
            if targets.contains(where: \.isDeleted) {
                return isMultiple ? "Delete \(count) Items Forever…" : "Delete Forever…"
            }
            return isMultiple ? "Move \(count) Items to Recently Deleted" : "Move to Recently Deleted"
        }
    }

    /// Runs `command` against the current selection, through the same calls the context menu,
    /// the selection bar and the detail toolbar make.
    func perform(_ command: ItemCommand) {
        // Lenient about the palette: it has already closed by the time an entry runs, and a
        // menu item is disabled while it is open anyway.
        guard canPerform(command, fromPalette: true) else { return }
        let targets = itemCommandTargets(fromPalette: true)
        let isMultiple = targets.count > 1

        switch command {
        case .edit:
            if isMultiple {
                activeSheet = .bulkEdit
            } else if let item = targets.first {
                edit(item)
            }
        case .duplicate:
            if isMultiple {
                bulkDuplicate()
            } else if let item = targets.first {
                duplicate(item)
            }
        case .toggleFavorite:
            if isMultiple {
                if targets.allSatisfy(\.isFavorite) { bulkRemoveFavorite() } else { bulkAddFavorite() }
            } else if let item = targets.first {
                toggleFavorite(for: item)
            }
        case .toggleArchive:
            if isMultiple {
                bulkArchive()
            } else if let item = targets.first {
                item.isArchived ? restore(item) : archive(item)
            }
        case .moveToRecentlyDeleted:
            // Straight to Recently Deleted with Undo offered; only items already there ask first.
            requestDeletion(of: targets)
        }
    }

    /// Return on the list opens the selected row in the editor.
    ///
    /// Returns false — leaving the key to whoever else wants it — for a multi-selection, where
    /// Return opening a bulk edit of everything highlighted would be a surprise.
    @discardableResult
    func editSelectionFromKeyboard() -> Bool {
        guard canEditSingleItem else { return false }
        perform(.edit)
        return true
    }

    /// True when Edit would open one item in the editor, rather than a bulk edit or nothing.
    var canEditSingleItem: Bool {
        itemCommandTargets().count == 1 && canPerform(.edit)
    }

    /// "Copy Password" copied whatever the item's primary field was — more often an API key or
    /// a token than a password. The command is now named after what it actually copies.
    var primaryCopyCommandTitle: String {
        guard let selectedItem, let field = primaryCopyField(for: selectedItem) else {
            return "Copy Secret"
        }
        let label = field.label.trimmingCharacters(in: .whitespacesAndNewlines)
        return label.isEmpty ? "Copy Secret" : "Copy \(label)"
    }

    /// Shows an error under a title that says what failed, instead of the app's name.
    func presentFailure(_ title: String, message: String) {
        alertTitle = title
        alertMessage = message
    }
}
