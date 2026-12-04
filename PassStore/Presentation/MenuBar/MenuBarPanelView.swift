import AppKit
import SwiftUI

struct MenuBarPanelView: View {
    @Bindable var viewModel: MenuBarViewModel
    /// Supplied by the scene that owns `openWindow`; `NSApp.activate` alone cannot
    /// bring back the main window once the user has closed it.
    let onOpenMainWindow: () -> Void

    var body: some View {
        Group {
            if let lockedEntry = viewModel.lockedEntry {
                lockedContent(lockedEntry)
            } else {
                unlockedContent
            }

#if !PASSSTORE_APP_STORE
            if let update = PassStoreSparkleCoordinator.shared.availableUpdate {
                Divider()

                Button {
                    PassStoreSparkleCoordinator.shared.presentUpdateCheck()
                } label: {
                    Label(
                        update.isInformationOnly
                            ? "Update details available: \(update.displayVersion)"
                            : "Update available: \(update.displayVersion)",
                        systemImage: "arrow.down.circle"
                    )
                }
            }
#endif

            // "Open PassStore to Unlock" already is this entry while locked without Touch ID.
            if viewModel.lockedEntry != .openToUnlock, viewModel.lockedEntry != .openToSetUp {
                Divider()

                Button {
                    openMainWindow()
                } label: {
                    Label("Open PassStore", systemImage: "macwindow")
                }
            }

            // Works with the main window closed: Settings is a window of its own.
            Button {
                viewModel.vault.presentSettings()
            } label: {
                Label("Settings…", systemImage: "gearshape")
            }
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        onOpenMainWindow()
    }

    @ViewBuilder
    private func lockedContent(_ entry: MenuBarLockedEntry) -> some View {
        // Never a title while locked: the lists are not built at all.
        switch entry {
        case .unlockWithTouchID:
            Text("PassStore is locked.")

            // Unlocking used to require finding and opening the main window first, even when the
            // Mac could do it with a fingerprint.
            Button {
                Task {
                    await viewModel.unlockWithBiometrics()
                    // An older copy of the vault is the owner's call, asked in the main window.
                    if viewModel.isWaitingForVersionDecision { openMainWindow() }
                }
            } label: {
                Label("Unlock with Touch ID", systemImage: "touchid")
            }
            .disabled(!viewModel.canUnlockWithBiometrics)
        case .openToUnlock:
            Text("PassStore is locked.")

            Button {
                openMainWindow()
            } label: {
                Label("Open PassStore to Unlock", systemImage: "lock.open")
            }
        case .openToSetUp:
            Text("PassStore is not set up yet.")

            Button {
                openMainWindow()
            } label: {
                Label("Open PassStore to Set Up", systemImage: "macwindow")
            }
        }
    }

    /// A menu-style extra is an `NSMenu`: a text field in it cannot take keyboard focus reliably,
    /// so search is the command palette, one click away, rather than a field that half works.
    @ViewBuilder
    private var unlockedContent: some View {
        let favorites = viewModel.favoriteEntries
        let recents = viewModel.recentEntries

        Section("Favorites") {
            if favorites.isEmpty {
                Text("No favorites yet — star an item to reach it from here.")
            } else {
                ForEach(favorites) { entry in
                    row(for: entry)
                }
            }
        }

        if !recents.isEmpty {
            Section("Recent") {
                ForEach(recents) { entry in
                    row(for: entry)
                }
            }
        }

        Divider()

        Button {
            viewModel.openCommandPalette(presentingMainWindow: openMainWindow)
        } label: {
            Label("Open Command Palette…", systemImage: "magnifyingglass")
        }
        .disabled(!viewModel.canOpenCommandPalette)

        Button {
            viewModel.lock()
        } label: {
            Label("Lock Vault", systemImage: "lock.fill")
        }
        .disabled(!viewModel.canLock)
    }

    private func row(for entry: MenuBarItemEntry) -> some View {
        // Only the id is captured: the copy resolves the value when it happens.
        let itemID = entry.id
        return MenuBarItemRow(
            title: entry.title,
            fields: entry.fields,
            onCopy: { fieldID in
                viewModel.copy(fieldID: fieldID, fromItemID: itemID)
            }
        )
    }
}

private struct MenuBarItemRow: View {
    let title: String
    let fields: [MenuBarQuickField]
    let onCopy: (UUID) -> Void

    var body: some View {
        Menu(title) {
            ForEach(fields) { field in
                Button {
                    onCopy(field.id)
                } label: {
                    Label(field.label, systemImage: Self.glyph(for: field))
                }
            }
        }
    }

    /// A one-time code copies six digits rather than what is stored, so it should not look like
    /// every other locked value in the list.
    private static func glyph(for field: MenuBarQuickField) -> String {
        if field.kind == .totp { return "clock.badge.checkmark" }
        return field.isSensitive ? "lock.doc" : "doc.on.doc"
    }
}
