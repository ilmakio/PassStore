import AppKit
import SwiftUI

struct MenuBarPanelView: View {
    @Bindable var viewModel: MenuBarViewModel
    /// Supplied by the scene that owns `openWindow`; `NSApp.activate` alone cannot
    /// bring back the main window once the user has closed it.
    let onOpenMainWindow: () -> Void

    private var isLocked: Bool {
        viewModel.vault.container.sessionManager.lockState != .unlocked
    }

    var body: some View {
        Group {
            if isLocked {
                lockedContent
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

            Divider()

            Button {
                NSApp.activate(ignoringOtherApps: true)
                onOpenMainWindow()
            } label: {
                Label("Open Main Window", systemImage: "macwindow")
            }

            // Works with the main window closed: Settings is a window of its own.
            Button {
                viewModel.vault.presentSettings()
            } label: {
                Label("Settings…", systemImage: "gearshape")
            }
        }
    }

    @ViewBuilder
    private var lockedContent: some View {
        Text("PassStore is locked.")

        // Unlocking used to require finding and opening the main window first, even when the
        // Mac could do it with a fingerprint.
        if viewModel.canUnlockWithBiometrics {
            Button {
                Task { await viewModel.unlockWithBiometrics() }
            } label: {
                Label("Unlock with Touch ID", systemImage: "touchid")
            }
        }
    }

    @ViewBuilder
    private var unlockedContent: some View {
        if viewModel.quickItems.isEmpty {
            Text("No favorites yet — star an item to reach it from here.")
        } else {
            ForEach(viewModel.quickItems, id: \.id) { item in
                // Only the id is captured: the copy resolves the value when it happens.
                let itemID = item.id
                MenuBarItemRow(
                    title: MenuBarItemRow.title(for: item),
                    fields: viewModel.quickFieldEntries(for: item),
                    onCopy: { fieldID in
                        viewModel.copy(fieldID: fieldID, fromItemID: itemID)
                    }
                )
            }
        }

        Divider()

        Button {
            viewModel.vault.container.sessionManager.lock()
        } label: {
            Label("Lock Vault", systemImage: "lock.fill")
        }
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

    static func title(for item: SecretItemEntity) -> String {
        if let workspace = item.workspace?.name {
            return "\(item.title) (\(workspace))"
        }
        return item.title
    }
}
