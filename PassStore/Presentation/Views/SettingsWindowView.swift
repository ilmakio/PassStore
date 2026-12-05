import SwiftUI

/// The content of the `Settings` scene.
///
/// The panes are built only while the vault is open and setup is over (`settingsAvailability`).
/// Locking replaces each one with a placeholder, so whatever a pane had presented — changing the
/// master password, the sharing key, contacts, erasing the vault — goes with it, drafts
/// included, the same way dismissing the old Settings sheet took them down. The panes are also
/// rebuilt per unlock (`lockGeneration`), so nothing typed before a lock is waiting after it.
struct SettingsWindowView: View {
    @Bindable var viewModel: VaultViewModel

    var body: some View {
        content
            .background(SettingsWindowMarker().frame(width: 0, height: 0))
            .alert(viewModel.alertTitle ?? "PassStore", isPresented: Binding(
                get: { viewModel.alertMessage != nil && viewModel.alertPresentsInSettings },
                set: { if !$0 { viewModel.alertMessage = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(viewModel.alertMessage ?? "")
            }
    }

    /// Always the tab view, whatever the vault's state. Swapping the tab view itself in and out
    /// (for the locked placeholder, or with `.id` on every unlock) left the Settings window's
    /// toolbar with one blank tab: SwiftUI builds that toolbar once for the window and does not
    /// rebuild it when the root view changes. The tabs stay; what each tab shows changes.
    private var content: some View {
        AppSettingsView(settings: viewModel.container.settings, viewModel: viewModel)
    }
}

/// What one Settings tab shows: its pane while the vault is open, otherwise the placeholder.
///
/// The pane is rebuilt per unlock (`lockGeneration`), so nothing typed before a lock is waiting
/// after it, and locking tears it down along with anything it presented.
struct SettingsPaneGate<Pane: View>: View {
    let availability: SettingsAvailability
    let lockGeneration: Int
    @ViewBuilder let pane: () -> Pane

    var body: some View {
        switch availability {
        case .available:
            pane().id(lockGeneration)
        case .locked:
            SettingsUnavailablePlaceholder(
                title: "PassStore Is Locked",
                message: "Unlock PassStore to change its settings.",
                systemImage: "lock.fill",
                actionTitle: "Unlock PassStore…"
            )
        case .setupRequired:
            SettingsUnavailablePlaceholder(
                title: "Finish Setting Up",
                message: "Settings become available once PassStore has a vault.",
                systemImage: "sparkles",
                actionTitle: "Continue Setup…"
            )
        }
    }
}

/// What the Settings window shows while there is no open vault behind it.
private struct SettingsUnavailablePlaceholder: View {
    let title: String
    let message: String
    let systemImage: String
    let actionTitle: String

    var body: some View {
        VaultEmptyState(title: title, message: message, systemImage: systemImage) {
            // The lock screen and setup both live in the main window.
            Button(actionTitle) { MainWindowPresenter.present() }
                .buttonStyle(VaultButtonStyle(.primary))
                .accessibilityIdentifier("settings-unavailable-open-main-window")
        }
        .frame(minWidth: 520, idealWidth: 580, maxWidth: 1200, minHeight: 480, idealHeight: 720, maxHeight: 1400)
        .accessibilityIdentifier("settings-unavailable")
    }
}
