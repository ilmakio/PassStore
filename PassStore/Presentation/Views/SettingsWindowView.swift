import SwiftUI

/// The content of the `Settings` scene.
///
/// The panes are built only while the vault is open and setup is over (`settingsAvailability`).
/// Locking replaces them with a placeholder, so whatever a pane had presented — changing the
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

    @ViewBuilder
    private var content: some View {
        switch viewModel.settingsAvailability {
        case .available:
            AppSettingsView(settings: viewModel.container.settings, viewModel: viewModel)
                .id(viewModel.lockGeneration)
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
        .frame(minWidth: 560, idealWidth: 720, maxWidth: 1200, minHeight: 420, idealHeight: 600, maxHeight: 1000)
        .accessibilityIdentifier("settings-unavailable")
    }
}
