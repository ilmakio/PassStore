import Foundation

/// The tabs of the Settings window, in toolbar order. The App Store variant ships no
/// PassStore Agent, so it has no Terminal tab.
enum SettingsTab: String, CaseIterable, Hashable, Identifiable {
    case general
    case data
    case templates
    #if !PASSSTORE_APP_STORE
    case terminal
    #endif

    var id: String { rawValue }

    var title: String {
        switch self {
        case .general: "General"
        case .data: "Data"
        case .templates: "Templates"
        #if !PASSSTORE_APP_STORE
        case .terminal: "Terminal"
        #endif
        }
    }

    var systemImage: String {
        switch self {
        case .general: "gearshape"
        case .data: "externaldrive"
        case .templates: "square.on.square"
        #if !PASSSTORE_APP_STORE
        case .terminal: "terminal"
        #endif
        }
    }
}

/// What the Settings window may show right now.
///
/// Settings is its own window, so it does not sit behind the lock screen the way the old sheet
/// sat on top of the main window. Nearly every pane reads the open vault — the master password,
/// the sharing key and contacts, where the vault lives, previous values, templates — so the
/// window shows its panes only while the vault is open and setup is over, and a placeholder
/// otherwise. Locking swaps the panes out, which also takes down anything they presented
/// (change password, sharing key, erase vault…) along with the drafts those held.
enum SettingsAvailability: Equatable {
    case available
    case locked
    case setupRequired
}

extension VaultViewModel {
    var settingsAvailability: SettingsAvailability {
        let lockState = container.sessionManager.lockState
        if lockState == .setupRequired || isOnboardingPresented { return .setupRequired }
        guard lockState == .unlocked else { return .locked }
        return .available
    }

    /// Opens the Settings window, or brings it forward, on `tab` when one is given.
    ///
    /// Every entry point — the app menu's Settings… (⌘,), the command palette, the menu bar
    /// panel — comes through here, so each lands on the same window and the same tab rules.
    func presentSettings(_ tab: SettingsTab? = nil) {
        if let tab { settingsTab = tab }
        opensSettingsWindow()
    }

    /// Called by the window tracker as the Settings window gains or loses key status.
    func settingsWindowKeyStatusChanged(isKey: Bool) {
        guard isSettingsWindowKey != isKey else { return }
        isSettingsWindowKey = isKey
    }

    /// Called when the Settings window closes. An alert that was routed to it moves back to
    /// the main window instead of waiting, unseen, on a window that is gone.
    func settingsWindowDidClose() {
        isSettingsWindowKey = false
        alertPresentsInSettings = false
    }
}
