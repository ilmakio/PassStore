import AppKit
import PassStoreAgentCore

/// Opens the app the agent lives in, in the background (X4): not activated, not added to the
/// recent items, and marked as a background request so it starts without its window. The URL is
/// the agent's own bundle, found at start; nothing in a message can change it.
///
/// The agent is sandboxed, so LaunchServices ignores launch arguments it passes: the request is
/// marked in the opening Apple event (`BackgroundRequestEvent`), which the app reads before
/// SwiftUI decides whether to show the window.
struct WorkspaceAppLauncher: AgentAppLaunching {
    let appURL: URL

    func openApp(completion: @escaping @Sendable (Bool) -> Void) {
        let appURL = appURL
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                let configuration = NSWorkspace.OpenConfiguration()
                configuration.activates = false
                configuration.addsToRecentItems = false
                configuration.createsNewApplicationInstance = false
                configuration.promptsUserIfNeeded = false
                configuration.appleEvent = BackgroundRequestEvent.make()
                NSWorkspace.shared.openApplication(at: appURL, configuration: configuration) { application, error in
                    completion(application != nil && error == nil)
                }
            }
        }
    }
}
