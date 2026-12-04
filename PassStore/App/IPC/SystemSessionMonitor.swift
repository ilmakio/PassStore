import AppKit
import Foundation
import PassStorePolicy

/// Sleep, screen lock and fast user switching, as terminal access needs them.
///
/// `VaultSessionManager` locks the vault on the same notifications, but only when "lock on
/// system lock" is on. Approval windows end on them regardless (§3.2), and the policy must know
/// whether the screen is locked or another user's session is in front (§3.5), so this keeps its
/// own observers.
@MainActor
final class SystemSessionMonitor {
    private(set) var state = SystemSessionState()
    var onEvent: ((PolicyEvent) -> Void)?
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []

    func start() {
        guard observers.isEmpty else { return }
        let workspace = NSWorkspace.shared.notificationCenter
        let distributed = DistributedNotificationCenter.default()
        observe(workspace, NSWorkspace.willSleepNotification) { $0.onEvent?(.systemWillSleep) }
        observe(workspace, NSWorkspace.screensDidSleepNotification) { $0.onEvent?(.screenLocked) }
        observe(workspace, NSWorkspace.sessionDidResignActiveNotification) { monitor in
            monitor.state.isConsoleSessionActive = false
            monitor.onEvent?(.sessionResigned)
        }
        observe(workspace, NSWorkspace.sessionDidBecomeActiveNotification) { $0.state.isConsoleSessionActive = true }
        observe(distributed, Notification.Name("com.apple.screenIsLocked")) { monitor in
            monitor.state.isScreenLocked = true
            monitor.onEvent?(.screenLocked)
        }
        observe(distributed, Notification.Name("com.apple.screenIsUnlocked")) { $0.state.isScreenLocked = false }
        observe(distributed, Notification.Name("com.apple.screensaver.didstart")) { $0.onEvent?(.screenLocked) }
    }

    func stop() {
        for observer in observers {
            observer.center.removeObserver(observer.token)
        }
        observers = []
        state = SystemSessionState()
    }

    isolated deinit {
        stop()
    }

    private func observe(_ center: NotificationCenter, _ name: Notification.Name, _ action: @escaping @MainActor (SystemSessionMonitor) -> Void) {
        let token = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                action(self)
            }
        }
        observers.append((center, token))
    }
}
