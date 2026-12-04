import AppKit
import CoreGraphics
import Foundation
import PassStorePolicy

/// Sleep, screen lock and fast user switching, as terminal access needs them.
///
/// `VaultSessionManager` locks the vault on the same notifications, but only when "lock on
/// system lock" is on. Approval windows end on them regardless (§3.2), and the policy must know
/// whether the screen is locked or another user's session is in front (§3.5), so this keeps its
/// own observers.
///
/// Notifications can only *end* things. The screen-lock notifications travel on the distributed
/// centre, where any process can post them, so they are never trusted to say the screen is
/// unlocked. The state the policy reads comes from the window server each time it is asked
/// (`CGSessionCopyCurrentDictionary`), and is "locked" whenever that cannot be read.
@MainActor
final class SystemSessionMonitor {
    var onEvent: ((PolicyEvent) -> Void)?
    private let readState: () -> SystemSessionState
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []

    init(readState: @escaping () -> SystemSessionState = SystemSessionMonitor.currentSessionState) {
        self.readState = readState
    }

    /// Asked at every policy evaluation.
    var state: SystemSessionState { readState() }

    func start() {
        guard observers.isEmpty else { return }
        let workspace = NSWorkspace.shared.notificationCenter
        let distributed = DistributedNotificationCenter.default()
        observe(workspace, NSWorkspace.willSleepNotification, .systemWillSleep)
        observe(workspace, NSWorkspace.screensDidSleepNotification, .screenLocked)
        observe(workspace, NSWorkspace.sessionDidResignActiveNotification, .sessionResigned)
        observe(distributed, Notification.Name("com.apple.screenIsLocked"), .screenLocked)
        observe(distributed, Notification.Name("com.apple.screensaver.didstart"), .screenLocked)
    }

    func stop() {
        for observer in observers {
            observer.center.removeObserver(observer.token)
        }
        observers = []
    }

    isolated deinit {
        stop()
    }

    private func observe(_ center: NotificationCenter, _ name: Notification.Name, _ event: PolicyEvent) {
        let token = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.onEvent?(event) }
        }
        observers.append((center, token))
    }

    /// The console session's state from the window server. Anything that cannot be read is
    /// taken as the closed state: inactive, locked.
    nonisolated static func currentSessionState() -> SystemSessionState {
        guard let dictionary = CGSessionCopyCurrentDictionary() as? [String: Any] else {
            return SystemSessionState(isConsoleSessionActive: false, isScreenLocked: true)
        }
        return state(fromSessionDictionary: dictionary)
    }

    nonisolated static func state(fromSessionDictionary dictionary: [String: Any]) -> SystemSessionState {
        let onConsole = (dictionary[kCGSessionOnConsoleKey as String] as? NSNumber)?.boolValue ?? false
        // Present (and true) only while the screen is locked.
        let locked = (dictionary["CGSSessionScreenIsLocked"] as? NSNumber)?.boolValue ?? false
        return SystemSessionState(isConsoleSessionActive: onConsole, isScreenLocked: locked)
    }
}
