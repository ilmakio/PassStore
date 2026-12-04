import AppKit
import SwiftUI

/// Opens the Settings window and keeps track of it.
///
/// The window itself is SwiftUI's `Settings` scene, which already keeps to one instance. What
/// this adds is what PassStore needs around it: becoming a regular app first when it is running
/// from the menu bar only (a Dock-less app has no menu bar, and its windows open behind
/// everything), telling the view model whether Settings is the window in front, and never
/// letting the window come back from state restoration.
@MainActor
enum SettingsWindowPresenter {
    static let windowIdentifier = NSUserInterfaceItemIdentifier("app.makio.PassStore.settings-window")

    /// SwiftUI's `openSettings`, captured by whichever scene has it in its environment.
    private static var openAction: (() -> Void)?
    /// Set when Settings was asked for before any scene had registered `openSettings`.
    private static var isOpenPending = false
    private static var observers: [NSObjectProtocol] = []
    private static var onKeyStatusChange: ((Bool) -> Void)?
    private static var onClose: (() -> Void)?

    static func setOpenAction(_ action: @escaping () -> Void) {
        openAction = action
        guard isOpenPending else { return }
        isOpenPending = false
        action()
    }

    static func present() {
        // Same order as the main window: regular first, so the menus are in place and the window
        // does not open behind the app that was in front.
        ActivationPolicyController.prepareForWindow()
        NSApp.activate(ignoringOtherApps: true)

        if let window = existingWindow(), window.isMiniaturized {
            window.deminiaturize(nil)
        }
        guard let openAction else {
            // No scene has appeared yet to hand over `openSettings`. The main window registers
            // it as it appears, and opening it is never wrong on the way to Settings.
            isOpenPending = true
            MainWindowPresenter.present()
            return
        }
        openAction()
    }

    /// Whether the Settings window is on screen or in the Dock. Counted, like the main window,
    /// when deciding whether a menu-bar-only app keeps its Dock icon.
    static var hasVisibleWindow: Bool {
        guard let window = existingWindow() else { return false }
        return window.isVisible || window.isMiniaturized
    }

    static func existingWindow() -> NSWindow? {
        NSApp.windows.first { $0.identifier == windowIdentifier }
    }

    /// Reports which of the app's two windows is in front. Panels, sheets, alerts and the menu
    /// bar extra do not change the answer: an open panel run from a Settings pane is still
    /// Settings' business.
    static func startTracking(onKeyStatusChange: @escaping (Bool) -> Void, onClose: @escaping () -> Void) {
        self.onKeyStatusChange = onKeyStatusChange
        self.onClose = onClose
        guard observers.isEmpty else { return }
        let center = NotificationCenter.default
        observers.append(center.addObserver(
            forName: NSWindow.didBecomeKeyNotification,
            object: nil,
            queue: .main
        ) { notification in
            let identifier = (notification.object as? NSWindow)?.identifier
            MainActor.assumeIsolated {
                if identifier == windowIdentifier {
                    Self.onKeyStatusChange?(true)
                } else if identifier == MainWindowPresenter.windowIdentifier {
                    Self.onKeyStatusChange?(false)
                }
            }
        })
        observers.append(center.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { notification in
            let identifier = (notification.object as? NSWindow)?.identifier
            MainActor.assumeIsolated {
                guard identifier == windowIdentifier else { return }
                Self.onClose?()
            }
        })
        observers.append(center.addObserver(
            forName: NSWindow.didMiniaturizeNotification,
            object: nil,
            queue: .main
        ) { notification in
            let identifier = (notification.object as? NSWindow)?.identifier
            MainActor.assumeIsolated {
                guard identifier == windowIdentifier else { return }
                Self.onKeyStatusChange?(false)
            }
        })
    }

    /// Called by the marker once it has found the Settings window.
    fileprivate static func didAttach(to window: NSWindow) {
        window.identifier = windowIdentifier
        // Nothing about Settings is worth bringing back on the next launch, and the vault is
        // locked then anyway.
        window.isRestorable = false
        // SwiftUI's Settings scene gives its window no resize handle, even with flexible content;
        // the panes are long lists, so let the user make it taller (or wider).
        window.styleMask.insert(.resizable)
        // Shown by some path other than `present()` — SwiftUI's own — still must not leave a
        // menu-bar-only app without a Dock icon to come back to it by. Never downgrades: the
        // window may not count as visible yet.
        ActivationPolicyController.prepareForWindow()
        if window.isKeyWindow {
            onKeyStatusChange?(true)
        }
    }
}

/// Labels the Settings window so it can be told apart from the main window, the menu bar
/// extra's host and any panel. Same approach as `MainWindowIdentifierMarker`.
struct SettingsWindowMarker: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let view = NSView(frame: .zero)
        DispatchQueue.main.async {
            guard let window = view.window else { return }
            SettingsWindowPresenter.didAttach(to: window)
        }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async {
            guard let window = nsView.window, window.identifier != SettingsWindowPresenter.windowIdentifier else { return }
            SettingsWindowPresenter.didAttach(to: window)
        }
    }
}

/// Hands this scene's `openSettings` to `SettingsWindowPresenter`, the way scenes hand over
/// `openWindow` to `MainWindowPresenter`.
private struct RegistersSettingsOpener: ViewModifier {
    @Environment(\.openSettings) private var openSettings

    func body(content: Content) -> some View {
        content.onAppear {
            let openSettings = openSettings
            SettingsWindowPresenter.setOpenAction { openSettings() }
        }
    }
}

extension View {
    func registersSettingsOpener() -> some View {
        modifier(RegistersSettingsOpener())
    }
}
