import AppKit
import CoreServices
import Observation
import PassStoreAgentCore

/// Whether this launch is PassStore Agent opening the app for a terminal or SSH request (X4).
/// The main window then stays closed; the menu bar item and the approval panel still appear.
///
/// Two signals count:
/// - `--background-request` on the command line (a launch by hand);
/// - the agent's opening Apple event (`BackgroundRequestEvent`). The agent is sandboxed, and
///   LaunchServices drops the arguments of a sandboxed caller, so this is the one it uses.
///
/// The Apple event arrives after `PassStoreApp.body` has first been evaluated, and SwiftUI
/// decides whether to show the window while it handles that very event. `observeOpenEvent`
/// therefore puts a handler in front of AppKit's for `kAEOpenApplication`: it notes the marker,
/// which re-evaluates `body` with the window suppressed, and then hands the event to AppKit's
/// handler unchanged. Checked with a SwiftUI app opened by a sandboxed launcher: a marked launch
/// shows no window, an unmarked one shows it as before.
@MainActor
@Observable
final class BackgroundLaunch {
    static let shared = BackgroundLaunch()

    private(set) var isRequested: Bool

    init(arguments: [String] = ProcessInfo.processInfo.arguments) {
        isRequested = PassStoreScene.isBackgroundRequest(arguments: arguments)
    }

    /// Notes an open-application event. Only a marked one changes anything, and nothing turns
    /// the request off again: the window decision is made once, at launch.
    func noteOpenEvent(_ event: NSAppleEventDescriptor) {
        if BackgroundRequestEvent.isBackgroundRequest(event), !isRequested {
            isRequested = true
        }
    }

    /// Call from `applicationWillFinishLaunching`, before AppKit handles the opening event. When
    /// AppKit's own handler cannot be found, nothing is installed: the window then opens as for
    /// any launch, which is safer than taking the event away from AppKit.
    func observeOpenEvent() {
        guard OpenEventHook.previous == nil else { return }
        var handler: AEEventHandlerUPP?
        var refcon: UnsafeMutableRawPointer?
        let eventClass = AEEventClass(kCoreEventClass)
        let eventID = AEEventID(kAEOpenApplication)
        guard AEGetEventHandler(eventClass, eventID, &handler, &refcon, false) == noErr, let handler else { return }
        OpenEventHook.previous = (handler, refcon)
        if AEInstallEventHandler(eventClass, eventID, OpenEventHook.handle, nil, false) != noErr {
            OpenEventHook.previous = nil
        }
    }
}

/// The handler in front of AppKit's. Apple events are handled on the main thread.
private nonisolated enum OpenEventHook {
    nonisolated(unsafe) static var previous: (handler: AEEventHandlerUPP, refcon: UnsafeMutableRawPointer?)?

    static let handle: AEEventHandlerUPP = { event, reply, _ in
        // A copy: the descriptor takes ownership of what it wraps, and the event is AppKit's.
        var copy = AEDesc()
        if let event, AEDuplicateDesc(event, &copy) == noErr {
            let descriptor = NSAppleEventDescriptor(aeDescNoCopy: &copy)
            MainActor.assumeIsolated { BackgroundLaunch.shared.noteOpenEvent(descriptor) }
        }
        guard let previous else { return OSErr(errAEEventNotHandled) }
        return previous.handler(event, reply, previous.refcon)
    }
}
