import CoreServices
import Foundation

/// How PassStore Agent tells the app it opened it for a request (X4): start without the main
/// window, do not activate.
///
/// The agent is sandboxed, and LaunchServices ignores `NSWorkspace.OpenConfiguration.arguments`
/// (and drops the environment) when the caller is sandboxed, so `--background-request` never
/// reaches the app. The opening Apple event does: the agent passes its own `kAEOpenApplication`
/// event, carrying one extra parameter, as `OpenConfiguration.appleEvent`. Anyone who can launch
/// the app can send it; all it does is keep the window closed at launch.
public enum BackgroundRequestEvent {
    /// The parameter's keyword, `'PSbg'`. Its value is the boolean `true`.
    public static let keyword: AEKeyword = 0x5053_6267

    /// The open-application event the agent opens the app with.
    public static func make() -> NSAppleEventDescriptor {
        let event = NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass),
            eventID: AEEventID(kAEOpenApplication),
            targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID),
            transactionID: AETransactionID(kAnyTransactionID)
        )
        event.setParam(NSAppleEventDescriptor(boolean: true), forKeyword: keyword)
        return event
    }

    /// Whether `event` is an open-application event marked as a background request.
    public static func isBackgroundRequest(_ event: NSAppleEventDescriptor) -> Bool {
        event.eventClass == AEEventClass(kCoreEventClass) && event.eventID == AEEventID(kAEOpenApplication)
            && event.paramDescriptor(forKeyword: keyword)?.booleanValue == true
    }
}
