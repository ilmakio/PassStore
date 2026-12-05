import Darwin
import Dispatch

/// How PassStore Agent's executable ends, kept here so it can be tested without launchd.
public enum AgentTermination {
    /// The exit status after `AgentService`'s `onOtherBuild` (this agent's bundle was updated).
    ///
    /// The on-demand job exits with success: launchd starts the installed agent on the next
    /// lookup. The SSH job exits with a failure: its plist keeps it alive only after one
    /// (`KeepAlive {SuccessfulExit: false}`), and the socket must come back without a lookup.
    /// The restarted agent is the installed build, so it does not exit again for the same app.
    public static func exitStatusForOtherBuild(servesSSH: Bool) -> Int32 {
        servesSSH ? EXIT_FAILURE : EXIT_SUCCESS
    }

    /// Calls `handler` on `queue` when the process receives SIGTERM (launchd's way to stop a
    /// job, as when the SSH agent is turned off), instead of terminating at once. The handler
    /// stops the service, which removes the socket, then exits. Keep the returned source.
    public static func onSIGTERM(queue: DispatchQueue, _ handler: @escaping @Sendable () -> Void) -> any DispatchSourceSignal {
        signal(SIGTERM, SIG_IGN)
        let source = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        source.setEventHandler(handler: handler)
        source.resume()
        return source
    }
}
