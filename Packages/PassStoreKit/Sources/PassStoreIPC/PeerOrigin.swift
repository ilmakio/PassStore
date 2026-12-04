import Darwin
import Foundation

/// What a request's lineage says about where it came from. Only the two local kinds may reach
/// an approval prompt; everything else is denied without one.
public enum PeerOrigin: Hashable, Sendable {
    /// A process with a controlling terminal, outside any remote or scheduled lineage.
    case terminal(SessionAnchor)
    /// No terminal, but an ancestor is an app's main executable (an IDE, a GUI git client).
    case application(SessionAnchor)
    /// An ancestor is an SSH server (or similar remote shell server).
    case remote(OriginIndicator)
    /// Scheduled or background work: cron, at, or launchd with neither a terminal nor an app.
    case headless(OriginIndicator)
    /// The lineage could not be established well enough to rule out the cases above.
    case undetermined(ProbeFailure?)

    /// The session approvals and rate limits are scoped to.
    public var sessionAnchor: SessionAnchor? {
        switch self {
        case let .terminal(anchor), let .application(anchor): anchor
        default: nil
        }
    }

    public var isLocalInteractive: Bool { sessionAnchor != nil }
}

/// The ancestor that decided a remote or headless classification.
public struct OriginIndicator: Hashable, Codable, Sendable {
    public var pid: pid_t
    /// The executable path, or `nil` for "launchd with no terminal and no app".
    public var executablePath: String?

    public init(pid: pid_t, executablePath: String?) {
        self.pid = pid
        self.executablePath = executablePath
    }
}

/// A terminal session or GUI app that a request belongs to (§3.2): the top-most ancestor on the
/// requester's terminal, or, without a terminal, the nearest app ancestor. pid plus start time
/// identify the process; closing the terminal tab or quitting the app ends the session.
public struct SessionAnchor: Hashable, Codable, Sendable {
    public enum Kind: Hashable, Codable, Sendable {
        case terminal(device: UInt32)
        case application(path: String)
    }

    public var kind: Kind
    public var pid: pid_t
    public var startTime: ProcessStartTime
    /// The nearest ancestor that is an app's main executable (the terminal emulator for a
    /// terminal session). `nil` for a terminal with no app above it, such as a tmux server.
    public var applicationPath: String?

    public init(kind: Kind, pid: pid_t, startTime: ProcessStartTime, applicationPath: String?) {
        self.kind = kind
        self.pid = pid
        self.startTime = startTime
        self.applicationPath = applicationPath
    }
}

/// Classifies a `PeerDescription` (§3.5, D11). Pure, so it is table-tested.
///
/// Rules, in order:
/// 1. Any process in the lineage (requester included) that is an SSH or remote-shell server is
///    `.remote`, even if the rest of the chain is unknown.
/// 2. `cron` or `atrun` in the lineage is `.headless`.
/// 3. If any path in the lineage (other than pid 1's) is unknown, or the chain does not reach launchd, the cases
///    above cannot be ruled out: `.undetermined`.
/// 4. The nearest ancestor that is an app's main executable must be a *verified* app: its
///    signature, read by pid between two start-time reads, chains to Apple or a developer
///    team. A path that merely looks like `X.app/Contents/MacOS/X` proves nothing (anyone can
///    create one in a cache folder), and neither does a terminal: `script` gives any
///    background job a pty. No app, or an unverified one, is `.headless`.
/// 5. With a controlling terminal it is `.terminal`, otherwise `.application`.
///
/// Consequence: a shell whose ancestry reaches launchd without a verified app (a detached
/// tmux or screen server, a launchd job, `script` run by a cron job) is denied.
///
/// The requester's own path never counts as an app: the `passstore` tool itself lives inside
/// `PassStore.app`. Only `<name>.app/Contents/MacOS/<executable>` counts as an app, so helpers
/// bundled elsewhere in an app (such as `Contents/Helpers/passstore` started by a launchd job)
/// do not.
public enum OriginClassifier {
    /// Remote-shell servers, by full path.
    public static let remoteServerPaths: Set<String> = [
        "/usr/libexec/sshd-session", "/usr/libexec/sshd-auth", "/usr/sbin/sshd",
    ]
    /// Remote-shell servers installed elsewhere (Homebrew, MacPorts), by file name.
    public static let remoteServerNames: Set<String> = ["sshd", "sshd-session", "sshd-auth", "mosh-server"]
    public static let schedulerPaths: Set<String> = ["/usr/sbin/cron", "/usr/libexec/atrun"]
    public static let schedulerNames: Set<String> = ["cron", "atrun"]

    public static func classify(_ peer: PeerDescription) -> PeerOrigin {
        let lineage: [(pid: pid_t, path: Observed<String>)] =
            [(peer.pid, peer.executablePath)] + peer.ancestors.map { ($0.pid, $0.executablePath) }

        for entry in lineage {
            guard let path = entry.path.value else { continue }
            if remoteServerPaths.contains(path) || remoteServerNames.contains(fileName(path)) {
                return .remote(OriginIndicator(pid: entry.pid, executablePath: path))
            }
        }
        for entry in lineage {
            guard let path = entry.path.value else { continue }
            if schedulerPaths.contains(path) || schedulerNames.contains(fileName(path)) {
                return .headless(OriginIndicator(pid: entry.pid, executablePath: path))
            }
        }

        // pid 1 is launchd by definition, whatever its path lookup says.
        if let unknown = lineage.first(where: { $0.pid != 1 && $0.path.value == nil }) {
            return .undetermined(unknown.path.failure)
        }
        switch peer.ancestryEnd {
        case .reachedLaunchd: break
        case .parentExited, .depthLimit: return .undetermined(nil)
        case let .failed(failure): return .undetermined(failure)
        }
        guard case let .observed(terminal) = peer.terminal, case let .observed(start) = peer.startTime else {
            return .undetermined(peer.terminal.failure ?? peer.startTime.failure)
        }

        let nearestApp = peer.ancestors.first { ancestor in
            ancestor.executablePath.value.map(isApplicationMainExecutable) ?? false
        }
        guard let nearestApp, nearestApp.isVerifiedApplication, let appPath = nearestApp.executablePath.value else {
            return .headless(OriginIndicator(pid: nearestApp?.pid ?? 1, executablePath: nearestApp?.executablePath.value))
        }

        if let device = terminal.device {
            // The top-most consecutive ancestor on the same terminal (usually `login` or the
            // shell the terminal app started).
            var anchorPID = peer.pid
            var anchorStart = start
            for ancestor in peer.ancestors {
                guard ancestor.terminal.device == device else { break }
                anchorPID = ancestor.pid
                anchorStart = ancestor.startTime
            }
            return .terminal(SessionAnchor(kind: .terminal(device: device), pid: anchorPID, startTime: anchorStart, applicationPath: appPath))
        }

        return .application(SessionAnchor(kind: .application(path: appPath), pid: nearestApp.pid, startTime: nearestApp.startTime, applicationPath: appPath))
    }

    /// `…/<name>.app/Contents/MacOS/<executable>`.
    public static func isApplicationMainExecutable(_ path: String) -> Bool {
        applicationBundle(ofMainExecutable: path) != nil
    }

    /// The bundle path when `path` is an app's main executable.
    public static func applicationBundle(ofMainExecutable path: String) -> String? {
        let components = path.split(separator: "/", omittingEmptySubsequences: true)
        guard components.count >= 4 else { return nil }
        let count = components.count
        guard components[count - 2] == "MacOS", components[count - 3] == "Contents",
              components[count - 4].hasSuffix(".app"), components[count - 4].count > 4
        else { return nil }
        return "/" + components[..<(count - 3)].joined(separator: "/")
    }

    static func fileName(_ path: String) -> String {
        path.split(separator: "/").last.map(String.init) ?? path
    }
}
