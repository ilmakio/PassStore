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
    /// For a headless classification: why no app counts.
    public var cause: HeadlessCause?

    public init(pid: pid_t, executablePath: String?, cause: HeadlessCause? = nil) {
        self.pid = pid
        self.executablePath = executablePath
        self.cause = cause
    }
}

/// Why a request without a scheduler in its lineage is still headless.
public enum HeadlessCause: String, Hashable, Codable, Sendable {
    /// No running GUI app above the requester (a launchd job, a detached tmux or screen
    /// server, iTerm2's session-restoration server).
    case noRunningApplication
    /// An app ancestor whose signature does not chain to Apple or a developer team (unsigned,
    /// ad-hoc: a fake `.app`, a self-built terminal).
    case unverifiedApplication
    /// An app ancestor that is an interpreter (`Python.app`, an app binary run as Node).
    case interpreter
    /// A helper app between the requester and the GUI app is signed by someone else.
    case foreignHelper
}

/// The verified GUI app a session belongs to: rate limits and connection caps also apply per
/// app, because a new pty (`script`) makes a new terminal session.
public struct ApplicationProcess: Hashable, Codable, Sendable {
    public var pid: pid_t
    public var startTime: ProcessStartTime

    public init(pid: pid_t, startTime: ProcessStartTime) {
        self.pid = pid
        self.startTime = startTime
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
    /// The running GUI app the session belongs to (the terminal emulator for a terminal
    /// session).
    public var applicationPath: String?
    /// That app's process, when known.
    public var application: ApplicationProcess?

    public init(kind: Kind, pid: pid_t, startTime: ProcessStartTime, applicationPath: String?, application: ApplicationProcess? = nil) {
        self.kind = kind
        self.pid = pid
        self.startTime = startTime
        self.applicationPath = applicationPath
        self.application = application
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
/// 4. Walking up, every ancestor that is an app's main executable must be a *verified* app
///    (signature, read by pid between two start-time reads, chaining to Apple or a developer
///    team) and must not be an interpreter (`Python.app`, a Node or Ruby binary in a bundle).
///    The first one that is *running as a regular GUI app* — registered with the app registry
///    from its own bundle, launched when the process started — is the app the request comes
///    from; helper apps below it must be signed by the same team (or all by Apple). No such
///    app is `.headless`: a path that looks like `X.app/Contents/MacOS/X` proves nothing, an
///    app's binary run as a tool (`ELECTRON_RUN_AS_NODE`) is not the app, and a terminal proves
///    nothing either: `script` gives any background job a pty.
/// 5. With a controlling terminal it is `.terminal`, otherwise `.application`.
///
/// What still cannot be told apart: anything a running GUI app starts (a shell in Terminal, a
/// task or an extension in an IDE) is attributed to that app; the prompt shows the whole chain.
///
/// Consequence: a shell whose ancestry reaches launchd without a running GUI app (a detached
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

        let gui: AncestorProcess
        switch runningApplication(of: peer) {
        case let .found(found): gui = found
        case let .none(indicator): return .headless(indicator)
        }
        guard let appPath = gui.executablePath.value else { return .headless(OriginIndicator(pid: gui.pid, executablePath: nil, cause: .noRunningApplication)) }
        let appProcess = ApplicationProcess(pid: gui.pid, startTime: gui.startTime)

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
            return .terminal(SessionAnchor(
                kind: .terminal(device: device), pid: anchorPID, startTime: anchorStart, applicationPath: appPath, application: appProcess
            ))
        }

        return .application(SessionAnchor(
            kind: .application(path: appPath), pid: gui.pid, startTime: gui.startTime, applicationPath: appPath, application: appProcess
        ))
    }

    /// Executables that run scripts: an app bundle around one is not an app the person uses.
    public static let interpreterNames: Set<String> = [
        "python", "python2", "python3", "pythonw", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "lua",
        "osascript", "tclsh", "wish", "java", "sh", "bash", "zsh", "dash", "fish",
    ]

    public static func isInterpreter(_ path: String) -> Bool {
        let name = fileName(path).lowercased()
        if interpreterNames.contains(name) { return true }
        if name.hasPrefix("python") { return true }
        guard let bundle = applicationBundle(ofMainExecutable: path) else { return false }
        return fileName(bundle).lowercased().hasPrefix("python")
    }

    /// The running GUI app above the requester (rule 4), or why there is none.
    enum RunningApplicationSearch {
        case found(AncestorProcess)
        case none(OriginIndicator)
    }

    static func runningApplication(of peer: PeerDescription) -> RunningApplicationSearch {
        var helpers: [AncestorProcess] = []
        for ancestor in peer.ancestors {
            guard let path = ancestor.executablePath.value, isApplicationMainExecutable(path) else { continue }
            guard ancestor.isVerifiedApplication else {
                return .none(OriginIndicator(pid: ancestor.pid, executablePath: path, cause: .unverifiedApplication))
            }
            if isInterpreter(path) {
                return .none(OriginIndicator(pid: ancestor.pid, executablePath: path, cause: .interpreter))
            }
            guard ancestor.isRunningGUIApplication else {
                helpers.append(ancestor)
                continue
            }
            for helper in helpers where !sameSigner(helper, ancestor) {
                return .none(OriginIndicator(pid: helper.pid, executablePath: helper.executablePath.value, cause: .foreignHelper))
            }
            return .found(ancestor)
        }
        let last = helpers.last
        return .none(OriginIndicator(pid: last?.pid ?? 1, executablePath: last?.executablePath.value, cause: .noRunningApplication))
    }

    static func sameSigner(_ a: AncestorProcess, _ b: AncestorProcess) -> Bool {
        guard let first = a.codeIdentity.value, let second = b.codeIdentity.value else { return false }
        switch (first.anchor, second.anchor) {
        case (.apple, .apple): return true
        case (.developerTeam, .developerTeam): return first.teamIdentifier != nil && first.teamIdentifier == second.teamIdentifier
        default: return false
        }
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
