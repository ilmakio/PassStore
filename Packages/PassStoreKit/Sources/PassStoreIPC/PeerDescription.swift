import Darwin
import Foundation

/// A fact about a process that the kernel either provided or did not. A failed probe is kept as
/// a failure, never replaced by a guess.
public enum Observed<Value: Hashable & Sendable>: Hashable, Sendable {
    case observed(Value)
    case notDetermined(ProbeFailure)

    public var value: Value? {
        if case let .observed(value) = self { return value }
        return nil
    }

    public var failure: ProbeFailure? {
        if case let .notDetermined(failure) = self { return failure }
        return nil
    }

    public func map<Other>(_ transform: (Value) -> Other) -> Observed<Other> {
        switch self {
        case let .observed(value): .observed(transform(value))
        case let .notDetermined(failure): .notDetermined(failure)
        }
    }
}

/// Why a fact about a process could not be determined.
public enum ProbeFailure: Hashable, Sendable {
    /// The kernel refused (`EPERM`), for example under a sandbox profile that denies it.
    case permissionDenied
    /// The process no longer exists, or its token no longer names it (it exited or called
    /// `exec`).
    case processExited
    /// The process exited or changed image while it was being inspected, so facts read by pid
    /// may describe a different program.
    case changedDuringInspection
    /// The inspector did not try (for example because an earlier fact was missing).
    case notInspected
    case systemError(errno: Int32)
    /// A Security framework call failed with this `OSStatus`.
    case securityError(status: Int32)

    /// Maps an `errno` from `libproc`.
    public init(errno value: Int32) {
        switch value {
        case EPERM, EACCES: self = .permissionDenied
        case ESRCH: self = .processExited
        default: self = .systemError(errno: value)
        }
    }

    /// Words for the approval prompt.
    public var explanation: String {
        switch self {
        case .permissionDenied: "permission denied"
        case .processExited: "the process exited"
        case .changedDuringInspection: "the process changed while being inspected"
        case .notInspected: "not inspected"
        case let .systemError(value): "system error \(value)"
        case let .securityError(status): "code-signing error \(status)"
        }
    }
}

/// `pbi_start_tvsec` / `pbi_start_tvusec`: when the process started. With the pid, it tells a
/// process apart from a later one that reused its pid.
public struct ProcessStartTime: Hashable, Comparable, Codable, Sendable {
    public var seconds: UInt64
    public var microseconds: UInt64

    public init(seconds: UInt64, microseconds: UInt64) {
        self.seconds = seconds
        self.microseconds = microseconds
    }

    public static func < (lhs: ProcessStartTime, rhs: ProcessStartTime) -> Bool {
        (lhs.seconds, lhs.microseconds) < (rhs.seconds, rhs.microseconds)
    }
}

/// The controlling terminal of a process, from `e_tdev` and `PROC_FLAG_CONTROLT`.
public enum ControllingTerminal: Hashable, Codable, Sendable {
    /// No controlling terminal.
    case none
    /// `name` is `devname(device, S_IFCHR)` (for example `ttys003`), when it resolves.
    case device(UInt32, name: String?)

    public var device: UInt32? {
        if case let .device(device, _) = self { return device }
        return nil
    }
}

/// What `proc_pidinfo(PROC_PIDTBSDINFO)` says about a pid. Keyed by pid only, so it can
/// describe a later process that reused the pid; callers compare start times.
public struct ProcessRecord: Hashable, Sendable {
    public var pid: pid_t
    public var parentPID: pid_t
    public var uid: uid_t
    public var startTime: ProcessStartTime
    public var terminal: ControllingTerminal

    public init(pid: pid_t, parentPID: pid_t, uid: uid_t, startTime: ProcessStartTime, terminal: ControllingTerminal) {
        self.pid = pid
        self.parentPID = parentPID
        self.uid = uid
        self.startTime = startTime
        self.terminal = terminal
    }
}

/// How far a signing identity can be believed.
public enum CodeAnchor: String, Hashable, Codable, Sendable {
    /// Satisfies `anchor apple`: Apple's own code.
    case apple
    /// Satisfies `anchor apple generic and certificate leaf[subject.OU] = <team>`: signed with a
    /// certificate Apple issued to that developer team.
    case developerTeam
    /// Ad-hoc (no certificate): the identifier is whatever the signer chose.
    case adHoc
    /// Unsigned, or signed by a certificate that chains to neither of the above.
    case unverified
}

/// What the code signature of a running process says, read through its audit token.
public struct CodeIdentity: Hashable, Sendable {
    /// The signing identifier recorded in the signature. Attested only when `isAttested`.
    public var signingIdentifier: String?
    /// The team recorded in the signature. Attested only when `anchor == .developerTeam`.
    public var teamIdentifier: String?
    /// `SecCodeCheckValidity` on the running code: `nil` when it passed, otherwise its status.
    public var validityError: Int32?
    public var anchor: CodeAnchor
    public var isPlatformBinary: Bool
    /// Hardened runtime, from the kernel's dynamic code-signing status when available.
    public var isHardenedRuntime: Bool
    /// The code directory hash the kernel validated (`kSecCodeInfoUnique`).
    public var cdhash: Data?

    public init(
        signingIdentifier: String?,
        teamIdentifier: String?,
        validityError: Int32?,
        anchor: CodeAnchor,
        isPlatformBinary: Bool,
        isHardenedRuntime: Bool,
        cdhash: Data?
    ) {
        self.signingIdentifier = signingIdentifier
        self.teamIdentifier = teamIdentifier
        self.validityError = validityError
        self.anchor = anchor
        self.isPlatformBinary = isPlatformBinary
        self.isHardenedRuntime = isHardenedRuntime
        self.cdhash = cdhash
    }

    public var isSignatureValid: Bool { validityError == nil }

    /// The identifier (and, for `.developerTeam`, the team) is vouched for by a certificate
    /// chain, not just claimed.
    public var isAttested: Bool {
        isSignatureValid && (anchor == .apple || anchor == .developerTeam)
    }
}

/// One ancestor of the requester. Ancestors carry no token, so each was read by pid and
/// checked by start time (see `PeerInspector`).
public struct AncestorProcess: Hashable, Sendable {
    public var pid: pid_t
    public var executablePath: Observed<String>
    public var startTime: ProcessStartTime
    public var terminal: ControllingTerminal
    /// Read (by pid, between the two start-time reads) only for an app's main executable:
    /// whether an app ancestor is really that app decides whether a request counts as coming
    /// from it. `.notInspected` for every other ancestor.
    public var codeIdentity: Observed<CodeIdentity>
    /// What the window server's app registry says about this pid (read like `codeIdentity`):
    /// whether it is running as a regular GUI app, from which bundle, since when.
    public var application: Observed<ApplicationFacts>

    public init(
        pid: pid_t,
        executablePath: Observed<String>,
        startTime: ProcessStartTime,
        terminal: ControllingTerminal,
        codeIdentity: Observed<CodeIdentity> = .notDetermined(.notInspected),
        application: Observed<ApplicationFacts> = .notDetermined(.notInspected)
    ) {
        self.pid = pid
        self.executablePath = executablePath
        self.startTime = startTime
        self.terminal = terminal
        self.codeIdentity = codeIdentity
        self.application = application
    }

    /// Running as a regular GUI app (Dock icon, menu bar), registered from the same bundle as
    /// its executable, and launched when this process started: a real running app, not its
    /// binary run as a tool (`ELECTRON_RUN_AS_NODE`, a bundled interpreter, a copy).
    public var isRunningGUIApplication: Bool {
        guard let path = executablePath.value, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path),
              let facts = application.value, facts.isRegularApplication,
              let registered = facts.bundlePath, Self.samePath(registered, bundle),
              let launched = facts.launchTime
        else { return false }
        let difference = Double(launched.seconds) - Double(startTime.seconds)
        return abs(difference) <= ApplicationFacts.launchTimeTolerance
    }

    static func samePath(_ a: String, _ b: String) -> Bool {
        func trimmed(_ path: String) -> String {
            var path = path
            while path.count > 1, path.hasSuffix("/") { path.removeLast() }
            return path
        }
        return trimmed(a) == trimmed(b)
    }

    /// An app's main executable whose signature chains to Apple or a developer team.
    public var isVerifiedApplication: Bool {
        guard let path = executablePath.value, OriginClassifier.isApplicationMainExecutable(path) else { return false }
        return codeIdentity.value?.isAttested ?? false
    }
}

/// The app registry's view of a process (`NSRunningApplication` in the app). Facts the
/// kernel cannot give: whether a process is a GUI app at all.
public struct ApplicationFacts: Hashable, Sendable {
    /// `activationPolicy == .regular`.
    public var isRegularApplication: Bool
    /// The bundle the registry launched it from.
    public var bundlePath: String?
    /// When the registry says it launched. Seconds are compared with the kernel's start time.
    public var launchTime: ProcessStartTime?

    /// Seconds the registry's launch date may differ from the kernel's start time.
    public static let launchTimeTolerance: Double = 5

    public init(isRegularApplication: Bool, bundlePath: String?, launchTime: ProcessStartTime?) {
        self.isRegularApplication = isRegularApplication
        self.bundlePath = bundlePath
        self.launchTime = launchTime
    }
}

/// Why the ancestor list stops where it does.
public enum AncestryEnd: Hashable, Sendable {
    /// The last ancestor is launchd (pid 1): the chain is complete.
    case reachedLaunchd
    /// The parent pid now belongs to a process that started after its child, or the parent
    /// changed while it was read: the real parent exited. Shown as "(parent exited)".
    case parentExited
    /// The inspector stopped at its depth limit.
    case depthLimit
    /// The parent could not be read.
    case failed(ProbeFailure)
}

/// Everything the kernel told us about a connected peer. A pure value: the formatter, origin
/// classifier and policy engine are functions of it.
public struct PeerDescription: Hashable, Sendable {
    /// From the audit token: facts.
    public var pid: pid_t
    public var pidVersion: Int32
    public var euid: uid_t
    /// `proc_pidpath_audittoken`: the path of the image the token names.
    public var executablePath: Observed<String>
    /// Through the audit token (`kSecGuestAttributeAudit`).
    public var codeIdentity: Observed<CodeIdentity>
    /// Read by pid, bracketed by token checks.
    public var startTime: Observed<ProcessStartTime>
    public var terminal: Observed<ControllingTerminal>
    public var workingDirectory: Observed<String>
    /// Nearest first. Empty when the requester itself could not be read.
    public var ancestors: [AncestorProcess]
    public var ancestryEnd: AncestryEnd

    public init(
        pid: pid_t,
        pidVersion: Int32,
        euid: uid_t,
        executablePath: Observed<String>,
        codeIdentity: Observed<CodeIdentity>,
        startTime: Observed<ProcessStartTime>,
        terminal: Observed<ControllingTerminal>,
        workingDirectory: Observed<String>,
        ancestors: [AncestorProcess],
        ancestryEnd: AncestryEnd
    ) {
        self.pid = pid
        self.pidVersion = pidVersion
        self.euid = euid
        self.executablePath = executablePath
        self.codeIdentity = codeIdentity
        self.startTime = startTime
        self.terminal = terminal
        self.workingDirectory = workingDirectory
        self.ancestors = ancestors
        self.ancestryEnd = ancestryEnd
    }
}
