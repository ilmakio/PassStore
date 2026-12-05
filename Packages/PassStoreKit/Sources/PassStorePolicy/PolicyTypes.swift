import Darwin
import Foundation
import PassStoreIPC

/// The engine's source of time. Inject a manual clock in tests.
public protocol PolicyClock: Sendable {
    func now() -> Date
}

public struct SystemPolicyClock: PolicyClock {
    public init() {}
    public func now() -> Date { Date() }
}

/// How long a window may last and how often it may be used.
public struct WindowLimits: Hashable, Sendable {
    public var duration: TimeInterval
    /// `nil` means unlimited within the duration.
    public var maximumUses: Int?

    public init(duration: TimeInterval, maximumUses: Int? = nil) {
        self.duration = duration
        self.maximumUses = maximumUses
    }
}

/// What kind of request a window covers (§3.2, D4). `get`, `copy`, `scan <path>` and
/// unrecognised SSH data have none.
public enum WindowKind: String, Hashable, Codable, CaseIterable, Sendable {
    case run
    /// `list` and completions.
    case metadata
    /// Kept so access-log entries and settings from earlier builds decode. The engine never
    /// opens one: staged scans are approved per request.
    case stagedScan
    /// SSH authentication and SSHSIG signatures.
    case sshSign

    /// The longest window the design allows. Settings can shorten, never lengthen.
    public var ceiling: WindowLimits {
        switch self {
        case .run: WindowLimits(duration: 10 * 60)
        case .metadata: WindowLimits(duration: 15 * 60)
        case .stagedScan: WindowLimits(duration: 60 * 60)
        case .sshSign: WindowLimits(duration: 10 * 60, maximumUses: 50)
        }
    }
}

/// §3.6.
public struct RateLimits: Hashable, Sendable {
    /// This many denials (by the user, or prompts left to time out) from one session within
    /// `denialInterval`...
    public var denialThreshold: Int = 3
    public var denialInterval: TimeInterval = 60
    /// ...deny everything from that session for this long, without a prompt.
    public var sessionBlockDuration: TimeInterval = 5 * 60
    /// Denials within `denialInterval` across every session of one running app (all the tabs
    /// of a terminal, every pty a job opens under it) that block the whole app as long.
    public var applicationDenialThreshold: Int = 6
    /// At most this many requests (all sessions together) are evaluated per
    /// `globalInterval`; the rest are denied.
    public var globalRequestCap: Int = 30
    public var globalInterval: TimeInterval = 60
    /// SSH identity listings per `globalInterval` and per terminal session, counted apart
    /// from `globalRequestCap`: a listing reveals only public keys, and ssh lists before every
    /// connection. Per session, so a client listing in a loop cannot starve another
    /// session's ssh.
    public var identityListingCap: Int = 120

    public init() {}
}

public struct PolicySettings: Hashable, Sendable {
    /// Whether prompts offer "Allow for N min" where D4 permits it. "Allow once" stays the
    /// default button either way.
    public var offersWindows: Bool = true
    /// Per-kind limits, clamped to `WindowKind.ceiling`.
    public var windowLimits: [WindowKind: WindowLimits] = Dictionary(uniqueKeysWithValues: WindowKind.allCases.map { ($0, $0.ceiling) })
    public var rateLimits = RateLimits()

    public init() {}

    /// The limits actually applied: never longer or more uses than the ceiling; `nil` when
    /// windows are off or the setting is zero.
    public func effectiveLimits(for kind: WindowKind) -> WindowLimits? {
        guard offersWindows else { return nil }
        let ceiling = kind.ceiling
        let requested = windowLimits[kind] ?? ceiling
        let duration = min(requested.duration, ceiling.duration)
        guard duration > 0, duration.isFinite else { return nil }
        let uses: Int?
        switch (requested.maximumUses, ceiling.maximumUses) {
        case let (value?, cap?): uses = min(value, cap)
        case let (nil, cap?): uses = cap
        case let (value?, nil): uses = value
        case (nil, nil): uses = nil
        }
        if let uses, uses <= 0 { return nil }
        return WindowLimits(duration: duration, maximumUses: uses)
    }
}

/// The state of the Mac and the vault when a request arrives.
public struct PolicyEnvironment: Hashable, Sendable {
    public var isVaultLocked: Bool
    /// The console user session is the active one (fast user switching).
    public var isConsoleSessionActive: Bool
    public var isScreenLocked: Bool
    /// The uid requests must come from (the app's own).
    public var userID: uid_t

    public init(isVaultLocked: Bool, isConsoleSessionActive: Bool = true, isScreenLocked: Bool = false, userID: uid_t = getuid()) {
        self.isVaultLocked = isVaultLocked
        self.isConsoleSessionActive = isConsoleSessionActive
        self.isScreenLocked = isScreenLocked
        self.userID = userID
    }
}

/// Events that end every window (§3.2) and void prompts still on screen.
public enum PolicyEvent: String, Hashable, Sendable, CaseIterable {
    /// `lock()`, including auto-lock.
    case vaultLocked
    case systemWillSleep
    case screenLocked
    /// The console session was switched away from.
    case sessionResigned
    /// `LAContext.domainState` changed (biometric enrollment changed).
    case authenticationDomainChanged
    case appWillTerminate
}

/// What a window is bound to. A request is covered only by a window with an equal scope.
public enum WindowScope: Hashable, Sendable {
    /// Exact argv (by digest), resolved executable, cwd and variable set.
    /// The exact command: arguments, program path and file identity, working directory,
    /// inherited environment, variables.
    case run(session: SessionAnchor, argumentsDigest: String, executablePath: String, workingDirectory: String,
             variables: Set<VariableBinding>, allowReserved: Bool, environmentDigest: String, executable: ExecutableIdentity)
    case metadata(session: SessionAnchor, filter: ListFilter)
    case stagedScan(session: SessionAnchor, repositoryPath: String)
    case sshAuthentication(session: SessionAnchor, keyFingerprint: String, hostKeyFingerprint: String)
    case sshSignature(session: SessionAnchor, keyFingerprint: String, namespace: String, requester: SSHSignatureRequester)

    public var kind: WindowKind {
        switch self {
        case .run: .run
        case .metadata: .metadata
        case .stagedScan: .stagedScan
        case .sshAuthentication, .sshSignature: .sshSign
        }
    }

    /// The SSH key a window covers; `nil` for the other kinds.
    public var sshKeyFingerprint: String? {
        switch self {
        case let .sshAuthentication(_, fingerprint, _), let .sshSignature(_, fingerprint, _, _): fingerprint
        case .run, .metadata, .stagedScan: nil
        }
    }

    public var session: SessionAnchor {
        switch self {
        case let .run(session, _, _, _, _, _, _, _), let .metadata(session, _), let .stagedScan(session, _),
             let .sshAuthentication(session, _, _), let .sshSignature(session, _, _, _):
            session
        }
    }
}

/// The program an SSHSIG window belongs to: its file and its code identity, as observed. A
/// window opened for `ssh-keygen` covers that `ssh-keygen` only, not another program in the
/// same terminal.
public struct SSHSignatureRequester: Hashable, Sendable {
    public var executablePath: String
    public var codeIdentity: Observed<CodeIdentity>

    /// `nil` when the program's file is unknown, or when it is `ssh`: the client never signs
    /// SSHSIG data itself, and a connection it forwards (`ssh -A`) must never reuse a window.
    public init?(_ peer: PeerDescription) {
        guard let path = peer.executablePath.value, !Self.isSSHClient(path) else { return nil }
        executablePath = path
        codeIdentity = peer.codeIdentity
    }

    public static func isSSHClient(_ executablePath: String) -> Bool {
        executablePath.split(separator: "/").last == "ssh"
    }
}

/// A variable name and where its value comes from.
public struct VariableBinding: Hashable, Sendable {
    public var name: String
    public var source: ItemFieldReference

    public init(name: String, source: ItemFieldReference) {
        self.name = name
        self.source = source
    }
}

public struct WindowID: RawRepresentable, Hashable, Codable, Sendable, Comparable {
    public var rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }
    public static func < (lhs: WindowID, rhs: WindowID) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// An approval that covers identical later requests until it expires.
public struct ApprovalWindow: Hashable, Sendable {
    public var id: WindowID
    public var scope: WindowScope
    public var createdAt: Date
    public var expiresAt: Date
    public var uses: Int
    public var maximumUses: Int?

    func isLive(at now: Date) -> Bool {
        // A clock that went backwards ends the window rather than extending it.
        now >= createdAt && now < expiresAt && (maximumUses.map { uses < $0 } ?? true)
    }
}

/// Why a request is allowed.
public enum AllowBasis: Hashable, Sendable {
    /// `status`, and SSH identity listing while unlocked.
    case noApprovalNeeded
    /// Covered by an existing window.
    case window(WindowID)
}

/// Why a request is denied without (or before) a prompt.
public enum PolicyDenial: Hashable, Sendable {
    /// The peer runs as another user.
    case otherUser(uid_t)
    /// D11: an SSH (or similar) server is in the lineage.
    case remoteOrigin(OriginIndicator)
    /// D11: cron/at, or launchd with neither a terminal nor an app.
    case headlessOrigin(OriginIndicator)
    /// The lineage could not be established; remote or headless cannot be ruled out.
    case originUndetermined
    /// Another user's session is in front (fast user switching).
    case consoleSessionInactive
    case screenLocked
    /// §3.6: this session was denied too often recently.
    case sessionRateLimited(until: Date)
    /// §3.6: too many requests overall.
    case globalRateLimited
    /// §5.5: the agent connection is forwarded from a remote host.
    case forwardedAgent
    /// §4.3: a reserved name without `--allow-reserved`.
    case reservedVariableName(String)
    /// D12: a non-`.env` item's field would become a variable without `--var`.
    case implicitVariable(String)
    /// D10: `scan --staged --strict` while the vault is locked.
    case vaultLockedStrictScan

    /// The reason sent to the tool. Lineage and session checks are all "remote" (§3.5).
    public var wireReason: DenialReason {
        switch self {
        case .remoteOrigin, .headlessOrigin, .originUndetermined, .consoleSessionInactive, .screenLocked: .remote
        case .sessionRateLimited, .globalRateLimited: .rateLimited
        case .otherUser, .forwardedAgent, .reservedVariableName, .implicitVariable, .vaultLockedStrictScan: .policy
        }
    }

    /// A stable code for the access log.
    public var code: String {
        switch self {
        case .otherUser: "otherUser"
        case .remoteOrigin: "remoteOrigin"
        case .headlessOrigin: "headlessOrigin"
        case .originUndetermined: "originUndetermined"
        case .consoleSessionInactive: "consoleSessionInactive"
        case .screenLocked: "screenLocked"
        case .sessionRateLimited: "sessionRateLimited"
        case .globalRateLimited: "globalRateLimited"
        case .forwardedAgent: "forwardedAgent"
        case .reservedVariableName: "reservedVariableName"
        case .implicitVariable: "implicitVariable"
        case .vaultLockedStrictScan: "vaultLockedStrictScan"
        }
    }
}

/// D10: the request proceeds without the vault and the tool warns.
public enum FailOpenReason: String, Hashable, Sendable {
    /// `scan --staged` (without `--strict`) while the vault is locked: exit 0 with a warning.
    case vaultLockedScanSkipped
}

public enum PolicyDecision: Hashable, Sendable {
    case allow(AllowBasis)
    /// Show the prompt; then report the user's answer with `PolicyEngine.resolve`.
    case needsApproval(ApprovalPrompt)
    /// The vault must be unlocked first, but no approval is needed (SSH identity listing).
    case needsUnlock
    case failOpen(FailOpenReason)
    case deny(PolicyDenial)
}

/// What the user did with a prompt.
public enum ApprovalOutcome: String, Hashable, Sendable, CaseIterable {
    case approvedOnce
    /// "Allow for N min". Treated as `approvedOnce` if the prompt offered no window.
    case approvedForWindow
    case denied
    /// No answer within the approval timeout (120 s).
    case timedOut
    /// The request went away (the client disconnected).
    case cancelled
}

/// The engine's verdict on an answered prompt.
public enum ApprovalResolution: Hashable, Sendable {
    /// Serve the request. `window` is the window the approval opened, if any.
    case granted(window: WindowID?)
    case refused(RefusalReason)

    public enum RefusalReason: String, Hashable, Sendable {
        case user
        case timeout
        case cancelled
        /// A lock, sleep or similar event happened while the prompt was up.
        case expired
    }
}
