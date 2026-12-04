import Foundation
import PassStoreIPC

/// How a request ended, for the access log (D6). Open, so entries from newer builds decode.
public struct AccessOutcome: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// Approved for this request only.
    public static let approvedOnce: AccessOutcome = "approvedOnce"
    /// Approved by opening a window, or served by an existing one (`window` says which).
    public static let approvedWindow: AccessOutcome = "approvedWindow"
    /// Needed no approval (`status`, SSH identity listing while unlocked).
    public static let allowed: AccessOutcome = "allowed"
    /// Denied by the user or by policy (`reason` says which).
    public static let denied: AccessOutcome = "denied"
    /// The vault was locked and the prompt timed out.
    public static let lockedTimeout: AccessOutcome = "lockedTimeout"
    /// Denied because of a remote or headless origin, or the session state (D11).
    public static let remoteDenied: AccessOutcome = "remoteDenied"
    public static let rateLimited: AccessOutcome = "rateLimited"
    /// D10: `scan --staged` skipped while locked.
    public static let skippedLocked: AccessOutcome = "skippedLocked"
    /// The prompt was voided by lock/sleep, or the client went away.
    public static let cancelled: AccessOutcome = "cancelled"
}

/// One access-log record. Never holds a value, an argument vector, or anything the tool
/// could not have told the user on screen: argv is kept only as its digest and program name.
///
/// ## Encoding
///
/// - `Codable`, keyed, with absent optionals omitted. `time` is integer milliseconds since
///   1970, so the encoding does not depend on the encoder's date strategy.
/// - `v` is the entry format version (1). Decoders ignore unknown keys, accept unknown verbs
///   and outcomes, and default missing optional fields, so a 2.x vault can be read by any
///   later build and the reverse loses only the new fields.
/// - Bounded: every string is cut to `Bounds.maximumStringBytes` UTF-8 bytes, lists to their
///   `Bounds` caps, on creation *and* on decode, so a damaged or hostile vault cannot make
///   one entry large. The worst case encodes to less than `Bounds.maximumEncodedBytes`.
public struct AccessLogEntry: Codable, Hashable, Sendable {
    public enum Bounds {
        public static let maximumStringBytes = 512
        public static let maximumItems = 32
        public static let maximumAncestors = 8
        public static let maximumEncodedBytes = 32 * 1024
    }

    public static let currentVersion = 1

    public var version: Int
    public var time: Date
    public var verb: AccessVerb
    public var outcome: AccessOutcome
    /// For `denied` and the other refusals: a `PolicyDenial.code`, `user`, `timeout`,
    /// `cancelled` or `expired`.
    public var reason: String?
    public var window: WindowUse?
    public var targets: Targets
    public var requester: Requester

    public struct WindowUse: Codable, Hashable, Sendable {
        public var id: UInt64
        /// `true` when this approval opened the window, `false` when it was covered by it.
        public var opened: Bool

        public init(id: UInt64, opened: Bool) {
            self.id = id
            self.opened = opened
        }
    }

    public struct Targets: Codable, Hashable, Sendable {
        public var items: [ItemFieldReference]
        /// Items beyond `Bounds.maximumItems`.
        public var omittedItems: Int?
        /// `run`: the program's file name and `RunAccess.argumentsDigest`.
        public var program: String?
        public var argumentsDigest: String?
        /// `list`/completions.
        public var filter: ListFilter?
        /// `scan --staged`.
        public var repository: String?
        /// SSH.
        public var keyFingerprint: String?
        public var hostKeyFingerprint: String?
        public var sshUser: String?
        public var namespace: String?
        public var unrecognizedBytes: Int?
        public var forwarding: SSHForwarding?

        public init(
            items: [ItemFieldReference] = [], omittedItems: Int? = nil, program: String? = nil, argumentsDigest: String? = nil,
            filter: ListFilter? = nil, repository: String? = nil, keyFingerprint: String? = nil, hostKeyFingerprint: String? = nil,
            sshUser: String? = nil, namespace: String? = nil, unrecognizedBytes: Int? = nil, forwarding: SSHForwarding? = nil
        ) {
            self.items = items
            self.omittedItems = omittedItems
            self.program = program
            self.argumentsDigest = argumentsDigest
            self.filter = filter
            self.repository = repository
            self.keyFingerprint = keyFingerprint
            self.hostKeyFingerprint = hostKeyFingerprint
            self.sshUser = sshUser
            self.namespace = namespace
            self.unrecognizedBytes = unrecognizedBytes
            self.forwarding = forwarding
        }

        private enum CodingKeys: String, CodingKey {
            case items, omittedItems, program, argumentsDigest, filter, repository, keyFingerprint, hostKeyFingerprint,
                 sshUser, namespace, unrecognizedBytes, forwarding
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            items = try container.decodeIfPresent([ItemFieldReference].self, forKey: .items) ?? []
            omittedItems = try container.decodeIfPresent(Int.self, forKey: .omittedItems)
            program = try container.decodeIfPresent(String.self, forKey: .program)
            argumentsDigest = try container.decodeIfPresent(String.self, forKey: .argumentsDigest)
            filter = try container.decodeIfPresent(ListFilter.self, forKey: .filter)
            repository = try container.decodeIfPresent(String.self, forKey: .repository)
            keyFingerprint = try container.decodeIfPresent(String.self, forKey: .keyFingerprint)
            hostKeyFingerprint = try container.decodeIfPresent(String.self, forKey: .hostKeyFingerprint)
            sshUser = try container.decodeIfPresent(String.self, forKey: .sshUser)
            namespace = try container.decodeIfPresent(String.self, forKey: .namespace)
            unrecognizedBytes = try container.decodeIfPresent(Int.self, forKey: .unrecognizedBytes)
            // An unknown forwarding state from a newer build reads as "unknown".
            forwarding = try container.decodeIfPresent(String.self, forKey: .forwarding).map { SSHForwarding(rawValue: $0) ?? .unknown }
        }
    }

    /// The requester as the kernel described it.
    public struct Requester: Codable, Hashable, Sendable {
        public var pid: Int32
        /// `nil`: could not be determined.
        public var path: String?
        /// Ancestor paths, nearest first; `nil` entries could not be determined.
        public var ancestors: [String?]
        /// `launchd`, `parentExited`, `depthLimit`, `failed` or `truncated`.
        public var ancestryEnd: String
        public var terminal: String?
        public var workingDirectory: String?
        public var signingIdentifier: String?
        public var teamIdentifier: String?
        /// `CodeAnchor` raw value plus `-invalid` when the signature failed validation, or
        /// `unknown` when it could not be checked.
        public var signature: String
        /// `terminal`, `application`, `remote`, `headless` or `undetermined`.
        public var origin: String

        public init(
            pid: Int32, path: String?, ancestors: [String?], ancestryEnd: String, terminal: String?, workingDirectory: String?,
            signingIdentifier: String?, teamIdentifier: String?, signature: String, origin: String
        ) {
            self.pid = pid
            self.path = path
            self.ancestors = ancestors
            self.ancestryEnd = ancestryEnd
            self.terminal = terminal
            self.workingDirectory = workingDirectory
            self.signingIdentifier = signingIdentifier
            self.teamIdentifier = teamIdentifier
            self.signature = signature
            self.origin = origin
        }

        private enum CodingKeys: String, CodingKey {
            case pid, path, ancestors, ancestryEnd, terminal, workingDirectory, signingIdentifier, teamIdentifier, signature, origin
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            pid = try container.decodeIfPresent(Int32.self, forKey: .pid) ?? 0
            path = try container.decodeIfPresent(String.self, forKey: .path)
            ancestors = try container.decodeIfPresent([String?].self, forKey: .ancestors) ?? []
            ancestryEnd = try container.decodeIfPresent(String.self, forKey: .ancestryEnd) ?? "unknown"
            terminal = try container.decodeIfPresent(String.self, forKey: .terminal)
            workingDirectory = try container.decodeIfPresent(String.self, forKey: .workingDirectory)
            signingIdentifier = try container.decodeIfPresent(String.self, forKey: .signingIdentifier)
            teamIdentifier = try container.decodeIfPresent(String.self, forKey: .teamIdentifier)
            signature = try container.decodeIfPresent(String.self, forKey: .signature) ?? "unknown"
            origin = try container.decodeIfPresent(String.self, forKey: .origin) ?? "undetermined"
        }
    }

    public init(
        version: Int = AccessLogEntry.currentVersion, time: Date, verb: AccessVerb, outcome: AccessOutcome, reason: String? = nil,
        window: WindowUse? = nil, targets: Targets, requester: Requester
    ) {
        self.version = version
        self.time = time
        self.verb = verb
        self.outcome = outcome
        self.reason = reason
        self.window = window
        self.targets = targets
        self.requester = requester
        applyBounds()
    }

    // MARK: Codable

    private enum CodingKeys: String, CodingKey {
        case version = "v", time, verb, outcome, reason, window, targets, requester
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decodeIfPresent(Int.self, forKey: .version) ?? 1
        let milliseconds = try container.decode(Int64.self, forKey: .time)
        time = Date(timeIntervalSince1970: Double(milliseconds) / 1000)
        verb = try container.decode(AccessVerb.self, forKey: .verb)
        outcome = try container.decode(AccessOutcome.self, forKey: .outcome)
        reason = try container.decodeIfPresent(String.self, forKey: .reason)
        window = try container.decodeIfPresent(WindowUse.self, forKey: .window)
        targets = try container.decodeIfPresent(Targets.self, forKey: .targets) ?? Targets()
        requester = try container.decode(Requester.self, forKey: .requester)
        applyBounds()
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encode(Int64((time.timeIntervalSince1970 * 1000).rounded()), forKey: .time)
        try container.encode(verb, forKey: .verb)
        try container.encode(outcome, forKey: .outcome)
        try container.encodeIfPresent(reason, forKey: .reason)
        try container.encodeIfPresent(window, forKey: .window)
        try container.encode(targets, forKey: .targets)
        try container.encode(requester, forKey: .requester)
    }

    // MARK: Bounds

    private mutating func applyBounds() {
        func cut(_ value: inout String) { value = Self.truncated(value) }
        func cut(_ value: inout String?) { value = value.map { Self.truncated($0) } }

        verb = AccessVerb(rawValue: Self.truncated(verb.rawValue, limit: 64))
        outcome = AccessOutcome(rawValue: Self.truncated(outcome.rawValue, limit: 64))
        cut(&reason)
        if targets.items.count > Bounds.maximumItems {
            targets.omittedItems = (targets.omittedItems ?? 0) + targets.items.count - Bounds.maximumItems
            targets.items.removeLast(targets.items.count - Bounds.maximumItems)
        }
        for index in targets.items.indices { cut(&targets.items[index].fieldKey) }
        cut(&targets.program)
        cut(&targets.argumentsDigest)
        if var filter = targets.filter {
            cut(&filter.workspace)
            cut(&filter.environment)
            targets.filter = filter
        }
        cut(&targets.repository)
        cut(&targets.keyFingerprint)
        cut(&targets.hostKeyFingerprint)
        cut(&targets.sshUser)
        cut(&targets.namespace)

        cut(&requester.path)
        if requester.ancestors.count > Bounds.maximumAncestors {
            requester.ancestors.removeLast(requester.ancestors.count - Bounds.maximumAncestors)
            requester.ancestryEnd = "truncated"
        }
        for index in requester.ancestors.indices { cut(&requester.ancestors[index]) }
        requester.ancestryEnd = Self.truncated(requester.ancestryEnd, limit: 64)
        cut(&requester.terminal)
        cut(&requester.workingDirectory)
        cut(&requester.signingIdentifier)
        cut(&requester.teamIdentifier)
        requester.signature = Self.truncated(requester.signature, limit: 64)
        requester.origin = Self.truncated(requester.origin, limit: 64)
    }

    /// Cut to at most `limit` UTF-8 bytes on a character boundary, ending in `…` when cut.
    static func truncated(_ value: String, limit: Int = Bounds.maximumStringBytes) -> String {
        guard value.utf8.count > limit else { return value }
        let ellipsis = "…"
        var result = ""
        var bytes = 0
        for character in value {
            let size = character.utf8.count
            guard bytes + size + ellipsis.utf8.count <= limit else { break }
            result.append(character)
            bytes += size
        }
        return result + ellipsis
    }
}

// MARK: - Building entries

extension AccessLogEntry.Targets {
    /// What the log records about a request. No values, no argv.
    public init(_ request: AccessRequest) {
        self.init()
        switch request {
        case .status, .scanPaths, .sshIdentities:
            break
        case let .list(filter), let .completions(filter):
            self.filter = filter
        case let .get(value), let .copy(value):
            items = [value.target]
        case let .run(run):
            items = run.targets.sorted()
            program = run.programName
            argumentsDigest = run.argumentsDigest
        case let .scanStaged(scan):
            repository = scan.repositoryPath
        case let .sshSign(sign):
            items = [ItemFieldReference(itemID: sign.keyItemID)]
            keyFingerprint = sign.keyFingerprint
            forwarding = sign.forwarding
            switch sign.purpose {
            case let .authentication(user, hostKey, _):
                sshUser = user
                hostKeyFingerprint = hostKey
            case let .signature(name):
                namespace = name
            case let .unrecognized(byteCount):
                unrecognizedBytes = byteCount
            }
        }
    }
}

extension AccessLogEntry.Requester {
    public init(_ peer: PeerDescription) {
        let end: String
        switch peer.ancestryEnd {
        case .reachedLaunchd: end = "launchd"
        case .parentExited: end = "parentExited"
        case .depthLimit: end = "depthLimit"
        case .failed: end = "failed"
        }
        let signature: String
        switch peer.codeIdentity {
        case let .observed(code): signature = code.anchor.rawValue + (code.isSignatureValid ? "" : "-invalid")
        case .notDetermined: signature = "unknown"
        }
        let terminal: String?
        switch peer.terminal {
        case let .observed(.device(device, name)): terminal = name ?? "dev:\(device)"
        case .observed(.none): terminal = "none"
        case .notDetermined: terminal = nil
        }
        let origin: String
        switch OriginClassifier.classify(peer) {
        case .terminal: origin = "terminal"
        case .application: origin = "application"
        case .remote: origin = "remote"
        case .headless: origin = "headless"
        case .undetermined: origin = "undetermined"
        }
        self.init(
            pid: peer.pid,
            path: peer.executablePath.value,
            ancestors: peer.ancestors.map(\.executablePath.value),
            ancestryEnd: end,
            terminal: terminal,
            workingDirectory: peer.workingDirectory.value,
            signingIdentifier: peer.codeIdentity.value?.signingIdentifier,
            teamIdentifier: peer.codeIdentity.value?.teamIdentifier,
            signature: signature,
            origin: origin
        )
    }
}

extension AccessLogEntry {
    /// The entry for a decision that ended without a prompt.
    public init(time: Date, request: AccessRequest, peer: PeerDescription, decision: PolicyDecision) {
        let outcome: AccessOutcome
        var reason: String?
        var window: WindowUse?
        switch decision {
        case let .allow(.window(id)):
            outcome = .approvedWindow
            window = WindowUse(id: id.rawValue, opened: false)
        case .allow(.noApprovalNeeded):
            outcome = .allowed
        case .failOpen:
            outcome = .skippedLocked
        case let .deny(denial):
            switch denial.wireReason {
            case .remote: outcome = .remoteDenied
            case .rateLimited: outcome = .rateLimited
            default: outcome = .denied
            }
            reason = denial.code
        case .needsApproval, .needsUnlock:
            // Not final: log the resolution instead. Recorded as cancelled if logged anyway.
            outcome = .cancelled
        }
        self.init(time: time, verb: request.verb, outcome: outcome, reason: reason, window: window,
                  targets: Targets(request), requester: Requester(peer))
    }

    /// The entry for an answered prompt.
    public init(time: Date, request: AccessRequest, peer: PeerDescription, prompt: ApprovalPrompt, resolution: ApprovalResolution) {
        let outcome: AccessOutcome
        var reason: String?
        var window: WindowUse?
        switch resolution {
        case let .granted(id?):
            outcome = .approvedWindow
            window = WindowUse(id: id.rawValue, opened: true)
        case .granted(nil):
            outcome = .approvedOnce
        case let .refused(refusal):
            switch refusal {
            case .user: outcome = .denied
            case .timeout: outcome = prompt.requiresUnlock ? .lockedTimeout : .denied
            case .cancelled, .expired: outcome = .cancelled
            }
            reason = refusal.rawValue
        }
        self.init(time: time, verb: request.verb, outcome: outcome, reason: reason, window: window,
                  targets: Targets(request), requester: Requester(peer))
    }
}
