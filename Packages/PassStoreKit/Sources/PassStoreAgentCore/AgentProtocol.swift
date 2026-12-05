import Foundation

/// The messages of the agent's two Mach services. Each service carries one exchange per
/// connection (`XPCMessageClient.SendPolicy.singleExchange`): one request, then one or more
/// replies from the agent, then nothing.
///
/// ## Wire format
///
/// One UTF-8 JSON object per `XPCEnvelope` payload, with a string `type`, an integer
/// `protocol` on requests, and the fields listed below. Encoding is deterministic (sorted keys).
/// Decoding is strict: a request whose `protocol` is ours must have exactly the keys of its
/// type, a reply exactly the keys of its type. A request with another `protocol` is answered
/// `unsupportedProtocol` whatever else it carries, so this rule never stops a future version
/// from being told why.
///
/// | Service | Direction | `type` | Fields | XPC endpoint |
/// |---|---|---|---|---|
/// | `….agent.app` | app → agent | `register` | `protocol`, `build` | none (refused if attached) |
/// | | agent → app | `registered` | — | this registration's link listener, required |
/// | | agent → app | `refused` | `reason` (`unsupportedProtocol`, `otherBuild`, `alreadyRegistered`) | — |
/// | `….agent.cli` | tool → agent | `endpoint` | `protocol`, optional `launch` (`false`: never open the app) | — |
/// | | agent → tool | `appStarting` | — | — |
/// | | agent → tool | `endpoint` | — | the app's listener |
/// | | agent → tool | `appUnavailable` | `reason` (`timedOut`, `launchFailed`, `busy`, `notRunning`, `terminalAccessOff`) | — |
/// | | agent → tool | `unsupportedProtocol` | `agentProtocol` | — |
///
/// The app's endpoint never travels on the Mach service (review F1 of PR 3): the opening
/// message of a Mach-service client reaches whoever answers the name, verified or not. The
/// agent answers `registered` with an anonymous listener made for this registration only; the
/// app connects there holding the agent to its requirement, and sends its endpoint only once
/// the agent has answered on that connection (`AgentLinkAppMessage`).
///
/// `endpoint` with `launch: false` (`endpointIfRunning`) never opens the app: without a
/// registration it is answered `notRunning`. A registration attached without the terminal
/// endpoint (the SSH agent on, terminal access off) answers every `endpoint` request
/// `terminalAccessOff` at once, with or without `launch`, and opens nothing.
///
/// SSH clients that arrive while the app is closed wait in the same `AgentRendezvous` as tools
/// and count toward the same `maximumWaiters`. So while the app is being opened for an SSH
/// client, a `launch: false` request (`status`, `scan --staged`) is still told `notRunning`,
/// and when SSH clients fill the waiting room a tool is told `busy`.
///
/// No message carries a secret, a reference or a path: the agent never sees what the tool asks
/// the app.
public enum AgentProtocol {
    public static let version = 1
    /// Every agent message is tiny; anything larger is refused by the transport.
    public static let maximumMessageBytes = 1024
    /// Build numbers are `CFBundleVersion` values: short, ASCII letters, digits, `.` and `-`.
    public static let maximumBuildLength = 32

    public static func isValidBuild(_ build: String) -> Bool {
        !build.isEmpty && build.utf8.count <= maximumBuildLength && build.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2E || $0 == 0x2D
        }
    }
}

/// App → agent, on `….agent.app`. It carries no endpoint.
public enum AgentAppRequest: Hashable, Sendable {
    case register(build: String)
    /// A request of another protocol version; answered `refused(.unsupportedProtocol)`.
    case otherProtocol(Int)
}

public enum AgentRegistrationRefusal: String, Hashable, Sendable, CaseIterable {
    case unsupportedProtocol
    /// The agent runs another build than the app. If the agent's own bundle now holds another
    /// build than the one it started from (it is the outdated one, after an update), it exits
    /// after this answer, so launchd starts the agent of the bundle that is now installed when
    /// the app connects again. Otherwise the app is the other build (an old copy) and the agent
    /// stays.
    case otherBuild
    /// Another app instance is registered and its connection is alive; it keeps the
    /// registration. The app may ask again later (when that instance quits).
    case alreadyRegistered
}

/// Agent → app.
public enum AgentAppReply: Hashable, Sendable {
    /// The link listener of this registration travels beside the payload. The registration
    /// starts once the app has connected there and attached (`AgentLinkAppMessage.attach`); one
    /// that has not attached within `AgentService.Configuration.attachTimeout` lapses.
    case registered
    case refused(AgentRegistrationRefusal)
}

/// Tool → agent, on `….agent.cli`.
public enum AgentToolRequest: Hashable, Sendable {
    /// The app's endpoint; the agent opens the app if it is not registered (X4).
    case endpoint
    /// The app's endpoint only if the app is registered now: the agent never opens it, and
    /// answers `appUnavailable(.notRunning)` instead. `passstore status` and a pre-commit
    /// `scan --staged` (D10) ask this way. On the wire: `endpoint` with `"launch": false`.
    case endpointIfRunning
    case otherProtocol(Int)
}

public enum AgentAppUnavailable: String, Hashable, Sendable, CaseIterable {
    /// The app was opened but did not register within the agent's launch timeout.
    case timedOut
    /// The app could not be opened.
    case launchFailed
    /// Too many tools are already waiting for the app.
    case busy
    /// The app is running for the SSH agent only: terminal access is off.
    case terminalAccessOff
    /// The app is not registered and the tool asked not to open it (`endpointIfRunning`).
    case notRunning
}

/// Agent → tool. `appStarting` may precede the final reply; every other reply is final.
public enum AgentToolReply: Hashable, Sendable {
    case appStarting
    /// The app's endpoint travels beside the payload.
    case endpoint
    case appUnavailable(AgentAppUnavailable)
    case unsupportedProtocol(agentProtocol: Int)

    public var isFinal: Bool { self != .appStarting }
}

public enum AgentMessageError: Error, Hashable, Sendable {
    /// Not a JSON object with a string `type`.
    case notJSONObject
    /// A key is missing or unexpected, or a value has the wrong type or range. Carries the key.
    case invalidField(String)
    case unknownType
}

public enum AgentCodec {
    // MARK: Requests

    public static func encode(_ request: AgentAppRequest) -> [UInt8] {
        switch request {
        case let .register(build): object(["type": "register", "protocol": AgentProtocol.version, "build": build])
        case let .otherProtocol(version): object(["type": "register", "protocol": version])
        }
    }

    public static func encode(_ request: AgentToolRequest) -> [UInt8] {
        switch request {
        case .endpoint: object(["type": "endpoint", "protocol": AgentProtocol.version])
        case .endpointIfRunning: object(["type": "endpoint", "protocol": AgentProtocol.version, "launch": false])
        case let .otherProtocol(version): object(["type": "endpoint", "protocol": version])
        }
    }

    public static func decodeAppRequest(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentAppRequest {
        let (type, fields) = try typed(bytes)
        guard type == "register" else { throw .unknownType }
        let version = try integer(fields, "protocol")
        guard version == AgentProtocol.version else { return .otherProtocol(version) }
        try requireKeys(fields, ["type", "protocol", "build"])
        guard let build = fields["build"] as? String, AgentProtocol.isValidBuild(build) else { throw .invalidField("build") }
        return .register(build: build)
    }

    public static func decodeToolRequest(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentToolRequest {
        let (type, fields) = try typed(bytes)
        guard type == "endpoint" else { throw .unknownType }
        let version = try integer(fields, "protocol")
        guard version == AgentProtocol.version else { return .otherProtocol(version) }
        guard fields["launch"] != nil else {
            try requireKeys(fields, ["type", "protocol"])
            return .endpoint
        }
        try requireKeys(fields, ["type", "protocol", "launch"])
        // A JSON boolean only (`NSNumber` of the boolean type), and only `false`: `true` is
        // the default and is never sent, so one request has one spelling.
        guard let launch = fields["launch"] as? NSNumber, CFGetTypeID(launch) == CFBooleanGetTypeID(), !launch.boolValue else {
            throw .invalidField("launch")
        }
        return .endpointIfRunning
    }

    // MARK: Replies

    public static func encode(_ reply: AgentAppReply) -> [UInt8] {
        switch reply {
        case .registered: object(["type": "registered"])
        case let .refused(reason): object(["type": "refused", "reason": reason.rawValue])
        }
    }

    public static func encode(_ reply: AgentToolReply) -> [UInt8] {
        switch reply {
        case .appStarting: object(["type": "appStarting"])
        case .endpoint: object(["type": "endpoint"])
        case let .appUnavailable(reason): object(["type": "appUnavailable", "reason": reason.rawValue])
        case let .unsupportedProtocol(version): object(["type": "unsupportedProtocol", "agentProtocol": version])
        }
    }

    public static func decodeAppReply(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentAppReply {
        let (type, fields) = try typed(bytes)
        switch type {
        case "registered":
            try requireKeys(fields, ["type"])
            return .registered
        case "refused":
            try requireKeys(fields, ["type", "reason"])
            guard let reason = (fields["reason"] as? String).flatMap(AgentRegistrationRefusal.init(rawValue:)) else {
                throw .invalidField("reason")
            }
            return .refused(reason)
        default:
            throw .unknownType
        }
    }

    public static func decodeToolReply(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentToolReply {
        let (type, fields) = try typed(bytes)
        switch type {
        case "appStarting":
            try requireKeys(fields, ["type"])
            return .appStarting
        case "endpoint":
            try requireKeys(fields, ["type"])
            return .endpoint
        case "appUnavailable":
            try requireKeys(fields, ["type", "reason"])
            guard let reason = (fields["reason"] as? String).flatMap(AgentAppUnavailable.init(rawValue:)) else {
                throw .invalidField("reason")
            }
            return .appUnavailable(reason)
        case "unsupportedProtocol":
            try requireKeys(fields, ["type", "agentProtocol"])
            return .unsupportedProtocol(agentProtocol: try integer(fields, "agentProtocol"))
        default:
            throw .unknownType
        }
    }

    // MARK: JSON

    private static func object(_ fields: [String: Any]) -> [UInt8] {
        // Only strings and small integers: serialisation cannot fail.
        let data = try! JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        return Array(data)
    }

    private static func typed(_ bytes: [UInt8]) throws(AgentMessageError) -> (String, [String: Any]) {
        guard bytes.count <= AgentProtocol.maximumMessageBytes,
              let value = try? JSONSerialization.jsonObject(with: Data(bytes)),
              let fields = value as? [String: Any],
              let type = fields["type"] as? String
        else { throw .notJSONObject }
        return (type, fields)
    }

    private static func requireKeys(_ fields: [String: Any], _ keys: Set<String>) throws(AgentMessageError) {
        let present = Set(fields.keys)
        if let extra = present.subtracting(keys).sorted().first { throw .invalidField(extra) }
        if let missing = keys.subtracting(present).sorted().first { throw .invalidField(missing) }
    }

    /// An integer in 0...10_000 (JSON numbers decode as `NSNumber`; booleans and fractions are
    /// refused).
    private static func integer(_ fields: [String: Any], _ key: String) throws(AgentMessageError) -> Int {
        guard let number = fields[key] as? NSNumber,
              CFGetTypeID(number) == CFNumberGetTypeID(), !CFNumberIsFloatType(number),
              (0...10_000).contains(number.intValue)
        else { throw .invalidField(key) }
        return number.intValue
    }
}
