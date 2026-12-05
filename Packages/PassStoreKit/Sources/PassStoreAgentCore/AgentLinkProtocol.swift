import Foundation

/// The messages of the link between the app and the agent: an endpoint connection to the
/// anonymous listener the agent made for one registration (`AgentAppReply.registered`). Unlike
/// the Mach services it is a session (`XPCMessageClient.SendPolicy.session`): XPC never
/// re-establishes an endpoint connection, so every message reaches the agent that answered.
///
/// ## Order
///
/// 1. app → agent `hello`: carries nothing (the client's opening message may reach a process
///    that is not yet proven to be the agent);
/// 2. agent → app `ready`: XPC has held it to the agent's requirement, so the app now knows who
///    it talks to;
/// 3. app → agent `attach {terminal}`, with the terminal server's endpoint attached exactly when
///    `terminal` is true; agent → app `attached`. The registration is live from here until the
///    connection ends;
/// 4. the SSH relay, in both directions, for as long as the link lasts.
///
/// ## The SSH relay (§5)
///
/// The agent owns `~/.passstore/agent.sock` and forwards each complete agent-protocol frame it
/// reads (length prefix included, at most `AgentLinkProtocol.maximumFrameBytes`) as `sshData`;
/// the app answers with the bytes to write back (`sshReply`) and may end a connection
/// (`sshClose`). `sshOpened` comes before a connection's first `sshData` and carries the audit
/// token the agent read from the socket at accept (`LOCAL_PEERTOKEN`); the app describes the
/// requester from it. `sshClosed` tells the app the client hung up. Connection ids are the
/// agent's, unique for the agent's lifetime, in `1...maximumConnectionID`. `sshSocketReplaced`
/// tells the app that the socket path no longer names the agent's socket (sent once when it is
/// noticed, and again after `attached` on every later link): Settings warns about it.
///
/// What crosses the agent is public: key blobs, the data to sign, signatures. Private keys,
/// the vault and the decision stay in the app.
///
/// ## Wire format
///
/// One UTF-8 JSON object per `XPCEnvelope` payload, with a string `type` and exactly the keys
/// of its type; bytes as standard base64. Decoding is strict, like `AgentCodec`.
public enum AgentLinkProtocol {
    /// The largest agent-protocol frame relayed: 4 bytes of length and 256 KiB of message
    /// (`AGENT_MAX_LEN`). The socket reader refuses anything larger before forwarding it.
    public static let maximumFrameBytes = 4 + 256 * 1024
    /// The largest reply the app may ask the agent to write in one message.
    public static let maximumReplyBytes = 4 + 256 * 1024
    /// Largest link message: a frame in base64 and its JSON around it.
    public static let maximumMessageBytes = 512 * 1024
    /// Connection ids stay exactly representable as JSON numbers.
    public static let maximumConnectionID: UInt64 = 1 << 52
}

/// App → agent, on the link.
public enum AgentLinkAppMessage: Hashable, Sendable {
    case hello
    /// `terminal`: whether the terminal server's endpoint travels beside the payload. Without
    /// it (the SSH agent on, terminal access off), a tool is answered `terminalAccessOff`.
    case attach(terminal: Bool)
    /// Bytes to write to SSH connection `connection`, as they are (already framed).
    case sshReply(connection: UInt64, bytes: [UInt8])
    /// Close SSH connection `connection` (after any reply sent before).
    case sshClose(connection: UInt64)
}

/// Agent → app, on the link.
public enum AgentLinkAgentMessage: Hashable, Sendable {
    case ready
    case attached
    /// A client connected to the SSH socket. `auditToken` is the peer's `audit_token_t` bytes.
    case sshOpened(connection: UInt64, auditToken: [UInt8])
    /// One complete agent-protocol frame from that client.
    case sshData(connection: UInt64, frame: [UInt8])
    /// The client hung up, or the agent closed the connection.
    case sshClosed(connection: UInt64)
    /// Another program unlinked or replaced `~/.passstore/agent.sock` (security review of
    /// #62, M4).
    case sshSocketReplaced
}

public enum AgentLinkCodec {
    public static func encode(_ message: AgentLinkAppMessage) -> [UInt8] {
        switch message {
        case .hello: object(["type": "hello"])
        case let .attach(terminal): object(["type": "attach", "terminal": terminal])
        case let .sshReply(connection, bytes): object(["type": "sshReply", "connection": connection, "bytes": Data(bytes).base64EncodedString()])
        case let .sshClose(connection): object(["type": "sshClose", "connection": connection])
        }
    }

    public static func encode(_ message: AgentLinkAgentMessage) -> [UInt8] {
        switch message {
        case .ready: object(["type": "ready"])
        case .attached: object(["type": "attached"])
        case let .sshOpened(connection, token):
            object(["type": "sshOpened", "connection": connection, "auditToken": Data(token).base64EncodedString()])
        case let .sshData(connection, frame):
            object(["type": "sshData", "connection": connection, "frame": Data(frame).base64EncodedString()])
        case let .sshClosed(connection): object(["type": "sshClosed", "connection": connection])
        case .sshSocketReplaced: object(["type": "sshSocketReplaced"])
        }
    }

    public static func decodeAppMessage(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentLinkAppMessage {
        let (type, fields) = try typed(bytes)
        switch type {
        case "hello":
            try requireKeys(fields, ["type"])
            return .hello
        case "attach":
            try requireKeys(fields, ["type", "terminal"])
            return .attach(terminal: try boolean(fields, "terminal"))
        case "sshReply":
            try requireKeys(fields, ["type", "connection", "bytes"])
            return .sshReply(
                connection: try connection(fields),
                bytes: try base64(fields, "bytes", maximumBytes: AgentLinkProtocol.maximumReplyBytes)
            )
        case "sshClose":
            try requireKeys(fields, ["type", "connection"])
            return .sshClose(connection: try connection(fields))
        default:
            throw .unknownType
        }
    }

    public static func decodeAgentMessage(_ bytes: [UInt8]) throws(AgentMessageError) -> AgentLinkAgentMessage {
        let (type, fields) = try typed(bytes)
        switch type {
        case "ready":
            try requireKeys(fields, ["type"])
            return .ready
        case "attached":
            try requireKeys(fields, ["type"])
            return .attached
        case "sshOpened":
            try requireKeys(fields, ["type", "connection", "auditToken"])
            let token = try base64(fields, "auditToken", maximumBytes: 64)
            guard !token.isEmpty else { throw .invalidField("auditToken") }
            return .sshOpened(connection: try connection(fields), auditToken: token)
        case "sshData":
            try requireKeys(fields, ["type", "connection", "frame"])
            let frame = try base64(fields, "frame", maximumBytes: AgentLinkProtocol.maximumFrameBytes)
            guard frame.count > 4 else { throw .invalidField("frame") }
            return .sshData(connection: try connection(fields), frame: frame)
        case "sshClosed":
            try requireKeys(fields, ["type", "connection"])
            return .sshClosed(connection: try connection(fields))
        case "sshSocketReplaced":
            try requireKeys(fields, ["type"])
            return .sshSocketReplaced
        default:
            throw .unknownType
        }
    }

    // MARK: JSON

    private static func object(_ fields: [String: Any]) -> [UInt8] {
        // Strings, booleans and integers only: serialisation cannot fail.
        let data = try! JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys, .withoutEscapingSlashes])
        return Array(data)
    }

    private static func typed(_ bytes: [UInt8]) throws(AgentMessageError) -> (String, [String: Any]) {
        guard bytes.count <= AgentLinkProtocol.maximumMessageBytes,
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

    private static func connection(_ fields: [String: Any]) throws(AgentMessageError) -> UInt64 {
        guard let number = fields["connection"] as? NSNumber,
              CFGetTypeID(number) == CFNumberGetTypeID(), !CFNumberIsFloatType(number),
              number.int64Value >= 1, UInt64(number.int64Value) <= AgentLinkProtocol.maximumConnectionID
        else { throw .invalidField("connection") }
        return UInt64(number.int64Value)
    }

    private static func boolean(_ fields: [String: Any], _ key: String) throws(AgentMessageError) -> Bool {
        guard let number = fields[key] as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { throw .invalidField(key) }
        return number.boolValue
    }

    private static func base64(_ fields: [String: Any], _ key: String, maximumBytes: Int) throws(AgentMessageError) -> [UInt8] {
        guard let text = fields[key] as? String, text.utf8.count <= (maximumBytes + 2) / 3 * 4,
              let data = Data(base64Encoded: text), data.count <= maximumBytes
        else { throw .invalidField(key) }
        return Array(data)
    }
}
