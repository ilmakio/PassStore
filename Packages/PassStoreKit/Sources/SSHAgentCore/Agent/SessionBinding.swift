/// Whether a connection carries a forwarded agent, as far as the client said.
public enum ForwardingStatus: Hashable, Sendable {
    /// A `session-bind` with `is_forwarding` set arrived on this connection. Signing is refused
    /// and the identity list is empty from then on.
    case forwarded
    /// The connection was bound, with a verified host-key signature, for authentication.
    case notForwarded
    /// No successful binding: an old or third-party client, or a host key this agent cannot
    /// verify. Forwarding cannot be ruled out.
    case unknown
}

/// Why a `session-bind@openssh.com` was refused. The reply is `SSH_AGENT_EXTENSION_FAILURE`.
public enum SessionBindRefusal: Error, Hashable, Sendable {
    /// The host key's type is not one this agent can verify.
    case unsupportedHostKey(String)
    /// The session identifier is empty or longer than 128 bytes.
    case invalidSessionID
    /// The host key's signature over the session identifier does not verify.
    case invalidSignature
    /// The connection was already bound for authentication; only forwarding hops may follow.
    case alreadyBoundForAuthentication
    /// The same session identifier was bound before with a different host key.
    case sessionIDBoundToDifferentKey
    case tooManyBindings
}

/// The `session-bind@openssh.com` state of one connection (`PROTOCOL.agent` §1).
///
/// The rules follow OpenSSH's `process_ext_session_bind`: the host key must sign the session
/// identifier; a connection bound for authentication accepts no further binding; a repeated
/// identical binding after forwarding hops is accepted without being recorded twice; at most 16
/// bindings. One rule is stricter: `is_forwarding` is honoured even when the binding is then
/// refused (for example for a host key type that cannot be verified), because claiming
/// forwarding can only take capabilities away.
public struct SessionBindingState: Hashable, Sendable {
    public struct Binding: Hashable, Sendable {
        public let hostKey: SSHPublicKey
        public let sessionID: [UInt8]
        public let isForwarding: Bool
    }

    public private(set) var bindings: [Binding] = []
    /// Whether any `session-bind` arrived, accepted or not.
    public private(set) var bindAttempted = false
    /// How many `session-bind` requests were refused on this connection.
    public private(set) var refusedBindings = 0
    private var forwardingClaimed = false

    public init() {}

    public var forwarding: ForwardingStatus {
        if forwardingClaimed { return .forwarded }
        return bindings.isEmpty ? .unknown : .notForwarded
    }

    /// The binding user authentication on this connection must match: the most recent one,
    /// when it was made for authentication.
    public var authenticationBinding: Binding? {
        guard let last = bindings.last, !last.isForwarding else { return nil }
        return last
    }

    /// Applies the contents of a `session-bind@openssh.com` extension request (everything after
    /// the extension name). A structural error throws and the connection is to be closed;
    /// otherwise the result is the binding now in force for that session, or the refusal.
    public mutating func bind(_ contents: [UInt8]) throws(SSHWireError) -> Result<Binding, SessionBindRefusal> {
        let result = try bindOnce(contents)
        if case .failure = result { refusedBindings += 1 }
        return result
    }

    private mutating func bindOnce(_ contents: [UInt8]) throws(SSHWireError) -> Result<Binding, SessionBindRefusal> {
        var reader = SSHWireReader(contents)
        let hostKeyBlob = Array(try reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength))
        let sessionID = Array(try reader.readString(maximumLength: 64 * 1024))
        let signature = Array(try reader.readString(maximumLength: 64 * 1024))
        let isForwarding = try reader.readBool()
        try reader.expectEnd()

        bindAttempted = true
        if isForwarding { forwardingClaimed = true }

        let hostKey: SSHPublicKey
        do {
            hostKey = try SSHPublicKey(blob: hostKeyBlob)
        } catch {
            let name = (try? SSHKeyBlob(hostKeyBlob).typeName) ?? "?"
            return .failure(.unsupportedHostKey(name))
        }
        guard !sessionID.isEmpty, sessionID.count <= AgentLimits.maximumSessionIDLength else {
            return .failure(.invalidSessionID)
        }
        guard hostKey.isValidSignature(signature, for: sessionID) else {
            return .failure(.invalidSignature)
        }
        for existing in bindings {
            guard existing.isForwarding else { return .failure(.alreadyBoundForAuthentication) }
            let sameSession = constantTimeEqual(existing.sessionID, sessionID)
            if sameSession, existing.hostKey == hostKey { return .success(existing) }
            if sameSession { return .failure(.sessionIDBoundToDifferentKey) }
        }
        guard bindings.count < AgentLimits.maximumBindingsPerConnection else {
            return .failure(.tooManyBindings)
        }
        let binding = Binding(hostKey: hostKey, sessionID: sessionID, isForwarding: isForwarding)
        bindings.append(binding)
        return .success(binding)
    }
}
