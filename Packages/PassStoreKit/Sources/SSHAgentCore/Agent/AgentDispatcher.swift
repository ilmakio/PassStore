/// Identifies one client connection to the agent socket. The server assigns it and maps it to
/// what it knows about the peer (process, tty, …); the dispatcher only passes it along.
public struct AgentConnectionID: Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt64
    public init(_ rawValue: UInt64) { self.rawValue = rawValue }
    public var description: String { "#\(rawValue)" }
}

/// Supplies keys. Implemented by the app over the vault; the dispatcher never stores keys.
public protocol AgentKeySource: Sendable {
    /// The identities this connection may see, in the user's order. Keys of unsupported types
    /// or sizes are dropped and the list is capped by the dispatcher. May wait (for example
    /// while the vault unlocks) and may return an empty list.
    func identities(for connection: AgentConnectionID) async -> [AgentIdentity]

    /// The identities a sign request on this connection may name. Asked before every
    /// signature, so it must not count as a listing: a client listing in a loop would
    /// otherwise use up what the signature needs (security review of #62, M1). The approver
    /// still decides the signature itself. Defaults to `identities(for:)`.
    func signingIdentities(for connection: AgentConnectionID) async -> [AgentIdentity]

    /// The private key of `identity`, decoded for one signature. Called only after the
    /// approver returned `.allow`; the dispatcher drops the key right after signing.
    func privateKey(for identity: AgentIdentity, connection: AgentConnectionID) async throws -> SSHPrivateKey
}

/// Decides whether a signature may be made. Implemented by the app (policy, prompt, user
/// presence). Nothing is signed unless this returns `.allow` for that exact request.
public extension AgentKeySource {
    func signingIdentities(for connection: AgentConnectionID) async -> [AgentIdentity] {
        await identities(for: connection)
    }
}

public protocol AgentSignApprover: Sendable {
    func decide(_ request: SignApprovalRequest) async -> SignApprovalDecision
}

public enum SignApprovalDecision: Hashable, Sendable {
    case allow
    case deny
}

/// The server the signature is for, as far as this agent can tell.
public enum DestinationHostKey: Hashable, Sendable {
    /// The connection's authentication binding: its host key signed the session identifier,
    /// and the signed data names that same session (and host key, when host-bound).
    case verified(SSHPublicKey)
    /// Named only inside the signed data (host-bound userauth on a connection that was never
    /// bound). The client says so; nothing proves it.
    case claimed(SSHKeyBlob)
    /// Not known: not a userauth request, or a userauth request with no host key and no
    /// binding.
    case unknown
}

/// Everything an approval prompt can honestly show about a sign request.
public struct SignApprovalRequest: Hashable, Sendable {
    public let connection: AgentConnectionID
    public let identity: AgentIdentity
    public let algorithm: SSHSignatureAlgorithm
    public let payload: SignedPayload
    public let destination: DestinationHostKey
    /// Never `.forwarded`: those requests are refused before anyone is asked.
    public let forwarding: ForwardingStatus
}

/// Why a sign request got `SSH_AGENT_FAILURE`.
public enum SignRefusal: Hashable, Sendable {
    /// The connection carries a forwarded agent.
    case forwarded
    /// The key is not offered to this connection (or is not a supported type or size).
    case unknownKey
    /// RSA without a SHA-2 flag (that is, SHA-1 `ssh-rsa`), or flags this agent does not know.
    case unsupportedFlags(AgentSignFlags)
    /// Userauth data for a session other than the one this connection is bound to.
    case sessionMismatch
    /// Host-bound userauth naming a host key other than the bound one.
    case hostKeyMismatch
    case denied
    /// The key source could not provide the private key, or provided a different one.
    case keyUnavailable
    case signingFailed
}

/// What happened, for the audit trail. Never contains signed data or key material.
public enum AgentEvent: Hashable, Sendable {
    case identitiesListed(count: Int)
    case signed(SignApprovalRequest)
    /// `request` is nil when the refusal came before a request could be built.
    case signRefused(SignRefusal, request: SignApprovalRequest?)
    case sessionBound(hostKey: SSHPublicKey, forwarding: Bool)
    case sessionBindRefused(SessionBindRefusal)
    case extensionQueried
    /// A request type this agent refuses (add, remove, lock, smartcard, unknown extension…).
    case unsupported(type: UInt8, extensionName: String?)
}

public struct AgentDispatchResult: Hashable, Sendable {
    public let response: AgentResponse
    public let event: AgentEvent
}

/// Turns parsed requests into replies. Stateless apart from the per-connection binding state
/// the caller passes in; `AgentConnection` drives it for one socket.
public struct AgentDispatcher: Sendable {
    public let keys: any AgentKeySource
    public let approver: any AgentSignApprover
    /// How many identities `REQUEST_IDENTITIES` returns at most.
    public let identityLimit: Int

    public init(keys: any AgentKeySource, approver: any AgentSignApprover, identityLimit: Int = AgentLimits.defaultIdentityLimit) {
        precondition(identityLimit >= 0)
        self.keys = keys
        self.approver = approver
        self.identityLimit = identityLimit
    }

    /// Handles one request. Throws only for a structural error inside a known extension, after
    /// which the connection must be closed.
    public func handle(
        _ request: AgentRequest,
        connection: AgentConnectionID,
        bindings: inout SessionBindingState
    ) async throws(AgentProtocolError) -> AgentDispatchResult {
        switch request {
        case .requestIdentities:
            if bindings.forwarding == .forwarded {
                return AgentDispatchResult(response: .identities([]), event: .identitiesListed(count: 0))
            }
            let offered = Array(await signableIdentities(for: connection).prefix(identityLimit))
            return AgentDispatchResult(response: .identities(offered), event: .identitiesListed(count: offered.count))

        case let .sign(signRequest):
            return await sign(signRequest, connection: connection, bindings: bindings)

        case let .extension(name, contents):
            switch name {
            case AgentExtensionName.query:
                guard contents.isEmpty else {
                    throw .malformed(type: AgentMessageType.extension.rawValue, .trailingData(byteCount: contents.count))
                }
                var writer = SSHWireWriter()
                for advertised in AgentExtensionName.advertised { writer.writeString(advertised) }
                return AgentDispatchResult(
                    response: .extensionResponse(name: AgentExtensionName.query, contents: writer.bytes),
                    event: .extensionQueried
                )
            case AgentExtensionName.sessionBind:
                let outcome: Result<SessionBindingState.Binding, SessionBindRefusal>
                do {
                    outcome = try bindings.bind(contents)
                } catch {
                    throw .malformed(type: AgentMessageType.extension.rawValue, error)
                }
                switch outcome {
                case let .success(binding):
                    return AgentDispatchResult(response: .success, event: .sessionBound(hostKey: binding.hostKey, forwarding: binding.isForwarding))
                case let .failure(refusal):
                    return AgentDispatchResult(response: .extensionFailure, event: .sessionBindRefused(refusal))
                }
            default:
                return AgentDispatchResult(response: .failure, event: .unsupported(type: AgentMessageType.extension.rawValue, extensionName: name))
            }

        case let .unsupported(type):
            return AgentDispatchResult(response: .failure, event: .unsupported(type: type, extensionName: nil))
        }
    }

    /// Supported, de-duplicated identities in the source's order.
    private func signableIdentities(for connection: AgentConnectionID, forSigning: Bool = false) async -> [AgentIdentity] {
        var seen = Set<[UInt8]>()
        let identities = forSigning ? await keys.signingIdentities(for: connection) : await keys.identities(for: connection)
        return identities.filter { identity in
            identity.publicKey.isSupportedForSigning && seen.insert(identity.publicKey.blob).inserted
        }
    }

    private func sign(
        _ request: AgentSignRequest,
        connection: AgentConnectionID,
        bindings: SessionBindingState
    ) async -> AgentDispatchResult {
        func refuse(_ reason: SignRefusal, _ approval: SignApprovalRequest? = nil) -> AgentDispatchResult {
            AgentDispatchResult(response: .failure, event: .signRefused(reason, request: approval))
        }

        if bindings.forwarding == .forwarded { return refuse(.forwarded) }
        guard let key = try? SSHPublicKey(blob: request.keyBlob) else { return refuse(.unknownKey) }
        // Every signable identity, not only the capped list: a client may name a key directly
        // (`IdentitiesOnly` with a `.pub` file).
        guard let identity = await signableIdentities(for: connection, forSigning: true).first(where: { $0.publicKey == key }) else {
            return refuse(.unknownKey)
        }
        guard let algorithm = SSHSignatureAlgorithm(keyType: key.type, flags: request.flags) else {
            return refuse(.unsupportedFlags(request.flags))
        }

        let payload = SignedPayload.classify(request.data, signingKey: key)
        let destination: DestinationHostKey
        if case let .userAuthentication(userauth) = payload {
            if let bound = bindings.authenticationBinding {
                // ssh binds the connection immediately before authenticating on it; data for
                // another session, or naming another host key, does not belong here.
                guard constantTimeEqual(userauth.sessionID, bound.sessionID) else { return refuse(.sessionMismatch) }
                if let hostKey = userauth.hostKey, hostKey.blob != bound.hostKey.blob {
                    return refuse(.hostKeyMismatch)
                }
                destination = .verified(bound.hostKey)
            } else {
                destination = userauth.hostKey.map(DestinationHostKey.claimed) ?? .unknown
            }
        } else {
            destination = .unknown
        }

        let approval = SignApprovalRequest(
            connection: connection,
            identity: identity,
            algorithm: algorithm,
            payload: payload,
            destination: destination,
            forwarding: bindings.forwarding
        )
        guard await approver.decide(approval) == .allow else { return refuse(.denied, approval) }

        let privateKey: SSHPrivateKey
        do {
            privateKey = try await keys.privateKey(for: identity, connection: connection)
        } catch {
            return refuse(.keyUnavailable, approval)
        }
        guard privateKey.publicKey == identity.publicKey else { return refuse(.keyUnavailable, approval) }
        guard let signature = try? privateKey.signature(for: request.data, algorithm: algorithm) else {
            return refuse(.signingFailed, approval)
        }
        return AgentDispatchResult(response: .signature(signature), event: .signed(approval))
    }
}
