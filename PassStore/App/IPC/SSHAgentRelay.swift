import Darwin
import Foundation
import PassStoreAgentCore
import PassStoreIPC
import PassStorePolicy
import SSHAgentCore

/// The app's side of the SSH agent (§5): PassStore Agent owns `~/.passstore/agent.sock` and
/// relays each client's frames over the link (`AgentLinkProtocol`); this answers them with
/// `SSHAgentCore`'s dispatcher, one `AgentConnection` per client, so `session-bind` state,
/// forwarding refusal and strict parsing are the core's.
///
/// - **Keys** come from the vault through `SSHAgentKeyring`: only keys opted in by
///   fingerprint, decoded for one signature and dropped after it. The agent never sees one.
/// - **Identities** need no approval while unlocked; while locked, the unlock flow runs, and
///   the list is empty if it does not complete (§5.2).
/// - **Signatures** go through `VaultAccessService`: the same policy (forwarded connections
///   refused, remote and headless origins refused, rate limits, windows), the same prompt queue
///   and panel, the same Touch ID. A key asks for every signature unless its setting allows the
///   10-minute window (X6); only a host key verified by `session-bind` can scope a window.
/// - **Requester.** The agent reads the client's audit token at accept and sends it with
///   `sshOpened`; the app describes the process from it with the same `PeerInspector` it uses
///   for the tool. For SSH this identifies, it does not authenticate (§5): the decision rests
///   on the key, the host key, the forwarding state and the person at the Mac.
///
/// Requests of one connection are handled strictly one at a time, in order. The agent relays
/// the next only once this one is answered; frames queued here anyway are capped
/// (`maximumQueuedBytes`) and a connection past the cap is closed.
///
/// Lock, sleep, screen lock and session switch end every connection (`closeAll`).
@MainActor
final class SSHAgentRelay {
    /// Approval tickets of SSH connections: bit 62 set, so they never meet the terminal
    /// server's connections (bit 63).
    nonisolated static let ticketBit: UInt64 = 1 << 62
    /// Clients served at once (`AgentLimits.maximumConnections`).
    static let maximumConnections = AgentLimits.maximumConnections
    /// Frame bytes queued for one connection behind the request being handled.
    static let maximumQueuedBytes = 2 * AgentLinkProtocol.maximumFrameBytes

    private final class Connection {
        let id: UInt64
        let ticket: IPCConnectionID
        let peer: PeerDescription
        var core: AgentConnection
        var pending: [[UInt8]] = []
        var pendingBytes = 0
        var isProcessing = false
        var isClosed = false

        init(id: UInt64, peer: PeerDescription, core: AgentConnection) {
            self.id = id
            self.ticket = IPCConnectionID(rawValue: SSHAgentRelay.ticketBit | id)
            self.peer = peer
            self.core = core
        }
    }

    private let access: VaultAccessService
    private let keyring: SSHAgentKeyring
    private let describer: any IPCPeerDescribing
    private let send: (AgentLinkAppMessage) -> Void
    private let expectedUID: uid_t
    private lazy var bridge = DispatcherBridge(relay: self)
    private var connections: [UInt64: Connection] = [:]

    /// - Parameter send: puts a message on the link (the relay never sees the link itself).
    init(
        access: VaultAccessService,
        keyring: SSHAgentKeyring,
        describer: any IPCPeerDescribing,
        expectedUID: uid_t = getuid(),
        send: @escaping (AgentLinkAppMessage) -> Void
    ) {
        self.access = access
        self.keyring = keyring
        self.describer = describer
        self.expectedUID = expectedUID
        self.send = send
    }

    var connectionCount: Int { connections.count }

    /// A message the agent sent on the link.
    func receive(_ message: AgentLinkAgentMessage) {
        switch message {
        case .ready, .attached, .sshSocketReplaced:
            break
        case let .sshOpened(id, tokenBytes):
            guard connections[id] == nil else { return }
            guard connections.count < Self.maximumConnections,
                  let token = PeerAuditToken(data: Data(tokenBytes)), token.euid == expectedUID
            else {
                send(.sshClose(connection: id))
                return
            }
            let peer = describer.describe(token)
            let dispatcher = AgentDispatcher(keys: bridge, approver: bridge)
            connections[id] = Connection(id: id, peer: peer, core: AgentConnection(id: AgentConnectionID(id), dispatcher: dispatcher))
        case let .sshData(id, frame):
            guard let connection = connections[id], !connection.isClosed else {
                send(.sshClose(connection: id))
                return
            }
            guard connection.pendingBytes + frame.count <= Self.maximumQueuedBytes else {
                var refused = frame
                Self.wipe(&refused)
                close(connection, tellingAgent: true)
                return
            }
            connection.pending.append(frame)
            connection.pendingBytes += frame.count
            process(connection)
        case let .sshClosed(id):
            guard let connection = connections[id] else { return }
            close(connection, tellingAgent: false)
        }
    }

    /// Ends every connection, telling the agent to close them (the vault locked, the Mac went
    /// to sleep…): a client waiting for a prompt gets no answer rather than a late one.
    func closeAll() {
        for connection in connections.values { close(connection, tellingAgent: true) }
        connections.removeAll()
    }

    /// The link ended (the agent exited, or the app stopped serving): every connection with it.
    func linkEnded() {
        for connection in connections.values { close(connection, tellingAgent: false) }
        connections.removeAll()
    }

    // MARK: Requests

    private func process(_ connection: Connection) {
        guard !connection.isProcessing else { return }
        connection.isProcessing = true
        Task { @MainActor [weak self] in
            defer { connection.isProcessing = false }
            while !connection.isClosed, !connection.pending.isEmpty {
                var frame = connection.pending.removeFirst()
                connection.pendingBytes -= frame.count
                var core = connection.core
                let result = await core.receive(frame)
                // Unsupported requests such as ADD_IDENTITY carry private keys.
                Self.wipe(&frame)
                connection.core = core
                guard let self, !connection.isClosed else { return }
                if !result.replies.isEmpty {
                    guard result.replies.count <= AgentLinkProtocol.maximumReplyBytes else {
                        close(connection, tellingAgent: true)
                        return
                    }
                    send(.sshReply(connection: connection.id, bytes: result.replies))
                }
                if result.close != nil {
                    close(connection, tellingAgent: true)
                    return
                }
            }
        }
    }

    private func close(_ connection: Connection, tellingAgent: Bool) {
        guard !connection.isClosed else { return }
        connection.isClosed = true
        for index in connection.pending.indices { Self.wipe(&connection.pending[index]) }
        connection.pending.removeAll()
        connection.pendingBytes = 0
        connections[connection.id] = nil
        // A prompt or unlock request still up for it goes away.
        access.approvals.cancel(connection.ticket)
        if tellingAgent { send(.sshClose(connection: connection.id)) }
    }

    private static func wipe(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset_s(base, buffer.count, 0, buffer.count)
        }
    }

    // MARK: The dispatcher's questions

    fileprivate func identities(for id: AgentConnectionID) async -> [AgentIdentity] {
        guard let connection = connections[id.rawValue], !connection.isClosed else { return [] }
        let allowed = await access.authorizeSSHIdentities(peer: connection.peer, ticket: connection.ticket) { [weak connection] in
            connection.map { !$0.isClosed } ?? false
        }
        guard allowed, !connection.isClosed else { return [] }
        return keyring.offeredKeys().map { AgentIdentity(publicKey: $0.publicKey, comment: $0.title) }
    }

    /// The keys a sign request may name: read straight from the keyring once the origin and
    /// lock checks pass. Not a listing, so it uses none of the listing cap; the signature is
    /// decided in full by `decide` (security review of #62, M1).
    fileprivate func signingIdentities(for id: AgentConnectionID) async -> [AgentIdentity] {
        guard let connection = connections[id.rawValue], !connection.isClosed else { return [] }
        let allowed = await access.authorizeSSHKeyLookup(peer: connection.peer, ticket: connection.ticket) { [weak connection] in
            connection.map { !$0.isClosed } ?? false
        }
        guard allowed, !connection.isClosed else { return [] }
        return keyring.offeredKeys().map { AgentIdentity(publicKey: $0.publicKey, comment: $0.title) }
    }

    fileprivate func privateKey(for identity: AgentIdentity, connection id: AgentConnectionID) throws -> SSHPrivateKey {
        guard let connection = connections[id.rawValue], !connection.isClosed,
              let key = keyring.privateKey(for: identity.publicKey)
        else { throw SSHAgentRelayError.keyUnavailable }
        return key
    }

    fileprivate func decide(_ request: SignApprovalRequest) async -> SignApprovalDecision {
        guard let connection = connections[request.connection.rawValue], !connection.isClosed,
              let key = keyring.offeredKey(for: request.identity.publicKey)
        else { return .deny }
        let (access, extraLines) = Self.access(
            payload: request.payload, destination: request.destination, forwarding: request.forwarding, key: key
        )
        let allowed = await self.access.authorizeSSHSignature(
            access,
            peer: connection.peer,
            ticket: connection.ticket,
            extraLines: extraLines,
            allowsWindow: key.approval == .tenMinuteWindow
        ) { [weak connection] in
            connection.map { !$0.isClosed } ?? false
        }
        return allowed && !connection.isClosed ? .allow : .deny
    }

    /// The policy's view of a sign request, and the lines the prompt adds. A host key the
    /// client only names (host-bound userauth on a connection never bound) is shown, marked as
    /// unverified, but never scopes a window.
    nonisolated static func access(
        payload: SignedPayload,
        destination: DestinationHostKey,
        forwarding: ForwardingStatus,
        key: SSHAgentKeyring.Key
    ) -> (SSHSignAccess, [String]) {
        var lines: [String] = []
        let purpose: SSHSignPurpose
        switch payload {
        case let .userAuthentication(userauth):
            let verified: String?
            switch destination {
            case let .verified(hostKey):
                verified = hostKey.fingerprint
            case let .claimed(blob):
                verified = nil
                lines.append("Host key as the client names it, not verified: \(blob.fingerprint)")
            case .unknown:
                verified = nil
            }
            purpose = .authentication(user: userauth.user, hostKeyFingerprint: verified, hostName: nil)
        case let .sshSignature(signature):
            purpose = .signature(namespace: signature.namespace)
        case let .unknown(byteCount):
            purpose = .unrecognized(byteCount: byteCount)
        }
        let forwardingStatus: SSHForwarding = switch forwarding {
        case .forwarded: .forwarded
        case .notForwarded: .notForwarded
        case .unknown: .unknown
        }
        let access = SSHSignAccess(
            keyFingerprint: key.publicKey.fingerprint,
            keyItemID: key.itemID,
            keyName: key.title,
            purpose: purpose,
            forwarding: forwardingStatus
        )
        return (access, lines)
    }
}

nonisolated enum SSHAgentRelayError: Error {
    case keyUnavailable
}

/// What `AgentDispatcher` calls (off the main actor), handed to the relay on the main actor.
/// Holds the relay weakly: a dispatcher left running after the relay went answers nothing.
private nonisolated final class DispatcherBridge: AgentKeySource, AgentSignApprover, @unchecked Sendable {
    // Written once, at creation; read from any thread.
    private weak var relay: SSHAgentRelay?

    init(relay: SSHAgentRelay) {
        self.relay = relay
    }

    func identities(for connection: AgentConnectionID) async -> [AgentIdentity] {
        guard let relay else { return [] }
        return await relay.identities(for: connection)
    }

    func signingIdentities(for connection: AgentConnectionID) async -> [AgentIdentity] {
        guard let relay else { return [] }
        return await relay.signingIdentities(for: connection)
    }

    func privateKey(for identity: AgentIdentity, connection: AgentConnectionID) async throws -> SSHPrivateKey {
        guard let relay else { throw SSHAgentRelayError.keyUnavailable }
        return try await relay.privateKey(for: identity, connection: connection)
    }

    func decide(_ request: SignApprovalRequest) async -> SignApprovalDecision {
        guard let relay else { return .deny }
        return await relay.decide(request)
    }
}
