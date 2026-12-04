import Darwin
import Dispatch
import Foundation
import Synchronization
import XPC

/// An anonymous listener's endpoint, which can be sent in an XPC message so another process
/// can connect without a launchd name.
public struct XPCListenerEndpoint: @unchecked Sendable {
    public let object: xpc_endpoint_t
}

/// Why a connection ended.
public enum XPCPeerClosure: Hashable, Sendable {
    /// The peer hung up or exited (for a client: or the service is not available).
    case peerGone
    /// XPC dropped a message whose sender did not satisfy the code requirement. This says
    /// nothing about who sent it: it is not authenticated.
    case requirementNotSatisfied
    /// The sender satisfied the requirement text but not the hardened runtime check.
    case runtimeNotHardened
    /// The sender runs as another user.
    case wrongUser(euid: uid_t)
    /// A message was not a well-formed envelope within the size limit.
    case invalidMessage(XPCEnvelopeError)
    /// The client's consumer of `events` fell more than `maximumPendingMessages` behind.
    case tooManyPendingMessages
    /// This side cancelled the connection (`XPCPeer.cancel()`, `XPCMessageListener.cancel()`,
    /// `XPCMessageClient.cancel()`, or the end of the client's `events` iteration).
    case cancelledLocally
}

/// Why the listener refused or dropped a connection before any of its messages reached the
/// handler. Counted in `XPCMessageListener.refusals`, never reported per connection.
public enum XPCRefusalReason: Hashable, Sendable, CaseIterable {
    /// The listener already had `maximumConnections` connections.
    case overConnectionCap
    /// The connection arrived after `cancel()`.
    case listenerCancelled
    /// XPC refused to set the code requirement on the connection.
    case requirementNotApplied
    /// The first message failed the code requirement (unauthenticated: anyone can cause it).
    case requirementNotSatisfied
    case wrongUser
    case runtimeNotHardened
    /// The first message was not a well-formed envelope.
    case invalidMessage
    /// The peer hung up before a message was delivered.
    case peerGone
    /// This side closed the connection before a message was delivered.
    case cancelledLocally

    init(_ closure: XPCPeerClosure) {
        switch closure {
        case .peerGone: self = .peerGone
        case .requirementNotSatisfied: self = .requirementNotSatisfied
        case .runtimeNotHardened: self = .runtimeNotHardened
        case .wrongUser: self = .wrongUser
        case .invalidMessage: self = .invalidMessage
        case .tooManyPendingMessages, .cancelledLocally: self = .cancelledLocally
        }
    }
}

/// How the listener itself ended.
public enum XPCListenerEnd: Hashable, Sendable {
    /// `cancel()` was called (or the listener was released).
    case cancelled
    /// XPC ended the listener on its own; for a Mach service, typically a name that is not
    /// declared in this process's launchd plist.
    case failed
}

/// The server end of a PassStore XPC link.
///
/// - Every incoming connection is held to `Configuration.peerRequirement` before it is
///   activated, so XPC checks every message from it and drops failing ones before any code
///   here runs. There is no listener-wide default and no way to skip the requirement.
/// - On the first message of a connection the sender must also run under the hardened runtime
///   for distribution requirements, and on every message it must run as `expectedUID`.
/// - Payloads are `XPCEnvelope`s of at most `maximumMessageBytes`; anything else closes the
///   connection.
///
/// **Handler contract.** All events reach `handler` on one serial queue, in order per
/// connection.
/// - The handler first sees a peer in `.message`, once its first message has passed every
///   check above. It never sees a connection that was refused or ended before that; those are
///   only counted, by reason, in `refusals`. Nothing about them identifies a sender, so they
///   must not be attributed to a requester or a session.
/// - Every peer the handler has seen ends with exactly one `.closed`, also when the listener
///   is cancelled or released. A `.closed(.requirementNotSatisfied)` is unauthenticated (XPC
///   dropped a message whose sender is unknown); it must not be counted against the peer's
///   session or requester, or any local process could block terminal access with it.
/// - `.listenerEnded` is reported once when the listener stops accepting connections.
///
/// **Limits.** libxpc receives and deserialises each message before the code requirement is
/// checked, so an unverified sender still reaches XPC's own parsing (bounded by the kernel's
/// Mach message limits); only this type's code and the handler are shielded. Each connection
/// holds a slot from its first message until it is closed; refused ones are closed at once.
///
/// It serves either an anonymous listener (its endpoint is handed out through another link) or
/// a Mach service, which must be declared in the process's launchd plist.
public final class XPCMessageListener: @unchecked Sendable {
    public enum Service: Hashable, Sendable {
        case anonymous
        case machService(String)
    }

    public struct Configuration: Sendable {
        public var peerRequirement: XPCPeerCodeRequirement
        public var expectedUID: uid_t
        public var maximumConnections: Int
        public var maximumMessageBytes: Int
        /// Whether a message may carry an XPC endpoint beside its payload (`XPCEnvelope`). Off
        /// everywhere but the agent's rendezvous, where the app hands over its listener; with
        /// it off, an envelope carrying one is refused like any other unexpected key.
        public var acceptsEndpoints: Bool

        public init(
            peerRequirement: XPCPeerCodeRequirement,
            expectedUID: uid_t = getuid(),
            maximumConnections: Int = 32,
            maximumMessageBytes: Int = FrameLimits.cliMaximumPayloadLength,
            acceptsEndpoints: Bool = false
        ) {
            precondition(maximumConnections > 0 && maximumMessageBytes > 0)
            self.peerRequirement = peerRequirement
            self.expectedUID = expectedUID
            self.maximumConnections = maximumConnections
            self.maximumMessageBytes = maximumMessageBytes
            self.acceptsEndpoints = acceptsEndpoints
        }
    }

    public enum Event: Sendable {
        /// A payload from an admitted peer. The first one is the first time the handler sees
        /// this peer. `sender` is the pid and euid XPC reported while delivering this very
        /// message (read again for every message, unlike `XPCPeer.pid`). `endpoint` is the
        /// endpoint the message carried; always `nil` unless `Configuration.acceptsEndpoints`.
        case message(XPCPeer, [UInt8], sender: MessageSender, endpoint: XPCListenerEndpoint?)
        /// A peer the handler has seen ended; no more events follow for it.
        case closed(XPCPeer, XPCPeerClosure)
        /// The listener accepts no more connections. Peers still open end separately, each
        /// with its own `.closed`.
        case listenerEnded(XPCListenerEnd)
    }

    public let service: Service
    public let configuration: Configuration
    private let listener: xpc_connection_t
    private let core: Core

    public init(
        service: Service,
        configuration: Configuration,
        label: String = "app.makio.PassStore.xpc-listener",
        handler: @escaping @Sendable (Event) -> Void
    ) {
        self.service = service
        self.configuration = configuration
        let queue = DispatchQueue(label: label)
        let core = Core(configuration: configuration, queue: queue, handler: handler)
        self.core = core
        switch service {
        case .anonymous:
            listener = xpc_connection_create(nil, queue)
        case let .machService(name):
            listener = xpc_connection_create_mach_service(name, queue, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        }
        // The handlers hold `core`, not `self`: events of a released listener still reach the
        // handler, so every peer it has seen is still reported closed. XPC releases a
        // connection's handler once the connection is cancelled.
        xpc_connection_set_event_handler(listener) { [core] object in
            core.listenerEvent(object)
        }
    }

    deinit {
        cancel()
    }

    /// Starts accepting connections.
    public func activate() {
        let first = core.state.withLock { state -> Bool in
            guard !state.isActivated, !state.isCancelled else { return false }
            state.isActivated = true
            return true
        }
        if first { xpc_connection_activate(listener) }
    }

    /// The endpoint of an anonymous listener.
    public func endpoint() throws(XPCTransportError) -> XPCListenerEndpoint {
        guard service == .anonymous else { throw .notAnonymous }
        return XPCListenerEndpoint(object: xpc_endpoint_create(listener))
    }

    /// Stops listening and closes every connection. Each peer the handler has seen is reported
    /// `.closed`; connections that arrive from now on are refused.
    public func cancel() {
        let (first, wasActivated, peers) = core.state.withLock { state -> (Bool, Bool, [XPCPeer]) in
            guard !state.isCancelled else { return (false, state.isActivated, []) }
            state.isCancelled = true
            return (true, state.isActivated, Array(state.peers.values))
        }
        guard first else { return }
        // XPC cannot cancel a connection that was never activated. A listener cancelled before
        // activation accepts nothing: every incoming connection is refused once cancelled.
        if !wasActivated { xpc_connection_activate(listener) }
        xpc_connection_cancel(listener)
        for peer in peers { peer.cancel() }
    }

    /// Connections currently open, admitted or not yet.
    public var connectionCount: Int {
        core.state.withLock { $0.peers.count }
    }

    /// Connections refused or ended before any of their messages reached the handler, by
    /// reason. Aggregate only: nothing here identifies a sender.
    public var refusals: [XPCRefusalReason: Int] {
        core.state.withLock { $0.refusals }
    }

    /// Hands a connection to the accept path as if XPC had delivered it. For tests.
    func acceptForTesting(_ connection: xpc_connection_t) {
        core.queue.sync { core.accept(connection) }
    }
}

extension XPCMessageListener {
    struct State {
        var peers: [UInt64: XPCPeer] = [:]
        var nextID: UInt64 = 1
        var isActivated = false
        var isCancelled = false
        var hasEnded = false
        var refusals: [XPCRefusalReason: Int] = [:]
    }

    /// Everything the event handlers need, so they do not keep the listener alive.
    final class Core: @unchecked Sendable {
        let configuration: Configuration
        let queue: DispatchQueue
        let handler: @Sendable (Event) -> Void
        let state = Mutex(State())

        init(configuration: Configuration, queue: DispatchQueue, handler: @escaping @Sendable (Event) -> Void) {
            self.configuration = configuration
            self.queue = queue
            self.handler = handler
        }

        // MARK: Events (on `queue`)

        func listenerEvent(_ object: xpc_object_t) {
            guard xpc_get_type(object) == XPC_TYPE_CONNECTION else {
                // An error on the listener itself (cancelled, or a Mach name launchd does not
                // know) ends it.
                let end = state.withLock { state -> XPCListenerEnd? in
                    guard !state.hasEnded else { return nil }
                    state.hasEnded = true
                    return state.isCancelled ? .cancelled : .failed
                }
                if let end { handler(.listenerEnded(end)) }
                return
            }
            accept(object)
        }

        func accept(_ connection: xpc_connection_t) {
            xpc_connection_set_target_queue(connection, queue)
            do {
                try configuration.peerRequirement.apply(to: connection)
            } catch {
                state.withLock { $0.refusals[.requirementNotApplied, default: 0] += 1 }
                refuse(connection)
                return
            }
            // The check, the insertion and the activation happen under one lock, so `cancel()`
            // either finds this peer already activated (and cancels it) or this connection
            // finds the listener cancelled (and is refused). No peer can slip in between.
            let refused = state.withLock { state -> Bool in
                let reason: XPCRefusalReason? = state.isCancelled ? .listenerCancelled
                    : state.peers.count >= configuration.maximumConnections ? .overConnectionCap : nil
                if let reason {
                    state.refusals[reason, default: 0] += 1
                    return true
                }
                let peer = XPCPeer(id: state.nextID, connection: connection, maximumMessageBytes: configuration.maximumMessageBytes)
                state.nextID += 1
                state.peers[peer.id] = peer
                xpc_connection_set_event_handler(connection) { [self] object in
                    peerEvent(peer, object)
                }
                xpc_connection_activate(connection)
                return false
            }
            if refused { refuse(connection) }
        }

        /// A connection that is never served: activated with no handler, then cancelled at once.
        private func refuse(_ connection: xpc_connection_t) {
            xpc_connection_set_event_handler(connection) { _ in }
            xpc_connection_activate(connection)
            xpc_connection_cancel(connection)
        }

        private func peerEvent(_ peer: XPCPeer, _ object: xpc_object_t) {
            if xpc_get_type(object) == XPC_TYPE_ERROR {
                let closure: XPCPeerClosure
                if peer.wasCancelledLocally {
                    closure = peer.pendingClosure ?? .cancelledLocally
                } else if xpc_equal(object, XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) {
                    // XPC dropped the message but keeps the connection: end it, so the sender is
                    // told at once instead of waiting for an answer that never comes.
                    closure = .requirementNotSatisfied
                    peer.cancel(because: closure)
                } else {
                    closure = .peerGone
                }
                finish(peer, closure)
                return
            }
            guard !peer.wasCancelledLocally else { return }

            let admitted = peer.isAdmitted
            // Read for this message, inside its handler: XPC updates them as messages arrive.
            let sender = MessageSender(pid: xpc_connection_get_pid(peer.connection), euid: xpc_connection_get_euid(peer.connection))
            guard sender.euid == configuration.expectedUID else {
                peer.cancel(because: .wrongUser(euid: sender.euid))
                return
            }
            if !admitted {
                guard configuration.peerRequirement.admitsSender(of: object) else {
                    peer.cancel(because: .runtimeNotHardened)
                    return
                }
            }
            switch XPCEnvelope.contents(
                of: object,
                maximumBytes: configuration.maximumMessageBytes,
                allowsEndpoint: configuration.acceptsEndpoints
            ) {
            case let .success(contents):
                if !admitted {
                    peer.admit(pid: sender.pid, euid: sender.euid)
                }
                handler(.message(peer, contents.payload, sender: sender, endpoint: contents.endpoint))
            case let .failure(error):
                peer.cancel(because: .invalidMessage(error))
            }
        }

        private func finish(_ peer: XPCPeer, _ closure: XPCPeerClosure) {
            let report = state.withLock { state -> Bool in
                guard state.peers.removeValue(forKey: peer.id) != nil else { return false }
                if peer.isAdmitted { return true }
                state.refusals[XPCRefusalReason(closure), default: 0] += 1
                return false
            }
            if report { handler(.closed(peer, closure)) }
        }
    }
}

/// One connection whose first message passed every check of its `XPCMessageListener`.
public final class XPCPeer: @unchecked Sendable {
    private struct State {
        var pid: pid_t?
        var euid: uid_t?
        var cancelledLocally = false
        var pendingClosure: XPCPeerClosure?
    }

    /// Unique for the listener's lifetime.
    public let id: UInt64
    let connection: xpc_connection_t
    private let maximumMessageBytes: Int
    private let state = Mutex(State())

    init(id: UInt64, connection: xpc_connection_t, maximumMessageBytes: Int) {
        self.id = id
        self.connection = connection
        self.maximumMessageBytes = maximumMessageBytes
    }

    /// The sender's pid and euid, read once, when its first message was admitted. XPC verified
    /// the code requirement against that very message.
    ///
    /// **Limit.** Later messages are verified by XPC too, but these values are not read again:
    /// they describe the sender of the first message. Code that relies on the requester's
    /// identity for a later message must use the `sender` delivered with that message.
    public var pid: pid_t? { state.withLock { $0.pid } }
    public var euid: uid_t? { state.withLock { $0.euid } }

    var isAdmitted: Bool { state.withLock { $0.pid != nil } }
    var wasCancelledLocally: Bool { state.withLock { $0.cancelledLocally } }
    var pendingClosure: XPCPeerClosure? { state.withLock { $0.pendingClosure } }

    func admit(pid: pid_t, euid: uid_t) {
        state.withLock {
            $0.pid = pid
            $0.euid = euid
        }
    }

    /// Sends one payload, with an endpoint if given (the receiver must accept endpoints). It is
    /// dropped by XPC if this process does not satisfy the peer's own requirement of us.
    public func send(_ payload: [UInt8], endpoint: XPCListenerEndpoint? = nil) throws(XPCTransportError) {
        guard !payload.isEmpty else { throw .messageTooLarge(length: 0, limit: maximumMessageBytes) }
        guard payload.count <= maximumMessageBytes else {
            throw .messageTooLarge(length: payload.count, limit: maximumMessageBytes)
        }
        guard isAdmitted, !wasCancelledLocally else { throw .closed }
        xpc_connection_send_message(connection, XPCEnvelope.message(carrying: payload, endpoint: endpoint))
    }

    /// Closes the connection. Messages already sent are still delivered first.
    public func cancel() {
        cancel(because: .cancelledLocally)
    }

    func cancel(because closure: XPCPeerClosure) {
        let first = state.withLock { state -> Bool in
            guard !state.cancelledLocally else { return false }
            state.cancelledLocally = true
            state.pendingClosure = closure
            return true
        }
        if first { xpc_connection_cancel(connection) }
    }
}
