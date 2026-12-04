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

/// Why a peer connection ended. Reported once for every peer the listener saw.
public enum XPCPeerClosure: Hashable, Sendable {
    /// The peer hung up or exited.
    case peerGone
    /// XPC dropped a message whose sender did not satisfy the code requirement.
    case requirementNotSatisfied
    /// The sender satisfied the requirement text but not the hardened runtime check.
    case runtimeNotHardened
    /// The sender runs as another user.
    case wrongUser(euid: uid_t)
    /// A message was not a well-formed envelope within the size limit.
    case invalidMessage(XPCEnvelopeError)
    /// The listener already had its maximum number of connections.
    case overConnectionCap
    /// This side cancelled the connection (`XPCPeer.cancel()` or `XPCMessageListener.cancel()`).
    case cancelledLocally
}

/// The server end of a PassStore XPC link.
///
/// - Every incoming connection is held to `Configuration.peerRequirement` before it is
///   activated, so XPC checks every message from it and drops failing ones before any code
///   here runs. There is no listener-wide default and no way to skip the requirement.
/// - On the first message of a connection the sender must also run as `expectedUID` and, for
///   distribution requirements, under the hardened runtime.
/// - Payloads are `XPCEnvelope`s of at most `maximumMessageBytes`; anything else closes the
///   connection.
/// - All events reach `handler` on one serial queue, in order per connection.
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

        public init(
            peerRequirement: XPCPeerCodeRequirement,
            expectedUID: uid_t = getuid(),
            maximumConnections: Int = 32,
            maximumMessageBytes: Int = FrameLimits.cliMaximumPayloadLength
        ) {
            precondition(maximumConnections > 0 && maximumMessageBytes > 0)
            self.peerRequirement = peerRequirement
            self.expectedUID = expectedUID
            self.maximumConnections = maximumConnections
            self.maximumMessageBytes = maximumMessageBytes
        }
    }

    public enum Event: Sendable {
        /// A payload from an admitted peer.
        case message([UInt8])
        /// The connection ended; no more events follow for this peer.
        case closed(XPCPeerClosure)
    }

    private struct State {
        var peers: [UInt64: XPCPeer] = [:]
        var nextID: UInt64 = 1
        var isActivated = false
        var isCancelled = false
    }

    public let service: Service
    public let configuration: Configuration
    private let queue: DispatchQueue
    private let listener: xpc_connection_t
    private let handler: @Sendable (XPCPeer, Event) -> Void
    private let state = Mutex(State())

    public init(
        service: Service,
        configuration: Configuration,
        label: String = "app.makio.PassStore.xpc-listener",
        handler: @escaping @Sendable (XPCPeer, Event) -> Void
    ) {
        self.service = service
        self.configuration = configuration
        self.handler = handler
        let queue = DispatchQueue(label: label)
        self.queue = queue
        switch service {
        case .anonymous:
            listener = xpc_connection_create(nil, queue)
        case let .machService(name):
            listener = xpc_connection_create_mach_service(name, queue, UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER))
        }
        xpc_connection_set_event_handler(listener) { [weak self] object in
            self?.listenerEvent(object)
        }
    }

    deinit {
        cancel()
    }

    /// Starts accepting connections.
    public func activate() {
        let first = state.withLock { state -> Bool in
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

    /// Stops listening and closes every connection. Each open peer is reported `.closed`.
    public func cancel() {
        let (first, wasActivated, peers) = state.withLock { state -> (Bool, Bool, [XPCPeer]) in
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

    /// Connections currently open.
    public var connectionCount: Int {
        state.withLock { $0.peers.count }
    }

    // MARK: Events (on `queue`)

    private func listenerEvent(_ object: xpc_object_t) {
        // Errors on the listener itself (cancelled, or a Mach name launchd does not know) end it.
        guard xpc_get_type(object) == XPC_TYPE_CONNECTION else { return }
        let connection: xpc_connection_t = object
        xpc_connection_set_target_queue(connection, queue)

        let id = state.withLock { state -> UInt64? in
            guard !state.isCancelled, state.peers.count < configuration.maximumConnections else { return nil }
            defer { state.nextID += 1 }
            return state.nextID
        }
        let peer = XPCPeer(id: id ?? 0, connection: connection, maximumMessageBytes: configuration.maximumMessageBytes)
        guard let id else {
            refuse(connection)
            handler(peer, .closed(.overConnectionCap))
            return
        }
        do {
            try configuration.peerRequirement.apply(to: connection)
        } catch {
            refuse(connection)
            handler(peer, .closed(.requirementNotSatisfied))
            return
        }
        state.withLock { $0.peers[id] = peer }
        xpc_connection_set_event_handler(connection) { [weak self] object in
            self?.peerEvent(peer, object)
        }
        xpc_connection_activate(connection)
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

        if !peer.isAdmitted {
            let euid = xpc_connection_get_euid(peer.connection)
            guard euid == configuration.expectedUID else {
                peer.cancel(because: .wrongUser(euid: euid))
                return
            }
            guard configuration.peerRequirement.admitsSender(of: object) else {
                peer.cancel(because: .runtimeNotHardened)
                return
            }
            peer.admit(pid: xpc_connection_get_pid(peer.connection), euid: euid)
        }

        switch XPCEnvelope.payload(of: object, maximumBytes: configuration.maximumMessageBytes) {
        case let .success(payload):
            handler(peer, .message(payload))
        case let .failure(error):
            peer.cancel(because: .invalidMessage(error))
        }
    }

    private func finish(_ peer: XPCPeer, _ closure: XPCPeerClosure) {
        let wasOpen = state.withLock { $0.peers.removeValue(forKey: peer.id) != nil }
        guard wasOpen else { return }
        handler(peer, .closed(closure))
    }
}

/// One connection accepted by an `XPCMessageListener`.
public final class XPCPeer: @unchecked Sendable {
    private struct State {
        var pid: pid_t?
        var euid: uid_t?
        var cancelledLocally = false
        var pendingClosure: XPCPeerClosure?
    }

    /// Unique for the listener's lifetime. Zero for a connection refused at the cap.
    public let id: UInt64
    let connection: xpc_connection_t
    private let maximumMessageBytes: Int
    private let state = Mutex(State())

    init(id: UInt64, connection: xpc_connection_t, maximumMessageBytes: Int) {
        self.id = id
        self.connection = connection
        self.maximumMessageBytes = maximumMessageBytes
    }

    /// The sender's pid and euid, known from its first admitted message on. XPC verified the
    /// code requirement against that very message, so while this connection is open the pid
    /// belongs to code that satisfies it.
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

    /// Sends one payload. It is dropped by XPC if this process does not satisfy the peer's own
    /// requirement of us.
    public func send(_ payload: [UInt8]) throws(XPCTransportError) {
        guard !payload.isEmpty else { throw .messageTooLarge(length: 0, limit: maximumMessageBytes) }
        guard payload.count <= maximumMessageBytes else {
            throw .messageTooLarge(length: payload.count, limit: maximumMessageBytes)
        }
        guard !wasCancelledLocally else { throw .closed }
        xpc_connection_send_message(connection, XPCEnvelope.message(carrying: payload))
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
