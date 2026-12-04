import Darwin
import Dispatch
import Foundation
import Synchronization
import XPC

/// The client end of a PassStore XPC link.
///
/// The server is held to `serverRequirement` on every message it sends; XPC drops anything
/// else before it reaches `events`. That check covers only what the client *receives*: a
/// client's own messages reach whatever process answers the name or endpoint, verified or not.
/// So the client enforces a send order:
///
/// 1. one opening message, which must carry nothing sensitive (a `hello` with versions);
/// 2. nothing more until a message from the server has arrived, which proves the server
///    satisfies the requirement (`XPCTransportError.serverNotYetVerified` otherwise).
public final class XPCMessageClient: @unchecked Sendable {
    public enum Target: Sendable {
        case endpoint(XPCListenerEndpoint)
        /// A launchd Mach service in this user's session.
        case machService(String)
    }

    public enum Event: Sendable {
        case message([UInt8])
        /// No more events follow.
        case closed(XPCPeerClosure)
    }

    private struct State {
        var sentOpening = false
        var serverVerified = false
        var closed = false
    }

    public let events: AsyncStream<Event>
    private let continuation: AsyncStream<Event>.Continuation
    private let connection: xpc_connection_t
    private let serverRequirement: XPCPeerCodeRequirement
    private let maximumMessageBytes: Int
    private let state = Mutex(State())

    public init(
        target: Target,
        serverRequirement: XPCPeerCodeRequirement,
        maximumMessageBytes: Int = FrameLimits.cliMaximumPayloadLength,
        label: String = "app.makio.PassStore.xpc-client"
    ) throws(XPCTransportError) {
        precondition(maximumMessageBytes > 0)
        let queue = DispatchQueue(label: label)
        switch target {
        case let .endpoint(endpoint):
            connection = xpc_connection_create_from_endpoint(endpoint.object)
            xpc_connection_set_target_queue(connection, queue)
        case let .machService(name):
            connection = xpc_connection_create_mach_service(name, queue, 0)
        }
        self.serverRequirement = serverRequirement
        self.maximumMessageBytes = maximumMessageBytes
        (events, continuation) = AsyncStream.makeStream(of: Event.self, bufferingPolicy: .unbounded)
        do {
            try serverRequirement.apply(to: connection)
        } catch {
            xpc_connection_set_event_handler(connection) { _ in }
            xpc_connection_activate(connection)
            xpc_connection_cancel(connection)
            continuation.finish()
            throw error
        }
        xpc_connection_set_event_handler(connection) { [weak self] object in
            self?.handle(object)
        }
        xpc_connection_activate(connection)
    }

    deinit {
        cancel()
    }

    /// Whether a message from the server has arrived, so it has proven its identity.
    public var isServerVerified: Bool { state.withLock { $0.serverVerified } }

    /// Sends one payload, following the send order above.
    public func send(_ payload: [UInt8]) throws(XPCTransportError) {
        guard !payload.isEmpty, payload.count <= maximumMessageBytes else {
            throw .messageTooLarge(length: payload.count, limit: maximumMessageBytes)
        }
        let allowed = state.withLock { state -> XPCTransportError? in
            if state.closed { return .closed }
            if state.sentOpening, !state.serverVerified { return .serverNotYetVerified }
            state.sentOpening = true
            return nil
        }
        if let allowed { throw allowed }
        xpc_connection_send_message(connection, XPCEnvelope.message(carrying: payload))
    }

    /// Closes the connection; `events` ends with `.closed(.cancelledLocally)`.
    public func cancel() {
        guard close() else { return }
        xpc_connection_cancel(connection)
        continuation.yield(.closed(.cancelledLocally))
        continuation.finish()
    }

    // MARK: Events (on the connection's queue)

    private func handle(_ object: xpc_object_t) {
        if xpc_get_type(object) == XPC_TYPE_ERROR {
            guard close() else { return }
            continuation.yield(.closed(
                xpc_equal(object, XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) ? .requirementNotSatisfied : .peerGone
            ))
            continuation.finish()
            return
        }
        guard !state.withLock({ $0.closed }) else { return }
        if !isServerVerified {
            let euid = xpc_connection_get_euid(connection)
            guard euid == getuid() else { return fail(.wrongUser(euid: euid)) }
            guard serverRequirement.admitsSender(of: object) else { return fail(.runtimeNotHardened) }
            state.withLock { $0.serverVerified = true }
        }
        switch XPCEnvelope.payload(of: object, maximumBytes: maximumMessageBytes) {
        case let .success(payload): continuation.yield(.message(payload))
        case let .failure(error): fail(.invalidMessage(error))
        }
    }

    private func fail(_ closure: XPCPeerClosure) {
        guard close() else { return }
        xpc_connection_cancel(connection)
        continuation.yield(.closed(closure))
        continuation.finish()
    }

    /// Marks the client closed; false if it already was.
    private func close() -> Bool {
        state.withLock { state in
            guard !state.closed else { return false }
            state.closed = true
            return true
        }
    }
}
