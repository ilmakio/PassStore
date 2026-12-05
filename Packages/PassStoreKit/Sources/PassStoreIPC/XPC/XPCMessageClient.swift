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
/// 2. nothing more until a message from the server has arrived, which proves that the process
///    answering at that moment satisfies the requirement
///    (`XPCTransportError.serverNotYetVerified` otherwise);
/// 3. then, depending on `SendPolicy`, either nothing more at all (`.singleExchange`) or any
///    number of messages (`.session`).
///
/// **Why a Mach service gets one exchange.** When the process serving a Mach name exits, libxpc
/// looks the name up again on the next send, without asking. The new process may be anyone
/// who registered the name, and a message sent before the `XPC_ERROR_CONNECTION_INTERRUPTED`
/// event has been handled (from another thread, or simply queued behind it) reaches it with
/// the old verification still standing. A server's answer therefore proves nothing about the
/// *next* message on a Mach-service connection. `.singleExchange`, the default there, makes
/// such a message impossible: open a new client for each exchange. An endpoint connection is
/// never re-established by XPC (its server gone, it stays invalid), so `.session` is its
/// default and is safe.
///
/// The connection is always cancelled when the client closes, whatever the reason.
public final class XPCMessageClient: @unchecked Sendable {
    public enum Target: Sendable {
        case endpoint(XPCListenerEndpoint)
        /// A launchd Mach service in this user's session.
        case machService(String)
    }

    public enum SendPolicy: Hashable, Sendable {
        /// The opening message and nothing more (`XPCTransportError.exchangeComplete`). Default
        /// for Mach services.
        case singleExchange
        /// The opening message, then any number once the server has answered. Default for
        /// endpoints. On a Mach service, use it only for messages that may reach an unverified
        /// process (see above).
        case session
    }

    public enum Event: Sendable {
        /// A payload from the verified server, and the endpoint it carried (always `nil`
        /// unless the client was made with `acceptsEndpoints`).
        case message([UInt8], endpoint: XPCListenerEndpoint?)
        /// No more events follow.
        case closed(XPCPeerClosure)
    }

    private struct State {
        var sentOpening = false
        var serverVerified = false
        var closed = false
        var connectionCancelled = false
    }

    public let events: AsyncStream<Event>
    public let sendPolicy: SendPolicy
    private let continuation: AsyncStream<Event>.Continuation
    private let connection: xpc_connection_t
    private let serverRequirement: XPCPeerCodeRequirement
    private let maximumMessageBytes: Int
    private let acceptsEndpoints: Bool
    private let state = Mutex(State())

    /// - Parameter maximumPendingMessages: how many messages may wait unread in `events`. One
    ///   more closes the connection with `.tooManyPendingMessages`, so a server cannot grow the
    ///   buffer without bound. Ending the iteration of `events` cancels the connection.
    /// - Parameter acceptsEndpoints: whether a message from the server may carry an XPC
    ///   endpoint (the agent's answer to the tool). Otherwise such a message closes the client
    ///   with `.invalidMessage(.unexpectedKeys)`.
    public init(
        target: Target,
        serverRequirement: XPCPeerCodeRequirement,
        sendPolicy: SendPolicy? = nil,
        maximumMessageBytes: Int = FrameLimits.cliMaximumPayloadLength,
        maximumPendingMessages: Int = 16,
        acceptsEndpoints: Bool = false,
        label: String = "app.makio.PassStore.xpc-client"
    ) throws(XPCTransportError) {
        precondition(maximumMessageBytes > 0 && maximumPendingMessages > 0)
        let queue = DispatchQueue(label: label)
        switch target {
        case let .endpoint(endpoint):
            connection = xpc_connection_create_from_endpoint(endpoint.object)
            xpc_connection_set_target_queue(connection, queue)
            self.sendPolicy = sendPolicy ?? .session
        case let .machService(name):
            connection = xpc_connection_create_mach_service(name, queue, 0)
            self.sendPolicy = sendPolicy ?? .singleExchange
        }
        self.serverRequirement = serverRequirement
        self.maximumMessageBytes = maximumMessageBytes
        self.acceptsEndpoints = acceptsEndpoints
        // Room for the pending messages, the one that overflows, and the final `.closed`.
        (events, continuation) = AsyncStream.makeStream(
            of: Event.self,
            bufferingPolicy: .bufferingOldest(maximumPendingMessages + 2)
        )
        do {
            try serverRequirement.apply(to: connection)
        } catch {
            xpc_connection_set_event_handler(connection) { _ in }
            xpc_connection_activate(connection)
            xpc_connection_cancel(connection)
            continuation.finish()
            throw error
        }
        continuation.onTermination = { [weak self] _ in self?.cancel() }
        xpc_connection_set_event_handler(connection) { [weak self] object in
            self?.handle(object)
        }
        xpc_connection_activate(connection)
    }

    deinit {
        end(.cancelledLocally)
    }

    /// Whether a message from the server has arrived, so it has proven its identity.
    public var isServerVerified: Bool { state.withLock { $0.serverVerified } }

    /// Whether the XPC connection has been cancelled. For tests.
    var isConnectionCancelled: Bool { state.withLock { $0.connectionCancelled } }

    /// Sends one payload, with an endpoint if given (the server must accept endpoints),
    /// following the send order above.
    public func send(_ payload: [UInt8], endpoint: XPCListenerEndpoint? = nil) throws(XPCTransportError) {
        guard !payload.isEmpty, payload.count <= maximumMessageBytes else {
            throw .messageTooLarge(length: payload.count, limit: maximumMessageBytes)
        }
        let refusal = state.withLock { state -> XPCTransportError? in
            if state.closed { return .closed }
            if state.sentOpening {
                if !state.serverVerified { return .serverNotYetVerified }
                if sendPolicy == .singleExchange { return .exchangeComplete }
            }
            state.sentOpening = true
            return nil
        }
        if let refusal { throw refusal }
        xpc_connection_send_message(connection, XPCEnvelope.message(carrying: payload, endpoint: endpoint))
    }

    /// Closes the connection; `events` ends with `.closed(.cancelledLocally)`.
    public func cancel() {
        end(.cancelledLocally)
    }

    // MARK: Events (on the connection's queue)

    private func handle(_ object: xpc_object_t) {
        if xpc_get_type(object) == XPC_TYPE_ERROR {
            // Invalid, interrupted (a Mach service's process exited: the next send would reach
            // whoever holds the name now) or a requirement failure: all end the client.
            return end(xpc_equal(object, XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) ? .requirementNotSatisfied : .peerGone)
        }
        guard !state.withLock({ $0.closed }) else { return }
        if !isServerVerified {
            let euid = xpc_connection_get_euid(connection)
            guard euid == getuid() else { return end(.wrongUser(euid: euid)) }
            guard serverRequirement.admitsSender(of: object) else { return end(.runtimeNotHardened) }
            state.withLock { $0.serverVerified = true }
        }
        switch XPCEnvelope.contents(of: object, maximumBytes: maximumMessageBytes, allowsEndpoint: acceptsEndpoints) {
        case let .success(contents):
            switch continuation.yield(.message(contents.payload, endpoint: contents.endpoint)) {
            case let .enqueued(remaining) where remaining >= 2: break
            case .terminated: end(.cancelledLocally)
            default: end(.tooManyPendingMessages)
            }
        case let .failure(error):
            end(.invalidMessage(error))
        }
    }

    /// Closes the client once: cancels the connection, reports `closure`, ends `events`.
    private func end(_ closure: XPCPeerClosure) {
        let first = state.withLock { state -> Bool in
            guard !state.closed else { return false }
            state.closed = true
            state.connectionCancelled = true
            return true
        }
        guard first else { return }
        xpc_connection_cancel(connection)
        continuation.yield(.closed(closure))
        continuation.finish()
    }
}
