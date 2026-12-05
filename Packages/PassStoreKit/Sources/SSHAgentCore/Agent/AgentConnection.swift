import PassStoreIPC

/// Why a connection must be closed.
public enum AgentCloseReason: Error, Hashable, Sendable {
    /// A zero or oversized length (more than 256 KiB), or input after an earlier failure.
    case frame(FrameError)
    /// A message whose contents do not match its type.
    case malformed(AgentProtocolError)
    /// More than `AgentLimits.maximumRefusedBindings` refused `session-bind` requests.
    case tooManyRefusedBindings
}

/// What to do after feeding bytes to a connection.
public struct AgentReceiveResult: Hashable, Sendable {
    /// Replies to write, in order, already framed. Written even when `close` is set.
    public var replies: [UInt8] = []
    /// One event per handled request.
    public var events: [AgentEvent] = []
    /// Set when the connection must be closed after writing `replies`.
    public var close: AgentCloseReason?

    public init() {}
}

/// One client connection: incremental framing, strict parsing, per-connection binding state,
/// and dispatch. The server feeds it whatever each `read` returned and writes back the replies.
///
/// Requests are handled strictly in order, one at a time; the caller must await each
/// `receive` before the next (the protocol is request/response, so clients wait anyway). Each
/// message buffer is zeroed after it is handled, since unsupported requests such as
/// `ADD_IDENTITY` carry private keys.
public struct AgentConnection: Sendable {
    public let id: AgentConnectionID
    public let dispatcher: AgentDispatcher
    public private(set) var bindings = SessionBindingState()
    public private(set) var closeReason: AgentCloseReason?
    private var decoder = FrameDecoder(maximumPayloadLength: AgentLimits.maximumMessageLength)

    public init(id: AgentConnectionID, dispatcher: AgentDispatcher) {
        self.id = id
        self.dispatcher = dispatcher
    }

    public mutating func receive(_ bytes: some Collection<UInt8>) async -> AgentReceiveResult {
        var result = AgentReceiveResult()
        if let closeReason {
            result.close = closeReason
            return result
        }
        var messages: [[UInt8]]
        do {
            messages = try decoder.push(bytes)
        } catch {
            closeReason = .frame(error)
            result.close = closeReason
            return result
        }
        defer { for index in messages.indices { wipe(&messages[index]) } }

        for index in messages.indices {
            do throws(AgentProtocolError) {
                let request = try AgentRequest.parse(messages[index])
                let handled = try await dispatcher.handle(request, connection: id, bindings: &bindings)
                result.replies += handled.response.framed
                result.events.append(handled.event)
                // The refusal is answered, then the connection ends (security review of #62, Low 2).
                if bindings.refusedBindings > AgentLimits.maximumRefusedBindings {
                    closeReason = .tooManyRefusedBindings
                    result.close = closeReason
                    return result
                }
            } catch {
                closeReason = .malformed(error)
                result.close = closeReason
                return result
            }
        }
        return result
    }

    /// Call when the peer closed its side. Returns a reason if it closed inside a message.
    public mutating func finish() -> AgentCloseReason? {
        if let closeReason { return closeReason }
        do {
            try decoder.finish()
            return nil
        } catch {
            closeReason = .frame(error)
            return closeReason
        }
    }
}
