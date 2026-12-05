import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import PassStoreRefs
import Synchronization

/// Why `XPCTerminalServer` closed a connection that the listener had admitted, before or
/// instead of serving it. Counted in `XPCTerminalServer.refusals` only: never logged per
/// requester, never counted against a session.
nonisolated enum XPCTerminalRefusal: Hashable, Sendable {
    /// The `hello` carried no audit token, or one that does not name the sender XPC reported
    /// for that message, or a process that no longer runs that image.
    case tokenNotAccepted
    /// A later message came from another pid or user than the token accepted at `hello`. Once
    /// the requester was described, this is also reported to the handler
    /// (`IPCRequestHandling.peerBindingBroken`), which logs it and counts it as a denial.
    case requesterChanged
    /// `maximumConnections` descriptions were still running, some of them for connections
    /// that had already ended (a requester can hang up right after its `hello`).
    case tooManyBeingDescribed
}

/// Serves the `passstore` tool over XPC (protocol 3) to an `IPCRequestHandling`
/// (`VaultAccessService`).
///
/// - **Who may connect.** An anonymous `XPCMessageListener` holds every peer to
///   `Configuration.peerRequirement` on every message and to the app's user. Connections it
///   refuses never reach this type and are counted in aggregate only (finding M1: a refusal
///   nobody can attribute must not build a block against anyone).
/// - **Who is asking.** The tool's `hello` reports its own audit token. It is accepted only if
///   its pid is the one XPC reports for that very message and both run as the app's user
///   (`SelfReportedToken`); the requester is then described from that token
///   (`PeerInspector`). Every later message is held to the same pid and user, read again for
///   that message.
/// - **Per connection.** `hello`, then exactly one request (a scan upload is several messages)
///   within `requestTimeout` and with at most `idleTimeout` between messages, then events and
///   one result, then the connection is closed. No connection lives longer than
///   `maximumLifetime`. Nothing may arrive while the request is handled: that cancels it.
/// - **Bounds.** At most `maximumConnections` at once (the listener's cap), at most
///   `maximumConnectionsPerSession` from one terminal or app and `maximumConnectionsPerApplication`
///   from all the sessions of one app, and at most `maximumScanBytesInFlight` of scan uploads
///   held across all connections. A scan's policy checks that need no vault run before its
///   upload is handed over; chunks arriving meanwhile are held within those bounds. At most
///   `maximumConnections` requesters are being described at once, counting descriptions that
///   outlive their connection: each holds a GCD thread (`BlockingWork`).
/// - **Hang-up.** A connection that ends while its request is handled cancels it
///   (`IPCRequestHandling.cancel`); `connectionFinished` follows once the handler is done.
///
/// All state lives on `queue`. The listener's handler enters it synchronously, so a client that
/// sends faster than the server processes is held back by XPC, not buffered here.
nonisolated final class XPCTerminalServer: @unchecked Sendable {
    struct Configuration: Sendable {
        var app: BuildIdentity
        /// What the tool must be. Our team and the tool's identifier in the app; a pin of the
        /// test process in tests.
        var peerRequirement: XPCPeerCodeRequirement
        var expectedUID: uid_t = getuid()
        var maximumConnections = 8
        /// Open connections one session (terminal or app) may hold.
        var maximumConnectionsPerSession = 3
        /// Open connections all the sessions of one running app may hold together.
        var maximumConnectionsPerApplication = 6
        /// Requesters over their session's share reported to the app (logged, counted) per
        /// second at most; the rest are reported later as one summary.
        var maximumRefusalReportsPerSecond = 20
        /// The longest gap between two messages of a request (the request itself, scan chunks).
        var idleTimeout: TimeInterval = 30
        /// Time from `hello` to the complete request, scan upload included.
        var requestTimeout: TimeInterval = 60
        /// The longest any connection stays open: the request, an unlock wait and an approval
        /// (two minutes each), and some slack.
        var maximumLifetime: TimeInterval = 5 * 60
        /// Scan upload bytes (as `ScanLimits` accounts them) held at once, all connections
        /// together.
        var maximumScanBytesInFlight = 64 * 1024 * 1024
        /// Rewrites the sender XPC reported for each message. Tests only: one test process
        /// cannot send from another pid over the same connection.
        var senderRewriteForTesting: (@Sendable (MessageSender) -> MessageSender)?
    }

    let configuration: Configuration
    private let describer: any IPCPeerDescribing
    /// Whether the process a token names still runs that image (a token-keyed lookup).
    private let isLive: @Sendable (PeerAuditToken) -> Bool
    private weak var handler: (any IPCRequestHandling)?
    private let queue = DispatchQueue(label: "app.makio.PassStore.terminal.xpc-server")

    // Only touched on `queue`.
    private var listener: XPCMessageListener?
    /// By peer object: peer ids restart with every listener, and a stopped listener's events
    /// can still arrive after `start()`.
    private var connections: [ObjectIdentifier: Connection] = [:]
    /// Peers this server closed before the listener reported them closed. A message one of
    /// them sent before it was closed can still arrive and must not open a new connection
    /// (finding N1). Held until their `.closed`, which the listener always reports.
    private var endedPeers: [ObjectIdentifier: XPCPeer] = [:]
    /// The next connection number, across listeners: ids are never reused while the server
    /// lives (finding N2).
    private var nextConnectionNumber: UInt64 = 1
    private var connectionsPerSession: [SessionAnchor: Int] = [:]
    private var connectionsPerApplication: [ApplicationProcess: Int] = [:]
    private var scanBytesInFlight = 0
    /// Descriptions started and not yet back, whether or not their connection still exists.
    private var describesInFlight = 0
    private var refusalReportSecond = 0
    private var refusalReportsThisSecond = 0
    private var pendingDroppedReports = 0

    private let ownRefusals = Mutex<[XPCTerminalRefusal: Int]>([:])

    init(
        configuration: Configuration,
        describer: any IPCPeerDescribing = PeerInspector(source: AppProcessInfoSource()),
        isLive: @escaping @Sendable (PeerAuditToken) -> Bool = { SystemProcessInfoSource().executablePath(of: $0).value != nil },
        handler: any IPCRequestHandling
    ) {
        self.configuration = configuration
        self.describer = describer
        self.isLive = isLive
        self.handler = handler
    }

    deinit {
        listener?.cancel()
    }

    // MARK: Start and stop

    /// Starts the anonymous listener; its endpoint is `endpoint()`.
    func start() {
        queue.sync {
            guard listener == nil else { return }
            let listener = XPCMessageListener(
                service: .anonymous,
                configuration: .init(
                    peerRequirement: configuration.peerRequirement,
                    expectedUID: configuration.expectedUID,
                    maximumConnections: configuration.maximumConnections
                ),
                label: "app.makio.PassStore.terminal.xpc-listener",
                handler: { [weak self] event in
                    // Synchronously: XPC delivers the next message only once this one is done.
                    self?.queue.sync { self?.receive(event) }
                }
            )
            self.listener = listener
            listener.activate()
        }
    }

    /// The endpoint the tool connects to, handed out by the agent (PR 3).
    func endpoint() throws -> XPCListenerEndpoint {
        guard let listener = queue.sync(execute: { listener }) else { throw XPCTransportError.closed }
        return try listener.endpoint()
    }

    var isListening: Bool { queue.sync { listener != nil } }

    /// Stops listening and closes every connection.
    func stop() {
        let listener = queue.sync { () -> XPCMessageListener? in
            defer { self.listener = nil }
            return self.listener
        }
        listener?.cancel()
        closeAllConnections()
    }

    /// Ends every open connection at once (lock, sleep, screen lock, session switch). Requests
    /// being handled are cancelled through `IPCRequestHandling.cancel`.
    func closeAllConnections() {
        queue.sync {
            for connection in Array(connections.values) { end(connection) }
        }
    }

    /// Connections currently served (admitted by the listener and not yet ended).
    var connectionCount: Int { queue.sync { connections.count } }

    /// Descriptions running now, including those whose connection has ended.
    var describesInFlightCount: Int { queue.sync { describesInFlight } }

    /// Scan upload bytes currently held, all connections together.
    var scanBytesHeld: Int { queue.sync { scanBytesInFlight } }

    /// Connections closed by this server after the listener admitted them, by reason.
    var refusals: [XPCTerminalRefusal: Int] { ownRefusals.withLock { $0 } }

    /// Connections the listener refused before any of their messages reached this server.
    var listenerRefusals: [XPCRefusalReason: Int] { queue.sync { listener?.refusals ?? [:] } }

    /// Holds every event and timer of this server until the returned closure is called: what a
    /// busy queue looks like. For tests; nothing on `queue` may be awaited meanwhile.
    func suspendForTesting() -> @Sendable () -> Void {
        queue.suspend()
        return { [queue] in queue.resume() }
    }

    // MARK: Events (on `queue`)

    private func receive(_ event: XPCMessageListener.Event) {
        switch event {
        case let .message(peer, payload, reportedSender, _):
            let sender = configuration.senderRewriteForTesting?(reportedSender) ?? reportedSender
            let key = ObjectIdentifier(peer)
            if let connection = connections[key] {
                receive(payload, from: sender, on: connection)
            } else if endedPeers[key] == nil {
                let connection = Connection(peer: peer, number: nextConnectionNumber)
                nextConnectionNumber += 1
                connections[key] = connection
                queue.asyncAfter(deadline: .now() + configuration.maximumLifetime) { [weak self, weak connection] in
                    guard let self, let connection else { return }
                    end(connection)
                }
                receiveHello(payload, from: sender, on: connection)
            }
        case let .closed(peer, _):
            // Whatever the reason. A `.requirementNotSatisfied` here is unauthenticated (XPC
            // dropped a message whose sender is unknown): it ends the connection and nothing
            // else, so it cannot count against this requester's session.
            let key = ObjectIdentifier(peer)
            endedPeers[key] = nil
            if let connection = connections[key] { end(connection, cancelPeer: false) }
        case .listenerEnded:
            break
        }
    }

    // MARK: Hello

    private func receiveHello(_ payload: [UInt8], from sender: MessageSender, on connection: Connection) {
        guard case let .hello(hello)? = try? MessageCodec.decodeClientMessage(payload),
              (try? MessageValidator.validate(.hello(hello))) != nil
        else {
            return fail(connection, ErrorResponse(code: .malformedRequest, message: "Expected a hello message."))
        }
        let reply: ServerHello
        switch Handshake.respond(to: hello, app: configuration.app) {
        case let .reject(rejection, error):
            send(.hello(rejection), on: connection)
            return fail(connection, error)
        case let .accept(accepted):
            reply = accepted
        }
        guard case let .success(token) = SelfReportedToken.accept(hello.auditToken, from: sender, expectedUID: configuration.expectedUID),
              isLive(token)
        else {
            count(.tokenNotAccepted)
            return fail(connection, ErrorResponse(code: .unavailable, message: "PassStore could not confirm which process is asking."))
        }
        // A description outlives its connection: a requester that hangs up right after its
        // hello frees its listener slot, but the description goes on (and may wait for the main
        // thread). Without this bound, hello-and-hang-up in a loop would pile up blocked GCD
        // threads up to GCD's limit.
        guard describesInFlight < configuration.maximumConnections else {
            count(.tooManyBeingDescribed)
            return fail(connection, ErrorResponse(code: .unavailable, message: "PassStore is busy. Try again in a moment."))
        }
        connection.token = token
        connection.phase = .describing
        // The request is due `requestTimeout` after the hello, however long describing takes
        // (finding N3).
        connection.requestDeadline = .now() + configuration.requestTimeout
        scheduleRequestTimeout(connection)
        // Describing walks the process tree, reads code signatures and asks the main thread
        // about running apps: off this queue, and off Swift's cooperative pool (`BlockingWork`).
        // The tool sends nothing more before the reply (`XPCMessageClient`'s send order).
        let describer = describer
        describesInFlight += 1
        BlockingWork.start { [weak self, connection] in
            let peer = describer.describe(token)
            self?.queue.async {
                self?.describesInFlight -= 1
                self?.described(connection, as: peer, reply: reply)
            }
        }
    }

    private func described(_ connection: Connection, as peer: PeerDescription, reply: ServerHello) {
        guard connection.phase == .describing else { return }
        // Hold the requester to its session's and its app's share of the connections (a new
        // pty is a new session, not a new app) before it is answered. The requester is
        // authenticated here, so this refusal is reported to the handler.
        // Only a full session of its own counts against the requester: the app's share can be
        // taken by other sessions (finding S2).
        let session = OriginClassifier.classify(peer).sessionAnchor
        let application = session?.application
        if let session {
            let refusal: String? = if connectionsPerSession[session, default: 0] >= configuration.maximumConnectionsPerSession {
                IPCRefusalReason.overSessionCap
            } else if let application, connectionsPerApplication[application, default: 0] >= configuration.maximumConnectionsPerApplication {
                IPCRefusalReason.overApplicationCap
            } else {
                nil
            }
            if let refusal {
                reportRefusal(connection.id, observed: peer, reason: refusal)
                return fail(connection, ErrorResponse(
                    code: .denied, message: "Too many passstore requests from this terminal are already waiting.", reason: .rateLimited
                ))
            }
            connectionsPerSession[session, default: 0] += 1
            if let application { connectionsPerApplication[application, default: 0] += 1 }
            connection.session = session
        }
        connection.peer = peer
        connection.phase = .awaitingRequest
        connection.handlerKnows = true
        guard send(.hello(reply), on: connection) else { return end(connection) }
        scheduleRequestTimeout(connection)
    }

    // MARK: The request

    private func receive(_ payload: [UInt8], from sender: MessageSender, on connection: Connection) {
        guard connection.phase != .closed else { return }
        if let token = connection.token, !SelfReportedToken.isSameRequester(sender, as: token, expectedUID: configuration.expectedUID) {
            count(.requesterChanged)
            // Reported with the connection's end: before `connectionFinished`, in the same task.
            if connection.peer != nil { connection.bindingBroken = true }
            return end(connection)
        }
        switch connection.phase {
        case .describing:
            // Spoke before the app's hello: not our tool's send order.
            fail(connection, ErrorResponse(code: .malformedRequest, message: "Wait for PassStore's hello."))
        case .awaitingRequest:
            scheduleRequestTimeout(connection)
            receiveRequest(payload, on: connection)
        case .preflighting, .uploading:
            scheduleRequestTimeout(connection)
            receiveUpload(payload, on: connection)
        case .handling:
            // Nothing may arrive while the request is handled.
            end(connection)
        case .awaitingHello, .closed:
            break
        }
    }

    private func receiveRequest(_ payload: [UInt8], on connection: Connection) {
        let message: ClientMessage
        do {
            message = try MessageCodec.decodeClientMessage(payload)
            try MessageValidator.validate(message)
        } catch {
            return fail(connection, Self.malformed(error))
        }
        switch message {
        case .status: startHandling(.status, on: connection)
        case let .list(request): startHandling(.list(request), on: connection)
        case let .get(request): startHandling(.get(request), on: connection)
        case let .copy(request): startHandling(.copy(request), on: connection)
        case let .run(request): startHandling(.run(request), on: connection)
        case let .scanBegin(begin):
            guard let handler, let context = makeContext(for: connection) else { return end(connection) }
            connection.phase = .preflighting
            connection.verb = Self.verb(for: .scan(begin, []))
            connection.isHandlerBusy = true
            connection.upload = Upload(begin: begin)
            Task { @MainActor [weak self, weak handler] in
                let answer = handler?.preflightScan(begin, context: context)
                self?.queue.async { self?.preflighted(connection, answer: answer) }
            }
        case .hello, .scanChunk, .scanEnd, .unknown:
            fail(connection, ErrorResponse(code: .unsupportedRequest, message: "This PassStore does not serve that request here."))
        }
    }

    private func preflighted(_ connection: Connection, answer: ServerMessage?) {
        connection.isHandlerBusy = false
        guard connection.phase == .preflighting else {
            // Ended meanwhile; `end` left the finish to us.
            return notifyFinished(connection)
        }
        if let answer {
            send(answer, on: connection)
            return end(connection)
        }
        connection.phase = .uploading
        if connection.upload?.hasEnded == true { finishUpload(connection) }
    }

    private func receiveUpload(_ payload: [UInt8], on connection: Connection) {
        // The upload is changed in place, through `connection.upload`: a local copy would share
        // its buffers and copy every blob so far on each chunk (finding S1).
        guard connection.upload?.hasEnded == false else {
            return fail(connection, ErrorResponse(code: .unsupportedRequest, message: "The scan upload has ended."))
        }
        let message: ClientMessage
        do {
            message = try MessageCodec.decodeClientMessage(payload)
            try MessageValidator.validate(message)
        } catch {
            return fail(connection, Self.malformed(error))
        }
        switch message {
        case let .scanChunk(chunk):
            let cost = ScanLimits.accountedLength(of: chunk)
            guard scanBytesInFlight + cost <= configuration.maximumScanBytesInFlight else {
                return fail(connection, ErrorResponse(
                    code: .denied, message: "PassStore is busy checking other uploads; try again shortly.", reason: .rateLimited
                ))
            }
            scanBytesInFlight += cost
            connection.heldScanBytes += cost
            do {
                try connection.upload?.accumulator.add(chunk)
            } catch {
                return fail(connection, ErrorResponse(code: .malformedRequest, message: "The scan upload is over its limits or out of order."))
            }
        case .scanEnd:
            connection.upload?.hasEnded = true
            // During the preflight, the upload is handed over once it has answered.
            if connection.phase == .uploading { finishUpload(connection) }
        default:
            fail(connection, ErrorResponse(code: .unsupportedRequest, message: "Expected scan chunks."))
        }
    }

    private func finishUpload(_ connection: Connection) {
        guard let upload = connection.upload, let blobs = try? upload.accumulator.finish() else {
            return fail(connection, ErrorResponse(code: .malformedRequest, message: "The scan upload ended inside a file."))
        }
        connection.upload = nil
        startHandling(.scan(upload.begin, blobs), on: connection)
    }

    private func startHandling(_ request: IPCRequest, on connection: Connection) {
        guard let handler, let context = makeContext(for: connection) else { return end(connection) }
        connection.timerGeneration &+= 1
        connection.phase = .handling
        connection.verb = Self.verb(for: request)
        connection.isHandlerBusy = true
        Task { @MainActor [weak self, handler] in
            let response = await handler.handle(request, context: context)
            self?.queue.async { self?.handled(connection, response: response) }
        }
    }

    private func handled(_ connection: Connection, response: ServerMessage) {
        connection.isHandlerBusy = false
        guard connection.phase == .handling else {
            // Hung up or closed meanwhile: nothing is answered.
            return notifyFinished(connection)
        }
        send(response, on: connection)
        end(connection)
    }

    private func makeContext(for connection: Connection) -> IPCRequestContext? {
        guard let peer = connection.peer, let token = connection.token else { return nil }
        let isLive = isLive
        return IPCRequestContext(
            connection: connection.id,
            peer: peer,
            sendEvent: { [weak self, connection] kind in
                self?.queue.async {
                    guard connection.phase == .handling else { return }
                    self?.send(.event(Event(kind: kind)), on: connection)
                }
            },
            isConnected: { [connection] in connection.isOpen },
            // XPC delivers an answer only to the process holding the connection; this also
            // catches a requester that exited or `exec`'d before XPC reported the hang-up.
            // A message from another process is caught as it arrives (`requesterChanged`).
            checkPeerBinding: { [connection] in
                guard connection.isOpen, isLive(token) else { return .peerGone }
                return .intact
            }
        )
    }

    // MARK: Timers

    private func scheduleRequestTimeout(_ connection: Connection) {
        connection.timerGeneration &+= 1
        let generation = connection.timerGeneration
        let remaining = connection.requestDeadline.uptimeNanoseconds > DispatchTime.now().uptimeNanoseconds
            ? Double(connection.requestDeadline.uptimeNanoseconds - DispatchTime.now().uptimeNanoseconds) / 1e9 : 0
        queue.asyncAfter(deadline: .now() + min(configuration.idleTimeout, remaining)) { [weak self, weak connection] in
            guard let self, let connection, connection.timerGeneration == generation else { return }
            switch connection.phase {
            case .describing, .awaitingRequest, .preflighting, .uploading:
                fail(connection, ErrorResponse(code: .malformedRequest, message: "The request did not arrive in time."))
            default:
                break
            }
        }
    }

    // MARK: Ending

    /// The encoded payload can hold a value: it is zeroed once XPC has copied it. Best effort:
    /// the copy inside the XPC message is freed by XPC, not zeroed.
    @discardableResult
    private func send(_ message: ServerMessage, on connection: Connection) -> Bool {
        guard connection.phase != .closed, var bytes = try? MessageCodec.encode(message) else { return false }
        defer {
            bytes.withUnsafeMutableBytes { buffer in
                guard let base = buffer.baseAddress else { return }
                memset_s(base, buffer.count, 0, buffer.count)
            }
        }
        do {
            try connection.xpcPeer.send(bytes)
            return true
        } catch {
            return false
        }
    }

    /// Answers `error` and closes.
    private func fail(_ connection: Connection, _ error: ErrorResponse) {
        send(.error(error), on: connection)
        end(connection)
    }

    /// Closes the connection once: releases its share of the bounds, cancels a request being
    /// handled, and tells the handler the connection is finished (now, or once its pending
    /// call returns).
    private func end(_ connection: Connection, cancelPeer: Bool = true) {
        guard connection.phase != .closed else { return }
        let wasHandling = connection.phase == .handling
        connection.phase = .closed
        connection.timerGeneration &+= 1
        connection.upload = nil
        let key = ObjectIdentifier(connection.xpcPeer)
        connections[key] = nil
        if cancelPeer {
            endedPeers[key] = connection.xpcPeer
            connection.xpcPeer.cancel()
        }
        scanBytesInFlight -= connection.heldScanBytes
        connection.heldScanBytes = 0
        if let session = connection.session {
            connectionsPerSession[session, default: 1] -= 1
            if connectionsPerSession[session] == 0 { connectionsPerSession[session] = nil }
            if let application = session.application {
                connectionsPerApplication[application, default: 1] -= 1
                if connectionsPerApplication[application] == 0 { connectionsPerApplication[application] = nil }
            }
            connection.session = nil
        }
        if connection.isHandlerBusy {
            guard wasHandling, connection.handlerKnows else { return }
            let id = connection.id
            if let report = takeBindingReport(connection) {
                // `peerBindingBroken` cancels the pending request itself.
                Task { @MainActor [weak handler] in report(handler) }
            } else {
                Task { @MainActor [weak handler] in handler?.cancel(id) }
            }
        } else {
            notifyFinished(connection)
        }
    }

    private func notifyFinished(_ connection: Connection) {
        guard connection.handlerKnows else { return }
        let report = takeBindingReport(connection)
        connection.handlerKnows = false
        let id = connection.id
        Task { @MainActor [weak handler] in
            report?(handler)
            handler?.connectionFinished(id)
        }
    }

    /// The `peerBindingBroken` call for a connection ended by `requesterChanged`, once.
    /// The process now on the connection is known by pid only, so it is not described.
    private func takeBindingReport(_ connection: Connection) -> (@MainActor ((any IPCRequestHandling)?) -> Void)? {
        guard connection.bindingBroken, connection.handlerKnows else { return nil }
        connection.bindingBroken = false
        let id = connection.id, inspected = connection.peer, verb = connection.verb
        return { handler in handler?.peerBindingBroken(id, inspected: inspected, current: nil, verb: verb) }
    }

    /// What a request asks, as the access log names it.
    private static func verb(for request: IPCRequest) -> AccessVerb {
        switch request {
        case .status: .status
        case .list: .list
        case .get: .get
        case .copy: .copy
        case .run: .run
        case let .scan(begin, _): begin.mode == .staged ? .scanStaged : .scanPaths
        }
    }

    private func count(_ refusal: XPCTerminalRefusal) {
        ownRefusals.withLock { $0[refusal, default: 0] += 1 }
    }

    /// Reports an authenticated requester over its session's share, at most
    /// `maximumRefusalReportsPerSecond` a second; the rest are reported later as one summary.
    private func reportRefusal(_ id: IPCConnectionID, observed: PeerDescription, reason: String) {
        let now = Int(Date().timeIntervalSince1970)
        if now != refusalReportSecond {
            refusalReportSecond = now
            refusalReportsThisSecond = 0
        }
        guard refusalReportsThisSecond < configuration.maximumRefusalReportsPerSecond else {
            pendingDroppedReports += 1
            return
        }
        refusalReportsThisSecond += 1
        let dropped = pendingDroppedReports
        pendingDroppedReports = 0
        Task { @MainActor [weak handler] in
            handler?.connectionRefused(id, observed: observed, reason: reason)
            if dropped > 0 {
                handler?.connectionRefused(id, observed: nil, reason: "\(dropped) more refusals, not described")
            }
        }
    }

    /// Never echoes request content: messages name the problem only.
    private static func malformed(_ error: any Error) -> ErrorResponse {
        if case let .invalidReference(syntax)? = error as? MessageError {
            return ErrorResponse(code: .invalidReference, message: syntax.description)
        }
        return ErrorResponse(code: .malformedRequest, message: "The request is not well formed.")
    }
}

extension XPCTerminalServer {
    nonisolated enum Phase {
        case awaitingHello
        /// Token accepted; the requester is being described off the queue.
        case describing
        case awaitingRequest
        /// `scanBegin` arrived; the handler's preflight runs. Chunks are held meanwhile.
        case preflighting
        case uploading
        case handling
        case closed
    }

    nonisolated struct Upload {
        let begin: ScanBegin
        var accumulator = ScanUploadAccumulator()
        var hasEnded = false
    }

    /// One admitted connection. Touched only on the server's queue, except `isOpen`.
    nonisolated final class Connection: @unchecked Sendable {
        let xpcPeer: XPCPeer
        /// Bit 63 set, apart from the SSH relay's tickets (bit 62), so the two can never name the
        /// same connection.
        let id: IPCConnectionID
        var phase: Phase = .awaitingHello {
            didSet { if phase == .closed { open.withLock { $0 = false } } }
        }
        var token: PeerAuditToken?
        var peer: PeerDescription?
        var session: SessionAnchor?
        var upload: Upload?
        var heldScanBytes = 0
        var requestDeadline = DispatchTime.now()
        var timerGeneration = 0
        /// The handler has a `preflightScan` or `handle` call for this connection running.
        var isHandlerBusy = false
        /// The handler was given a context for this connection and expects `connectionFinished`.
        var handlerKnows = false
        /// What the request asks, once it has arrived.
        var verb: AccessVerb?
        /// Ended by `requesterChanged` after the requester was described; not yet reported.
        var bindingBroken = false
        private let open = Mutex(true)

        init(peer: XPCPeer, number: UInt64) {
            xpcPeer = peer
            id = IPCConnectionID(rawValue: (1 << 63) | number)
        }

        var isOpen: Bool { open.withLock { $0 } }
    }
}
