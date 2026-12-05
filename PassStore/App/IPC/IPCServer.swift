import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import PassStoreRefs

// MARK: - What the server hands to the app

/// A complete, validated request from the `passstore` tool.
nonisolated enum IPCRequest: Sendable {
    case status
    case list(ListRequest)
    case get(ValueRequest)
    case copy(ValueRequest)
    case run(RunRequest)
    /// `scanBegin`, then every blob of the upload, reassembled and bounded by `ScanLimits`.
    case scan(ScanBegin, [ScanBlob])
}

nonisolated struct IPCRequestContext: Sendable {
    let connection: IPCConnectionID
    /// What the kernel said about the requester when it connected.
    let peer: PeerDescription
    /// Sends a progress event (`awaitingApproval`, `awaitingUnlock`) ahead of the result.
    let sendEvent: @Sendable (EventKind) -> Void
    /// Whether the tool is still there, checked without waiting. A request is served only to a
    /// requester that is still connected after its approval.
    var isConnected: @Sendable () -> Bool = { true }
    /// Whether the process using the connection is still the one inspected at connect and shown
    /// in the prompt (`PeerBinding`). Checked immediately before anything is released.
    var checkPeerBinding: @Sendable () -> PeerBindingCheck = { .intact }
}

/// The outcome of re-verifying a connection's peer.
nonisolated enum PeerBindingCheck: Sendable {
    case intact
    /// The connection or the inspected process is gone, and nobody else has used the socket:
    /// an ordinary hang-up or exit. Nothing is answered, but it is no impersonation.
    case peerGone
    /// Another process (or another image of it) is using the connection. `current` describes it
    /// when it could be read.
    case broken(current: PeerDescription?)
}

/// The `reason`s `IPCRequestHandling.connectionRefused` is given when a connection is over a cap.
nonisolated enum IPCRefusalReason {
    /// The requester's own session holds its share already.
    static let overSessionCap = "overConnectionCap"
    /// Other sessions of the requester's app hold the app's share. Any same-user process can
    /// open sessions under the same app (a hidden `tmux` window), so this says nothing about
    /// the requester and must never count against its session.
    static let overApplicationCap = "overApplicationCap"
    /// Every connection slot of the server is taken, by whoever.
    static let overServerCap = "overServerCap"

    /// Whether a refusal for `reason` may count against the observed requester's session.
    static func countsAgainstSession(_ reason: String) -> Bool {
        reason != overApplicationCap && reason != overServerCap
    }
}

/// Answers requests. Implemented by `VaultAccessService`, on the main actor.
@MainActor
protocol IPCRequestHandling: AnyObject {
    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage
    /// Called once `scanBegin` has arrived and before any of the upload is read: an answer here
    /// (a denial that needs no vault, or a locked vault's fail-open reply) is sent at once and
    /// the upload is never accepted.
    func preflightScan(_ begin: ScanBegin, context: IPCRequestContext) -> ServerMessage?
    /// The connection went away (the tool exited, or every connection was closed on lock or
    /// sleep) while its request was being handled. The pending `handle` call must return soon.
    func cancel(_ connection: IPCConnectionID)
    /// The connection is closed; nothing more will be asked about it.
    func connectionFinished(_ connection: IPCConnectionID)
    /// A connection refused before its request: the peer failed the code requirement at
    /// connect, wrote before the challenge, did not echo it, or was over a connection cap.
    /// Logged, and counted against the observed requester's session unless `reason` says the
    /// refusal is about connections other sessions hold (`IPCRefusalReason.countsAgainstSession`).
    /// `observed` is the peer as described then.
    func connectionRefused(_ connection: IPCConnectionID, observed: PeerDescription?, reason: String)
    /// The process using the connection is no longer the one inspected at connect (a forked
    /// child talking for an `exec`'d parent, an `exec` in place, an exited peer). The
    /// connection is being closed without an answer; record it and count it as a denial.
    /// `inspected` is the requester as shown (nil before it was described), `verb` what it had
    /// asked for (nil before the request).
    func peerBindingBroken(_ connection: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?)
}

/// A request the server answers before it reaches the handler.
nonisolated struct IPCRejection: Error {
    let message: ServerMessage
    var isChallengeMismatch = false
    init(_ response: ErrorResponse) { message = .error(response) }
    init(message: ServerMessage) { self.message = message }

    static let challengeMismatch: IPCRejection = {
        var rejection = IPCRejection(ErrorResponse(code: .malformedRequest, message: "A message did not carry this connection's challenge."))
        rejection.isChallengeMismatch = true
        return rejection
    }()

    var response: ErrorResponse {
        if case let .error(response) = message { return response }
        return ErrorResponse(code: .internalError, message: "Unexpected reply.")
    }
}

// MARK: - Peer checks

/// Decides whether the process at the other end of a new connection may talk to the server.
nonisolated protocol IPCPeerVerifying: Sendable {
    func verify(_ token: PeerAuditToken) -> PeerRequirementResult
}

/// The real check: the peer's code, read through its audit token, must satisfy `requirement`
/// (our team and the tool's identifier, or an explicit development cdhash pin) and run as us.
///
/// Release builds of the app hold a team requirement to distribution signing too: a Developer
/// ID certificate, no `get-task-allow` entitlement (a development build any same-user process
/// could attach to and drive), and the hardened runtime. Development pins exist only in DEBUG
/// builds (`TerminalAccessSetupResolver.live`).
nonisolated struct CodeRequirementPeerVerifier: IPCPeerVerifying {
    let requirement: PeerCodeRequirement
    var requiresDistributionSigning: Bool = Self.isReleaseBuild

    static var isReleaseBuild: Bool {
        #if DEBUG
        false
        #else
        true
        #endif
    }

    func verify(_ token: PeerAuditToken) -> PeerRequirementResult {
        guard requiresDistributionSigning, case .teamAndIdentifier = requirement else {
            return CodeSigning.check(token, satisfies: requirement)
        }
        let text = requirement.requirementText + " and " + PeerCodeRequirement.releaseDistributionClause
        let result = CodeSigning.check(token, satisfiesRequirementText: text)
        guard result.isSatisfied else { return result }
        guard CodeSigning.identity(of: token).value?.isHardenedRuntime == true else {
            return .rejected(.requirementNotSatisfied(status: errSecCSReqFailed))
        }
        return .satisfied
    }
}

/// How the server learns about the requester. Real: `PeerInspector`.
nonisolated protocol IPCPeerDescribing: Sendable {
    func describe(_ token: PeerAuditToken) -> PeerDescription
}

extension PeerInspector: IPCPeerDescribing {}

// MARK: - Server

nonisolated enum IPCServerError: Error, Equatable, Sendable {
    /// The socket directory exists but is not a directory owned by us.
    case directoryUnusable
    /// Something other than a stale socket of ours is at the socket path.
    case pathOccupied
    /// Another copy of PassStore answers on the socket. It is left alone.
    case anotherServerIsRunning
    case system(call: String, errno: Int32)
}

extension IPCServerError: CustomStringConvertible {
    var description: String {
        switch self {
        case .directoryUnusable: "The socket folder is not a private folder owned by you."
        case .pathOccupied: "Something other than a PassStore socket is at the socket path."
        case .anotherServerIsRunning: "Another copy of PassStore is already serving the terminal."
        case let .system(call, value): "\(call) failed: \(String(cString: strerror(value)))."
        }
    }
}

/// The in-app listener on `cli.sock` (§1.2).
///
/// - **Socket.** In an owner-only (0700) directory, created 0600. A stale socket is removed only
///   if it is a socket owned by us that nobody answers on; a live one means another copy of
///   PassStore is serving, and this one backs off.
/// - **Connect-time checks.** The peer's audit token is captured by the kernel at `connect()`.
///   Before a single byte is read, the peer must run as us and satisfy the code requirement.
///   Then the requester is described (path, ancestry, terminal, working directory) from that
///   token.
/// - **Per connection.** `hello` within `handshakeTimeout`, then exactly one request (a scan
///   upload is several frames) within `requestTimeout` and with at most `idleTimeout` between
///   frames, then events and one result. The connection is then closed. However it is spent,
///   no connection lives longer than `maximumLifetime`.
/// - **Bounds.** At most `maximumConnections` at once (more are closed on accept), at most
///   `maximumConnectionsPerSession` from one terminal or app, and at most
///   `maximumScanBytesInFlight` of scan uploads held across all connections. A scan's policy
///   checks that need no vault run before its upload is accepted.
nonisolated final class IPCServer: @unchecked Sendable {
    struct Configuration: Sendable {
        var socketPath: UnixSocketPath
        var app: BuildIdentity
        var maximumConnections = 8
        /// Open connections one session (terminal or app) may hold.
        var maximumConnectionsPerSession = 3
        /// Open connections all the sessions of one running app may hold together.
        var maximumConnectionsPerApplication = 6
        /// Runs on a new connection before its peer is captured. Nil in the app; tests use it
        /// to make capture happen late, as when the app was paused (`SIGSTOP`) or busy while
        /// the connection waited in the listen queue — the timing an attacker can choose.
        var beforeCapture: (@Sendable (Int32) -> Void)?
        /// Runs right after the hang-up watch of a handled request has stopped, on the thread
        /// that waited for it. Nil in the app; tests use it to see where that wait ran.
        var afterHangUpWatchStopped: (@Sendable () -> Void)?
        /// Time from `connect()` to a complete `hello`.
        /// The app speaks first, so a tool answers its challenge at once: a silent client is
        /// refused (and counted) after this.
        var handshakeTimeout: TimeInterval = 2
        /// Refusals reported to the app (logged, counted) per second at most; the rest are
        /// counted in `droppedRefusalReports` and reported as one, so a flood of connections
        /// cannot keep the main thread busy.
        var maximumRefusalReportsPerSecond = 20
        /// The longest gap between two frames of a request (the request itself, scan chunks).
        var idleTimeout: TimeInterval = 30
        /// Time from `hello` to the complete request, scan upload included.
        var requestTimeout: TimeInterval = 60
        /// The longest any connection stays open: the request, an unlock wait and an approval
        /// (two minutes each), and some slack.
        var maximumLifetime: TimeInterval = 5 * 60
        /// Scan upload bytes (as `ScanLimits` accounts them) held at once, all connections
        /// together.
        var maximumScanBytesInFlight = 64 * 1024 * 1024
    }

    let configuration: Configuration
    private let verifier: any IPCPeerVerifying
    private let describer: any IPCPeerDescribing
    private weak var handler: (any IPCRequestHandling)?

    private let queue = DispatchQueue(label: "app.makio.PassStore.ipc.server")
    private let lock = NSLock()
    private var listener: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var socketInode: ino_t?
    private var connections: [IPCConnectionID: IPCConnection] = [:]
    private var nextConnectionID: UInt64 = 1
    private var connectionsPerSession: [SessionAnchor: Int] = [:]
    private var connectionsPerApplication: [ApplicationProcess: Int] = [:]
    private var refusalReportSecond = 0
    private var refusalReportsThisSecond = 0
    private var droppedRefusalReports = 0
    private var pendingDroppedReports = 0
    private var scanBytesInFlight = 0

    init(
        configuration: Configuration,
        verifier: any IPCPeerVerifying,
        describer: any IPCPeerDescribing = PeerInspector(source: AppProcessInfoSource()),
        handler: any IPCRequestHandling
    ) {
        self.configuration = configuration
        self.verifier = verifier
        self.describer = describer
        self.handler = handler
    }

    deinit {
        stop()
    }

    var isListening: Bool { lock.withLock { listener >= 0 } }

    /// Connections currently open.
    var connectionCount: Int { lock.withLock { connections.count } }

    // MARK: Start and stop

    func start() throws(IPCServerError) {
        guard !isListening else { return }
        let path = configuration.socketPath.path
        try Self.prepareDirectory((path as NSString).deletingLastPathComponent)
        try Self.removeStaleSocket(at: path)

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw .system(call: "socket", errno: errno) }
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var (address, length) = configuration.socketPath.sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        guard bound == 0 else {
            let error = errno
            Darwin.close(descriptor)
            throw .system(call: "bind", errno: error)
        }
        // The directory is 0700, so nobody else could connect in between.
        var status = stat()
        guard chmod(path, 0o600) == 0, lstat(path, &status) == 0 else {
            let error = errno
            Darwin.close(descriptor)
            unlink(path)
            throw .system(call: "chmod", errno: error)
        }
        guard listen(descriptor, 16) == 0 else {
            let error = errno
            Darwin.close(descriptor)
            unlink(path)
            throw .system(call: "listen", errno: error)
        }
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)

        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        source.setEventHandler { [weak self] in self?.acceptPending() }
        source.setCancelHandler { Darwin.close(descriptor) }
        lock.withLock {
            listener = descriptor
            acceptSource = source
            socketInode = status.st_ino
        }
        source.resume()
    }

    /// Stops listening, removes the socket and closes every connection.
    func stop() {
        let (source, inode) = lock.withLock { () -> (DispatchSourceRead?, ino_t?) in
            defer {
                listener = -1
                acceptSource = nil
                socketInode = nil
            }
            return (acceptSource, socketInode)
        }
        source?.cancel()
        // Only our own socket: if another copy replaced it, it stays.
        var status = stat()
        let path = configuration.socketPath.path
        if let inode, lstat(path, &status) == 0, status.st_ino == inode, (status.st_mode & S_IFMT) == S_IFSOCK {
            unlink(path)
        }
        closeAllConnections()
    }

    /// Ends every open connection at once (lock, sleep, screen lock, session switch). Requests
    /// waiting for an approval are cancelled through `IPCRequestHandling.cancel`.
    func closeAllConnections() {
        for connection in lock.withLock({ Array(connections.values) }) {
            connection.shutDown()
        }
        // A connection the kernel accepted before the event but that is not registered yet
        // belongs to it too.
        queue.async { [weak self] in self?.rejectPending() }
    }

    /// Scan upload bytes currently held, all connections together.
    var scanBytesHeld: Int { lock.withLock { scanBytesInFlight } }

    private func rejectPending() {
        let listener = lock.withLock { self.listener }
        guard listener >= 0 else { return }
        while true {
            let descriptor = accept(listener, nil, nil)
            guard descriptor >= 0 else { return }
            Darwin.close(descriptor)
        }
    }

    // MARK: Directory and stale sockets

    static func prepareDirectory(_ directory: String) throws(IPCServerError) {
        if mkdir(directory, 0o700) != 0 {
            guard errno == EEXIST else { throw .system(call: "mkdir", errno: errno) }
        }
        var status = stat()
        guard lstat(directory, &status) == 0 else { throw .system(call: "lstat", errno: errno) }
        guard (status.st_mode & S_IFMT) == S_IFDIR, status.st_uid == getuid() else { throw .directoryUnusable }
        if status.st_mode & 0o077 != 0 {
            guard chmod(directory, 0o700) == 0 else { throw .system(call: "chmod", errno: errno) }
        }
    }

    static func removeStaleSocket(at path: String) throws(IPCServerError) {
        var status = stat()
        guard lstat(path, &status) == 0 else {
            guard errno == ENOENT else { throw .system(call: "lstat", errno: errno) }
            return
        }
        guard (status.st_mode & S_IFMT) == S_IFSOCK, status.st_uid == getuid() else { throw .pathOccupied }
        if isAnswering(path) { throw .anotherServerIsRunning }
        guard unlink(path) == 0 || errno == ENOENT else { throw .system(call: "unlink", errno: errno) }
    }

    /// Whether something accepts connections on `path`.
    static func isAnswering(_ path: String) -> Bool {
        guard let socketPath = try? UnixSocketPath(path) else { return false }
        let probe = socket(AF_UNIX, SOCK_STREAM, 0)
        guard probe >= 0 else { return false }
        defer { Darwin.close(probe) }
        var (address, length) = socketPath.sockaddr()
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, length) }
        }
        return connected == 0
    }

    // MARK: Accepting

    private func acceptPending() {
        while true {
            let listener = lock.withLock { self.listener }
            guard listener >= 0 else { return }
            let descriptor = accept(listener, nil, nil)
            guard descriptor >= 0 else { return }
            // Accepted sockets inherit O_NONBLOCK on Darwin; reads use poll with deadlines.
            _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) & ~O_NONBLOCK)
            _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
            var on: Int32 = 1
            setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            // A tool that stops reading cannot hold a write (and the queue behind it) forever.
            var sendTimeout = timeval(tv_sec: 10, tv_usec: 0)
            setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, socklen_t(MemoryLayout<timeval>.size))

            let connection: IPCConnection? = lock.withLock {
                guard connections.count < configuration.maximumConnections else { return nil }
                let id = IPCConnectionID(rawValue: nextConnectionID)
                nextConnectionID += 1
                let connection = IPCConnection(id: id, descriptor: descriptor)
                connections[id] = connection
                return connection
            }
            guard let connection else {
                // Over the cap: closed at once, and reported (who, as far as the token says).
                let token = try? PeerAuditToken.ofPeer(socket: descriptor)
                Darwin.close(descriptor)
                if let token {
                    let observed = describer.describe(token)
                    Task { [self] in await reportRefusal(IPCConnectionID(rawValue: 0), observed: observed, reason: IPCRefusalReason.overServerCap) }
                }
                continue
            }
            Task.detached { [self] in
                await serve(connection)
                lock.withLock { _ = connections.removeValue(forKey: connection.id) }
                connection.close()
            }
        }
    }

    // MARK: One connection

    private func serve(_ connection: IPCConnection) async {
        // Whatever happens below, the connection ends by `maximumLifetime`.
        DispatchQueue.global().asyncAfter(deadline: .now() + configuration.maximumLifetime) { [weak connection] in
            connection?.shutDown()
        }
        let id = connection.id

        // 1. Who is it? The token is remembered: the kernel reports whichever process used the
        // socket last, in the image it runs now, so it is checked again at every step below
        // (`PeerBinding`). A refusal here is logged and counted like any other. The requester is
        // also described now, at capture. Capturing, checking the code signature and describing
        // can wait on other processes and on the main thread (`AppProcessInfoSource`), so they
        // run off Swift's cooperative pool (`BlockingWork`).
        guard let captured = await BlockingWork.run({ [self] () -> CapturedPeer? in
            configuration.beforeCapture?(connection.descriptor)
            guard let binding = try? PeerBinding.capture(socket: connection.descriptor) else { return nil }
            let isSatisfied = verifier.verify(binding.token).isSatisfied
            return CapturedPeer(binding: binding, isSatisfied: isSatisfied, peer: describer.describe(binding.token))
        }) else { return }
        let binding = captured.binding
        let peer = captured.peer
        guard captured.isSatisfied else {
            await reportRefusal(id, observed: peer, reason: "requirementNotSatisfied")
            await connection.send(.error(ErrorResponse(
                code: .unavailable,
                message: "PassStore accepts requests only from the passstore tool inside its own app bundle."
            )))
            return
        }

        // 2. Hold the requester to its session's and its app's share of the connections (a new
        // pty is a new session, not a new app) before it is sent anything.
        let session = OriginClassifier.classify(peer).sessionAnchor
        let application = session?.application
        if let session {
            // Only a full session of its own counts against the requester: the app's share can
            // be taken by other sessions (finding S2).
            let refusal = lock.withLock { () -> String? in
                guard connectionsPerSession[session, default: 0] < configuration.maximumConnectionsPerSession else {
                    return IPCRefusalReason.overSessionCap
                }
                if let application {
                    guard connectionsPerApplication[application, default: 0] < configuration.maximumConnectionsPerApplication else {
                        return IPCRefusalReason.overApplicationCap
                    }
                    connectionsPerApplication[application, default: 0] += 1
                }
                connectionsPerSession[session, default: 0] += 1
                return nil
            }
            if let refusal {
                await reportRefusal(id, observed: peer, reason: refusal)
                await connection.send(.error(ErrorResponse(
                    code: .denied,
                    message: "Too many passstore requests from this terminal are already waiting.",
                    reason: .rateLimited
                )))
                return
            }
        }
        var heldScanBytes = 0
        defer {
            lock.withLock {
                if let session {
                    connectionsPerSession[session, default: 1] -= 1
                    if connectionsPerSession[session] == 0 { connectionsPerSession[session] = nil }
                    if let application {
                        connectionsPerApplication[application, default: 1] -= 1
                        if connectionsPerApplication[application] == 0 { connectionsPerApplication[application] = nil }
                    }
                }
                scanBytesInFlight -= heldScanBytes
            }
        }
        // 3. The app speaks first (protocol 2). Bytes already waiting were written before the
        // check above could see who wrote them — the kernel credits bytes written before an
        // `exec` to the new image — so such a connection is refused. A tool of protocol 1
        // (which spoke first) is told it is out of date instead.
        if connection.hasPendingInput() {
            if let first = try? await connection.readFrame(timeout: configuration.handshakeTimeout),
               case let .hello(hello)? = try? MessageCodec.decodeClientMessage(first),
               case let .reject(reply, error) = Handshake.respond(to: hello, app: configuration.app) {
                await connection.send(.hello(reply))
                await connection.send(.error(error))
                return
            }
            await reportRefusal(id, observed: peer, reason: "wroteBeforeChallenge")
            await connection.send(.error(ErrorResponse(code: .malformedRequest, message: "PassStore speaks first; wait for its challenge.")))
            return
        }
        guard let challenge = ServerChallenge.random(), await connection.send(.challenge(challenge)) else { return }

        // 4. Version handshake. The hello must arrive at once, echo the challenge and come from
        // the process that was checked.
        let helloPayload: [UInt8]
        do {
            helloPayload = try await connection.readFrame(timeout: configuration.handshakeTimeout)
        } catch {
            if let error = error as? IPCConnectionError, error == .timedOut {
                await reportRefusal(id, observed: peer, reason: "handshakeTimeout")
            }
            await connection.send(.error(ErrorResponse(code: .malformedRequest, message: "Expected a hello message.")))
            return
        }
        guard let decoded = try? MessageCodec.decodeClientMessageWithChallenge(helloPayload),
              case let .hello(hello) = decoded.message,
              (try? MessageValidator.validate(.hello(hello))) != nil
        else {
            await connection.send(.error(ErrorResponse(code: .malformedRequest, message: "Expected a hello message.")))
            return
        }
        let reply: ServerHello
        switch Handshake.respond(to: hello, app: configuration.app, capabilities: [ServerCapability.helloNonce]) {
        case let .reject(rejection, error):
            await connection.send(.hello(rejection))
            await connection.send(.error(error))
            return
        case let .accept(accepted):
            reply = accepted
        }
        guard challenge.matches(decoded.challenge) else {
            await reportRefusal(id, observed: peer, reason: "challengeMismatch")
            await connection.send(.error(ErrorResponse(code: .malformedRequest, message: "The hello did not carry this connection's challenge.")))
            return
        }
        switch await checkBindingOffPool(binding, on: connection) {
        case .intact: break
        case .peerGone: return
        case let .broken(current):
            await reportBrokenBinding(id, inspected: nil, current: current, verb: nil)
            return
        }
        guard await connection.send(.hello(reply)) else { return }

        guard let handler else { return }
        let context = IPCRequestContext(
            connection: id,
            peer: peer,
            sendEvent: { kind in connection.sendWithoutWaiting(.event(Event(kind: kind))) },
            isConnected: { connection.isPeerConnected() },
            checkPeerBinding: { [weak self] in self?.checkBinding(binding, on: connection) ?? .broken(current: nil) }
        )
        defer {
            Task { @MainActor [weak handler] in handler?.connectionFinished(id) }
        }

        // 5. The request; every frame echoes the challenge.
        let deadline = ContinuousClock.now + .milliseconds(Int64(configuration.requestTimeout * 1000))
        let request: IPCRequest
        switch await readRequest(
            from: connection, challenge: challenge, deadline: deadline, context: context, handler: handler, heldScanBytes: &heldScanBytes
        ) {
        case let .success(value): request = value
        case let .failure(rejection):
            if rejection.isChallengeMismatch {
                await reportRefusal(id, observed: peer, reason: "challengeMismatch")
            }
            await connection.send(rejection.message)
            return
        }

        // 6. The request must come from the process that was checked and is shown in the
        // prompt. Then hand it over while watching for the tool going away.
        switch await checkBindingOffPool(binding, on: connection) {
        case .intact: break
        case .peerGone: return
        case let .broken(current):
            await reportBrokenBinding(id, inspected: peer, current: current, verb: Self.verb(of: request))
            return
        }
        let watch = connection.watchForHangUp { [weak handler] in
            Task { @MainActor [weak handler] in handler?.cancel(id) }
        }
        let response = await handler.handle(request, context: context)
        // `stop()` waits for the watch's thread to end.
        await BlockingWork.run { [configuration] in
            watch.stop()
            configuration.afterHangUpWatchStopped?()
        }
        // 7. Nothing goes out unless the same process is still the one on the connection; then
        // the connection is shut down at once. A process that merely waits on a shared
        // descriptor (`poll`, `select`) cannot be detected and can still read this one answer:
        // only the tool's descriptor hygiene prevents that.
        switch await checkBindingOffPool(binding, on: connection) {
        case .intact:
            await connection.send(response)
            connection.shutDown()
        case .peerGone:
            return
        case let .broken(current):
            await reportBrokenBinding(id, inspected: peer, current: current, verb: Self.verb(of: request))
        }
    }

    /// Reports a refusal to the app, at most `maximumRefusalReportsPerSecond` a second; the
    /// rest are dropped and reported later as one summary.
    private func reportRefusal(_ id: IPCConnectionID, observed: PeerDescription?, reason: String) async {
        let now = Int(Date().timeIntervalSince1970)
        let (allowed, dropped) = lock.withLock { () -> (Bool, Int) in
            if now != refusalReportSecond {
                refusalReportSecond = now
                refusalReportsThisSecond = 0
            }
            guard refusalReportsThisSecond < configuration.maximumRefusalReportsPerSecond else {
                droppedRefusalReports += 1
                pendingDroppedReports += 1
                return (false, 0)
            }
            refusalReportsThisSecond += 1
            defer { pendingDroppedReports = 0 }
            return (true, pendingDroppedReports)
        }
        guard allowed, let handler else { return }
        await handler.connectionRefused(id, observed: observed, reason: reason)
        if dropped > 0 {
            await handler.connectionRefused(id, observed: nil, reason: "\(dropped) more refusals, not described")
        }
    }

    /// Refusals not reported individually (over `maximumRefusalReportsPerSecond`).
    var droppedRefusalReportCount: Int { lock.withLock { droppedRefusalReports } }

    /// The peer as captured when the connection was accepted.
    private struct CapturedPeer: Sendable {
        let binding: PeerBinding
        let isSatisfied: Bool
        let peer: PeerDescription
    }

    /// `checkBinding`, off Swift's cooperative pool: the code requirement check can wait on
    /// other processes.
    private func checkBindingOffPool(_ binding: PeerBinding, on connection: IPCConnection) async -> PeerBindingCheck {
        await BlockingWork.run { [self] in checkBinding(binding, on: connection) }
    }

    /// Re-reads the peer token and holds it to the captured one and to the code requirement.
    private func checkBinding(_ binding: PeerBinding, on connection: IPCConnection) -> PeerBindingCheck {
        switch binding.reverify(socket: connection.descriptor, requirement: verifier.verify) {
        case .intact:
            return .intact
        case let .changed(current):
            return .broken(current: describer.describe(current))
        case .tokenUnavailable, .requirementNotSatisfied(.processGone):
            // Disconnected, or the inspected process exited without anyone else using the
            // socket since: nothing to answer, nothing to report.
            return .peerGone
        case .requirementNotSatisfied:
            return .broken(current: nil)
        }
    }

    private func reportBrokenBinding(_ id: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?) async {
        guard let handler else { return }
        await handler.peerBindingBroken(id, inspected: inspected, current: current, verb: verb)
    }

    static func verb(of request: IPCRequest) -> AccessVerb {
        switch request {
        case .status: .status
        case .list: .list
        case .get: .get
        case .copy: .copy
        case .run: .run
        case let .scan(begin, _): begin.mode == .staged ? .scanStaged : .scanPaths
        }
    }

    /// What is left of `deadline`, but never more than the idle timeout.
    private func nextFrameTimeout(_ deadline: ContinuousClock.Instant) -> TimeInterval {
        let remaining = deadline - ContinuousClock.now
        let seconds = Double(remaining.components.seconds) + Double(remaining.components.attoseconds) / 1e18
        return max(0, min(configuration.idleTimeout, seconds))
    }

    private func readRequest(
        from connection: IPCConnection,
        challenge: ServerChallenge,
        deadline: ContinuousClock.Instant,
        context: IPCRequestContext,
        handler: any IPCRequestHandling,
        heldScanBytes: inout Int
    ) async -> Result<IPCRequest, IPCRejection> {
        let message: ClientMessage
        do {
            let payload = try await connection.readFrame(timeout: nextFrameTimeout(deadline))
            let decoded = try MessageCodec.decodeClientMessageWithChallenge(payload)
            guard challenge.matches(decoded.challenge) else { return .failure(.challengeMismatch) }
            message = decoded.message
            try MessageValidator.validate(message)
        } catch {
            return .failure(IPCRejection(Self.malformed(error)))
        }
        switch message {
        case .status: return .success(.status)
        case let .list(request): return .success(.list(request))
        case let .get(request): return .success(.get(request))
        case let .copy(request): return .success(.copy(request))
        case let .run(request): return .success(.run(request))
        case let .scanBegin(begin):
            if let answer = await handler.preflightScan(begin, context: context) {
                return .failure(IPCRejection(message: answer))
            }
            return await readScanUpload(begin, from: connection, challenge: challenge, deadline: deadline, heldScanBytes: &heldScanBytes)
        case .hello, .scanChunk, .scanEnd, .unknown:
            return .failure(IPCRejection(ErrorResponse(code: .unsupportedRequest, message: "This PassStore does not serve that request here.")))
        }
    }

    private func readScanUpload(
        _ begin: ScanBegin,
        from connection: IPCConnection,
        challenge: ServerChallenge,
        deadline: ContinuousClock.Instant,
        heldScanBytes: inout Int
    ) async -> Result<IPCRequest, IPCRejection> {
        var accumulator = ScanUploadAccumulator()
        while true {
            let message: ClientMessage
            do {
                let payload = try await connection.readFrame(timeout: nextFrameTimeout(deadline))
                let decoded = try MessageCodec.decodeClientMessageWithChallenge(payload)
                guard challenge.matches(decoded.challenge) else { return .failure(.challengeMismatch) }
                message = decoded.message
                try MessageValidator.validate(message)
            } catch {
                return .failure(IPCRejection(Self.malformed(error)))
            }
            switch message {
            case let .scanChunk(chunk):
                let cost = ScanLimits.accountedLength(of: chunk)
                let reserved = lock.withLock {
                    guard scanBytesInFlight + cost <= configuration.maximumScanBytesInFlight else { return false }
                    scanBytesInFlight += cost
                    return true
                }
                guard reserved else {
                    return .failure(IPCRejection(ErrorResponse(
                        code: .denied, message: "PassStore is busy checking other uploads; try again shortly.", reason: .rateLimited
                    )))
                }
                heldScanBytes += cost
                do {
                    try accumulator.add(chunk)
                } catch {
                    return .failure(IPCRejection(ErrorResponse(code: .malformedRequest, message: "The scan upload is over its limits or out of order.")))
                }
            case .scanEnd:
                guard let blobs = try? accumulator.finish() else {
                    return .failure(IPCRejection(ErrorResponse(code: .malformedRequest, message: "The scan upload ended inside a file.")))
                }
                return .success(.scan(begin, blobs))
            default:
                return .failure(IPCRejection(ErrorResponse(code: .unsupportedRequest, message: "Expected scan chunks.")))
            }
        }
    }

    /// Never echoes request content: messages name the problem only.
    private static func malformed(_ error: any Error) -> ErrorResponse {
        if let error = error as? IPCConnectionError, error == .timedOut {
            return ErrorResponse(code: .malformedRequest, message: "The request did not arrive in time.")
        }
        if case let .invalidReference(syntax)? = error as? MessageError {
            return ErrorResponse(code: .invalidReference, message: syntax.description)
        }
        return ErrorResponse(code: .malformedRequest, message: "The request is not well formed.")
    }
}
