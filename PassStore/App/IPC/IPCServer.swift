import Darwin
import Foundation
import PassStoreIPC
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
}

/// Answers requests. Implemented by `VaultAccessService`, on the main actor.
@MainActor
protocol IPCRequestHandling: AnyObject {
    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage
    /// The connection went away (the tool exited, or every connection was closed on lock or
    /// sleep) while its request was being handled. The pending `handle` call must return soon.
    func cancel(_ connection: IPCConnectionID)
}

/// A request the server answers with an error before it reaches the handler.
nonisolated struct IPCRejection: Error {
    let response: ErrorResponse
    init(_ response: ErrorResponse) { self.response = response }
}

// MARK: - Peer checks

/// Decides whether the process at the other end of a new connection may talk to the server.
nonisolated protocol IPCPeerVerifying: Sendable {
    func verify(_ token: PeerAuditToken) -> PeerRequirementResult
}

/// The real check: the peer's code, read through its audit token, must satisfy `requirement`
/// (our team and the tool's identifier, or an explicit development cdhash pin) and run as us.
nonisolated struct CodeRequirementPeerVerifier: IPCPeerVerifying {
    let requirement: PeerCodeRequirement

    func verify(_ token: PeerAuditToken) -> PeerRequirementResult {
        CodeSigning.check(token, satisfies: requirement)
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
///   upload is several frames) with at most `idleTimeout` between frames, then events and one
///   result. The connection is then closed.
/// - **Bounds.** At most `maximumConnections` at once; more are closed on accept.
nonisolated final class IPCServer: @unchecked Sendable {
    struct Configuration: Sendable {
        var socketPath: UnixSocketPath
        var app: BuildIdentity
        var maximumConnections = 8
        /// Time from `connect()` to a complete `hello`.
        var handshakeTimeout: TimeInterval = 10
        /// The longest gap between two frames of a request (the request itself, scan chunks).
        var idleTimeout: TimeInterval = 10 * 60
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

    init(
        configuration: Configuration,
        verifier: any IPCPeerVerifying,
        describer: any IPCPeerDescribing = PeerInspector(),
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
                Darwin.close(descriptor)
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
        // 1. Who is it? Nothing is read from a peer that fails this.
        guard let token = try? PeerAuditToken.ofPeer(socket: connection.descriptor) else { return }
        guard verifier.verify(token).isSatisfied else {
            await connection.send(.error(ErrorResponse(
                code: .unavailable,
                message: "PassStore accepts requests only from the passstore tool inside its own app bundle."
            )))
            return
        }

        // 2. Version handshake.
        guard let helloPayload = try? await connection.readFrame(timeout: configuration.handshakeTimeout),
              case let .hello(hello)? = try? MessageCodec.decodeClientMessage(helloPayload),
              (try? MessageValidator.validate(.hello(hello))) != nil
        else {
            await connection.send(.error(ErrorResponse(code: .malformedRequest, message: "Expected a hello message.")))
            return
        }
        switch Handshake.respond(to: hello, app: configuration.app) {
        case let .reject(reply, error):
            await connection.send(.hello(reply))
            await connection.send(.error(error))
            return
        case let .accept(reply):
            guard await connection.send(.hello(reply)) else { return }
        }

        // 3. The request.
        let request: IPCRequest
        switch await readRequest(from: connection) {
        case let .success(value): request = value
        case let .failure(rejection):
            await connection.send(.error(rejection.response))
            return
        }

        // 4. Describe the requester, then hand the request over while watching for the tool
        // going away.
        let peer = describer.describe(token)
        guard let handler else { return }
        let id = connection.id
        let watch = connection.watchForHangUp { [weak handler] in
            Task { @MainActor [weak handler] in handler?.cancel(id) }
        }
        let context = IPCRequestContext(connection: id, peer: peer, sendEvent: { kind in
            connection.sendWithoutWaiting(.event(Event(kind: kind)))
        })
        let response = await handler.handle(request, context: context)
        watch.stop()
        await connection.send(response)
    }

    private func readRequest(from connection: IPCConnection) async -> Result<IPCRequest, IPCRejection> {
        let message: ClientMessage
        do {
            let payload = try await connection.readFrame(timeout: configuration.idleTimeout)
            message = try MessageCodec.decodeClientMessage(payload)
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
        case let .scanBegin(begin): return await readScanUpload(begin, from: connection)
        case .hello, .scanChunk, .scanEnd, .unknown:
            return .failure(IPCRejection(ErrorResponse(code: .unsupportedRequest, message: "This PassStore does not serve that request here.")))
        }
    }

    private func readScanUpload(_ begin: ScanBegin, from connection: IPCConnection) async -> Result<IPCRequest, IPCRejection> {
        var accumulator = ScanUploadAccumulator()
        while true {
            let message: ClientMessage
            do {
                let payload = try await connection.readFrame(timeout: configuration.idleTimeout)
                message = try MessageCodec.decodeClientMessage(payload)
                try MessageValidator.validate(message)
            } catch {
                return .failure(IPCRejection(Self.malformed(error)))
            }
            switch message {
            case let .scanChunk(chunk):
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
