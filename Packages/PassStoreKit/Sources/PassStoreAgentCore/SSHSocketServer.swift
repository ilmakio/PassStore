import Darwin
import Dispatch
import Foundation
import PassStoreIPC

/// The SSH agent socket (`~/.passstore/agent.sock`, X3), served by PassStore Agent while the
/// SSH agent is on. It reads agent-protocol frames and hands them on; it understands nothing in
/// them and holds no key. `AgentService` relays them to the app.
///
/// - **Folder.** Created 0700. An existing one must be a real directory (not a symbolic link)
///   owned by this user; its mode is tightened to 0700.
/// - **Socket.** 0600. An existing path is replaced only if it is a socket owned by this user
///   that nobody answers (a leftover of an agent that was killed); a live one means another
///   agent serves it, and this one leaves it alone. Anything else at the path is refused.
/// - **Clients.** Only this user's (`getpeereid`); at most `maximumConnections`. The peer's
///   audit token (`LOCAL_PEERTOKEN`) is read once, at accept, and handed on with `opened`:
///   for SSH it identifies the requester, it does not authenticate it (§5).
/// - **Frames.** A `uint32` length and at most 256 KiB (`AGENT_MAX_LEN`); a zero or larger
///   length, or a client that hangs up inside a frame, closes the connection. Each complete
///   frame is handed on whole, length included.
/// - **Writes** never block: what the socket does not take at once waits, at most
///   `maximumPendingWriteBytes` per connection, or the connection is closed.
///
/// Everything runs on the queue given at creation; `handler` is called on it, and every method
/// must be called on it.
public final class SSHSocketServer: @unchecked Sendable {
    public struct Configuration: Sendable {
        /// `~/.passstore`.
        public var directory: String
        public var socketName: String
        public var expectedUID: uid_t
        public var maximumConnections: Int
        public var maximumPendingWriteBytes: Int

        public init(
            directory: String,
            socketName: String = PassStoreAgentNames.socketName,
            expectedUID: uid_t = getuid(),
            maximumConnections: Int = 32,
            maximumPendingWriteBytes: Int = 1 << 20
        ) {
            precondition(maximumConnections > 0 && maximumPendingWriteBytes > 0)
            self.directory = directory
            self.socketName = socketName
            self.expectedUID = expectedUID
            self.maximumConnections = maximumConnections
            self.maximumPendingWriteBytes = maximumPendingWriteBytes
        }

        /// `~/.passstore` of the user this process runs as, from the user database (not `HOME`).
        public static func userDefault() -> Configuration? {
            guard let entry = getpwuid(getuid()), let home = entry.pointee.pw_dir else { return nil }
            return Configuration(directory: String(cString: home) + "/" + PassStoreAgentNames.socketDirectoryName)
        }
    }

    public enum Event: Sendable {
        case opened(UInt64, PeerAuditToken)
        /// One complete frame, its 4-byte length included.
        case frame(UInt64, [UInt8])
        /// The client hung up, broke the framing, or `close` was called. Not reported by `stop`.
        case closed(UInt64)
    }

    public enum StartError: Error, Hashable, Sendable, CustomStringConvertible {
        case unsafeDirectory(String)
        case pathInUse
        case notASocket
        case invalidPath(UnixSocketPathError)
        case system(String, errno: Int32)

        public var description: String {
            switch self {
            case let .unsafeDirectory(reason): "the socket folder \(reason)"
            case .pathInUse: "another agent is serving the socket"
            case .notASocket: "something other than a socket is at the socket path"
            case let .invalidPath(error): error.description
            case let .system(call, code): "\(call) failed: \(String(cString: strerror(code)))"
            }
        }
    }

    /// Why a connection was not accepted. Aggregate only.
    public enum Refusal: Hashable, Sendable {
        case otherUser
        case overConnectionCap
        case noPeerToken
    }

    private final class Connection {
        let id: UInt64
        let descriptor: Int32
        var decoder = FrameDecoder(maximumPayloadLength: AgentLinkProtocol.maximumFrameBytes - FrameLimits.headerLength)
        var readSource: DispatchSourceRead?
        var writeSource: DispatchSourceWrite?
        var writeSourceResumed = false
        var pending: [UInt8] = []
        var closeWhenFlushed = false

        init(id: UInt64, descriptor: Int32) {
            self.id = id
            self.descriptor = descriptor
        }
    }

    public let configuration: Configuration
    public var socketPath: String { configuration.directory + "/" + configuration.socketName }
    private let queue: DispatchQueue
    private let handler: (Event) -> Void
    private var listenSource: DispatchSourceRead?
    /// The socket file this server bound, to remove only that one.
    private var boundFile: (device: dev_t, inode: ino_t)?
    private var connections: [UInt64: Connection] = [:]
    private var nextID: UInt64 = 1
    private var refusalCounts: [Refusal: Int] = [:]

    /// - Parameter handler: called on `queue`.
    public init(configuration: Configuration, queue: DispatchQueue, handler: @escaping (Event) -> Void) {
        self.configuration = configuration
        self.queue = queue
        self.handler = handler
    }

    deinit {
        // `stop` is the way out; this only makes sure nothing is left listening.
        listenSource?.cancel()
    }

    public var connectionCount: Int { connections.count }
    public var refusals: [Refusal: Int] { refusalCounts }
    public var isListening: Bool { listenSource != nil }

    // MARK: Start and stop

    public func start() throws(StartError) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard listenSource == nil else { return }
        try prepareDirectory()
        let path: UnixSocketPath
        do {
            path = try UnixSocketPath(socketPath)
        } catch {
            throw .invalidPath(error)
        }
        try clearStaleSocket(path)

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw .system("socket", errno: errno) }
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var (address, length) = path.sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        guard bound == 0 else {
            let code = errno
            Darwin.close(descriptor)
            throw code == EADDRINUSE ? .pathInUse : .system("bind", errno: code)
        }
        var info = stat()
        guard chmod(socketPath, 0o600) == 0, lstat(socketPath, &info) == 0, listen(descriptor, 16) == 0 else {
            let code = errno
            Darwin.close(descriptor)
            unlink(socketPath)
            throw .system("listen", errno: code)
        }
        boundFile = (info.st_dev, info.st_ino)
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)

        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        source.setEventHandler { [weak self] in self?.acceptAll(descriptor) }
        source.setCancelHandler { Darwin.close(descriptor) }
        listenSource = source
        source.resume()
    }

    /// Stops listening, closes every connection (without reporting them), and removes the
    /// socket file if it is still the one this server made.
    public func stop() {
        dispatchPrecondition(condition: .onQueue(queue))
        listenSource?.cancel()
        listenSource = nil
        for connection in connections.values { tearDown(connection) }
        connections.removeAll()
        if let boundFile {
            var info = stat()
            if lstat(socketPath, &info) == 0, info.st_dev == boundFile.device, info.st_ino == boundFile.inode {
                unlink(socketPath)
            }
        }
        boundFile = nil
    }

    // MARK: Writing and closing

    /// Queues `bytes` for connection `id`. Unknown ids are ignored (the client is gone).
    public func write(_ bytes: [UInt8], to id: UInt64) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let connection = connections[id], !connection.closeWhenFlushed, !bytes.isEmpty else { return }
        guard connection.pending.count + bytes.count <= configuration.maximumPendingWriteBytes else {
            close(connection, report: true)
            return
        }
        connection.pending += bytes
        flush(connection)
    }

    /// Closes connection `id` once what was written to it has gone out.
    public func close(_ id: UInt64) {
        dispatchPrecondition(condition: .onQueue(queue))
        guard let connection = connections[id] else { return }
        connection.closeWhenFlushed = true
        flush(connection)
    }

    // MARK: Accepting

    private func acceptAll(_ listener: Int32) {
        while true {
            let descriptor = Darwin.accept(listener, nil, nil)
            if descriptor < 0 {
                if errno == EINTR { continue }
                return
            }
            admit(descriptor)
        }
    }

    private func admit(_ descriptor: Int32) {
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var noSignal: Int32 = 1
        _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        var euid: uid_t = 0
        var egid: gid_t = 0
        guard getpeereid(descriptor, &euid, &egid) == 0, euid == configuration.expectedUID else {
            refuse(descriptor, .otherUser)
            return
        }
        guard connections.count < configuration.maximumConnections else {
            refuse(descriptor, .overConnectionCap)
            return
        }
        guard let token = try? PeerAuditToken.ofPeer(socket: descriptor), token.euid == configuration.expectedUID else {
            refuse(descriptor, .noPeerToken)
            return
        }
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        let connection = Connection(id: nextID, descriptor: descriptor)
        nextID += 1
        let source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
        source.setEventHandler { [weak self, weak connection] in
            guard let self, let connection else { return }
            read(connection)
        }
        source.setCancelHandler { Darwin.close(descriptor) }
        connection.readSource = source
        connections[connection.id] = connection
        handler(.opened(connection.id, token))
        source.resume()
    }

    private func refuse(_ descriptor: Int32, _ reason: Refusal) {
        refusalCounts[reason, default: 0] += 1
        Darwin.close(descriptor)
    }

    // MARK: Reading

    private func read(_ connection: Connection) {
        guard connections[connection.id] === connection else { return }
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        let count = buffer.withUnsafeMutableBytes { Darwin.read(connection.descriptor, $0.baseAddress, $0.count) }
        if count < 0 {
            if errno == EAGAIN || errno == EINTR { return }
            close(connection, report: true)
            return
        }
        if count == 0 {
            // A client that hangs up inside a frame broke the framing; either way it is gone.
            close(connection, report: true)
            return
        }
        let frames: [[UInt8]]
        do {
            frames = try connection.decoder.push(buffer[0 ..< count])
        } catch {
            close(connection, report: true)
            return
        }
        for payload in frames {
            guard connections[connection.id] === connection, !connection.closeWhenFlushed else { return }
            var frame: [UInt8] = []
            frame.reserveCapacity(FrameLimits.headerLength + payload.count)
            withUnsafeBytes(of: UInt32(payload.count).bigEndian) { frame.append(contentsOf: $0) }
            frame += payload
            handler(.frame(connection.id, frame))
        }
    }

    // MARK: Writing

    private func flush(_ connection: Connection) {
        while !connection.pending.isEmpty {
            let written = connection.pending.withUnsafeBytes { Darwin.write(connection.descriptor, $0.baseAddress, $0.count) }
            if written < 0 {
                if errno == EINTR { continue }
                if errno == EAGAIN {
                    waitUntilWritable(connection)
                    return
                }
                close(connection, report: true)
                return
            }
            connection.pending.removeFirst(written)
        }
        if connection.writeSourceResumed {
            connection.writeSource?.suspend()
            connection.writeSourceResumed = false
        }
        if connection.closeWhenFlushed { close(connection, report: true) }
    }

    private func waitUntilWritable(_ connection: Connection) {
        if connection.writeSource == nil {
            let source = DispatchSource.makeWriteSource(fileDescriptor: connection.descriptor, queue: queue)
            source.setEventHandler { [weak self, weak connection] in
                guard let self, let connection, connections[connection.id] === connection else { return }
                flush(connection)
            }
            connection.writeSource = source
        }
        if !connection.writeSourceResumed {
            connection.writeSourceResumed = true
            connection.writeSource?.resume()
        }
    }

    // MARK: Closing

    private func close(_ connection: Connection, report: Bool) {
        guard connections.removeValue(forKey: connection.id) != nil else { return }
        tearDown(connection)
        if report { handler(.closed(connection.id)) }
    }

    private func tearDown(_ connection: Connection) {
        if let writeSource = connection.writeSource {
            // A suspended source must be resumed before it is cancelled.
            if !connection.writeSourceResumed { writeSource.resume() }
            writeSource.cancel()
        }
        connection.writeSource = nil
        // Its cancel handler closes the descriptor, once.
        connection.readSource?.cancel()
        connection.readSource = nil
        connection.pending.removeAll()
    }

    // MARK: The folder and a stale socket

    private func prepareDirectory() throws(StartError) {
        let path = configuration.directory
        if mkdir(path, 0o700) != 0, errno != EEXIST { throw .system("mkdir", errno: errno) }
        var info = stat()
        guard lstat(path, &info) == 0 else { throw .system("lstat", errno: errno) }
        guard info.st_mode & S_IFMT == S_IFDIR else { throw .unsafeDirectory("is not a directory (or is a symbolic link)") }
        guard info.st_uid == configuration.expectedUID else { throw .unsafeDirectory("belongs to another user") }
        if info.st_mode & 0o077 != 0, chmod(path, 0o700) != 0 { throw .system("chmod", errno: errno) }
    }

    private func clearStaleSocket(_ path: UnixSocketPath) throws(StartError) {
        var info = stat()
        guard lstat(path.path, &info) == 0 else {
            if errno == ENOENT { return }
            throw .system("lstat", errno: errno)
        }
        guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == configuration.expectedUID else { throw .notASocket }
        // Someone answering it is a live agent: leave it alone.
        let probe = socket(AF_UNIX, SOCK_STREAM, 0)
        guard probe >= 0 else { throw .system("socket", errno: errno) }
        defer { Darwin.close(probe) }
        var (address, length) = path.sockaddr()
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(probe, $0, length) }
        }
        if connected == 0 { throw .pathInUse }
        guard unlink(path.path) == 0 || errno == ENOENT else { throw .system("unlink", errno: errno) }
    }
}
