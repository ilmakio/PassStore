import Darwin
import Dispatch
import Foundation
@testable import PassStoreAgentCore
@_spi(Testing) import PassStoreIPC
import Testing

/// The SSH socket and the relay, with a real Unix socket in a temporary folder and the agent's
/// services on anonymous listeners. The agent understands nothing of the frames: these tests
/// send arbitrary agent-protocol frames and check they reach the app and back, unchanged.
@Suite("SSH relay", .serialized, .timeLimit(.minutes(2)))
struct SSHRelayTests {
    // MARK: Relay

    @Test func framesReachTheAppAndRepliesReachTheClient() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        #expect(agent.service.isServingSSH)
        let app = try FakeApp()
        let registration = try await app.register(with: agent, terminal: false)
        let link = try #require(registration.link)

        let client = try SocketClient(path: folder.socketPath)
        let request = Self.frame([11])
        try client.write(request)
        #expect(await link.waitForMessages(4))
        guard case let .sshOpened(connection, token)? = link.messages.dropFirst(2).first else {
            Issue.record("expected sshOpened, got \(link.messages)")
            return
        }
        #expect(PeerAuditToken(data: Data(token))?.pid == getpid())
        #expect(link.messages.dropFirst(3).first == .sshData(connection: connection, frame: request))

        let answer = Self.frame([12, 0, 0, 0, 0])
        try link.send(.sshReply(connection: connection, bytes: answer))
        #expect(try client.read(count: answer.count) == answer)

        // A second request on the same connection.
        try client.write(Self.frame([11]))
        #expect(await link.waitForMessages(5))
        #expect(link.messages.last == .sshData(connection: connection, frame: Self.frame([11])))

        // The app ends it after its reply.
        try link.send(.sshReply(connection: connection, bytes: answer))
        try link.send(.sshClose(connection: connection))
        #expect(try client.read(count: answer.count) == answer)
        #expect(client.readsEndOfFile())
        #expect(await eventually { agent.service.sshConnectionCount == 0 })
    }

    @Test func theAppHearsWhenAClientHangsUp() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        // Opened as soon as it connects, while an app is attached.
        #expect(await link.waitForMessages(3))
        guard case let .sshOpened(connection, _)? = link.messages.last else {
            Issue.record("expected sshOpened, got \(link.messages)")
            return
        }
        client.close()
        #expect(await link.waitForMessages(4))
        #expect(link.messages.last == .sshClosed(connection: connection))
    }

    /// X4 for SSH: a client that writes while no app is attached gets the app opened, and its
    /// request is relayed once the app attaches.
    @Test func aClientWaitsForTheAppToBeOpened() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(launchTimeout: 120, sshDirectory: folder.socketDirectory)
        let client = try SocketClient(path: folder.socketPath)
        let request = Self.frame([11])
        try client.write(request)
        #expect(await eventually { agent.launcher.openCount == 1 })

        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        #expect(await link.waitForMessages(4))
        guard case let .sshOpened(connection, _)? = link.messages.dropFirst(2).first else {
            Issue.record("expected sshOpened, got \(link.messages)")
            return
        }
        #expect(link.messages.dropFirst(3).first == .sshData(connection: connection, frame: request))
        #expect(agent.launcher.openCount == 1)
    }

    /// The app does not come: the client's connection is closed, so ssh falls back to its
    /// other keys instead of hanging.
    @Test func aClientIsLetGoWhenTheAppDoesNotCome() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(launchTimeout: 0.3, sshDirectory: folder.socketDirectory)
        let client = try SocketClient(path: folder.socketPath)
        try client.write(Self.frame([11]))
        #expect(client.readsEndOfFile())
        #expect(await eventually { agent.service.sshConnectionCount == 0 })
    }

    @Test func theRelayedConnectionsEndWithTheLink() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        try client.write(Self.frame([11]))
        #expect(await link.waitForMessages(4))
        link.client.cancel()
        #expect(client.readsEndOfFile())
        #expect(await eventually { !agent.service.isAppRegistered && agent.service.sshConnectionCount == 0 })
    }

    @Test func theAppCannotWriteToAConnectionItWasNotGiven() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        #expect(await link.waitForMessages(3))
        guard case let .sshOpened(connection, _)? = link.messages.last else {
            Issue.record("expected sshOpened")
            return
        }
        try link.send(.sshReply(connection: connection + 1, bytes: Self.frame([12])))
        try link.send(.sshReply(connection: connection, bytes: Self.frame([5])))
        #expect(try client.read(count: 5) == Self.frame([5]))
    }

    @Test(arguments: [
        [UInt8]([0, 0, 0, 0]),
        [UInt8]([0, 4, 0, 1]),
    ])
    func aFrameOfZeroOrTooLargeALengthClosesTheConnection(_ header: [UInt8]) async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        try client.write(header)
        #expect(client.readsEndOfFile())
        #expect(await link.waitForMessages(4))
        #expect(link.messages.contains { if case .sshData = $0 { true } else { false } } == false)
    }

    // MARK: One request at a time

    /// Like OpenSSH's agent, a connection has one request with the app at a time: the next is
    /// relayed only once the app answered.
    @Test func theNextRequestWaitsForTheAppsAnswer() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        let first = Self.frame([11])
        let second = Self.frame([13, 1, 2, 3])
        let third = Self.frame([27, 4, 5])
        try client.write(first + second + third)
        #expect(await link.waitForMessages(4))
        guard case let .sshOpened(connection, _)? = link.messages.dropFirst(2).first else {
            Issue.record("expected sshOpened, got \(link.messages)")
            return
        }
        #expect(link.messages.dropFirst(3).first == .sshData(connection: connection, frame: first))
        // Nothing more arrives while the first is unanswered.
        try await Task.sleep(for: .milliseconds(500))
        #expect(link.messages.count == 4)

        let answer = Self.frame([5])
        try link.send(.sshReply(connection: connection, bytes: answer))
        #expect(await link.waitForMessages(5))
        #expect(link.messages.dropFirst(4).first == .sshData(connection: connection, frame: second))
        try await Task.sleep(for: .milliseconds(300))
        #expect(link.messages.count == 5)
        try link.send(.sshReply(connection: connection, bytes: answer))
        #expect(await link.waitForMessages(6))
        #expect(link.messages.dropFirst(5).first == .sshData(connection: connection, frame: third))
        #expect(try client.read(count: 10) == answer + answer)
    }

    /// A client that streams large frames while its first request waits (a prompt can wait two
    /// minutes) is not read past a bounded amount: its own writes stop.
    @Test func aClientThatKeepsWritingIsNotReadWhileItsRequestWaits() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        let large = Self.frame([13] + [UInt8](repeating: 0x41, count: 256 * 1024 - 1))
        let budget = 32 * large.count
        let written = client.writeWithoutBlocking(repeating: large, upTo: budget)
        // The agent keeps at most one frame for the app and one more read ahead; the kernel's
        // socket buffers add a little.
        #expect(written < 6 * large.count, "the agent read \(written) bytes while the first request waited")
        let relayed = link.messages.filter { if case .sshData = $0 { true } else { false } }.count
        #expect(relayed <= 1)
    }

    // MARK: Requests the agent refuses itself

    /// Adding, removing, locking and smartcard requests never cross to the app: a key being
    /// added (`ssh-add`) stays in the agent, which answers SSH_AGENT_FAILURE itself.
    @Test(arguments: [UInt8]([17, 18, 19, 20, 21, 22, 23, 25, 26, 1, 99]))
    func keyManagementRequestsAreRefusedByTheAgent(_ type: UInt8) async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        let client = try SocketClient(path: folder.socketPath)
        // Something that looks like a private key follows the type.
        try client.write(Self.frame([type] + [UInt8](repeating: 0x5A, count: 64)))
        #expect(try client.read(count: 5) == Self.frame([5]))
        // The connection stays usable, and the next request is the app's.
        try client.write(Self.frame([11]))
        #expect(await link.waitForMessages(4))
        let data = link.messages.compactMap { message -> [UInt8]? in
            if case let .sshData(_, frame) = message { frame } else { nil }
        }
        #expect(data == [Self.frame([11])])
    }

    // MARK: Termination

    /// Turning the SSH agent off unregisters the job and launchd sends SIGTERM: the agent stops,
    /// which ends its clients and removes the socket, so ssh finds nothing at the path.
    @Test func sigtermRemovesTheSocketAndEndsTheClients() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory)
        let client = try SocketClient(path: folder.socketPath)
        #expect(await eventually { agent.service.sshConnectionCount == 1 })
        let stopped = Recorder<Bool>()
        let service = agent.service
        let source = AgentTermination.onSIGTERM(queue: DispatchQueue(label: "SSHRelayTests.sigterm")) {
            service.stop()
            stopped.append(true)
        }
        defer {
            source.cancel()
            signal(SIGTERM, SIG_DFL)
        }
        #expect(kill(getpid(), SIGTERM) == 0)
        #expect(await eventually { stopped.withLock { !$0.isEmpty } })
        var info = stat()
        #expect(lstat(folder.socketPath, &info) != 0)
        #expect(client.readsEndOfFile())
        #expect(!agent.service.isServingSSH)
    }

    /// The SSH job's plist restarts it only after a failure, so an agent replaced by an update
    /// exits with one: the socket comes back without waiting for a lookup. The on-demand job
    /// exits with success.
    @Test func anOutdatedSSHAgentExitsSoLaunchdRestartsIt() throws {
        #expect(AgentTermination.exitStatusForOtherBuild(servesSSH: true) != EXIT_SUCCESS)
        #expect(AgentTermination.exitStatusForOtherBuild(servesSSH: false) == EXIT_SUCCESS)
        let plist = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("LaunchAgents/\(PassStoreAgentNames.sshPlistName)")
        let contents = try #require(
            try PropertyListSerialization.propertyList(from: Data(contentsOf: plist), format: nil) as? [String: Any]
        )
        let keepAlive = try #require(contents["KeepAlive"] as? [String: Any])
        #expect(keepAlive["SuccessfulExit"] as? Bool == false)
    }

    /// With the SSH socket, the agent never reports idle: launchd keeps it running.
    @Test func anAgentServingSSHIsNeverIdle() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(idleExitAfter: 0.1, sshDirectory: folder.socketDirectory)
        try await Task.sleep(for: .milliseconds(600))
        #expect(agent.idleReports == 0)
    }

    // MARK: The socket file

    @Test func theFolderAndSocketAreTheUsersOnly() throws {
        let folder = try TemporaryFolder()
        let server = try folder.startServer()
        var info = stat()
        #expect(lstat(folder.socketDirectory, &info) == 0)
        #expect(info.st_mode & 0o777 == 0o700)
        #expect(lstat(folder.socketPath, &info) == 0)
        #expect(info.st_mode & S_IFMT == S_IFSOCK)
        #expect(info.st_mode & 0o777 == 0o600)
        folder.stop(server)
        #expect(lstat(folder.socketPath, &info) != 0)
    }

    @Test func aLooseFolderIsTightened() throws {
        let folder = try TemporaryFolder()
        #expect(mkdir(folder.socketDirectory, 0o755) == 0)
        let server = try folder.startServer()
        var info = stat()
        #expect(lstat(folder.socketDirectory, &info) == 0)
        #expect(info.st_mode & 0o777 == 0o700)
        folder.stop(server)
    }

    @Test func aSymbolicLinkInPlaceOfTheFolderIsRefused() throws {
        let folder = try TemporaryFolder()
        let elsewhere = folder.root + "/elsewhere"
        #expect(mkdir(elsewhere, 0o700) == 0)
        #expect(symlink(elsewhere, folder.socketDirectory) == 0)
        #expect(throws: SSHSocketServer.StartError.unsafeDirectory("is not a directory (or is a symbolic link)")) {
            try folder.startServer()
        }
    }

    @Test func aFileInPlaceOfTheSocketIsLeftAlone() throws {
        let folder = try TemporaryFolder()
        #expect(mkdir(folder.socketDirectory, 0o700) == 0)
        #expect(FileManager.default.createFile(atPath: folder.socketPath, contents: Data("keep".utf8)))
        #expect(throws: SSHSocketServer.StartError.notASocket) { try folder.startServer() }
        #expect(FileManager.default.contents(atPath: folder.socketPath) == Data("keep".utf8))
    }

    /// An ACL entry on the folder could let another user in whatever its mode, and inheritable
    /// entries would reach the socket: the folder is left with none.
    @Test func anACLOnTheFolderIsRemoved() async throws {
        let folder = try TemporaryFolder()
        #expect(mkdir(folder.socketDirectory, 0o700) == 0)
        let added = try await Self.run("/bin/chmod", ["+a", "everyone allow list,search,add_file,file_inherit,directory_inherit", folder.socketDirectory])
        #expect(added == 0)
        #expect(Self.aclEntryCount(folder.socketDirectory) == 1)
        let server = try folder.startServer()
        #expect(Self.aclEntryCount(folder.socketDirectory) == 0)
        #expect(Self.aclEntryCount(folder.socketPath) == 0)
        folder.stop(server)
    }

    /// Only a refused connection proves nobody serves a socket. A socket that cannot be probed
    /// (here: no permission) is left alone, and the agent does not start.
    @Test func aSocketThatCannotBeProbedIsLeftAlone() throws {
        let folder = try TemporaryFolder()
        #expect(mkdir(folder.socketDirectory, 0o700) == 0)
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        var (address, length) = try UnixSocketPath(folder.socketPath).sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        #expect(bound == 0)
        Darwin.close(descriptor)
        #expect(chmod(folder.socketPath, 0) == 0)
        #expect(throws: SSHSocketServer.StartError.self) { try folder.startServer() }
        var info = stat()
        #expect(lstat(folder.socketPath, &info) == 0)
        #expect(info.st_mode & S_IFMT == S_IFSOCK)
    }

    @Test func aStaleSocketIsReplacedAndALiveOneIsNot() async throws {
        let folder = try TemporaryFolder()
        let live = try folder.startServer()
        // Another agent answers the socket: this one leaves it alone.
        #expect(throws: SSHSocketServer.StartError.pathInUse) { try folder.startServer() }
        // A socket nobody answers (the first agent was killed) is replaced.
        folder.queue.sync { live.stopListeningForTesting() }
        // The listening descriptor closes once its source's cancellation has run.
        var replacement: SSHSocketServer?
        for _ in 0 ..< 100 where replacement == nil {
            do {
                replacement = try folder.startServer()
            } catch SSHSocketServer.StartError.pathInUse {
                try await Task.sleep(for: .milliseconds(20))
            }
        }
        let started = try #require(replacement)
        #expect(try SocketClient(path: folder.socketPath).isConnected)
        folder.stop(started)
    }

    // MARK: Squatting (security review of #62, M4)

    /// Another program of the user unlinks the socket and puts its own in its place: the
    /// server notices on its next check, reports it once, and leaves that file alone on stop.
    @Test func aReplacedSocketIsReportedOnce() async throws {
        let folder = try TemporaryFolder()
        let reports = Recorder<Int>()
        let server = SSHSocketServer(configuration: .init(directory: folder.socketDirectory, socketCheckInterval: 0.05), queue: folder.queue) { event in
            if case .socketReplaced = event { reports.append(1) }
        }
        var failure: SSHSocketServer.StartError?
        folder.queue.sync {
            do throws(SSHSocketServer.StartError) { try server.start() } catch { failure = error }
        }
        #expect(failure == nil)
        #expect(folder.queue.sync { server.isSocketPathIntact })
        try await Task.sleep(for: .milliseconds(200))
        #expect(reports.withLock(\.count) == 0)

        #expect(unlink(folder.socketPath) == 0)
        let squatter = try Self.listeningSocket(at: folder.socketPath)
        defer { Darwin.close(squatter) }
        #expect(await eventually { reports.withLock(\.count) == 1 })
        #expect(!folder.queue.sync { server.isSocketPathIntact })
        folder.queue.sync { server.checkSocketPath() }
        try await Task.sleep(for: .milliseconds(200))
        #expect(reports.withLock(\.count) == 1)

        folder.stop(server)
        var info = stat()
        #expect(lstat(folder.socketPath, &info) == 0 && info.st_mode & S_IFMT == S_IFSOCK)
    }

    /// The app hears of it on the link, and a later link hears it again on attach.
    @Test func theAppHearsThatTheSocketWasReplaced() async throws {
        let folder = try TemporaryFolder()
        let agent = try Agent(sshDirectory: folder.socketDirectory, socketCheckInterval: 0.05)
        let app = try FakeApp()
        let link = try #require(try await app.register(with: agent, terminal: false).link)
        #expect(await link.waitForMessages(2))
        #expect(!agent.service.isSSHSocketReplaced)

        #expect(unlink(folder.socketPath) == 0)
        let squatter = try Self.listeningSocket(at: folder.socketPath)
        defer { Darwin.close(squatter) }
        #expect(await link.waitForMessages(3))
        #expect(link.messages.last == .sshSocketReplaced)
        #expect(agent.service.isSSHSocketReplaced)

        link.client.cancel()
        #expect(await eventually { !agent.service.isAppRegistered })
        let again = try #require(try await FakeApp().register(with: agent, terminal: false).link)
        #expect(await again.waitForMessages(3))
        #expect(again.messages.last == .sshSocketReplaced)
    }

    /// A socket bound and listening at `path`, as another program would leave it.
    static func listeningSocket(at path: String) throws -> Int32 {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        var (address, length) = try UnixSocketPath(path).sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        guard bound == 0, listen(descriptor, 1) == 0 else {
            Darwin.close(descriptor)
            throw POSIXError(.EADDRINUSE)
        }
        return descriptor
    }

    // MARK: Support

    /// Entries of `path`'s extended ACL (0 without one).
    static func aclEntryCount(_ path: String) -> Int {
        guard let acl = acl_get_link_np(path, ACL_TYPE_EXTENDED) else { return 0 }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        var count = 0
        var which = ACL_FIRST_ENTRY.rawValue
        while acl_get_entry(acl, which, &entry) == 0 {
            count += 1
            which = ACL_NEXT_ENTRY.rawValue
        }
        return count
    }

    static func run(_ tool: String, _ arguments: [String]) async throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        return try await withCheckedThrowingContinuation { continuation in
            process.terminationHandler = { continuation.resume(returning: $0.terminationStatus) }
            do {
                try process.run()
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }

    static func frame(_ body: [UInt8]) -> [UInt8] {
        let length = UInt32(body.count)
        return [UInt8(length >> 24), UInt8(length >> 16 & 0xFF), UInt8(length >> 8 & 0xFF), UInt8(length & 0xFF)] + body
    }
}

/// A short folder for the socket (`sun_path` holds 104 bytes), removed at the end.
final class TemporaryFolder {
    let root: String
    let queue = DispatchQueue(label: "SSHRelayTests.server")
    var socketDirectory: String { root + "/ps" }
    var socketPath: String { socketDirectory + "/" + PassStoreAgentNames.socketName }

    init() throws {
        var template = Array((NSTemporaryDirectory() as NSString).appendingPathComponent("ssh.XXXXXX").utf8CString)
        if template.count > 60 { template = Array("/tmp/ssh.XXXXXX".utf8CString) }
        guard let made = mkdtemp(&template) else { throw POSIXError(.EIO) }
        root = URL(fileURLWithPath: String(cString: made)).resolvingSymlinksInPath().path
    }

    func startServer() throws -> SSHSocketServer {
        let server = SSHSocketServer(configuration: .init(directory: socketDirectory), queue: queue) { _ in }
        var failure: SSHSocketServer.StartError?
        queue.sync {
            do throws(SSHSocketServer.StartError) { try server.start() } catch { failure = error }
        }
        if let failure { throw failure }
        return server
    }

    func stop(_ server: SSHSocketServer) {
        queue.sync { server.stop() }
    }

    deinit { try? FileManager.default.removeItem(atPath: root) }
}

extension SSHSocketServer {
    /// Closes the listening socket without removing the file, as a killed agent leaves it.
    func stopListeningForTesting() {
        let path = socketPath
        let saved = path + ".keep"
        rename(path, saved)
        stop()
        rename(saved, path)
    }
}

/// A blocking client of the socket, with generous deadlines.
final class SocketClient {
    private let descriptor: Int32

    init(path: String) throws {
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        var noSignal: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        var (address, length) = try UnixSocketPath(path).sockaddr()
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, length) }
        }
        guard connected == 0 else {
            Darwin.close(descriptor)
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    deinit { Darwin.close(descriptor) }

    var isConnected: Bool { true }

    func write(_ bytes: [UInt8]) throws {
        let written = bytes.withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
        guard written == bytes.count else { throw POSIXError(.EIO) }
    }

    /// Exactly `count` bytes, or what arrived before the end or 30 s.
    func read(count: Int) throws -> [UInt8] {
        var result: [UInt8] = []
        let deadline = Date().addingTimeInterval(30)
        while result.count < count, Date() < deadline {
            guard wait() else { continue }
            var buffer = [UInt8](repeating: 0, count: count - result.count)
            let read = buffer.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, $0.count) }
            if read <= 0 { break }
            result += buffer[0 ..< read]
        }
        return result
    }

    /// Whether the agent closed the connection (within 30 s), with nothing more to read.
    func readsEndOfFile() -> Bool {
        let deadline = Date().addingTimeInterval(30)
        while Date() < deadline {
            guard wait() else { continue }
            var byte: UInt8 = 0
            let read = Darwin.read(descriptor, &byte, 1)
            if read == 0 { return true }
            if read < 0 { return errno == ECONNRESET }
            return false
        }
        return false
    }

    func close() { shutdown(descriptor, SHUT_RDWR) }

    /// Writes `frame` again and again without blocking, until `budget` bytes went out or the
    /// socket took nothing for two seconds. Returns how many bytes went out.
    func writeWithoutBlocking(repeating frame: [UInt8], upTo budget: Int) -> Int {
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        defer { _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) & ~O_NONBLOCK) }
        var total = 0
        var offset = 0
        var idleSince = Date()
        while total < budget, Date().timeIntervalSince(idleSince) < 2 {
            let written = frame[offset...].withUnsafeBytes { Darwin.write(descriptor, $0.baseAddress, $0.count) }
            if written > 0 {
                total += written
                offset = (offset + written) % frame.count
                idleSince = Date()
                continue
            }
            if written < 0, errno != EAGAIN, errno != EINTR { break }
            var entry = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
            _ = poll(&entry, 1, 100)
        }
        return total
    }

    private func wait() -> Bool {
        var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        return poll(&entry, 1, 200) > 0
    }
}
