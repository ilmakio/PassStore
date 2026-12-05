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

    // MARK: Support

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

    private func wait() -> Bool {
        var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        return poll(&entry, 1, 200) > 0
    }
}
