import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Testing

/// The `passstore` binary `swift build` made next to this test bundle.
enum BuiltTool {
    static let path: String? = {
        var candidates: [String] = []
        for bundle in Bundle.allBundles where bundle.bundlePath.hasSuffix(".xctest") {
            candidates.append((bundle.bundlePath as NSString).deletingLastPathComponent + "/passstore")
        }
        let package = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        candidates.append(package.appendingPathComponent(".build/debug/passstore").path)
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }()

    /// The cdhash of this test process, which serves as "the app" for the tool.
    static let ownCDHash: String = {
        let hash = CodeSigning.ownIdentity().value?.cdhash ?? Data()
        return hash.map { String(format: "%02x", $0) }.joined()
    }()
}

/// What a finished `passstore` run did.
struct ToolRun {
    var status: Int32
    var signaled: Bool
    var stdout: Data
    var stderr: String
    var pid: pid_t

    var exitCode: ExitCode? { signaled ? nil : ExitCode(rawValue: status) }
    var out: String { String(decoding: stdout, as: UTF8.self) }
}

/// Runs the built tool with a clean environment (PATH, HOME, the development overrides) and a
/// watchdog: nothing outlives `timeout`.
final class ToolProcess: @unchecked Sendable {
    let process = Process()
    private let out = Pipe()
    private let err = Pipe()
    private let lock = NSLock()
    private var outData = Data()
    private var errData = Data()
    private let finished = DispatchGroup()

    init(
        _ arguments: [String],
        environment: [String: String],
        workingDirectory: String? = nil,
        stdout: FileHandle? = nil,
        executable: String? = nil
    ) throws {
        guard let tool = executable ?? BuiltTool.path else { throw POSIXError(.ENOENT) }
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        if let workingDirectory { process.currentDirectoryURL = URL(fileURLWithPath: workingDirectory) }
        if let stdout {
            process.standardOutput = stdout
        } else {
            process.standardOutput = out
            drain(out.fileHandleForReading) { self.outData += $0 }
        }
        process.standardError = err
        drain(err.fileHandleForReading) { self.errData += $0 }
        try process.run()
    }

    private func drain(_ handle: FileHandle, into append: @escaping @Sendable (Data) -> Void) {
        finished.enter()
        Thread.detachNewThread { [lock, finished] in
            while true {
                let chunk = handle.availableData
                if chunk.isEmpty { break }
                lock.withLock { append(chunk) }
            }
            finished.leave()
        }
    }

    var pid: pid_t { process.processIdentifier }

    /// Current stdout, while it runs.
    var stdoutSoFar: String { lock.withLock { String(decoding: outData, as: UTF8.self) } }

    /// Waits until `condition` holds on stdout, up to `timeout` seconds.
    func waitForOutput(timeout: TimeInterval = 10, _ condition: (String) -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition(stdoutSoFar) { return true }
            usleep(20_000)
        }
        return false
    }

    func wait(timeout: TimeInterval = 20) -> ToolRun {
        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning, Date() < deadline { usleep(10_000) }
        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
            Issue.record("passstore \(process.arguments ?? []) did not finish within \(timeout) s")
        }
        process.waitUntilExit()
        _ = finished.wait(timeout: .now() + 5)
        return lock.withLock {
            ToolRun(
                status: process.terminationStatus,
                signaled: process.terminationReason == .uncaughtSignal,
                stdout: outData,
                stderr: String(decoding: errData, as: UTF8.self),
                pid: process.processIdentifier
            )
        }
    }
}

/// A stand-in for the app's `cli.sock` server, in this test process, on a socket in a fresh
/// short `/tmp` directory. Each accepted connection is handed to `handler` on its own thread.
final class FakeServer: @unchecked Sendable {
    let directory: TemporaryDirectory
    let socketPath: String
    private let listener: Int32
    private let lock = NSLock()
    private var received: [ClientMessage] = []
    private var unechoed = 0
    private var earlyBytes = 0
    private var stopped = false
    private let handler: (FakeConnection) throws -> Void
    /// Like the real app (protocol 2): check for bytes already waiting, then send a challenge
    /// before handing the connection over.
    let speaksFirst: Bool

    init(speaksFirst: Bool = true, _ handler: @escaping (FakeConnection) throws -> Void) throws {
        self.speaksFirst = speaksFirst
        directory = try TemporaryDirectory(prefix: "/tmp/psf.")
        socketPath = directory.path + "/" + SocketLocation.cliSocketName
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        listener = descriptor
        var (address, length) = try UnixSocketPath(socketPath).sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        guard bound == 0, listen(descriptor, 8) == 0 else { throw POSIXError(.EADDRINUSE) }
        self.handler = handler
        Thread.detachNewThread { [self] in acceptLoop() }
    }

    /// The environment that points the tool here and trusts this process.
    func environment(_ extra: [String: String] = [:], home: String? = nil) -> [String: String] {
        var environment = [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": home ?? directory.path,
            "PASSSTORE_DEV_SOCKET_DIR": directory.path,
            "PASSSTORE_DEV_APP_CDHASH": BuiltTool.ownCDHash,
        ]
        environment.merge(extra) { _, new in new }
        return environment
    }

    var messages: [ClientMessage] { lock.withLock { received } }

    /// Messages that did not echo the connection's challenge.
    var messagesWithoutChallenge: Int { lock.withLock { unechoed } }
    /// Connections on which the tool wrote before the challenge.
    var connectionsWithEarlyBytes: Int { lock.withLock { earlyBytes } }

    func record(_ message: ClientMessage, echoedChallenge: Bool) {
        lock.withLock {
            received.append(message)
            if !echoedChallenge { unechoed += 1 }
        }
    }

    func recordEarlyBytes() {
        lock.withLock { earlyBytes += 1 }
    }

    private func acceptLoop() {
        while !lock.withLock({ stopped }) {
            var poller = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
            guard poll(&poller, 1, 100) == 1 else { continue }
            let connection = accept(listener, nil, nil)
            guard connection >= 0 else { continue }
            Thread.detachNewThread { [self] in
                let fake = FakeConnection(descriptor: connection, server: self)
                if speaksFirst {
                    // Give a tool that writes first a moment to do so, as the app would find it.
                    var poller = pollfd(fd: connection, events: Int16(POLLIN), revents: 0)
                    if poll(&poller, 1, 50) > 0 { recordEarlyBytes() }
                    try? fake.sendChallenge()
                }
                try? handler(fake)
                close(connection)
            }
        }
    }

    func stop() {
        lock.withLock { stopped = true }
        close(listener)
        directory.remove()
    }
}

final class FakeConnection: @unchecked Sendable {
    let descriptor: Int32
    unowned let server: FakeServer
    private var decoder = FrameDecoder()
    private var pending: [[UInt8]] = []
    /// The challenge this connection sent, if any.
    private(set) var challenge: ServerChallenge?

    init(descriptor: Int32, server: FakeServer) {
        self.descriptor = descriptor
        self.server = server
        var on: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    struct Closed: Error {}

    func read(timeout: TimeInterval = 10) throws -> ClientMessage {
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 65536)
        while pending.isEmpty {
            guard Date() < deadline else { throw POSIXError(.ETIMEDOUT) }
            var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            guard poll(&poller, 1, 100) >= 0 else { throw Closed() }
            guard poller.revents != 0 else { continue }
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            guard count > 0 else { throw Closed() }
            pending += try decoder.push(buffer[0..<count])
        }
        let (message, echoed) = try MessageCodec.decodeClientMessageWithChallenge(pending.removeFirst())
        server.record(message, echoedChallenge: challenge.map { $0.matches(echoed) } ?? false)
        return message
    }

    func sendChallenge() throws {
        let value = ServerChallenge.random()!
        challenge = value
        try send(.challenge(value))
    }

    func send(_ message: ServerMessage) throws {
        try sendRaw(MessageCodec.frame(message))
    }

    func sendRaw(_ bytes: [UInt8]) throws {
        var offset = 0
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { write(descriptor, $0.baseAddress! + offset, $0.count - offset) }
            guard written > 0 else { throw Closed() }
            offset += written
        }
    }

    /// Reads the tool's `hello` and accepts it. The challenge has been sent already (by the
    /// server, or by the handler with `challengeSent`).
    func handshake(app: BuildIdentity = BuildIdentity(version: "0.0.0-dev", build: "0"), challengeSent: Bool = true) throws {
        guard case let .hello(hello) = try read() else { throw Closed() }
        guard case let .accept(reply) = Handshake.respond(to: hello, app: app) else { throw Closed() }
        try send(.hello(reply))
    }

    /// Reads messages until `scanEnd`, returning the reassembled blobs.
    func readScan() throws -> (ScanBegin, [ScanBlob]) {
        guard case let .scanBegin(begin) = try read() else { throw Closed() }
        var accumulator = ScanUploadAccumulator()
        while true {
            switch try read() {
            case let .scanChunk(chunk): try accumulator.add(chunk)
            case .scanEnd: return (begin, try accumulator.finish())
            default: throw Closed()
            }
        }
    }

    /// Blocks until the tool closes the connection (or `timeout`).
    func waitForClose(timeout: TimeInterval = 10) {
        _ = try? read(timeout: timeout)
    }
}

/// Runs a git command in `directory` with a private configuration.
@discardableResult
func git(_ arguments: [String], in directory: String) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: gitPath ?? "/usr/bin/git")
    process.arguments = arguments
    process.currentDirectoryURL = URL(fileURLWithPath: directory)
    process.environment = gitEnvironment(home: directory)
    let output = Pipe()
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw POSIXError(.EIO) }
    return String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
}

func gitEnvironment(home: String) -> [String: String] {
    [
        "PATH": ((gitPath ?? "/usr/bin/git") as NSString).deletingLastPathComponent + ":/usr/bin:/bin",
        "HOME": home,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    ]
}

/// A working `git`, without ever touching the `/usr/bin/git` stub on a Mac without developer
/// tools (it would offer to install them).
let gitPath: String? = {
    for candidate in ["/opt/homebrew/bin/git", "/usr/local/bin/git"] where FileManager.default.isExecutableFile(atPath: candidate) {
        return candidate
    }
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/xcode-select")
    process.arguments = ["-p"]
    process.standardOutput = FileHandle.nullDevice
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return nil }
    process.waitUntilExit()
    return process.terminationStatus == 0 && FileManager.default.isExecutableFile(atPath: "/usr/bin/git") ? "/usr/bin/git" : nil
}()
