import Darwin
import Foundation
@testable import PassStoreAgentCore
@testable import PassStoreCLI
@_spi(Testing) import PassStoreIPC
import Synchronization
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

/// Runs the built tool with a clean environment and a watchdog: nothing outlives `timeout`.
/// Only for what needs no app: the built tool is unsigned, so it connects to nothing.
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

// MARK: - In-process XPC: PassStore Agent, a fake app, and the tool

/// The requirements of these tests. This unsigned test process satisfies only a pin of its own
/// cdhash, so it plays the tool, the agent and the app; a team requirement stands for "some
/// other program".
///
/// The checks go through `com.apple.CodeSigningHelper`; inside a command sandbox that blocks
/// that lookup every message is dropped, so these tests need an unrestricted process, as on CI.
enum Pins {
    static func own() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement.developmentPin(cdhash: try #require(CodeSigning.ownIdentity().value?.cdhash))
    }

    static func otherProgram(_ identifier: String = PassStoreSigningIdentifier.app) throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement(.team("ABCDE12345", signingIdentifier: identifier))
    }
}

/// A stand-in for the app's XPC terminal server, on an anonymous listener in this test process.
/// Each new connection is handed to `handler` on its own thread, which reads and answers with
/// blocking calls (`FakeConnection`); the connection is closed when the handler returns, as the
/// real server closes after its answer.
final class FakeApp: @unchecked Sendable {
    private(set) var listener: XPCMessageListener!
    private let lock = NSLock()
    private var connections: [ObjectIdentifier: FakeConnection] = [:]
    private var received: [ClientMessage] = []
    private var openedConnections = 0
    private let handler: @Sendable (FakeConnection) throws -> Void

    init(
        requirement: XPCPeerCodeRequirement? = nil,
        maximumMessageBytes: Int = FrameLimits.cliMaximumPayloadLength,
        _ handler: @escaping @Sendable (FakeConnection) throws -> Void
    ) throws {
        self.handler = handler
        let requirement = try requirement ?? Pins.own()
        listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: requirement, maximumMessageBytes: maximumMessageBytes),
            label: "test.fake-app",
            handler: { [weak self] event in self?.receive(event) }
        )
        listener.activate()
    }

    /// Answers every request with `replies(request)` after the handshake.
    static func answering(_ replies: @escaping @Sendable (ClientMessage) throws -> [ServerMessage]) throws -> FakeApp {
        try FakeApp { connection in
            try connection.handshake()
            let request = try connection.read()
            var messages = [request]
            if case .scanBegin = request {
                while true {
                    let next = try connection.read()
                    messages.append(next)
                    if case .scanEnd = next { break }
                }
            }
            for reply in try replies(request) { try connection.send(reply) }
        }
    }

    var endpoint: XPCListenerEndpoint { get throws { try listener.endpoint() } }
    var messages: [ClientMessage] { lock.withLock { received } }
    var connectionCount: Int { lock.withLock { openedConnections } }

    func record(_ message: ClientMessage) {
        lock.withLock { received.append(message) }
    }

    private func receive(_ event: XPCMessageListener.Event) {
        switch event {
        case let .message(peer, payload, _, _):
            let (connection, isNew) = lock.withLock { () -> (FakeConnection, Bool) in
                if let existing = connections[ObjectIdentifier(peer)] { return (existing, false) }
                let created = FakeConnection(peer: peer, app: self)
                connections[ObjectIdentifier(peer)] = created
                openedConnections += 1
                return (created, true)
            }
            connection.push(payload)
            if isNew {
                let handler = handler
                Thread.detachNewThread {
                    try? handler(connection)
                    connection.close()
                }
            }
        case let .closed(peer, _):
            lock.withLock { connections[ObjectIdentifier(peer)] }?.markClosed()
        case .listenerEnded:
            break
        }
    }

    func stop() {
        listener.cancel()
    }
}

final class FakeConnection: @unchecked Sendable {
    let peer: XPCPeer
    unowned let app: FakeApp
    private let lock = NSLock()
    private var pending: [[UInt8]] = []
    private var closed = false
    private let available = DispatchSemaphore(value: 0)

    init(peer: XPCPeer, app: FakeApp) {
        self.peer = peer
        self.app = app
    }

    struct Closed: Error {}

    func push(_ payload: [UInt8]) {
        lock.withLock { pending.append(payload) }
        available.signal()
    }

    func markClosed() {
        lock.withLock { closed = true }
        available.signal()
    }

    /// The next payload, or `Closed` once the tool hung up (or after `timeout`).
    func readPayload(timeout: TimeInterval = 10) throws -> [UInt8] {
        let deadline = DispatchTime.now() + timeout
        while true {
            if let payload = lock.withLock({ pending.isEmpty ? nil : pending.removeFirst() }) { return payload }
            if lock.withLock({ closed }) { throw Closed() }
            guard available.wait(timeout: deadline) == .success else { throw POSIXError(.ETIMEDOUT) }
        }
    }

    func read(timeout: TimeInterval = 10) throws -> ClientMessage {
        let message = try MessageCodec.decodeClientMessage(try readPayload(timeout: timeout))
        app.record(message)
        return message
    }

    func send(_ message: ServerMessage) throws {
        try peer.send(MessageCodec.encode(message))
    }

    /// Reads the tool's `hello` and accepts it as the real server does (protocol 3).
    func handshake(app identity: BuildIdentity = BuildIdentity(version: "0.0.0-dev", build: "0")) throws {
        guard case let .hello(hello) = try read() else { throw Closed() }
        guard case let .accept(reply) = Handshake.respond(to: hello, app: identity, supported: ProtocolVersion.xpcSupported) else {
            throw Closed()
        }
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
        while (try? readPayload(timeout: timeout)) != nil {}
    }

    func close() {
        peer.cancel()
    }
}

/// Opens the fake app the way the agent opens PassStore: it then registers.
final class RegisteringLauncher: AgentAppLaunching, @unchecked Sendable {
    private let opened = Atomic<Int>(0)
    var onOpen: (@Sendable () -> Void)?
    let succeeds: Bool

    init(succeeds: Bool = true) { self.succeeds = succeeds }

    var openCount: Int { opened.load(ordering: .relaxed) }

    func openApp(completion: @escaping @Sendable (Bool) -> Void) {
        opened.add(1, ordering: .relaxed)
        let succeeds = succeeds
        let onOpen = onOpen
        DispatchQueue.global().async {
            completion(succeeds)
            if succeeds { onOpen?() }
        }
    }
}

/// PassStore Agent (the real `AgentService`, on anonymous listeners) and a fake app, wired as
/// in the shipped app: the app registers its endpoint, the tool asks the agent for it.
final class Rendezvous: @unchecked Sendable {
    let app: FakeApp
    let agent: AgentService
    let launcher: RegisteringLauncher
    private let lock = NSLock()
    private var registrations: [XPCMessageClient] = []

    /// - Parameter registered: whether the app is registered from the start; otherwise the
    ///   agent "opens" it (`launcher`) and it registers then.
    init(app: FakeApp, registered: Bool = true, launchSucceeds: Bool = true, launchTimeout: TimeInterval = 30) throws {
        self.app = app
        let launcher = RegisteringLauncher(succeeds: launchSucceeds)
        self.launcher = launcher
        let pin = try Pins.own()
        agent = AgentService(
            configuration: .init(
                appService: .anonymous,
                toolService: .anonymous,
                appRequirement: pin,
                toolRequirement: pin,
                build: "16",
                rendezvous: .init(launchTimeout: launchTimeout),
                idleExitAfter: nil
            ),
            launcher: launcher,
            installedBuild: { "16" }
        )
        agent.start()
        launcher.onOpen = { [weak self] in try? self?.register() }
        if registered { try register() }
    }

    /// Registers with the agent as `AgentLink` does: `register` on the Mach service; on
    /// `registered`, the link: `hello`, `ready`, then `attach` with the app's endpoint,
    /// `attached`. Returns at once; `waitUntilRegistered` waits for the attach.
    func register() throws {
        let client = try XPCMessageClient(
            target: .endpoint(agent.appEndpoint()),
            serverRequirement: try Pins.own(),
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
        lock.withLock { registrations.append(client) }
        let events = client.events
        let appEndpoint = try app.endpoint
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        Task { [weak self] in
            var linkEndpoint: XPCListenerEndpoint?
            for await event in events {
                if case let .message(payload, endpoint) = event,
                   (try? AgentCodec.decodeAppReply(payload)) == .registered {
                    linkEndpoint = endpoint
                }
                break
            }
            guard let self, let linkEndpoint else { return }
            guard let link = try? XPCMessageClient(
                target: .endpoint(linkEndpoint),
                serverRequirement: try Pins.own(),
                sendPolicy: .session,
                maximumMessageBytes: AgentLinkProtocol.maximumMessageBytes
            ) else { return }
            lock.withLock { registrations.append(link) }
            let linkEvents = link.events
            try? link.send(AgentLinkCodec.encode(AgentLinkAppMessage.hello))
            for await event in linkEvents {
                guard case let .message(payload, _) = event else { return }
                if (try? AgentLinkCodec.decodeAgentMessage(payload)) == .ready {
                    try? link.send(AgentLinkCodec.encode(AgentLinkAppMessage.attach(terminal: true)), endpoint: appEndpoint)
                }
            }
        }
    }

    /// Settings that send the tool to this agent, holding agent and app to this process.
    func settings(identity: BuildIdentity = BuildIdentity(version: "0.0.0-dev", build: "0")) throws -> ConnectionSettings {
        ConnectionSettings(agent: .endpoint(try agent.toolEndpoint()), trust: PeerTrust(agent: try Pins.own(), app: try Pins.own()), identity: identity)
    }

    /// Waits until the agent holds the app's registration.
    func waitUntilRegistered(timeout: TimeInterval = 30) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if agent.isAppRegistered { return true }
            usleep(10_000)
        }
        return agent.isAppRegistered
    }

    /// Stops the agent and ends the app's registration; the app itself is the test's to stop.
    func stop() {
        lock.withLock { registrations }.forEach { $0.cancel() }
        agent.stop()
    }
}

/// What one in-process run of the tool did.
struct InProcessRun: Sendable {
    var exitCode: ExitCode
    var stdout: [UInt8]
    var stderr: String
    /// What `run` would have exec'd: the file, argv and the complete environment.
    var executed: Executed?

    struct Executed: Sendable {
        var executable: ResolvedExecutable
        var arguments: [String]
        var environment: [String]
    }

    var out: String { String(decoding: stdout, as: UTF8.self) }
}

/// Marks the point where `run` would have replaced the process.
let execSkipped = CLIFailure(.success, "test: exec skipped")

/// Runs the tool's code in this process, on a thread of its own (it blocks while it waits for
/// XPC), with `settings` instead of the real agent service and signature.
func runInProcess(
    _ arguments: [String],
    settings: ConnectionSettings,
    environment: [String: String] = ["PATH": "/usr/bin:/bin", "HOME": "/nonexistent"],
    workingDirectory: String = "/",
    stdoutIsTerminal: Bool = false,
    stderrIsTerminal: Bool = false,
    timeout: TimeInterval = 60
) -> InProcessRun {
    let done = DispatchSemaphore(value: 0)
    let result = Mutex<InProcessRun?>(nil)
    Thread.detachNewThread {
        let out = Capture()
        let err = Capture()
        var executed: InProcessRun.Executed?
        var context = ToolContext(
            console: Console(out: out, err: err, stdoutIsTerminal: stdoutIsTerminal, stderrIsTerminal: stderrIsTerminal),
            environment: environment,
            location: ToolLocation(executablePath: "/nonexistent/passstore"),
            workingDirectory: workingDirectory,
            connection: settings
        )
        context.replaceProcess = { executable, arguments, environment in
            executed = InProcessRun.Executed(executable: executable, arguments: arguments, environment: environment)
            return execSkipped
        }
        let code = context.run(arguments)
        result.withLock { $0 = InProcessRun(exitCode: code, stdout: out.bytes, stderr: err.text, executed: executed) }
        done.signal()
    }
    guard done.wait(timeout: .now() + timeout) == .success else {
        Issue.record("passstore \(arguments) did not finish within \(timeout) s")
        return InProcessRun(exitCode: .internalError, stdout: [], stderr: "did not finish", executed: nil)
    }
    return result.withLock { $0! }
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
