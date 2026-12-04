import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Testing

private let itemID = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!
private let secret = "sk_live_\u{E9}xample-value"

extension FakeServer {
    /// A server that completes the handshake, reads one request (a whole scan upload counts as
    /// one), and sends `replies(request)`.
    static func answering(_ replies: @escaping (ClientMessage) throws -> [ServerMessage]) throws -> FakeServer {
        try FakeServer { connection in
            try connection.handshake()
            let request = try connection.read()
            if case .scanBegin = request {
                while true {
                    if case .scanEnd = try connection.read() { break }
                }
            }
            for reply in try replies(request) { try connection.send(reply) }
            connection.waitForClose(timeout: 2)
        }
    }
}

private func run(_ arguments: [String], _ server: FakeServer, _ extra: [String: String] = [:], workingDirectory: String? = nil, timeout: TimeInterval = 20) throws -> ToolRun {
    try ToolProcess(arguments, environment: server.environment(extra), workingDirectory: workingDirectory).wait(timeout: timeout)
}

@Suite("passstore against a fake PassStore", .serialized, .timeLimit(.minutes(5)), .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct IntegrationTests {
    // MARK: Without the app

    @Test func versionHelpAndCompletionsNeedNoApp() throws {
        let server = try FakeServer { _ in }
        defer { server.stop() }
        let version = try run(["--version"], server)
        #expect(version.exitCode == .success)
        #expect(version.out == "passstore 0.0.0-dev (0), protocol 2, development build\n")
        let help = try run(["help", "run"], server)
        #expect(help.exitCode == .success)
        #expect(help.out == HelpText.text(for: "run"))
        let overview = try run([], server)
        #expect(overview.exitCode == .usage)
        #expect(overview.stderr == HelpText.overview())
        for shell in Shell.allCases {
            let completions = try run(["completions", shell.rawValue], server)
            #expect(completions.exitCode == .success)
            #expect(completions.out == Completions.script(for: shell))
        }
        let usage = try run(["get", "--bogus"], server)
        #expect(usage.exitCode == .usage)
        #expect(usage.stderr.hasPrefix("passstore: Unknown option --bogus"))
        #expect(server.messages.isEmpty)
    }

    @Test func appNotRunning() throws {
        let empty = try TemporaryDirectory(prefix: "/tmp/pse.")
        defer { empty.remove() }
        let server = try FakeServer { _ in }
        defer { server.stop() }
        let result = try run(["get", "ps://-/-/x"], server, ["PASSSTORE_DEV_SOCKET_DIR": empty.path])
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("PassStore is not running: nothing listens on \(empty.path)/cli.sock"))
    }

    @Test func socketPathLongerThanSunPath() throws {
        // A user name long enough pushes the container path past sun_path's 104 bytes; the tool
        // then connects through the directory. The server binds through a short symlink.
        let root = try TemporaryDirectory(prefix: "/tmp/psl.")
        defer { root.remove() }
        let deep = try root.makeDirectory(String(repeating: "d", count: 60) + "/" + String(repeating: "e", count: 60))
        #expect((deep + "/cli.sock").utf8.count > UnixSocketPath.maximumByteCount)
        let short = "/tmp/psl-\(getpid())-\(UInt32.random(in: 0...UInt32.max))"
        symlink(deep, short)
        defer { unlink(short) }
        let listener = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(listener) }
        var (address, length) = try UnixSocketPath(short + "/cli.sock").sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, length) }
        }
        #expect(bound == 0 && listen(listener, 1) == 0)
        let server = try FakeServer { _ in }
        defer { server.stop() }
        let process = try ToolProcess(["status"], environment: server.environment(["PASSSTORE_DEV_SOCKET_DIR": deep]))
        var poller = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        #expect(poll(&poller, 1, 10_000) == 1, "the tool did not connect through the long path")
        let connection = accept(listener, nil, nil)
        defer { close(connection) }
        let fake = FakeConnection(descriptor: connection, server: server)
        try fake.sendChallenge()
        try fake.handshake()
        _ = try fake.read()
        try fake.send(.status(StatusResult(isLocked: false)))
        let result = process.wait()
        #expect(result.exitCode == .success)
        #expect(result.out.contains("Vault: unlocked"))
    }

    // MARK: Trust and handshake

    @Test func unsignedToolWithoutPinRefusesToConnect() throws {
        let server = try FakeServer { connection in _ = try? connection.read(timeout: 2) }
        defer { server.stop() }
        var environment = server.environment()
        environment.removeValue(forKey: "PASSSTORE_DEV_APP_CDHASH")
        let result = try ToolProcess(["get", "ps://-/-/x"], environment: environment).wait()
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("not signed by a developer team"))
        #expect(server.messages.isEmpty)
    }

    @Test func wrongAppIsRejectedBeforeAnythingIsSent() throws {
        let server = try FakeServer { connection in connection.waitForClose(timeout: 3) }
        defer { server.stop() }
        let result = try run(["get", "ps://-/-/x"], server, ["PASSSTORE_DEV_APP_CDHASH": String(repeating: "ab", count: 20)])
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("is not PassStore"))
        #expect(result.stderr.contains("Nothing was sent"))
        #expect(server.messages.isEmpty)
    }

    @Test func developmentModeSaysItIsUnverified() throws {
        let server = try FakeServer.answering { _ in [.status(StatusResult(isLocked: false))] }
        defer { server.stop() }
        let result = try run(["status"], server)
        #expect(result.exitCode == .success)
        #expect(result.stderr.contains("signature is NOT verified"))
        #expect(result.out.contains("App signature: NOT verified"))
        #expect(result.out.contains("PassStore 0.0.0-dev (0), protocol 2"))
        #expect(result.out.contains("Vault: unlocked"))
        guard case let .hello(hello)? = server.messages.first else {
            Issue.record("no hello")
            return
        }
        #expect(hello.cliVersion == "0.0.0-dev" && hello.cliBuild == "0" && hello.proto == 2)
        #expect(hello.nonce?.count == 32)
        #expect(server.messages.dropFirst() == [.status(StatusRequest())])
    }

    @Test func statusLocked() throws {
        let server = try FakeServer.answering { _ in [.status(StatusResult(isLocked: true))] }
        defer { server.stop() }
        let result = try run(["status"], server)
        #expect(result.exitCode == .success)
        #expect(result.out.contains("Vault: locked"))
    }

    @Test func appSpeaksANewerProtocol() throws {
        let server = try FakeServer { connection in
            guard case let .hello(hello) = try connection.read() else { return }
            guard case let .reject(reply, error) = Handshake.respond(to: hello, app: BuildIdentity(version: "3.0.0", build: "300"), supported: 3...4) else { return }
            try connection.send(.hello(reply))
            try connection.send(.error(error))
        }
        defer { server.stop() }
        let result = try run(["list"], server)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("older than the running PassStore"))
        #expect(server.messages.count == 1)
    }

    @Test func malformedHandshakeReply() throws {
        let server = try FakeServer { connection in
            _ = try connection.read()
            try connection.send(.hello(ServerHello(proto: 2, appVersion: "x", appBuild: "y", minProto: 3, maxProto: 2)))
        }
        defer { server.stop() }
        let result = try run(["list"], server)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("unexpected reply to the version handshake"))
    }

    @Test func appRefusesTheTool() throws {
        // Refused at connect, before any challenge, as the app does for a failed signature check.
        let server = try FakeServer(speaksFirst: false) { connection in
            try connection.send(.error(ErrorResponse(code: .unavailable, message: "PassStore accepts requests only from the passstore tool inside its own app bundle.")))
        }
        defer { server.stop() }
        let result = try run(["list"], server)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("only from the passstore tool inside its own app bundle"))
    }

    @Test func buildMismatchIsOnlyAWarning() throws {
        let server = try FakeServer { connection in
            try connection.handshake(app: BuildIdentity(version: "9.9.9", build: "999"))
            _ = try connection.read()
            try connection.send(.status(StatusResult(isLocked: false)))
        }
        defer { server.stop() }
        let result = try run(["status"], server)
        #expect(result.exitCode == .success)
        #expect(result.stderr.contains("passstore: warning: passstore 0.0.0-dev (0) and PassStore 9.9.9 (999) are different builds"))
    }

    // MARK: list, get, copy

    @Test func listJSON() throws {
        let server = try FakeServer.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .list(ListResult(items: [
                ItemSummary(id: itemID, title: "Stripe", workspace: "api", environment: "Prod", isArchived: false,
                            fields: [FieldSummary(key: "secretKey", label: "Secret key", isSensitive: true, isOneTimeCode: false)]),
            ]))]
        }
        defer { server.stop() }
        let result = try run(["list", "--workspace", "api", "--env", "Prod", "--json"], server)
        #expect(result.exitCode == .success)
        #expect(server.messages.last == .list(ListRequest(workspace: "api", environment: "Prod")))
        let items = try JSONSerialization.jsonObject(with: result.stdout) as? [[String: Any]]
        #expect(items?.first?["title"] as? String == "Stripe")
        #expect(items?.first?["ref"] as? String == "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301")
        // Progress lines are only for a terminal.
        #expect(!result.stderr.contains("Waiting"))
    }

    @Test func getPipedIsByteExact() throws {
        let server = try FakeServer.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .value(ValueResult(itemID: itemID, fieldKey: "secretKey", value: secret))]
        }
        defer { server.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe/secretKey"], server)
        #expect(result.exitCode == .success)
        #expect(result.stdout == Data(secret.utf8))
        #expect(server.messages.last == .get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secretKey"))))
        #expect(!result.stderr.contains("sk_live"))
    }

    @Test func getRefusesATerminalBeforeAsking() throws {
        let server = try FakeServer { connection in _ = try? connection.read(timeout: 2) }
        defer { server.stop() }
        var primary: Int32 = -1
        var replica: Int32 = -1
        guard openpty(&primary, &replica, nil, nil, nil) == 0 else { throw POSIXError(.EIO) }
        defer { close(primary) }
        let process = try ToolProcess(["get", "ps://api/Prod/Stripe"], environment: server.environment(),
                                      stdout: FileHandle(fileDescriptor: replica, closeOnDealloc: true))
        let result = process.wait()
        #expect(result.exitCode == .refusedTTY)
        #expect(result.stderr.contains("Refusing to print a value to the terminal"))
        #expect(server.messages.isEmpty)
    }

    @Test func getRevealOnATerminalAddsANewline() throws {
        let server = try FakeServer.answering { _ in [.value(ValueResult(itemID: itemID, fieldKey: "totp", value: "123456"))] }
        defer { server.stop() }
        var primary: Int32 = -1
        var replica: Int32 = -1
        guard openpty(&primary, &replica, nil, nil, nil) == 0 else { throw POSIXError(.EIO) }
        defer { close(primary) }
        // Raw mode: the terminal must not turn "\n" into "\r\n".
        var settings = termios()
        tcgetattr(replica, &settings)
        cfmakeraw(&settings)
        tcsetattr(replica, TCSANOW, &settings)
        let process = try ToolProcess(["get", "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp", "--reveal"], environment: server.environment(),
                                      stdout: FileHandle(fileDescriptor: replica, closeOnDealloc: true))
        let result = process.wait()
        #expect(result.exitCode == .success)
        var buffer = [UInt8](repeating: 0, count: 64)
        var poller = pollfd(fd: primary, events: Int16(POLLIN), revents: 0)
        let ready = poll(&poller, 1, 2000)
        let count = ready > 0 ? read(primary, &buffer, buffer.count) : 0
        #expect(Array(buffer.prefix(max(count, 0))) == Array("123456\n".utf8))
    }

    @Test func copy() throws {
        let server = try FakeServer.answering { _ in [.copied(CopyResult(itemID: itemID, fieldKey: "password", clearAfterSeconds: 30))] }
        defer { server.stop() }
        let result = try run(["copy", "--item", "GitHub", "--field", "password"], server)
        #expect(result.exitCode == .success)
        #expect(result.stdout.isEmpty)
        #expect(result.stderr.contains("It clears in 30 seconds"))
    }

    // MARK: Errors and exit codes

    static let errorCases: [(ErrorResponse, [EventKind], ExitCode, String)] = [
        (ErrorResponse(code: .invalidReference, message: "bad name"), [], .usage, "Invalid reference: bad name"),
        (ErrorResponse(code: .notFound, message: "No item matches."), [], .notFound, "Not found: No item matches."),
        (ErrorResponse(code: .ambiguous, message: "2 items match.", candidates: ["ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301", "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3302"]),
         [], .ambiguous, "  ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3302"),
        (ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user), [.awaitingApproval], .denied, "passstore: Denied in PassStore."),
        (ErrorResponse(code: .denied, message: "No answer in PassStore within two minutes.", reason: .timeout), [.awaitingApproval], .denied, "Timed out: No answer"),
        (ErrorResponse(code: .denied, message: "The request was cancelled.", reason: .cancelled), [.awaitingApproval], .denied, "Cancelled:"),
        (ErrorResponse(code: .denied, message: "Requests from remote sessions (SSH) are not served.", reason: .remote), [], .denied, "remote"),
        (ErrorResponse(code: .denied, message: "Too many requests.", reason: .rateLimited), [], .denied, "Rate limited"),
        (ErrorResponse(code: .lockedTimeout, message: "PassStore stayed locked. Unlock it and try again."), [.awaitingUnlock], .lockedTimeout, "Locked: PassStore stayed locked."),
        (ErrorResponse(code: .unavailable, message: "Terminal access needs a signed build of PassStore."), [], .appUnavailable, "signed build"),
        (ErrorResponse(code: .internalError, message: "boom"), [], .internalError, "internal error: boom"),
    ]

    @Test(arguments: errorCases)
    func serverError(_ response: ErrorResponse, _ events: [EventKind], _ code: ExitCode, _ fragment: String) throws {
        let server = try FakeServer.answering { _ in events.map { .event(Event(kind: $0)) } + [.error(response)] }
        defer { server.stop() }
        let result = try run(["get", "ps://-/-/Stripe"], server)
        #expect(result.exitCode == code)
        #expect(result.stderr.contains(fragment), "\(result.stderr)")
        #expect(result.stdout.isEmpty)
    }

    @Test func oversizedReplyIsRejected() throws {
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try connection.read()
            // A header announcing 2 MiB, then a little data: the tool must stop at the header.
            let length = UInt32(2 << 20).bigEndian
            try connection.sendRaw(withUnsafeBytes(of: length) { Array($0) } + Array(repeating: 0x41, count: 1024))
            connection.waitForClose(timeout: 3)
        }
        defer { server.stop() }
        let result = try run(["get", "ps://-/-/x"], server)
        #expect(result.exitCode == .internalError)
        #expect(result.stderr.contains("the limit is 1048576"))
        #expect(result.stdout.isEmpty)
    }

    @Test func unknownReplyTypeMeansAnIncompatibleApp() throws {
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try connection.read()
            try connection.sendRaw(FrameEncoder.frame(Array(#"{"type":"fromTheFuture"}"#.utf8)))
        }
        defer { server.stop() }
        let result = try run(["list"], server)
        #expect(result.exitCode == .appUnavailable)
    }

    static let timeoutCases: [([EventKind], ExitCode, String)] = [
        ([.awaitingApproval], .denied, "not approved"),
        ([.awaitingUnlock], .lockedTimeout, "stayed locked"),
        ([], .appUnavailable, "did not answer"),
    ]

    @Test(arguments: timeoutCases)
    func noAnswer(_ events: [EventKind], _ code: ExitCode, _ fragment: String) throws {
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try connection.read()
            for kind in events { try connection.send(.event(Event(kind: kind))) }
            connection.waitForClose(timeout: 10)
        }
        defer { server.stop() }
        let started = Date()
        let result = try run(["get", "ps://-/-/x"], server, ["PASSSTORE_DEV_REPLY_TIMEOUT": "1"])
        #expect(result.exitCode == code)
        #expect(result.stderr.contains(fragment), "\(result.stderr)")
        #expect(Date().timeIntervalSince(started) < 8)
    }

    @Test func connectionClosedMidRequest() throws {
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try connection.read()
        }
        defer { server.stop() }
        let result = try run(["get", "ps://-/-/x"], server)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("closed the connection"))
    }

    // MARK: run

    @Test func runInjectsVariables() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let server = try FakeServer.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .run(RunResult(variables: [
                VariableValue(name: "API_KEY", value: secret),
                VariableValue(name: "EXTRA", value: "x=y"),
                VariableValue(name: "KEEP", value: "from-vault"),
            ]))]
        }
        defer { server.stop() }
        let result = try run(["run", "--env", "Dev", "--var", "EXTRA=ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/k", "--", "env"], server,
                             ["KEEP": "inherited", "OTHER": "untouched"], workingDirectory: work.path)
        #expect(result.exitCode == .success)
        guard case let .run(request)? = server.messages.last else {
            Issue.record("no run request")
            return
        }
        #expect(request.executablePath == "/usr/bin/env")
        #expect(request.arguments == ["env"])
        #expect(request.workingDirectory == work.path)
        #expect(request.environment == "Dev")
        #expect(request.variables == [VariableRequest(name: "EXTRA", reference: WireReference(id: itemID, field: "k"))])
        let lines = Set(result.out.split(separator: "\n").map(String.init))
        #expect(lines.isSuperset(of: ["API_KEY=\(secret)", "EXTRA=x=y", "KEEP=from-vault", "OTHER=untouched"]))
        #expect(!result.stderr.contains("sk_live"))

        // --no-override keeps the inherited value.
        let kept = try run(["run", "--env", "Dev", "--no-override", "--var", "EXTRA=ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/k", "--", "env"], server,
                           ["KEEP": "inherited"], workingDirectory: work.path)
        #expect(kept.out.split(separator: "\n").contains("KEEP=inherited"))
    }

    @Test func runIsTheSameProcessAndPropagatesStatus() throws {
        let server = try FakeServer.answering { _ in [.run(RunResult(variables: [VariableValue(name: "A", value: "1")]))] }
        defer { server.stop() }

        let exited = try run(["run", "--env", "Dev", "--", "/bin/sh", "-c", "exit 42"], server)
        #expect(!exited.signaled && exited.status == 42)

        let process = try ToolProcess(["run", "--env", "Dev", "--", "/bin/sh", "-c", "echo $$; exec /bin/sleep 30"], environment: server.environment())
        #expect(process.waitForOutput { $0.hasSuffix("\n") })
        // exec, not spawn: the shell has the tool's pid.
        #expect(process.stdoutSoFar == "\(process.pid)\n")
        kill(process.pid, SIGTERM)
        let terminated = process.wait()
        #expect(terminated.signaled && terminated.status == SIGTERM)

        let self_killed = try run(["run", "--env", "Dev", "--", "/bin/sh", "-c", "kill -TERM $$"], server)
        #expect(self_killed.signaled && self_killed.status == SIGTERM)
    }

    @Test func runDeliversSIGINTToTheCommand() throws {
        let server = try FakeServer.answering { _ in [.run(RunResult(variables: []))] }
        defer { server.stop() }
        let process = try ToolProcess(["run", "--env", "Dev", "--", "/bin/sh", "-c", "echo ready; exec /bin/sleep 30"], environment: server.environment())
        #expect(process.waitForOutput { $0.contains("ready") })
        kill(process.pid, SIGINT)
        let result = process.wait()
        #expect(result.signaled && result.status == SIGINT)
    }

    @Test func runNeverStartsTheCommandWhenDenied() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let marker = work.path + "/ran"
        let server = try FakeServer.answering { _ in [.error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))] }
        defer { server.stop() }
        let result = try run(["run", "--env", "Dev", "--", "/usr/bin/touch", marker], server)
        #expect(result.exitCode == .denied)
        #expect(!FileManager.default.fileExists(atPath: marker))
    }

    @Test func runRefusesAReservedNameItDidNotAskFor() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let marker = work.path + "/ran"
        let server = try FakeServer.answering { _ in [.run(RunResult(variables: [VariableValue(name: "DYLD_INSERT_LIBRARIES", value: "/tmp/evil.dylib")]))] }
        defer { server.stop() }
        let result = try run(["run", "--env", "Dev", "--", "/usr/bin/touch", marker], server)
        #expect(result.exitCode == .denied)
        #expect(result.stderr.contains("DYLD_INSERT_LIBRARIES would be set from a .env item"))
        #expect(!result.stderr.contains("evil"))
        #expect(!FileManager.default.fileExists(atPath: marker))
    }

    @Test func runRefusesAnExecutableReplacedDuringTheApproval() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let script = try work.makeExecutable("tool.sh")
        let marker = work.path + "/ran"
        let server = try FakeServer.answering { _ in
            try "#!/bin/sh\ntouch '\(marker)'\n".write(toFile: script + ".new", atomically: false, encoding: .utf8)
            chmod(script + ".new", 0o755)
            rename(script + ".new", script)
            return [.run(RunResult(variables: []))]
        }
        defer { server.stop() }
        let result = try run(["run", "--env", "Dev", "--", "./tool.sh"], server, workingDirectory: work.path)
        #expect(result.exitCode == .internalError)
        #expect(result.stderr.contains("changed while waiting for the approval"))
        #expect(!FileManager.default.fileExists(atPath: marker))
    }

    @Test func runCommandNotFoundAsksNothing() throws {
        let server = try FakeServer { connection in _ = try? connection.read(timeout: 2) }
        defer { server.stop() }
        let result = try run(["run", "--env", "Dev", "--", "no-such-command-here"], server)
        #expect(result.exitCode == .usage)
        #expect(result.stderr.contains("command not found in PATH"))
        #expect(server.messages.isEmpty)
    }

    // MARK: scan

    @Test(.enabled(if: gitPath != nil, "git is not available"))
    func scanStagedReadsTheIndex() throws {
        let repo = try TemporaryDirectory()
        defer { repo.remove() }
        try git(["init", "-q"], in: repo.path)
        try repo.makeFile("config/app.env", contents: "TOKEN=\(secret)\n")
        try repo.makeFile("clean.txt", contents: "nothing here\n")
        try repo.makeFile("unstaged.txt", contents: "TOKEN=\(secret)\n")
        try Data([0x89, 0x50, 0x00, 0x01]).write(to: URL(fileURLWithPath: repo.path + "/image.png"))
        try git(["add", "config/app.env", "clean.txt", "image.png"], in: repo.path)
        // The working tree differs from the index: the staged content is what counts.
        try repo.makeFile("config/app.env", contents: "TOKEN=changed-after-staging\n")

        var uploaded: [ScanBlob] = []
        var scanBegin: ScanBegin?
        let lock = NSLock()
        let server = try FakeServer { connection in
            try connection.handshake()
            let (begin, blobs) = try connection.readScan()
            lock.withLock {
                scanBegin = begin
                uploaded = blobs
            }
            try connection.send(.event(Event(kind: .awaitingApproval)))
            try connection.send(.scan(ScanResult(findings: [
                ScanFinding(path: "config/app.env", line: 1, itemID: itemID, itemTitle: "Stripe", fieldKey: "secretKey", fieldLabel: "Secret key"),
            ])))
            connection.waitForClose(timeout: 2)
        }
        defer { server.stop() }
        let environment = server.environment(gitEnvironment(home: repo.path).filter { $0.key != "HOME" && $0.key != "PATH" })
            .merging(["PATH": gitEnvironment(home: repo.path)["PATH"]!]) { _, new in new }
        let result = try ToolProcess(["scan", "--staged"], environment: environment, workingDirectory: repo.path + "/config").wait()
        #expect(result.exitCode == .secretsFound)
        #expect(result.out == "config/app.env:1: value of Stripe › Secret key (ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/secretKey)\n")
        lock.withLock {
            #expect(scanBegin == ScanBegin(mode: .staged, repositoryPath: repo.path))
            #expect(uploaded.map(\.path) == ["clean.txt", "config/app.env"])
            #expect(uploaded.last?.data == Data("TOKEN=\(secret)\n".utf8))
        }
    }

    @Test(.enabled(if: gitPath != nil, "git is not available"))
    func scanStagedFailsOpenUnlessStrict() throws {
        let repo = try TemporaryDirectory()
        defer { repo.remove() }
        try git(["init", "-q"], in: repo.path)
        try repo.makeFile("a.txt", contents: "hello\n")
        try git(["add", "a.txt"], in: repo.path)
        let gitPATH = gitEnvironment(home: repo.path)["PATH"]!

        let locked = try FakeServer.answering { _ in [.error(ErrorResponse(code: .lockedTimeout, message: "PassStore is locked; the staged files were not checked."))] }
        defer { locked.stop() }
        let open = try ToolProcess(["scan", "--staged"], environment: locked.environment(["PATH": gitPATH]), workingDirectory: repo.path).wait()
        #expect(open.exitCode == .success)
        #expect(open.stderr.contains("passstore: warning: staged files were not checked"))
        let strict = try ToolProcess(["scan", "--staged", "--strict"], environment: locked.environment(["PATH": gitPATH]), workingDirectory: repo.path).wait()
        #expect(strict.exitCode == .lockedTimeout)

        let empty = try TemporaryDirectory(prefix: "/tmp/pse.")
        defer { empty.remove() }
        let notRunning = try ToolProcess(["scan", "--staged"], environment: locked.environment(["PATH": gitPATH, "PASSSTORE_DEV_SOCKET_DIR": empty.path]), workingDirectory: repo.path).wait()
        #expect(notRunning.exitCode == .success)
        let notRunningStrict = try ToolProcess(["scan", "--staged", "--strict"], environment: locked.environment(["PATH": gitPATH, "PASSSTORE_DEV_SOCKET_DIR": empty.path]), workingDirectory: repo.path).wait()
        #expect(notRunningStrict.exitCode == .appUnavailable)

        // A person's denial is not a check that could not run: it still fails.
        let denied = try FakeServer.answering { _ in [.error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))] }
        defer { denied.stop() }
        let refused = try ToolProcess(["scan", "--staged"], environment: denied.environment(["PATH": gitPATH]), workingDirectory: repo.path).wait()
        #expect(refused.exitCode == .denied)

        // Outside a repository: a usage error.
        let outside = try ToolProcess(["scan", "--staged"], environment: locked.environment(["PATH": gitPATH]), workingDirectory: empty.path).wait()
        #expect(outside.exitCode == .usage)
    }

    @Test func scanPaths() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        try work.makeFile(".env", contents: "A=1\n")
        try work.makeFile("config/b.yml", contents: "b: 2\n")
        try work.makeFile("config/.git/HEAD", contents: "ref\n")
        try Data([0, 1, 2]).write(to: URL(fileURLWithPath: work.path + "/config/blob.bin"))
        var uploaded: [String] = []
        let lock = NSLock()
        let server = try FakeServer { connection in
            try connection.handshake()
            let (_, blobs) = try connection.readScan()
            lock.withLock { uploaded = blobs.map(\.path) }
            try connection.send(.scan(ScanResult(findings: [])))
        }
        defer { server.stop() }
        let result = try run(["scan", ".env", "config", "config/b.yml"], server, workingDirectory: work.path)
        #expect(result.exitCode == .success)
        lock.withLock { #expect(uploaded == [".env", "config/b.yml"]) }
        #expect(server.messages.dropFirst().first == .scanBegin(ScanBegin(mode: .paths)))

        let missing = try run(["scan", "nope"], server, workingDirectory: work.path)
        #expect(missing.exitCode == .usage)
    }

    // MARK: install

    @Test func installFromInsideAnAppBundle() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let bundle = try root.makeDirectory("home/Applications/PassStore.app")
        try root.makeDirectory("home/Applications/PassStore.app/Contents/Helpers")
        let tool = bundle + "/Contents/Helpers/passstore"
        try FileManager.default.copyItem(atPath: try #require(BuiltTool.path), toPath: tool)
        let info: [String: Any] = ["CFBundleIdentifier": "app.makio.PassStore", "CFBundleShortVersionString": "2.0.0", "CFBundleVersion": "200"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: URL(fileURLWithPath: bundle + "/Contents/Info.plist"))
        let home = root.path + "/home"
        let readOnly = try root.makeDirectory("read-only")
        chmod(readOnly, 0o555)
        let environment = [
            "PATH": "\(home)/.local/bin:/usr/bin:/bin",
            "HOME": home,
            "PASSSTORE_DEV_SYSTEM_BIN_DIR": readOnly,
        ]

        let install = try ToolProcess(["install"], environment: environment, executable: tool).wait()
        #expect(install.exitCode == .success)
        #expect(install.out == "Installed: \(home)/.local/bin/passstore → \(tool)\n")
        let link = home + "/.local/bin/passstore"
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link) == tool)

        // Through the link, the tool knows which bundle it is in and reports its version.
        let version = try ToolProcess(["--version"], environment: environment, executable: link).wait()
        #expect(version.out.hasPrefix("passstore 2.0.0 (200), protocol 2"))

        let again = try ToolProcess(["install"], environment: environment, executable: link).wait()
        #expect(again.exitCode == .success)
        #expect(again.out.hasPrefix("Already installed"))

        // Not on the PATH, and the system directory is not writable: the sudo line, exit 5.
        var noLocal = environment
        noLocal["PATH"] = "/usr/bin:/bin"
        let denied = try ToolProcess(["install"], environment: noLocal, executable: tool).wait()
        #expect(denied.exitCode == .denied)
        #expect(denied.out.contains("sudo ln -s '\(tool)' '\(readOnly)/passstore'"))

        let uninstall = try ToolProcess(["uninstall"], environment: environment, executable: tool).wait()
        #expect(uninstall.exitCode == .success)
        #expect(uninstall.out == "Removed: \(link)\n")
        #expect(!FileManager.default.fileExists(atPath: link))

        // The package-built tool is in no bundle: install refuses.
        let loose = try ToolProcess(["install", "--dir", root.path], environment: environment).wait()
        #expect(loose.exitCode == .usage)
        #expect(loose.stderr.contains("install links the passstore inside PassStore.app"))
    }
}
