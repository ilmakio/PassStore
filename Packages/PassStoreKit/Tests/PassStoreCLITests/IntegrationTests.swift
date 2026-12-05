import Darwin
import Foundation
@testable import PassStoreAgentCore
@testable import PassStoreCLI
@_spi(Testing) import PassStoreIPC
import Synchronization
import Testing

private let itemID = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!
private let secret = "sk_live_\u{E9}xample-value"

/// The tool's code, in this process, against the real `AgentService` on anonymous listeners and
/// a fake app: the same XPC checks as in the shipped app, with this process pinned by cdhash as
/// agent, app and tool (`Pins`). The tool blocks while it waits, so it runs on its own thread
/// (`runInProcess`).
@Suite("passstore through PassStore Agent to a fake PassStore", .serialized, .timeLimit(.minutes(5)))
struct IntegrationTests {
    /// A rendezvous with `app` registered, the tool run once, everything stopped.
    func run(
        _ arguments: [String],
        _ app: FakeApp,
        registered: Bool = true,
        workingDirectory: String = "/",
        environment: [String: String] = ["PATH": "/usr/bin:/bin", "HOME": "/nonexistent"],
        stdoutIsTerminal: Bool = false,
        stderrIsTerminal: Bool = false,
        adjust: (inout ConnectionSettings) -> Void = { _ in }
    ) throws -> InProcessRun {
        let rendezvous = try Rendezvous(app: app, registered: registered)
        defer { rendezvous.stop() }
        if registered { #expect(rendezvous.waitUntilRegistered()) }
        var settings = try rendezvous.settings()
        adjust(&settings)
        return runInProcess(arguments, settings: settings, environment: environment, workingDirectory: workingDirectory,
                            stdoutIsTerminal: stdoutIsTerminal, stderrIsTerminal: stderrIsTerminal)
    }

    // MARK: Status, signatures, the agent

    @Test func statusShowsTheChecksAndTheApp() throws {
        let app = try FakeApp.answering { _ in [.status(StatusResult(isLocked: false))] }
        defer { app.stop() }
        let result = try run(["status"], app)
        #expect(result.exitCode == .success, "\(result.stderr)")
        #expect(result.out.contains("passstore 0.0.0-dev (0), protocol 3"))
        #expect(result.out.contains("Signatures: PassStore Agent and PassStore are pinned by cdhash (tests only)"))
        #expect(result.out.contains("PassStore 0.0.0-dev (0), protocol 3"))
        #expect(result.out.contains("Vault: unlocked"))
        guard case let .hello(hello)? = app.messages.first else {
            Issue.record("no hello")
            return
        }
        // Protocol 3: versions and this process's own audit token, no nonce, no challenge.
        #expect(hello.proto == 3 && hello.cliVersion == "0.0.0-dev" && hello.cliBuild == "0")
        #expect(hello.auditToken == (try PeerAuditToken.current().data))
        #expect(hello.nonce == nil)
        #expect(app.messages.dropFirst() == [.status(StatusRequest())])
    }

    @Test func statusLocked() throws {
        let app = try FakeApp.answering { _ in [.status(StatusResult(isLocked: true))] }
        defer { app.stop() }
        let result = try run(["status"], app)
        #expect(result.exitCode == .success)
        #expect(result.out.contains("Vault: locked"))
    }

    @Test func statusNeverOpensTheApp() throws {
        let app = try FakeApp.answering { _ in [.status(StatusResult(isLocked: false))] }
        defer { app.stop() }
        let rendezvous = try Rendezvous(app: app, registered: false)
        defer { rendezvous.stop() }
        let result = runInProcess(["status"], settings: try rendezvous.settings())
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("passstore: PassStore is not running."))
        #expect(result.out.contains("Signatures:"))
        #expect(rendezvous.launcher.openCount == 0)
        #expect(app.connectionCount == 0)
    }

    @Test func aRequestOpensTheAppThroughTheAgent() throws {
        let app = try FakeApp.answering { _ in [.list(ListResult(items: []))] }
        defer { app.stop() }
        let rendezvous = try Rendezvous(app: app, registered: false)
        defer { rendezvous.stop() }
        let result = runInProcess(["list"], settings: try rendezvous.settings(), stderrIsTerminal: true)
        #expect(result.exitCode == .success, "\(result.stderr)")
        #expect(result.stderr.contains("Opening PassStore…"))
        #expect(rendezvous.launcher.openCount == 1)
        #expect(app.messages.last == .list(ListRequest()))
    }

    @Test func theAppCannotBeOpened() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let rendezvous = try Rendezvous(app: app, registered: false, launchSucceeds: false)
        defer { rendezvous.stop() }
        let result = runInProcess(["list"], settings: try rendezvous.settings())
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("PassStore Agent could not open PassStore."))
        #expect(app.connectionCount == 0)
    }

    @Test func theAppDoesNotComeUpInTime() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let rendezvous = try Rendezvous(app: app, registered: false, launchTimeout: 1)
        defer { rendezvous.stop() }
        rendezvous.launcher.onOpen = nil
        let result = runInProcess(["list"], settings: try rendezvous.settings())
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("did not start serving the terminal"))
    }

    @Test func withoutTheAgentTerminalAccessIsUnavailable() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let rendezvous = try Rendezvous(app: app)
        let settings = try rendezvous.settings()
        rendezvous.stop()
        let result = runInProcess(["list"], settings: settings)
        #expect(result.exitCode == .appUnavailable, "\(result.stderr)")
        #expect(result.stderr.contains("passstore: PassStore's terminal access is not available."))
        #expect(result.stderr.contains("Turn on terminal access"))
        #expect(app.connectionCount == 0)
    }

    @Test func anImpostorAgentGetsOnlyTheQuestion() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe"], app) { settings in
            settings.trust?.agent = try! Pins.otherProgram(PassStoreSigningIdentifier.agent)
        }
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("Another program is answering for PassStore Agent"))
        #expect(app.connectionCount == 0)
    }

    @Test func anImpostorAppGetsOnlyTheHello() throws {
        let app = try FakeApp { connection in
            try connection.handshake()
            connection.waitForClose(timeout: 5)
        }
        defer { app.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe"], app) { settings in
            settings.trust?.app = try! Pins.otherProgram()
        }
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("is not PassStore"))
        // The hello reached it (a client's own messages reach whoever serves the endpoint);
        // the request never did, because the answer failed the requirement.
        #expect(app.messages.count == 1)
        guard case .hello? = app.messages.first else {
            Issue.record("expected only the hello, got \(app.messages)")
            return
        }
    }

    @Test func unsignedToolConnectsToNothing() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe"], app) { $0.trust = nil }
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("needs a signed build"))
        #expect(app.connectionCount == 0)
    }

    // MARK: F3: an agent stepping aside after `appStarting`

    @Test func theToolAsksAgainOnceWhenTheAgentStepsAside() throws {
        let app = try FakeApp.answering { _ in [.list(ListResult(items: []))] }
        defer { app.stop() }
        let agent = try ScriptedAgent(app: app, script: [.startThenLeave, .giveEndpoint])
        defer { agent.stop() }
        let result = runInProcess(["list"], settings: try agent.settings())
        #expect(result.exitCode == .success, "\(result.stderr)")
        #expect(agent.requests == 2)
        #expect(app.messages.last == .list(ListRequest()))
    }

    @Test func theToolAsksAgainOnlyOnce() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let agent = try ScriptedAgent(app: app, script: [.startThenLeave, .startThenLeave, .giveEndpoint])
        defer { agent.stop() }
        let result = runInProcess(["list"], settings: try agent.settings())
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("stopped twice while PassStore was starting"))
        #expect(agent.requests == 2)
        #expect(app.connectionCount == 0)
    }

    @Test func anAgentThatLeavesWithoutAnAnswerIsNotAskedAgain() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let agent = try ScriptedAgent(app: app, script: [.leave, .giveEndpoint])
        defer { agent.stop() }
        let result = runInProcess(["list"], settings: try agent.settings())
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("terminal access is not available"))
        #expect(agent.requests == 1)
    }

    // MARK: Handshake

    @Test func appSpeaksANewerProtocol() throws {
        let app = try FakeApp { connection in
            guard case let .hello(hello) = try connection.read() else { return }
            guard case let .reject(reply, error) = Handshake.respond(to: hello, app: BuildIdentity(version: "3.0.0", build: "300"), supported: 4...5) else { return }
            try connection.send(.hello(reply))
            try connection.send(.error(error))
        }
        defer { app.stop() }
        let result = try run(["list"], app)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("older than the running PassStore"))
        #expect(app.messages.count == 1)
    }

    @Test func malformedHandshakeReply() throws {
        let app = try FakeApp { connection in
            _ = try connection.read()
            try connection.send(.hello(ServerHello(proto: 3, appVersion: "x", appBuild: "y", minProto: 4, maxProto: 3)))
        }
        defer { app.stop() }
        let result = try run(["list"], app)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("unexpected reply to the version handshake"))
    }

    @Test func appRefusesTheTool() throws {
        let reason = "PassStore could not confirm which process is asking."
        let app = try FakeApp { connection in
            _ = try connection.read()
            try connection.send(.error(ErrorResponse(code: .unavailable, message: reason)))
        }
        defer { app.stop() }
        let result = try run(["list"], app)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains(reason))
    }

    /// N2c: a build mismatch inside the protocol range stays a warning (§4.7 of the CLI design);
    /// the protocol decides compatibility, not the build.
    @Test func buildMismatchIsOnlyAWarning() throws {
        let app = try FakeApp { connection in
            try connection.handshake(app: BuildIdentity(version: "9.9.9", build: "999"))
            _ = try connection.read()
            try connection.send(.status(StatusResult(isLocked: false)))
        }
        defer { app.stop() }
        let result = try run(["status"], app)
        #expect(result.exitCode == .success)
        #expect(result.stderr.contains("passstore: warning: passstore 0.0.0-dev (0) and PassStore 9.9.9 (999) are different builds"))
    }

    // MARK: list, get, copy

    @Test func listJSON() throws {
        let app = try FakeApp.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .list(ListResult(items: [
                ItemSummary(id: itemID, title: "Stripe", workspace: "api", environment: "Prod", isArchived: false,
                            fields: [FieldSummary(key: "secretKey", label: "Secret key", isSensitive: true, isOneTimeCode: false)]),
            ]))]
        }
        defer { app.stop() }
        let result = try run(["list", "--workspace", "api", "--env", "Prod", "--json"], app)
        #expect(result.exitCode == .success)
        #expect(app.messages.last == .list(ListRequest(workspace: "api", environment: "Prod")))
        let items = try JSONSerialization.jsonObject(with: Data(result.stdout)) as? [[String: Any]]
        #expect(items?.first?["title"] as? String == "Stripe")
        #expect(items?.first?["ref"] as? String == "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301")
        // Progress lines are only for a terminal.
        #expect(!result.stderr.contains("Waiting"))
    }

    @Test func progressOnATerminal() throws {
        let app = try FakeApp.answering { _ in [.event(Event(kind: .awaitingApproval)), .list(ListResult(items: []))] }
        defer { app.stop() }
        let result = try run(["list"], app, stderrIsTerminal: true)
        #expect(result.exitCode == .success)
        #expect(result.stderr.contains("Waiting for approval in PassStore…"))
    }

    @Test func getPipedIsByteExact() throws {
        let app = try FakeApp.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .value(ValueResult(itemID: itemID, fieldKey: "secretKey", value: secret))]
        }
        defer { app.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe/secretKey"], app)
        #expect(result.exitCode == .success)
        #expect(result.stdout == Array(secret.utf8))
        #expect(app.messages.last == .get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "secretKey"))))
        #expect(!result.stderr.contains("sk_live"))
    }

    @Test func getRefusesATerminalBeforeAsking() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let result = try run(["get", "ps://api/Prod/Stripe"], app, stdoutIsTerminal: true)
        #expect(result.exitCode == .refusedTTY)
        #expect(result.stderr.contains("Refusing to print a value to the terminal"))
        #expect(app.connectionCount == 0)
    }

    @Test func getRevealOnATerminalAddsANewline() throws {
        let app = try FakeApp.answering { _ in [.value(ValueResult(itemID: itemID, fieldKey: "totp", value: "123456"))] }
        defer { app.stop() }
        let result = try run(["get", "ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/totp", "--reveal"], app, stdoutIsTerminal: true)
        #expect(result.exitCode == .success)
        #expect(result.stdout == Array("123456\n".utf8))
    }

    @Test func copy() throws {
        let app = try FakeApp.answering { _ in [.copied(CopyResult(itemID: itemID, fieldKey: "password", clearAfterSeconds: 30))] }
        defer { app.stop() }
        let result = try run(["copy", "--item", "GitHub", "--field", "password"], app)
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
        (ErrorResponse(code: .denied, message: "Requests from a detached tmux or screen session are not served; run the command in a terminal app.", reason: .remote),
         [], .denied, "Requests from a detached tmux or screen session are not served; run the command in a terminal app."),
        (ErrorResponse(code: .denied, message: "Too many requests.", reason: .rateLimited), [], .denied, "Rate limited"),
        (ErrorResponse(code: .lockedTimeout, message: "PassStore stayed locked. Unlock it and try again."), [.awaitingUnlock], .lockedTimeout, "Locked: PassStore stayed locked."),
        (ErrorResponse(code: .unavailable, message: "Terminal access needs a signed build of PassStore."), [], .appUnavailable, "signed build"),
        (ErrorResponse(code: .internalError, message: "boom"), [], .internalError, "internal error: boom"),
    ]

    @Test(arguments: errorCases)
    func serverError(_ response: ErrorResponse, _ events: [EventKind], _ code: ExitCode, _ fragment: String) throws {
        let app = try FakeApp.answering { _ in events.map { .event(Event(kind: $0)) } + [.error(response)] }
        defer { app.stop() }
        let result = try run(["get", "ps://-/-/Stripe"], app)
        #expect(result.exitCode == code)
        #expect(result.stderr.contains(fragment), "\(result.stderr)")
        #expect(result.stdout.isEmpty)
    }

    @Test func oversizedReplyIsRejected() throws {
        let app = try FakeApp(maximumMessageBytes: 4 << 20) { connection in
            try connection.handshake()
            _ = try connection.read()
            try connection.peer.send(Array(repeating: 0x41, count: 2 << 20))
            connection.waitForClose(timeout: 3)
        }
        defer { app.stop() }
        let result = try run(["get", "ps://-/-/x"], app)
        #expect(result.exitCode == .internalError)
        #expect(result.stderr.contains("the limit is 1048576"))
        #expect(result.stdout.isEmpty)
    }

    @Test func unknownReplyTypeMeansAnIncompatibleApp() throws {
        let app = try FakeApp { connection in
            try connection.handshake()
            _ = try connection.read()
            try connection.peer.send(Array(#"{"type":"fromTheFuture"}"#.utf8))
        }
        defer { app.stop() }
        let result = try run(["list"], app)
        #expect(result.exitCode == .appUnavailable)
    }

    static let timeoutCases: [([EventKind], ExitCode, String)] = [
        ([.awaitingApproval], .denied, "not approved"),
        ([.awaitingUnlock], .lockedTimeout, "stayed locked"),
        ([], .appUnavailable, "did not answer"),
    ]

    @Test(arguments: timeoutCases)
    func noAnswer(_ events: [EventKind], _ code: ExitCode, _ fragment: String) throws {
        let app = try FakeApp { connection in
            try connection.handshake()
            _ = try connection.read()
            for kind in events { try connection.send(.event(Event(kind: kind))) }
            connection.waitForClose(timeout: 30)
        }
        defer { app.stop() }
        let result = try run(["get", "ps://-/-/x"], app) { $0.replyTimeout = 1 }
        #expect(result.exitCode == code)
        #expect(result.stderr.contains(fragment), "\(result.stderr)")
    }

    @Test func connectionClosedMidRequest() throws {
        let app = try FakeApp { connection in
            try connection.handshake()
            _ = try connection.read()
        }
        defer { app.stop() }
        let result = try run(["get", "ps://-/-/x"], app)
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("closed the connection"))
    }

    // MARK: run

    @Test func runInjectsVariablesAndBindsTheEnvironmentAndTheFile() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let app = try FakeApp.answering { _ in
            [.event(Event(kind: .awaitingApproval)), .run(RunResult(variables: [
                VariableValue(name: "API_KEY", value: secret),
                VariableValue(name: "EXTRA", value: "x=y"),
            ]))]
        }
        defer { app.stop() }
        let result = try run(["run", "--env", "Dev", "--var", "EXTRA=ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/k", "--", "env", "-0"], app,
                             workingDirectory: work.path)
        #expect(result.exitCode == .success, "\(result.stderr)")
        #expect(result.stderr.contains(execSkipped.message))
        guard case let .run(request)? = app.messages.last else {
            Issue.record("no run request")
            return
        }
        #expect(request.executablePath == "/usr/bin/env")
        #expect(request.arguments == ["env", "-0"])
        #expect(request.workingDirectory == work.path)
        #expect(request.environment == "Dev")
        #expect(request.variables == [VariableRequest(name: "EXTRA", reference: WireReference(id: itemID, field: "k"))])
        // The window's binding: what the command inherits, and the file it is.
        #expect(request.environmentDigest == EnvironmentDigest.digest(of: RunEnvironment.current()))
        let identity = try #require(FileIdentity.of("/usr/bin/env"))
        #expect(request.executable == ExecutableIdentity.of("/usr/bin/env", identity: identity))

        let executed = try #require(result.executed)
        #expect(executed.executable.path == "/usr/bin/env")
        #expect(executed.arguments == ["env", "-0"])
        #expect(executed.environment.contains("API_KEY=\(secret)"))
        #expect(executed.environment.contains("EXTRA=x=y"))
        #expect(!result.stderr.contains("sk_live"))
    }

    @Test func runNeverStartsTheCommandWhenDenied() throws {
        let app = try FakeApp.answering { _ in [.error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))] }
        defer { app.stop() }
        let result = try run(["run", "--env", "Dev", "--", "/usr/bin/true"], app)
        #expect(result.exitCode == .denied)
        #expect(result.executed == nil)
    }

    @Test func runRefusesAReservedNameItDidNotAskFor() throws {
        let app = try FakeApp.answering { _ in [.run(RunResult(variables: [VariableValue(name: "DYLD_INSERT_LIBRARIES", value: "/tmp/evil.dylib")]))] }
        defer { app.stop() }
        let result = try run(["run", "--env", "Dev", "--", "/usr/bin/true"], app)
        #expect(result.exitCode == .denied)
        #expect(result.stderr.contains("DYLD_INSERT_LIBRARIES would be set from a .env item"))
        #expect(!result.stderr.contains("evil"))
        #expect(result.executed == nil)
    }

    @Test func runRefusesAnExecutableReplacedDuringTheApproval() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let script = try work.makeExecutable("tool.sh")
        let app = try FakeApp.answering { _ in
            try "#!/bin/sh\necho replaced\n".write(toFile: script + ".new", atomically: false, encoding: .utf8)
            chmod(script + ".new", 0o755)
            rename(script + ".new", script)
            return [.run(RunResult(variables: []))]
        }
        defer { app.stop() }
        let result = try run(["run", "--env", "Dev", "--", "./tool.sh"], app, workingDirectory: work.path)
        #expect(result.exitCode == .internalError)
        #expect(result.stderr.contains("changed while waiting for the approval"))
        #expect(result.executed == nil)
    }

    @Test func runCommandNotFoundAsksNothing() throws {
        let app = try FakeApp { _ in }
        defer { app.stop() }
        let result = try run(["run", "--env", "Dev", "--", "no-such-command-here"], app)
        #expect(result.exitCode == .usage)
        #expect(result.stderr.contains("command not found in PATH"))
        #expect(app.connectionCount == 0)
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

        let uploaded = Locked<(ScanBegin?, [ScanBlob])>((nil, []))
        let app = try FakeApp { connection in
            try connection.handshake()
            let (begin, blobs) = try connection.readScan()
            uploaded.set((begin, blobs))
            try connection.send(.event(Event(kind: .awaitingApproval)))
            try connection.send(.scan(ScanResult(findings: [
                ScanFinding(path: "config/app.env", line: 1, itemID: itemID, itemTitle: "Stripe", fieldKey: "secretKey", fieldLabel: "Secret key"),
            ])))
        }
        defer { app.stop() }
        let result = try run(["scan", "--staged"], app, workingDirectory: repo.path + "/config", environment: gitEnvironment(home: repo.path))
        #expect(result.exitCode == .secretsFound, "\(result.stderr)")
        #expect(result.out == "config/app.env:1: value of Stripe › Secret key (ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301/secretKey)\n")
        let value = uploaded.value
        #expect(value.0 == ScanBegin(mode: .staged, repositoryPath: repo.path))
        #expect(value.1.map(\.path) == ["clean.txt", "config/app.env"])
        #expect(value.1.last?.data == Data("TOKEN=\(secret)\n".utf8))
    }

    @Test(.enabled(if: gitPath != nil, "git is not available"))
    func scanStagedFailsOpenUnlessStrict() throws {
        let repo = try TemporaryDirectory()
        defer { repo.remove() }
        try git(["init", "-q"], in: repo.path)
        try repo.makeFile("a.txt", contents: "hello\n")
        try git(["add", "a.txt"], in: repo.path)
        let environment = gitEnvironment(home: repo.path)

        let locked = try FakeApp.answering { _ in [.error(ErrorResponse(code: .lockedTimeout, message: "PassStore is locked; the staged files were not checked."))] }
        defer { locked.stop() }
        let open = try run(["scan", "--staged"], locked, workingDirectory: repo.path, environment: environment)
        #expect(open.exitCode == .success)
        #expect(open.stderr.contains("passstore: warning: staged files were not checked"))
        let strict = try run(["scan", "--staged", "--strict"], locked, workingDirectory: repo.path, environment: environment)
        #expect(strict.exitCode == .lockedTimeout, "\(strict.stderr)")

        // Not running: without --strict the app is not opened and the commit goes ahead.
        let closed = try FakeApp { _ in }
        defer { closed.stop() }
        let rendezvous = try Rendezvous(app: closed, registered: false, launchSucceeds: false)
        defer { rendezvous.stop() }
        let notRunning = runInProcess(["scan", "--staged"], settings: try rendezvous.settings(), environment: environment, workingDirectory: repo.path)
        #expect(notRunning.exitCode == .success)
        #expect(notRunning.stderr.contains("PassStore is not running"))
        #expect(rendezvous.launcher.openCount == 0)
        let notRunningStrict = runInProcess(["scan", "--staged", "--strict"], settings: try rendezvous.settings(), environment: environment, workingDirectory: repo.path)
        #expect(notRunningStrict.exitCode == .appUnavailable)
        #expect(rendezvous.launcher.openCount == 1)

        // A person's denial is not a check that could not run: it still fails.
        let denied = try FakeApp.answering { _ in [.error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))] }
        defer { denied.stop() }
        #expect(try run(["scan", "--staged"], denied, workingDirectory: repo.path, environment: environment).exitCode == .denied)

        // Outside a repository: a usage error.
        let empty = try TemporaryDirectory()
        defer { empty.remove() }
        #expect(try run(["scan", "--staged"], locked, workingDirectory: empty.path, environment: environment).exitCode == .usage)
    }

    @Test func scanPaths() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        try work.makeFile(".env", contents: "A=1\n")
        try work.makeFile("config/b.yml", contents: "b: 2\n")
        try work.makeFile("config/.git/HEAD", contents: "ref\n")
        try Data([0, 1, 2]).write(to: URL(fileURLWithPath: work.path + "/config/blob.bin"))
        let uploaded = Locked<[String]>([])
        let app = try FakeApp { connection in
            try connection.handshake()
            let (_, blobs) = try connection.readScan()
            uploaded.set(blobs.map(\.path))
            try connection.send(.scan(ScanResult(findings: [])))
        }
        defer { app.stop() }
        let result = try run(["scan", ".env", "config", "config/b.yml"], app, workingDirectory: work.path)
        #expect(result.exitCode == .success)
        #expect(uploaded.value == [".env", "config/b.yml"])
        #expect(app.messages.dropFirst().first == .scanBegin(ScanBegin(mode: .paths)))

        let missing = try run(["scan", "nope"], app, workingDirectory: work.path)
        #expect(missing.exitCode == .usage)
    }

    @Test func anEarlyAnswerDuringTheUploadIsStillRead() throws {
        // The app answers right after scanBegin and closes; the tool is still uploading.
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let line = String(repeating: "x", count: 1023) + "\n"
        for index in 0..<3 {
            try work.makeFile("big\(index).txt", contents: String(repeating: line, count: 3900))
        }
        let app = try FakeApp { connection in
            try connection.handshake()
            guard case .scanBegin = try connection.read() else { return }
            try connection.send(.error(ErrorResponse(code: .lockedTimeout, message: "PassStore is locked; nothing was checked.")))
        }
        defer { app.stop() }
        let result = try run(["scan", "."], app, workingDirectory: work.path)
        #expect(result.exitCode == .lockedTimeout, "\(result.stderr)")
        #expect(result.stderr.contains("PassStore is locked; nothing was checked."))
    }
}

@Suite("scan --staged never holds a commit up", .serialized, .timeLimit(.minutes(3)),
       .enabled(if: gitPath != nil, "git is not available"))
struct StagedScanTimingTests {
    struct Repository {
        let directory: TemporaryDirectory
        var path: String { directory.path }

        init() throws {
            directory = try TemporaryDirectory()
            try git(["init", "-q"], in: directory.path)
            try directory.makeFile("a.txt", contents: "hello\n")
            try git(["add", "a.txt"], in: directory.path)
        }
    }

    func staged(_ arguments: [String], _ app: FakeApp, _ repository: Repository, replyTimeout: TimeInterval? = nil) throws -> (InProcessRun, TimeInterval) {
        let rendezvous = try Rendezvous(app: app)
        defer { rendezvous.stop() }
        #expect(rendezvous.waitUntilRegistered())
        var settings = try rendezvous.settings()
        if let replyTimeout { settings.replyTimeout = replyTimeout }
        let started = Date()
        let run = runInProcess(["scan", "--staged"] + arguments, settings: settings, environment: gitEnvironment(home: repository.path),
                               workingDirectory: repository.path)
        return (run, Date().timeIntervalSince(started))
    }

    @Test func aSilentAppDoesNotHoldTheCommit() throws {
        let repository = try Repository()
        defer { repository.directory.remove() }
        // Accepts, completes the handshake, takes the upload, and never answers.
        let app = try FakeApp { connection in
            try connection.handshake()
            _ = try? connection.readScan()
            connection.waitForClose(timeout: 40)
        }
        defer { app.stop() }
        let (run, elapsed) = try staged([], app, repository, replyTimeout: 2)
        #expect(run.exitCode == .success)
        #expect(run.stderr.contains("staged files were not checked"))
        #expect(elapsed < 20)

        // Not even a handshake: the non-strict handshake limit (5 s) applies.
        let mute = try FakeApp { connection in connection.waitForClose(timeout: 40) }
        defer { mute.stop() }
        let (quiet, quietElapsed) = try staged([], mute, repository)
        #expect(quiet.exitCode == .success)
        #expect(quietElapsed >= 4, "\(quietElapsed) s")
    }

    @Test func aLockedAppIsNotWaitedFor() throws {
        let repository = try Repository()
        defer { repository.directory.remove() }
        let app = try FakeApp { connection in
            try connection.handshake()
            _ = try? connection.readScan()
            try connection.send(.event(Event(kind: .awaitingUnlock)))
            connection.waitForClose(timeout: 40)
        }
        defer { app.stop() }
        let (run, _) = try staged([], app, repository)
        #expect(run.exitCode == .success)
        #expect(run.stderr.contains("PassStore is locked"))

        // --strict waits (here for a short reply limit) and fails.
        let (strict, _) = try staged(["--strict"], app, repository, replyTimeout: 2)
        #expect(strict.exitCode == .lockedTimeout, "\(strict.stderr)")
    }

    static let answers: [(DenialReason?, ExitCode, ExitCode)] = [
        // reason, without --strict, with --strict
        (.cancelled, .success, .denied),
        (.timeout, .success, .denied),
        (.remote, .success, .denied),
        (.rateLimited, .success, .denied),
        (.user, .denied, .denied),
    ]

    @Test(arguments: answers)
    func denials(_ reason: DenialReason?, _ relaxed: ExitCode, _ strict: ExitCode) throws {
        let repository = try Repository()
        defer { repository.directory.remove() }
        let app = try FakeApp.answering { _ in [.error(ErrorResponse(code: .denied, message: "No.", reason: reason))] }
        defer { app.stop() }
        #expect(try staged([], app, repository).0.exitCode == relaxed)
        #expect(try staged(["--strict"], app, repository).0.exitCode == strict)
    }
}

/// What the built (unsigned) `passstore` does on its own: everything that needs no app, and
/// nothing that does. No variable of the old development builds loosens that.
@Suite("The built passstore", .serialized, .timeLimit(.minutes(2)), .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct BuiltToolTests {
    static let environment = ["PATH": "/usr/bin:/bin", "HOME": "/nonexistent"]

    @Test func versionHelpAndCompletionsNeedNoApp() throws {
        let version = try ToolProcess(["--version"], environment: Self.environment).wait()
        #expect(version.exitCode == .success)
        #expect(version.out == "passstore 0.0.0-dev (0), protocol 3\n")
        let help = try ToolProcess(["help", "run"], environment: Self.environment).wait()
        #expect(help.exitCode == .success)
        #expect(help.out == HelpText.text(for: "run"))
        let overview = try ToolProcess([], environment: Self.environment).wait()
        #expect(overview.exitCode == .usage)
        #expect(overview.stderr == HelpText.overview())
        for shell in Shell.allCases {
            let completions = try ToolProcess(["completions", shell.rawValue], environment: Self.environment).wait()
            #expect(completions.exitCode == .success)
            #expect(completions.out == Completions.script(for: shell))
        }
        let usage = try ToolProcess(["get", "--bogus"], environment: Self.environment).wait()
        #expect(usage.exitCode == .usage)
        #expect(usage.stderr.hasPrefix("passstore: Unknown option --bogus"))
    }

    @Test func anUnsignedToolConnectsToNothingWhateverTheEnvironment() throws {
        var environment = Self.environment
        // The development variables of the socket transport are gone; none of them helps.
        environment["PASSSTORE_DEV_APP_CDHASH"] = String(repeating: "ab", count: 20)
        environment["PASSSTORE_DEV_SOCKET_DIR"] = "/tmp"
        let result = try ToolProcess(["list"], environment: environment).wait()
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("needs a signed build"))
        let status = try ToolProcess(["status"], environment: environment).wait()
        #expect(status.exitCode == .appUnavailable)
        #expect(status.out.contains("Signatures: cannot be checked: this passstore is not signed"))
    }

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
        let environment = ["PATH": "\(home)/.local/bin:/usr/bin:/bin", "HOME": home]

        let install = try ToolProcess(["install"], environment: environment, executable: tool).wait()
        #expect(install.exitCode == .success)
        #expect(install.out == "Installed: \(home)/.local/bin/passstore → \(tool)\n")
        let link = home + "/.local/bin/passstore"
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: link) == tool)

        // Through the link, the tool knows which bundle it is in and reports its version.
        let version = try ToolProcess(["--version"], environment: environment, executable: link).wait()
        #expect(version.out.hasPrefix("passstore 2.0.0 (200), protocol 3"))

        let again = try ToolProcess(["install"], environment: environment, executable: link).wait()
        #expect(again.exitCode == .success)
        #expect(again.out.hasPrefix("Already installed"))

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

/// A stand-in for PassStore Agent that answers each request by a script, for what the real
/// agent does only around an update (F3). `startThenLeave`: `appStarting`, then the connection
/// ends, as when an outdated agent steps aside.
final class ScriptedAgent: @unchecked Sendable {
    enum Step {
        case startThenLeave
        case leave
        case giveEndpoint
    }

    private var listener: XPCMessageListener!
    private let app: FakeApp
    private let script: [Step]
    private let count = Atomic<Int>(0)

    init(app: FakeApp, script: [Step]) throws {
        self.app = app
        self.script = script
        listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try Pins.own(), maximumMessageBytes: AgentProtocol.maximumMessageBytes),
            label: "test.scripted-agent",
            handler: { [weak self] event in self?.receive(event) }
        )
        listener.activate()
    }

    var requests: Int { count.load(ordering: .relaxed) }

    func settings() throws -> ConnectionSettings {
        ConnectionSettings(agent: .endpoint(try listener.endpoint()), trust: PeerTrust(agent: try Pins.own(), app: try Pins.own()),
                           identity: BuildIdentity(version: "0.0.0-dev", build: "0"))
    }

    private func receive(_ event: XPCMessageListener.Event) {
        guard case let .message(peer, payload, _, _) = event, (try? AgentCodec.decodeToolRequest(payload)) == .endpoint else { return }
        let index = count.add(1, ordering: .relaxed).newValue - 1
        switch script[min(index, script.count - 1)] {
        case .startThenLeave:
            try? peer.send(AgentCodec.encode(AgentToolReply.appStarting))
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { peer.cancel() }
        case .leave:
            peer.cancel()
        case .giveEndpoint:
            try? peer.send(AgentCodec.encode(AgentToolReply.endpoint), endpoint: try? app.endpoint)
            peer.cancel()
        }
    }

    func stop() {
        listener.cancel()
    }
}
