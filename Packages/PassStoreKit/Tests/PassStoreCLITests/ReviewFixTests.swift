import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Testing

/// Binds a listening socket at `path` (kept open by the returned descriptor).
private func listeningSocket(at path: String) throws -> Int32 {
    let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
    var (address, length) = try UnixSocketPath(path).sockaddr()
    let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
    }
    guard bound == 0, listen(descriptor, 4) == 0 else { throw POSIXError(.EADDRINUSE) }
    return descriptor
}

@Suite("Where the socket may be", .serialized)
struct SocketAccessTests {
    func expectRefused(_ address: SocketAddress, uid: uid_t = getuid(), _ fragment: String, sourceLocation: SourceLocation = #_sourceLocation) {
        let inspection = SocketAccess.inspect(address, uid: uid)
        if let directory = inspection.directory { close(directory) }
        guard case let .unsafePath(problem)? = inspection.error else {
            Issue.record("not refused: \(inspection.lines)", sourceLocation: sourceLocation)
            return
        }
        #expect(problem.contains(fragment), "\(problem)", sourceLocation: sourceLocation)
        #expect(inspection.lines.last?.hasPrefix("  refused: ") == true, sourceLocation: sourceLocation)
    }

    @Test func aPrivateFolderAndSocketPass() throws {
        let root = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { root.remove() }
        let listener = try listeningSocket(at: root.path + "/cli.sock")
        defer { close(listener) }
        let inspection = SocketAccess.inspect(.development(directory: root.path))
        #expect(inspection.error == nil)
        let directory = try #require(inspection.directory)
        close(directory)
        #expect(inspection.lines == [
            "Socket: \(root.path)/cli.sock",
            "  folders from \(root.path): yours, not writable by other users, no symbolic links",
            "  cli.sock: a socket, yours, not writable by other users",
        ])
    }

    @Test func theAppLayoutIsWalkedComponentByComponent() throws {
        let root = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { root.remove() }
        let sock = try root.makeDirectory("Library/Containers/app.makio.PassStore/Data/sock")
        let listener = try listeningSocket(at: sock + "/cli.sock")
        defer { close(listener) }
        let address = SocketAddress.app(homeDirectory: root.path)
        #expect(address.path == sock + "/cli.sock")
        let inspection = SocketAccess.inspect(address)
        #expect(inspection.error == nil, "\(inspection.lines)")
        if let directory = inspection.directory { close(directory) }

        // A symbolic link anywhere below the home folder is refused: here "Data".
        let elsewhere = try root.makeDirectory("elsewhere/sock")
        let elsewhereListener = try listeningSocket(at: elsewhere + "/cli.sock")
        defer { close(elsewhereListener) }
        let container = root.path + "/Library/Containers/app.makio.PassStore"
        rename(container + "/Data", container + "/Data.real")
        symlink(root.path + "/elsewhere", container + "/Data")
        expectRefused(address, "Data is a symbolic link")
    }

    @Test func refusals() throws {
        let root = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { root.remove() }
        let socketPath = root.path + "/cli.sock"
        let listener = try listeningSocket(at: socketPath)
        defer { close(listener) }
        let address = SocketAddress.development(directory: root.path)

        // Someone else's folder or socket.
        expectRefused(address, uid: getuid() + 1, "belongs to user \(getuid()), not to you")

        // A folder others can write to.
        chmod(root.path, 0o777)
        expectRefused(address, "can be written by other users (mode 777)")
        chmod(root.path, 0o700)

        // A socket others can write to.
        chmod(socketPath, 0o666)
        expectRefused(address, "cli.sock can be written by other users")
        chmod(socketPath, 0o600)

        // The development directory itself reached through a symbolic link.
        let link = "/tmp/pss-link-\(getpid())"
        symlink(root.path, link)
        defer { unlink(link) }
        expectRefused(.development(directory: link), "is a symbolic link or not a folder")
    }

    @Test func notASocketOrASymlinkToOne() throws {
        let root = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { root.remove() }
        try root.makeFile("cli.sock", contents: "not a socket")
        expectRefused(.development(directory: root.path), "is not a socket")
        unlink(root.path + "/cli.sock")
        let other = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { other.remove() }
        let listener = try listeningSocket(at: other.path + "/s")
        defer { close(listener) }
        symlink(other.path + "/s", root.path + "/cli.sock")
        expectRefused(.development(directory: root.path), "cli.sock is a symbolic link")
    }

    @Test func missingIsNotListening() throws {
        let root = try TemporaryDirectory(prefix: "/tmp/pss.")
        defer { root.remove() }
        #expect(SocketAccess.inspect(.development(directory: root.path)).error == .notListening)
        #expect(SocketAccess.inspect(.app(homeDirectory: root.path)).error == .notListening)
    }
}

@Suite("git for scan --staged", .serialized, .timeLimit(.minutes(1)))
struct StagedGitTests {
    @Test func gitRunsWithTheOverridesAndAReducedEnvironment() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let log = root.path + "/log"
        let fake = try root.makeFile("git", contents: """
        #!/bin/sh
        for argument in "$@"; do printf '%s\\n' "$argument" >> '\(log)'; done
        echo '--' >> '\(log)'
        env | sort > '\(root.path)/env'
        case "$*" in *rev-parse*) echo '\(root.path)';; esac
        exit 0
        """)
        chmod(fake, 0o755)
        let staged = StagedFiles(git: fake, workingDirectory: root.path, environment: [
            "PATH": "/usr/bin:/bin", "HOME": root.path, "GIT_INDEX_FILE": "/repo/.git/index.lock",
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "/tmp/evil",
            "GIT_EXTERNAL_DIFF": "/tmp/evil", "NODE_OPTIONS": "--require /tmp/evil.js",
        ])
        #expect(try staged.topLevel() == root.path)
        #expect(try staged.entries(in: root.path).isEmpty)

        let invocations = try String(contentsOfFile: log, encoding: .utf8).components(separatedBy: "--\n").filter { !$0.isEmpty }
        #expect(invocations.count == 2)
        for invocation in invocations {
            let arguments = invocation.split(separator: "\n").map(String.init)
            #expect(Array(arguments.prefix(StagedFiles.globalOptions.count)) == StagedFiles.globalOptions)
        }
        #expect(StagedFiles.globalOptions.contains("core.fsmonitor=false"))
        #expect(StagedFiles.globalOptions.contains("core.hooksPath=/dev/null"))
        #expect(StagedFiles.globalOptions.contains("--no-optional-locks"))

        let environment = try String(contentsOfFile: root.path + "/env", encoding: .utf8)
        #expect(environment.contains("GIT_INDEX_FILE=/repo/.git/index.lock"))
        #expect(environment.contains("GIT_OPTIONAL_LOCKS=0"))
        #expect(!environment.contains("GIT_CONFIG_"))
        #expect(!environment.contains("GIT_EXTERNAL_DIFF"))
        #expect(!environment.contains("NODE_OPTIONS"))
    }

    @Test func aHangingGitIsKilled() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let fake = try root.makeFile("git", contents: "#!/bin/sh\necho $$ > '\(root.path)/pid'\nexec /bin/sleep 60\n")
        chmod(fake, 0o755)
        var staged = StagedFiles(git: fake, workingDirectory: root.path, environment: ["PATH": "/usr/bin:/bin"])
        staged.timeout = 1
        let started = Date()
        do {
            _ = try staged.topLevel()
            Issue.record("a hanging git was waited for")
        } catch {
            #expect(error.message.contains("did not finish within 1 seconds"))
        }
        #expect(Date().timeIntervalSince(started) < 5)
        let pid = pid_t(try String(contentsOfFile: root.path + "/pid", encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        #expect(pid > 0 && kill(pid, 0) == -1 && errno == ESRCH, "git is still running")
    }
}

@Suite("Scan limits and output")
struct ScanReviewTests {
    @Test func theFileCountIsCapped() {
        var skips = ScanSkips()
        let candidates = (0...ScanLimits.maximumBlobCount).map { (path: "f\($0)", size: 0) }
        let selected = ScanUpload.select(candidates, skips: &skips)
        #expect(selected.count == ScanLimits.maximumBlobCount)
        #expect(skips.tooMany == 1)
        #expect(skips.warnings.contains { $0.contains("40000 files") })
    }

    @Test func pathsCountTowardTheTotalAsTheAppCountsThem() {
        // What the tool selects, the app's accumulator accepts.
        var skips = ScanSkips()
        let longPath = String(repeating: "p", count: 3000)
        let candidates = (0..<12_000).map { (path: "\(longPath)\($0)", size: 0) }
        let selected = ScanUpload.select(candidates, skips: &skips)
        #expect(!skips.overTotal.isEmpty)
        var accumulator = ScanUploadAccumulator()
        for path in selected {
            #expect(throws: Never.self) { try accumulator.add(ScanChunk(path: path, data: Data(), last: true)) }
        }
    }

    @Test func anonymousFindings() {
        let nilID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
        let output = ScanOutput.render(ScanResult(findings: [
            ScanFinding(path: "config/app.env", line: 3, itemID: nilID, itemTitle: "a secret stored in PassStore", fieldKey: "", fieldLabel: ""),
            ScanFinding(path: "x\u{1B}[2J", line: 1, itemID: nilID, itemTitle: "", fieldKey: "", fieldLabel: ""),
        ]))
        #expect(output == "config/app.env:3: a secret stored in PassStore\nx\u{FFFD}[2J:1: a secret stored in PassStore\n")
    }
}

@Suite("Review fixes against a fake PassStore", .serialized, .timeLimit(.minutes(3)),
       .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct ReviewIntegrationTests {
    @Test func statusShowsEveryCheck() throws {
        let server = try FakeServer.answering { _ in [.status(StatusResult(isLocked: false))] }
        defer { server.stop() }
        let result = try ToolProcess(["status"], environment: server.environment()).wait()
        #expect(result.exitCode == .success)
        #expect(result.out.contains("Socket: \(server.directory.path)/cli.sock"))
        #expect(result.out.contains("  folders from \(server.directory.path): yours, not writable by other users, no symbolic links"))
        #expect(result.out.contains("  cli.sock: a socket, yours, not writable by other users"))
        #expect(result.out.contains("  the answering process is re-checked after every message"))
    }

    @Test func anUnsafeSocketFolderIsRefusedBeforeConnecting() throws {
        let server = try FakeServer { connection in _ = try? connection.read(timeout: 2) }
        defer {
            chmod(server.directory.path, 0o700)
            server.stop()
        }
        chmod(server.directory.path, 0o777)
        let result = try ToolProcess(["list"], environment: server.environment()).wait()
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("Refusing to connect: \(server.directory.path) can be written by other users"))
        #expect(server.messages.isEmpty)
        let status = try ToolProcess(["status"], environment: server.environment()).wait()
        #expect(status.exitCode == .appUnavailable)
        #expect(status.out.contains("  refused: \(server.directory.path) can be written by other users"))
    }

    @Test func anEarlyAnswerDuringTheUploadIsStillRead() throws {
        // The app answers right after scanBegin and closes; the tool is still uploading.
        let work = try TemporaryDirectory()
        defer { work.remove() }
        let line = String(repeating: "x", count: 1023) + "\n"
        for index in 0..<3 {
            try work.makeFile("big\(index).txt", contents: String(repeating: line, count: 3900))
        }
        let server = try FakeServer { connection in
            try connection.handshake()
            guard case .scanBegin = try connection.read() else { return }
            try connection.send(.error(ErrorResponse(code: .lockedTimeout, message: "PassStore is locked; nothing was checked.")))
            shutdown(connection.descriptor, SHUT_RDWR)
        }
        defer { server.stop() }
        let result = try ToolProcess(["scan", "."], environment: server.environment(), workingDirectory: work.path).wait()
        #expect(result.exitCode == .lockedTimeout, "\(result.stderr)")
        #expect(result.stderr.contains("PassStore is locked; nothing was checked."))
    }
}

@Suite("scan --staged never holds a commit up", .serialized, .timeLimit(.minutes(3)),
       .enabled(if: BuiltTool.path != nil && gitPath != nil, "needs the built tool and git"))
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

    func staged(_ arguments: [String], _ server: FakeServer, _ repository: Repository, _ extra: [String: String] = [:]) throws -> (ToolRun, TimeInterval) {
        var environment = server.environment(["PATH": gitEnvironment(home: repository.path)["PATH"]!])
        environment.merge(extra) { _, new in new }
        let started = Date()
        let run = try ToolProcess(["scan", "--staged"] + arguments, environment: environment, workingDirectory: repository.path).wait(timeout: 60)
        return (run, Date().timeIntervalSince(started))
    }

    @Test func aSilentAppDoesNotHoldTheCommit() throws {
        let repository = try Repository()
        defer { repository.directory.remove() }
        // Accepts, completes the handshake, takes the upload, and never answers.
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try? connection.readScan()
            connection.waitForClose(timeout: 40)
        }
        defer { server.stop() }
        let (run, elapsed) = try staged([], server, repository, ["PASSSTORE_DEV_REPLY_TIMEOUT": "2"])
        #expect(run.exitCode == .success)
        #expect(run.stderr.contains("staged files were not checked"))
        #expect(elapsed < 10)

        // Not even a handshake: the non-strict handshake limit (5 s) applies.
        // Reads whatever comes and never answers, until the tool hangs up.
        let mute = try FakeServer { connection in
            while (try? connection.read(timeout: 40)) != nil {}
        }
        defer { mute.stop() }
        let (quiet, quietElapsed) = try staged([], mute, repository)
        #expect(quiet.exitCode == .success)
        #expect(quietElapsed >= 4 && quietElapsed < 15, "\(quietElapsed) s")
    }

    @Test func aLockedAppIsNotWaitedFor() throws {
        let repository = try Repository()
        defer { repository.directory.remove() }
        let server = try FakeServer { connection in
            try connection.handshake()
            _ = try? connection.readScan()
            try connection.send(.event(Event(kind: .awaitingUnlock)))
            connection.waitForClose(timeout: 40)
        }
        defer { server.stop() }
        let (run, elapsed) = try staged([], server, repository)
        #expect(run.exitCode == .success)
        #expect(run.stderr.contains("PassStore is locked"))
        #expect(elapsed < 5)

        // --strict waits (here for the development reply limit) and fails.
        let (strict, _) = try staged(["--strict"], server, repository, ["PASSSTORE_DEV_REPLY_TIMEOUT": "2"])
        #expect(strict.exitCode == .lockedTimeout)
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
        let server = try FakeServer.answering { _ in [.error(ErrorResponse(code: .denied, message: "No.", reason: reason))] }
        defer { server.stop() }
        #expect(try staged([], server, repository).0.exitCode == relaxed)
        #expect(try staged(["--strict"], server, repository).0.exitCode == strict)
    }
}

/// The descriptor numbers `/dev/fd` lists in a child, from `ls /dev/fd` output.
private func descriptorNumbers(_ listing: String) -> Set<Int> {
    Set(listing.split(whereSeparator: \.isWhitespace).compactMap { Int($0) })
}

@Suite("Children inherit no descriptors", .serialized, .timeLimit(.minutes(1)))
struct DescriptorInheritanceTests {
    /// A socket pair left inheritable on purpose, standing in for anything this process has
    /// open (the connection to PassStore above all).
    /// At descriptor 200 and above, so they cannot be mistaken for what the child opens.
    static func leakedSockets() -> (Int32, Int32) {
        var pair: [Int32] = [-1, -1]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &pair)
        let a = fcntl(pair[0], F_DUPFD, 200)
        let b = fcntl(pair[1], F_DUPFD, 200)
        close(pair[0])
        close(pair[1])
        _ = fcntl(a, F_SETFD, 0)
        _ = fcntl(b, F_SETFD, 0)
        return (a, b)
    }

    /// What `ls /dev/fd` lists in a child that inherited nothing: its three streams and the two
    /// descriptors ls itself opens to read the directory.
    static let baseline: Set<Int> = [0, 1, 2, 3, 4]

    @Test func aSpawnedChildSeesOnlyItsStandardStreams() throws {
        let (a, b) = Self.leakedSockets()
        defer { close(a); close(b) }
        let child = try ChildProcess.spawn("/bin/ls", arguments: ["/dev/fd"], environment: [:], captureOutput: true)
        let output = String(decoding: ChildProcess.readAll(try #require(child.output)), as: UTF8.self)
        close(child.output!)
        #expect(child.wait(timeout: 10).map(ChildProcess.exitCode) == 0)
        let numbers = descriptorNumbers(output)
        #expect(a >= 200 && b >= 200)
        #expect(numbers.isSubset(of: Self.baseline), "\(numbers)")
        #expect(!numbers.contains(Int(a)) && !numbers.contains(Int(b)))
    }

    @Test func gitSeesOnlyItsStandardStreams() throws {
        let (a, b) = Self.leakedSockets()
        defer { close(a); close(b) }
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let fake = try root.makeFile("git", contents: "#!/bin/sh\n/bin/ls /dev/fd > '\(root.path)/fds'\necho '\(root.path)'\n")
        chmod(fake, 0o755)
        #expect(try StagedFiles(git: fake, workingDirectory: root.path, environment: ["PATH": "/usr/bin:/bin"]).topLevel() == root.path)
        let numbers = descriptorNumbers(try String(contentsOfFile: root.path + "/fds", encoding: .utf8))
        #expect(numbers.isSubset(of: Self.baseline), "\(numbers)")
        #expect(!numbers.contains(Int(a)) && !numbers.contains(Int(b)))
    }
}

@Suite("run hands the command no connection", .serialized, .timeLimit(.minutes(1)),
       .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct RunDescriptorTests {
    @Test func theCommandHasNoSocketOpen() throws {
        let server = try FakeServer.answering { _ in [.run(RunResult(variables: [VariableValue(name: "A", value: "1")]))] }
        defer { server.stop() }
        // exec, so lsof examines the very process passstore became: every descriptor, with
        // its type.
        let result = try ToolProcess(["run", "--env", "Dev", "--", "/bin/sh", "-c", "exec /usr/sbin/lsof -nP -p $$ -F ft"],
                                     environment: server.environment()).wait()
        #expect(result.exitCode == .success, "\(result.stderr)")
        let lines = result.out.split(separator: "\n")
        #expect(lines.contains("f1") && lines.contains("f2"), "lsof did not list the descriptors: \(result.out)")
        #expect(!lines.contains("tunix"), "the command inherited a UNIX socket: \(result.out)")
        #expect(server.messages.count == 2, "the request did reach the fake app")
    }
}

@Suite("Protocol 2: the app speaks first", .serialized, .timeLimit(.minutes(1)),
       .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct ChallengeTests {
    @Test func theToolWritesNothingBeforeTheChallengeAndEchoesItEverywhere() throws {
        let work = try TemporaryDirectory()
        defer { work.remove() }
        // Several chunks: every one must carry the challenge.
        try work.makeFile("big.txt", contents: String(repeating: String(repeating: "y", count: 1023) + "\n", count: 1500))
        try work.makeFile("small.txt", contents: "z\n")
        let silentBeforeChallenge = Locked(false)
        let server = try FakeServer(speaksFirst: false) { connection in
            var poller = pollfd(fd: connection.descriptor, events: Int16(POLLIN), revents: 0)
            silentBeforeChallenge.set(poll(&poller, 1, 300) == 0)
            try connection.sendChallenge()
            try connection.handshake(challengeSent: true)
            _ = try connection.readScan()
            try connection.send(.scan(ScanResult(findings: [])))
        }
        defer { server.stop() }
        let result = try ToolProcess(["scan", "."], environment: server.environment(), workingDirectory: work.path).wait()
        #expect(result.exitCode == .success, "\(result.stderr)")
        #expect(silentBeforeChallenge.value, "the tool wrote before the app's challenge")
        #expect(server.messages.count >= 5)
        #expect(server.messagesWithoutChallenge == 0)
        #expect(server.connectionsWithEarlyBytes == 0)
    }

    @Test func anAppThatDoesNotSpeakFirstIsTooOld() throws {
        let server = try FakeServer(speaksFirst: false) { connection in
            try connection.send(.hello(ServerHello(proto: 1, appVersion: "1", appBuild: "1", minProto: 1, maxProto: 1)))
            while (try? connection.read(timeout: 5)) != nil {}
        }
        defer { server.stop() }
        let result = try ToolProcess(["list"], environment: server.environment()).wait()
        #expect(result.exitCode == .appUnavailable)
        #expect(result.stderr.contains("older protocol"))
        #expect(server.messages.isEmpty)
    }

    @Test func theAppsReasonForARefusedSetupIsShownVerbatim() throws {
        let reason = "Requests from a detached tmux or screen session are not served; run the command in a terminal app."
        let server = try FakeServer.answering { _ in [.error(ErrorResponse(code: .denied, message: reason, reason: .remote))] }
        defer { server.stop() }
        let result = try ToolProcess(["list"], environment: server.environment()).wait()
        #expect(result.exitCode == .denied)
        #expect(result.stderr.contains(reason))
    }
}

final class Locked<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value { lock.withLock { stored } }
    func set(_ value: Value) { lock.withLock { stored = value } }
}
