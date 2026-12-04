import Darwin
import Foundation
import PassStoreIPC

/// The `passstore` command-line tool.
public enum PassStoreTool {
    /// Runs the tool for this process and exits.
    public static func main() -> Never {
        let console = Console.standard()
        let environment = ProcessInfo.processInfo.environment
        let tool = ToolContext(
            console: console,
            environment: environment,
            location: .current(),
            overrides: DevelopmentOverrides.from(environment: environment),
            workingDirectory: FileManager.default.currentDirectoryPath
        )
        var code = tool.run(Array(CommandLine.arguments.dropFirst()))
        if code == .success, let out = console.out as? FileDescriptorSink, out.failed {
            code = .internalError
        }
        exit(code.rawValue)
    }
}

/// One invocation: its streams, environment and location.
public struct ToolContext {
    public var console: Console
    public var environment: [String: String]
    public var location: ToolLocation
    public var overrides: DevelopmentOverrides
    public var workingDirectory: String

    public init(console: Console, environment: [String: String], location: ToolLocation, overrides: DevelopmentOverrides, workingDirectory: String) {
        self.console = console
        self.environment = environment
        self.location = location
        self.overrides = overrides
        self.workingDirectory = workingDirectory
    }

    public func run(_ arguments: [String]) -> ExitCode {
        do {
            return try execute(try CommandParser.parse(arguments))
        } catch let failure as CLIFailure {
            console.report(failure)
            return failure.exitCode
        } catch {
            console.error("passstore: \(error)")
            return .internalError
        }
    }

    func execute(_ command: Command) throws -> ExitCode {
        switch command {
        case .overview:
            console.err.write(Array(HelpText.overview().utf8))
            return .usage
        case let .help(topic):
            let text = topic.flatMap(HelpText.text(for:)) ?? HelpText.overview()
            console.out.write(Array(text.utf8))
            return .success
        case .version:
            let identity = BuildInfo.identity(for: location)
            var line = "passstore \(identity.version) (\(identity.build)), protocol \(ProtocolVersion.current)"
            if BuildInfo.isDevelopmentBuild { line += ", development build" }
            console.print(line)
            return .success
        case .completions(let shell):
            console.out.write(Array(Completions.script(for: shell).utf8))
            return .success
        case let .install(directory, force):
            return report(installer().install(into: directory, force: force))
        case let .uninstall(directory):
            return report(installer().uninstall(from: directory))
        case .status:
            return try status()
        case let .list(request, json):
            let result = try perform([.list(request)])
            guard case let .list(list) = result else { throw unexpected() }
            console.out.write(Array(try ListOutput.render(list, json: json, stdoutIsTerminal: console.stdoutIsTerminal).utf8))
            return .success
        case let .get(request, reveal, json):
            // Refuse before asking for an approval that could not be used.
            if console.stdoutIsTerminal, !reveal {
                _ = try ValueOutput.render(ValueResult(itemID: UUID(), fieldKey: "", value: ""), stdoutIsTerminal: true, reveal: false, json: json)
            }
            let result = try perform([.get(request)])
            guard case let .value(value) = result else { throw unexpected() }
            var bytes = try ValueOutput.render(value, stdoutIsTerminal: console.stdoutIsTerminal, reveal: reveal, json: json)
            console.out.write(bytes)
            bytes.withUnsafeMutableBytes { if let base = $0.baseAddress { memset_s(base, $0.count, 0, $0.count) } }
            return .success
        case let .copy(request):
            let result = try perform([.copy(request)])
            guard case let .copied(copied) = result else { throw unexpected() }
            var line = "Copied to the clipboard by PassStore."
            if let seconds = copied.clearAfterSeconds, seconds > 0 { line += " It clears in \(seconds) seconds." }
            console.error(line)
            return .success
        case let .run(invocation):
            return try run(invocation)
        case let .scanStaged(strict):
            return try scanStaged(strict: strict)
        case let .scanPaths(paths):
            var skips = ScanSkips()
            let inputs = try PathFiles.inputs(paths, workingDirectory: workingDirectory, skips: &skips)
            for warning in skips.warnings { console.warning(warning) }
            return try scan(ScanBegin(mode: .paths), inputs: inputs)
        }
    }

    // MARK: Connection

    func settings() -> ConnectionSettings {
        let address = overrides.socketDirectory.map { SocketAddress.development(directory: $0) }
            ?? SocketAddress.app(homeDirectory: SocketAddress.realHomeDirectory())
        let trust = ServerTrust.resolve(
            ownIdentity: CodeSigning.ownIdentity(),
            pinSetting: overrides.appCDHash,
            enclosingAppBundle: location.enclosingAppBundle
        )
        var settings = ConnectionSettings(address: address, trust: trust, identity: BuildInfo.identity(for: location))
        if let timeout = overrides.replyTimeout { settings.replyTimeout = timeout }
        return settings
    }

    /// Connects, opening PassStore first if it is not running and this tool is inside it.
    func openSession(_ settings: ConnectionSettings, launch: Bool) throws(CLIFailure) -> Session {
        let warn: (String) -> Void = { console.warning($0) }
        do {
            return try Session.open(settings, onWarning: warn)
        } catch let failure where failure == Session.notListening {
            if let directory = overrides.socketDirectory {
                throw CLIFailure(.appUnavailable, "PassStore is not running: nothing listens on \(TerminalText.clean(directory, limit: 300))/\(SocketLocation.cliSocketName).")
            }
            if AppLauncher.isPassStoreRunning() {
                throw CLIFailure(.appUnavailable, "PassStore is running, but its terminal access is off.", details: ["Turn on terminal access in PassStore's settings, then run the command again."])
            }
            guard launch, let bundle = location.enclosingAppBundle, AppLauncher.isPassStoreBundle(bundle) else {
                throw CLIFailure(.appUnavailable, "PassStore is not running.", details: ["Open PassStore (with terminal access turned on in its settings), then run the command again."])
            }
            console.progress("Opening PassStore…")
            guard AppLauncher.open(bundle) else {
                throw CLIFailure(.appUnavailable, "Could not open \(bundle).")
            }
            let deadline = ContinuousClock.now + .seconds(10)
            while ContinuousClock.now < deadline {
                usleep(250_000)
                if let session = try? Session.open(settings, onWarning: warn) { return session }
            }
            // One last attempt, reporting whatever it says.
            do {
                return try Session.open(settings, onWarning: warn)
            } catch let failure where failure == Session.notListening {
                throw CLIFailure(.appUnavailable, "PassStore did not start serving the terminal within 10 seconds.", details: ["Make sure terminal access is turned on in PassStore's settings."])
            }
        }
    }

    /// Sends a request and returns the app's result, showing progress while it waits.
    ///
    /// `waitsForUnlock: false` gives up as soon as the app says it is waiting for an unlock.
    func perform(
        _ messages: [ClientMessage],
        settings: ConnectionSettings? = nil,
        launch: Bool = true,
        waitsForUnlock: Bool = true
    ) throws(CLIFailure) -> ServerMessage {
        let session = try openSession(settings ?? self.settings(), launch: launch)
        defer { session.close() }
        return try session.request(messages) { kind throws(CLIFailure) in
            switch kind {
            case .awaitingApproval:
                console.progress("Waiting for approval in PassStore…")
            case .awaitingUnlock:
                guard waitsForUnlock else { throw CLIFailure(.lockedTimeout, "PassStore is locked.") }
                console.progress("PassStore is locked: unlock it to continue…")
            default:
                console.progress("Waiting for PassStore…")
            }
        }
    }

    func unexpected() -> CLIFailure {
        CLIFailure(.internalError, "PassStore answered with an unexpected message.")
    }

    // MARK: status

    func status() throws -> ExitCode {
        let settings = settings()
        let identity = settings.identity
        console.print("passstore \(identity.version) (\(identity.build)), protocol \(ProtocolVersion.current)")
        console.print("App signature: \(settings.trust.summary)")
        let inspection = SocketAccess.inspect(settings.address)
        if let directory = inspection.directory { Darwin.close(directory) }
        for line in inspection.lines { console.print(TerminalText.clean(line, limit: 600)) }
        if settings.trust.requirement != nil {
            console.print("  the answering process is re-checked after every message")
        }
        let session: Session
        do {
            session = try openSession(settings, launch: false)
        } catch {
            console.print("PassStore: not available")
            throw error
        }
        defer { session.close() }
        let hello = session.serverHello
        let range = hello.minProto == hello.maxProto ? "\(hello.minProto)" : "\(hello.minProto)–\(hello.maxProto)"
        console.print("PassStore \(TerminalText.clean(hello.appVersion, limit: 64)) (\(TerminalText.clean(hello.appBuild, limit: 64))), protocol \(range)")
        let result = try session.request([.status(StatusRequest())]) { _ in }
        guard case let .status(status) = result else { throw unexpected() }
        console.print("Vault: \(status.isLocked ? "locked" : "unlocked")")
        return .success
    }

    // MARK: run

    func run(_ invocation: RunInvocation) throws -> ExitCode {
        let path = try ExecutableResolver.resolve(invocation.command[0], path: environment["PATH"], workingDirectory: workingDirectory)
        guard let identity = FileIdentity.of(path) else {
            throw CLIFailure.usage("\(TerminalText.clean(path, limit: 200)): cannot be read.", verb: "run")
        }
        let executable = ResolvedExecutable(path: path, identity: identity)
        let result = try perform([.run(invocation.request(executablePath: path, workingDirectory: workingDirectory))])
        guard case let .run(variables) = result else { throw unexpected() }
        let childEnvironment = try RunEnvironment.merge(
            inherited: RunEnvironment.current(),
            vault: variables.variables,
            invocation: invocation
        )
        throw Exec.replaceProcess(with: executable, arguments: invocation.command, environment: childEnvironment)
    }

    // MARK: scan

    /// D10. Without `--strict` this is a pre-commit check that must never hold a commit up:
    /// it does not open PassStore, does not wait for an unlock, gives up after
    /// `StagedScanPolicy.patience`, and lets the commit go ahead (with a warning) whenever the
    /// check could not run. Only a person's explicit denial in PassStore, or a found value,
    /// stops it. `--strict` waits as long as any request and fails whenever the check fails.
    func scanStaged(strict: Bool) throws -> ExitCode {
        do {
            guard let git = StagedFiles.findGit(path: environment["PATH"], workingDirectory: workingDirectory) else {
                throw CLIFailure.usage("git was not found.", verb: "scan")
            }
            var staged = StagedFiles(git: git, workingDirectory: workingDirectory, environment: environment)
            if !strict { staged.timeout = StagedScanPolicy.patience }
            let top = try staged.topLevel()
            var skips = ScanSkips()
            let inputs = try staged.inputs(for: try staged.entries(in: top), top: top, skips: &skips)
            for warning in skips.warnings { console.warning(warning) }
            if strict, !skips.overTotal.isEmpty || skips.unnamable > 0 || skips.tooMany > 0 {
                throw CLIFailure(.internalError, "Not every staged file could be checked (--strict).")
            }
            guard !inputs.isEmpty else { return .success }
            let plan = StagedScanPolicy.connection(strict: strict, base: settings())
            return try scan(ScanBegin(mode: .staged, repositoryPath: top), inputs: inputs,
                            settings: plan.settings, launch: plan.launch, waitsForUnlock: strict)
        } catch let failure as CLIFailure where !strict && StagedScanPolicy.failsOpen(failure) {
            console.warning("staged files were not checked for vault values: \(failure.message)")
            return .success
        }
    }

    func scan(
        _ begin: ScanBegin,
        inputs: [ScanInput],
        settings: ConnectionSettings? = nil,
        launch: Bool = true,
        waitsForUnlock: Bool = true
    ) throws -> ExitCode {
        let result = try perform(ScanUpload.messages(begin, inputs: inputs), settings: settings, launch: launch, waitsForUnlock: waitsForUnlock)
        guard case let .scan(scan) = result else { throw unexpected() }
        guard !scan.findings.isEmpty else {
            console.progress("No vault values found in \(inputs.count) file(s).")
            return .success
        }
        console.out.write(Array(ScanOutput.render(scan).utf8))
        console.error("passstore: \(scan.findings.count) vault value(s) found.")
        return .secretsFound
    }

    // MARK: install

    func installer() -> Installer {
        Installer(
            toolPath: location.executablePath,
            searchPath: environment["PATH"],
            homeDirectory: environment["HOME"].flatMap { $0.hasPrefix("/") ? $0 : nil } ?? SocketAddress.realHomeDirectory(),
            systemDirectory: overrides.systemBinDirectory ?? "/usr/local/bin"
        )
    }

    func report(_ report: Installer.Report) -> ExitCode {
        for line in report.lines { console.print(line) }
        for line in report.warnings { console.error(line) }
        return report.exitCode
    }
}

/// D10: how `scan --staged` connects, and which failures let the commit go ahead.
public enum StagedScanPolicy {
    /// The longest a non-strict check waits for PassStore, git included.
    public static let patience: TimeInterval = 25

    /// Non-strict: never open PassStore, a short handshake, `patience` for the answer.
    /// Strict: like any request.
    public static func connection(strict: Bool, base: ConnectionSettings) -> (settings: ConnectionSettings, launch: Bool) {
        guard !strict else { return (base, true) }
        var settings = base
        settings.handshakeTimeout = min(settings.handshakeTimeout, 5)
        settings.replyTimeout = min(settings.replyTimeout, patience)
        return (settings, false)
    }

    /// Without `--strict`, every failure lets the commit go ahead except a person's explicit
    /// denial in PassStore and a misuse of the command (not in a repository, no git). Locked,
    /// not running, no answer in time, cancelled (PassStore locked or slept during the
    /// approval), refused by policy or for the session, or any error: the check did not run.
    public static func failsOpen(_ failure: CLIFailure) -> Bool {
        switch failure.exitCode {
        case .usage, .success, .secretsFound: false
        case .denied: failure.reason != .user
        default: true
        }
    }
}
