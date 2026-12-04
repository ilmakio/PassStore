import Darwin
import Foundation
import PassStoreIPC
import Testing

/// A listening `AF_UNIX` socket in a fresh `/tmp` directory (short, because of `sun_path`).
/// Removed on `close()`.
final class TemporarySocket {
    let directory: String
    let path: String
    let descriptor: Int32

    init() throws {
        var template = Array("/tmp/psk.XXXXXX".utf8CString)
        guard let created = mkdtemp(&template) else { throw POSIXError(.EIO) }
        directory = String(cString: created)
        path = directory + "/s"
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw POSIXError(.EIO) }
        var (address, length) = try UnixSocketPath(path).sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, length) }
        }
        guard bound == 0, listen(descriptor, 8) == 0 else { throw POSIXError(.EADDRINUSE) }
    }

    /// Waits up to `timeout` seconds for a connection.
    func accept(timeout: Int32 = 10) throws -> Int32 {
        var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        guard poll(&poller, 1, timeout * 1000) == 1 else { throw POSIXError(.ETIMEDOUT) }
        let connection = Darwin.accept(descriptor, nil, nil)
        guard connection >= 0 else { throw POSIXError(.EIO) }
        return connection
    }

    func close() {
        Darwin.close(descriptor)
        unlink(path)
        rmdir(directory)
    }
}

/// A short-lived child process whose stdin is a pipe the test holds open.
final class Child {
    let process = Process()
    let input = Pipe()

    init(_ executable: String, _ arguments: [String], workingDirectory: String? = nil) throws {
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        if let workingDirectory { process.currentDirectoryURL = URL(fileURLWithPath: workingDirectory) }
        try process.run()
    }

    var pid: pid_t { process.processIdentifier }

    func send(_ text: String) {
        input.fileHandleForWriting.write(Data(text.utf8))
    }

    /// Closes stdin, then terminates the child if it is still running after a grace period, and
    /// reaps it.
    func stop() {
        try? input.fileHandleForWriting.close()
        let deadline = Date().addingTimeInterval(3)
        while process.isRunning, Date() < deadline { usleep(20_000) }
        if process.isRunning { process.terminate() }
        process.waitUntilExit()
    }
}

/// `true` when this process has a controlling terminal (independent of libproc).
func hasControllingTerminal() -> Bool {
    let descriptor = open("/dev/tty", O_RDONLY | O_NOCTTY)
    guard descriptor >= 0 else { return false }
    close(descriptor)
    return true
}

func realPath(_ path: String) -> String {
    guard let resolved = realpath(path, nil) else { return path }
    defer { free(resolved) }
    return String(cString: resolved)
}

/// Builds `PeerDescription` values for table tests.
enum PeerFixture {
    static let start = ProcessStartTime(seconds: 1_800_000_000, microseconds: 0)

    static func ancestor(_ pid: pid_t, _ path: String?, terminal: ControllingTerminal = .none, offset: UInt64 = 0, verified: Bool = true, running: Bool = true) -> AncestorProcess {
        let startTime = ProcessStartTime(seconds: start.seconds - offset, microseconds: 0)
        return AncestorProcess(
            pid: pid,
            executablePath: path.map { .observed($0) } ?? .notDetermined(.permissionDenied),
            startTime: startTime,
            terminal: terminal,
            codeIdentity: path.map { appIdentity(for: $0, verified: verified) } ?? .notDetermined(.notInspected),
            application: path.map { appFacts(for: $0, startTime: startTime, running: running) } ?? .notDetermined(.notInspected)
        )
    }

    /// What a signed app reports. App-shaped ancestors get it unless `verified` is false (a
    /// fake `.app` someone put in a cache folder).
    /// What the app registry reports: a regular app launched from its own bundle when the
    /// process started, unless `running` is false (its binary run as a tool, or a helper).
    static func appFacts(for path: String, startTime: ProcessStartTime, running: Bool) -> Observed<ApplicationFacts> {
        guard running, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) else { return .notDetermined(.notInspected) }
        return .observed(ApplicationFacts(isRegularApplication: true, bundlePath: bundle, launchTime: startTime))
    }

    static func appIdentity(for path: String, verified: Bool) -> Observed<CodeIdentity> {
        guard OriginClassifier.isApplicationMainExecutable(path) else { return .notDetermined(.notInspected) }
        let isApple = path.hasPrefix("/System/")
        return .observed(CodeIdentity(
            signingIdentifier: isApple ? "com.apple.Terminal" : "com.example.app",
            teamIdentifier: isApple || !verified ? nil : "ABCDE12345",
            validityError: nil,
            anchor: verified ? (isApple ? .apple : .developerTeam) : .adHoc,
            isPlatformBinary: isApple, isHardenedRuntime: true, cdhash: Data(count: 20)
        ))
    }


    static func peer(
        path: String? = "/Applications/PassStore.app/Contents/Helpers/passstore",
        terminal: Observed<ControllingTerminal> = .observed(.device(0x1000003, name: "ttys003")),
        ancestors: [AncestorProcess],
        end: AncestryEnd = .reachedLaunchd,
        identity: Observed<CodeIdentity> = .notDetermined(.notInspected),
        workingDirectory: Observed<String> = .observed("/Users/example/code/api"),
        euid: uid_t = getuid()
    ) -> PeerDescription {
        PeerDescription(
            pid: 900,
            pidVersion: 77,
            euid: euid,
            executablePath: path.map { .observed($0) } ?? .notDetermined(.permissionDenied),
            codeIdentity: identity,
            startTime: .observed(start),
            terminal: terminal,
            workingDirectory: workingDirectory,
            ancestors: ancestors,
            ancestryEnd: end
        )
    }

    static let tty = ControllingTerminal.device(0x1000003, name: "ttys003")
    static let launchd = ancestor(1, "/sbin/launchd", offset: 100_000)
    static let terminalApp = ancestor(500, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", offset: 5000)

    /// passstore ← zsh ← login ← Terminal ← launchd, all on ttys003 below Terminal.
    static func localTerminal() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/bin/zsh", terminal: tty, offset: 10),
            ancestor(700, "/usr/bin/login", terminal: tty, offset: 11),
            terminalApp,
            launchd,
        ])
    }
}
