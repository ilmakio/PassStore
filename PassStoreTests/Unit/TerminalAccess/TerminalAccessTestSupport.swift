import AppKit
import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
@testable import PassStore

// MARK: - Fakes for the server

struct FixedDescriber: IPCPeerDescribing {
    var peer: PeerDescription = PeerFixture.localTerminal()
    func describe(_ token: PeerAuditToken) -> PeerDescription { peer }
}

/// Every connection from a new pty of the same terminal app: a new session each time, one app.
final class NewPtyPerConnectionDescriber: IPCPeerDescribing, @unchecked Sendable {
    private let lock = NSLock()
    private var next: UInt32 = 0

    func describe(_ token: PeerAuditToken) -> PeerDescription {
        let device = lock.withLock { () -> UInt32 in next += 1; return 0x1000100 + next }
        let tty = ControllingTerminal.device(device, name: "ttys\(device)")
        return PeerFixture.peer(ancestors: [
            PeerFixture.ancestor(800 + pid_t(device & 0xFF), "/usr/bin/script", terminal: tty, offset: 10),
            PeerFixture.ancestor(500, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", offset: 5000),
            PeerFixture.ancestor(1, "/sbin/launchd", offset: 100_000),
        ], terminal: tty)
    }
}

// MARK: - Swift's cooperative pool

/// Whether the calling thread is one of Swift's cooperative pool. Nothing that waits on other
/// work may run there: the pool has one thread per core (three on the CI runner), and once
/// every one of them waits, nothing async runs any more, including what they wait for. That
/// stopped whole CI runs until the job was cancelled (`BlockingWork`).
func isOnCooperativePool() -> Bool {
    String(cString: __dispatch_queue_get_label(nil)).hasSuffix(".cooperative")
}

/// Accepts and describes every requester, and records how many of those calls ran on Swift's
/// cooperative pool. `record()` counts any other call the same way.
final class PoolRecordingPeerChecks: IPCPeerVerifying, IPCPeerDescribing, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    private var callsOnPool = 0

    var callCount: Int { lock.withLock { calls } }
    var callsOnCooperativePool: Int { lock.withLock { callsOnPool } }

    func verify(_ token: PeerAuditToken) -> PeerRequirementResult {
        record()
        return .satisfied
    }

    func describe(_ token: PeerAuditToken) -> PeerDescription {
        record()
        return PeerFixture.localTerminal()
    }

    func record() {
        let onPool = isOnCooperativePool()
        lock.withLock {
            calls += 1
            if onPool { callsOnPool += 1 }
        }
    }
}

/// Answers with `response`, or holds every request until it is released or cancelled.
@MainActor
final class ScriptedHandler: IPCRequestHandling {
    var response: ServerMessage = .status(StatusResult(isLocked: false))
    var holdsRequests = false
    private(set) var requests: [IPCRequest] = []
    private(set) var cancelled: [IPCConnectionID] = []
    private var held: [IPCConnectionID: CheckedContinuation<Void, Never>] = [:]

    var heldCount: Int { held.count }

    /// The context of every request handed over, in order.
    private(set) var contexts: [IPCRequestContext] = []

    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage {
        requests.append(request)
        contexts.append(context)
        if holdsRequests {
            context.sendEvent(.awaitingApproval)
            await withCheckedContinuation { held[context.connection] = $0 }
        }
        return response
    }

    func cancel(_ connection: IPCConnectionID) {
        cancelled.append(connection)
        held.removeValue(forKey: connection)?.resume()
    }

    /// The answer to every `scanBegin` before its upload, if any.
    var preflightAnswer: ServerMessage?
    private(set) var preflights = 0
    private(set) var finished: [IPCConnectionID] = []

    func preflightScan(_ begin: ScanBegin, context: IPCRequestContext) -> ServerMessage? {
        preflights += 1
        return preflightAnswer
    }

    func connectionFinished(_ connection: IPCConnectionID) {
        finished.append(connection)
    }

    private(set) var brokenBindings: [(connection: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?)] = []
    private(set) var refusals: [(connection: IPCConnectionID, observed: PeerDescription?, reason: String)] = []

    func connectionRefused(_ connection: IPCConnectionID, observed: PeerDescription?, reason: String) {
        refusals.append((connection, observed, reason))
    }

    func peerBindingBroken(_ connection: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?) {
        brokenBindings.append((connection, inspected, current, verb))
        // Like `VaultAccessService`: whatever the connection asked is cancelled.
        held.removeValue(forKey: connection)?.resume()
    }

    func releaseAll() {
        let waiting = held
        held = [:]
        for continuation in waiting.values { continuation.resume() }
    }
}

// MARK: - Fakes for approvals

@MainActor
final class RecordingPresenter: ApprovalPresenting {
    /// Answer every approval prompt this way, as a person clicking would.
    var autoAnswer: ApprovalChoice?
    /// Runs synchronously inside every `present`, for races: the coordinator calls `present`
    /// right after it resumes the request it just answered, before that request runs on.
    var onPresent: ((ApprovalPanelContent?) -> Void)?
    private(set) var presented: [ApprovalPanelContent?] = []

    var approvalCount: Int {
        presented.count { if case .approval? = $0 { true } else { false } }
    }

    /// How many times something (a prompt or an unlock request) was put on screen.
    var shownCount: Int { presented.count { $0 != nil } }

    var current: ApprovalPanelContent? { presented.last ?? nil }

    var currentApproval: ApprovalRequestModel? {
        if case let .approval(model)? = current { return model }
        return nil
    }

    var currentUnlock: UnlockRequestModel? {
        if case let .unlock(model)? = current { return model }
        return nil
    }

    func present(_ content: ApprovalPanelContent?) {
        presented.append(content)
        onPresent?(content)
        if case let .approval(model)? = content, let autoAnswer {
            Task { @MainActor in
                // As a person would: scroll to the end of a long command, then answer.
                model.hasSeenEndOfCommand = true
                model.choose(autoAnswer)
            }
        }
    }
}

@MainActor
final class FakeAuthenticator: ApprovalAuthenticating {
    var results: [ApprovalAuthenticationResult] = []
    /// Keep each evaluation waiting until `finishHeld` or `cancel`, like a sheet left open.
    var holds = false
    private(set) var calls: [(reason: String, allowsPasswordFallback: Bool)] = []
    private(set) var cancels = 0
    private var held: CheckedContinuation<ApprovalAuthenticationResult, Never>?

    var isHolding: Bool { held != nil }

    func authenticate(reason: String, allowsPasswordFallback: Bool) async -> ApprovalAuthenticationResult {
        calls.append((reason, allowsPasswordFallback))
        if holds {
            return await withCheckedContinuation { held = $0 }
        }
        return results.isEmpty ? .success : results.removeFirst()
    }

    func finishHeld(_ result: ApprovalAuthenticationResult = .success) {
        held?.resume(returning: result)
        held = nil
    }

    /// Like `LAContext.invalidate()`: the sheet goes away as cancelled.
    func cancel() {
        cancels += 1
        finishHeld(.cancelled)
    }
}

@MainActor
final class ManualTimers: ApprovalTimerScheduling {
    @MainActor
    final class Token: ApprovalTimerToken {
        var action: (@MainActor () -> Void)?
        let interval: TimeInterval
        init(interval: TimeInterval, action: @escaping @MainActor () -> Void) {
            self.interval = interval
            self.action = action
        }
        func cancel() { action = nil }
    }

    private(set) var tokens: [Token] = []

    var liveCount: Int { tokens.count { $0.action != nil } }

    func schedule(after interval: TimeInterval, _ action: @escaping @MainActor () -> Void) -> any ApprovalTimerToken {
        let token = Token(interval: interval, action: action)
        tokens.append(token)
        return token
    }

    /// Fires every live timer, as if its interval had passed.
    func fireAll() {
        for token in tokens {
            guard let action = token.action else { continue }
            token.action = nil
            action()
        }
    }
}

final class ManualClock: PolicyClock, @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ start: Date = Date(timeIntervalSince1970: 1_800_000_000)) {
        current = start
    }

    func now() -> Date { lock.withLock { current } }

    func advance(by interval: TimeInterval) {
        lock.withLock { current = current.addingTimeInterval(interval) }
    }
}

/// A private, uniquely named pasteboard: tests never touch the real clipboard.
@MainActor
final class PrivatePasteboard: SecretPasteboard {
    let backing = NSPasteboard.withUniqueName()
    var changeCount: Int { backing.changeCount }
    func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int { backing.prepareForNewContents(with: options) }
    func clearContents() -> Int { backing.clearContents() }
    func setData(_ data: Data?, forType dataType: NSPasteboard.PasteboardType) -> Bool { backing.setData(data, forType: dataType) }
    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool { backing.setString(string, forType: dataType) }
    var string: String? { backing.string(forType: .string) }
    isolated deinit { backing.releaseGlobally() }
}

/// Waits, without sleeping, until `condition` holds: yields to let other main-actor work run.
@MainActor
func eventually(_ condition: () -> Bool, attempts: Int = 2_000) async -> Bool {
    for _ in 0..<attempts {
        if condition() { return true }
        await Task.yield()
    }
    return condition()
}

/// Like `eventually`, for conditions that depend on work on other threads (socket I/O, XPC).
///
/// Gives up only once `timeout` has passed *and* this wait has had as many turns on the main
/// actor as it gets in that time on an idle one. On a busy CI runner, other suites hold the
/// main actor for half a minute at a time; the work being waited for (a request handler, which
/// runs there) is held up just as long, so a wall-clock deadline alone gave up on it while it
/// was still queued. A condition that never holds still fails, only later.
@MainActor
func eventuallyAcrossThreads(_ condition: () -> Bool, timeout: TimeInterval = 10) async -> Bool {
    let interval = 0.005
    let turns = Int(timeout / interval)
    let deadline = Date().addingTimeInterval(timeout)
    var taken = 0
    while Date() < deadline || taken < turns {
        if condition() { return true }
        try? await Task.sleep(for: .seconds(interval))
        taken += 1
    }
    return condition()
}

// MARK: - Requesters

/// `PeerDescription` values for policy-facing tests, as the kernel would report them.
enum PeerFixture {
    static let start = ProcessStartTime(seconds: 1_800_000_000, microseconds: 0)
    static let tty = ControllingTerminal.device(0x1000003, name: "ttys003")

    /// App-shaped ancestors are signed (Apple for `/System/…`, a developer team otherwise)
    /// unless `verified` is false: a fake `.app` someone put in a cache folder.
    static func ancestor(_ pid: pid_t, _ path: String, terminal: ControllingTerminal = .none, offset: UInt64, verified: Bool = true, running: Bool = true) -> AncestorProcess {
        let startTime = ProcessStartTime(seconds: start.seconds - offset, microseconds: 0)
        var application: Observed<ApplicationFacts> = .notDetermined(.notInspected)
        if running, let bundle = OriginClassifier.applicationBundle(ofMainExecutable: path) {
            application = .observed(ApplicationFacts(isRegularApplication: true, bundlePath: bundle, launchTime: startTime))
        }
        var identity: Observed<CodeIdentity> = .notDetermined(.notInspected)
        if OriginClassifier.isApplicationMainExecutable(path) {
            let isApple = path.hasPrefix("/System/")
            identity = .observed(CodeIdentity(
                signingIdentifier: isApple ? "com.apple.Terminal" : "com.example.app",
                teamIdentifier: verified && !isApple ? "ABCDE12345" : nil,
                validityError: nil,
                anchor: verified ? (isApple ? .apple : .developerTeam) : .adHoc,
                isPlatformBinary: isApple, isHardenedRuntime: true, cdhash: Data(count: 20)
            ))
        }
        return AncestorProcess(
            pid: pid,
            executablePath: .observed(path),
            startTime: startTime,
            terminal: terminal,
            codeIdentity: identity,
            application: application
        )
    }

    static func peer(ancestors: [AncestorProcess], pid: pid_t = 900, terminal: ControllingTerminal = tty) -> PeerDescription {
        PeerDescription(
            pid: pid,
            pidVersion: 77,
            euid: getuid(),
            executablePath: .observed("/Applications/PassStore.app/Contents/Helpers/passstore"),
            codeIdentity: .notDetermined(.notInspected),
            startTime: .observed(start),
            terminal: .observed(terminal),
            workingDirectory: .observed("/Users/example/code/api"),
            ancestors: ancestors,
            ancestryEnd: .reachedLaunchd
        )
    }

    /// passstore ← zsh ← login ← Terminal ← launchd.
    static func localTerminal() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/bin/zsh", terminal: tty, offset: 10),
            ancestor(700, "/usr/bin/login", terminal: tty, offset: 11),
            ancestor(500, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", offset: 5000),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ])
    }

    /// Another process in the same Terminal tab (same session, different pid).
    static func sameTabOtherProcess() -> PeerDescription {
        var peer = localTerminal()
        peer.pid = 901
        peer.pidVersion = 78
        peer.executablePath = .observed("/opt/homebrew/bin/node")
        return peer
    }

    /// passstore ← sh ← "Visual Studio Code" in a cache folder, ad-hoc signed ← launchd.
    static func fakeApp() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/bin/sh", offset: 10),
            ancestor(530, "/Users/example/Library/Caches/x/Visual Studio Code.app/Contents/MacOS/Electron", offset: 20, verified: false),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ], terminal: .none)
    }

    /// Apple's Command Line Tools `Python.app`, under `script`, reparented to launchd.
    static func pythonApp() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/usr/bin/script", terminal: tty, offset: 10),
            ancestor(700, "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python", offset: 20),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ])
    }

    /// VS Code's binary run as Node by a background job (`ELECTRON_RUN_AS_NODE=1`): signed by
    /// its team, but not running as the app.
    static func appBinaryRunAsTool() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/bin/sh", offset: 10),
            ancestor(530, "/Applications/Visual Studio Code.app/Contents/MacOS/Code", offset: 20, running: false),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ], terminal: .none)
    }

    /// `script -q /dev/null passstore …` run by a launchd job: a pty, no app.
    static func scriptPty() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/usr/bin/script", terminal: tty, offset: 10),
            ancestor(700, "/bin/sh", offset: 20),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ])
    }

    /// passstore ← zsh ← sshd-session ← launchd: an SSH login into this Mac.
    static func remoteSession() -> PeerDescription {
        peer(ancestors: [
            ancestor(800, "/bin/zsh", terminal: tty, offset: 10),
            ancestor(600, "/usr/libexec/sshd-session", offset: 20),
            ancestor(1, "/sbin/launchd", offset: 100_000)
        ])
    }
}
