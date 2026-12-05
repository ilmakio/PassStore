import Darwin
import Foundation
import PassStoreIPC
import Testing

@Suite("Peer inspection against real processes", .serialized, .timeLimit(.minutes(1)))
struct PeerInspectorSystemTests {
    let inspector = PeerInspector()

    @Test func syntheticLayoutMatchesLibbsm() throws {
        let real = try PeerAuditToken.current()
        let synthetic = PeerAuditToken.synthetic(pid: real.pid, pidVersion: real.pidVersion, euid: real.euid)
        #expect(synthetic.pid == real.pid)
        #expect(synthetic.pidVersion == real.pidVersion)
        #expect(synthetic.euid == real.euid)
        #expect(real.pid == getpid())
        #expect(real.euid == geteuid())
    }

    @Test func socketpairPeerIsThisProcess() throws {
        var descriptors: [Int32] = [0, 0]
        #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0)
        defer { descriptors.forEach { close($0) } }
        let token = try PeerAuditToken.ofPeer(socket: descriptors[0])
        #expect(token == (try PeerAuditToken.current()))

        let description = inspector.describe(token)
        #expect(description.pid == getpid())
        #expect(description.executablePath.value != nil)
        #expect(description.workingDirectory.value == realPath(FileManager.default.currentDirectoryPath))
        #expect(description.ancestryEnd == .reachedLaunchd)
        #expect(description.ancestors.last?.pid == 1)
    }

    @Test func tokenOfARegularFileIsAnError() throws {
        let descriptor = open("/dev/null", O_RDONLY)
        defer { close(descriptor) }
        #expect(throws: PeerTokenError.self) { try PeerAuditToken.ofPeer(socket: descriptor) }
    }

    @Test func describesASpawnedChild() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/nc", ["-U", socket.path], workingDirectory: socket.directory)
        defer { child.stop() }
        let connection = try socket.accept()
        defer { close(connection) }

        let token = try PeerAuditToken.ofPeer(socket: connection)
        let description = inspector.describe(token)
        #expect(token.pid == child.pid)
        #expect(token.euid == geteuid())
        #expect(token.pidVersion != 0)
        #expect(description.pid == child.pid)
        #expect(description.pidVersion == token.pidVersion)
        #expect(description.executablePath == .observed("/usr/bin/nc"))
        #expect(description.workingDirectory == .observed(realPath(socket.directory)))

        // The parent chain starts with this test process and reaches launchd.
        #expect(description.ancestors.first?.pid == getpid())
        #expect(description.ancestryEnd == .reachedLaunchd)
        #expect(description.ancestors.last?.pid == 1)
        let pids = description.ancestors.map(\.pid)
        #expect(Set(pids).count == pids.count)
        for (child, parent) in zip([description.startTime.value!] + description.ancestors.map(\.startTime), description.ancestors.map(\.startTime)) {
            #expect(parent <= child)
        }

        // The child inherits this process's controlling terminal, if any.
        switch description.terminal {
        case let .observed(terminal):
            #expect((terminal != .none) == hasControllingTerminal())
            if case let .device(_, name) = terminal { #expect(name != nil) }
        case let .notDetermined(failure):
            Issue.record("terminal not determined: \(failure)")
        }

        let identity = try #require(description.codeIdentity.value)
        #expect(identity.signingIdentifier == "com.apple.nc")
        #expect(identity.anchor == .apple)
        #expect(identity.isPlatformBinary)
        #expect(identity.isHardenedRuntime)
        #expect(identity.isAttested)
    }

    @Test func factsAreNotDeterminedAfterThePeerExits() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/nc", ["-U", socket.path])
        let connection = try socket.accept()
        let token = try PeerAuditToken.ofPeer(socket: connection)
        close(connection)
        child.stop()

        let description = inspector.describe(token)
        #expect(description.pid == child.pid)
        #expect(description.executablePath == .notDetermined(.processExited))
        #expect(description.codeIdentity == .notDetermined(.processExited))
        #expect(description.terminal == .notDetermined(.processExited))
        #expect(description.workingDirectory == .notDetermined(.processExited))
        #expect(description.ancestors.isEmpty)
        #expect(description.ancestryEnd == .failed(.processExited))
        #expect(CodeSigning.check(token, satisfies: .developmentCDHash(Data(count: 20))) == .rejected(.processGone))

        let text = PeerDescriptionFormatter().present(description)
        #expect(text.requesterLine.hasPrefix("unknown process (pid \(child.pid))"))
        #expect(text.identityLine == "Code signature could not be checked (the process exited).")
        #expect(text.details.contains { $0.contains("could not be determined") })
    }

    /// Settles a point the design left open: the pid version changes on `exec`, so a token
    /// captured before an exec no longer resolves afterwards.
    @Test func pidVersionChangesOnExec() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let script = """
        use Socket; socket(my $s, PF_UNIX, SOCK_STREAM, 0) or die; connect($s, sockaddr_un($ARGV[0])) or die;
        my $line = <STDIN>; exec "/usr/bin/nc", "-U", $ARGV[0];
        """
        let child = try Child("/usr/bin/perl", ["-e", script, socket.path])
        defer { child.stop() }

        let first = try socket.accept()
        defer { close(first) }
        let before = try PeerAuditToken.ofPeer(socket: first)
        #expect(inspector.describe(before).executablePath.value?.hasPrefix("/usr/bin/perl") == true)

        child.send("go\n")
        let second = try socket.accept()
        defer { close(second) }
        let after = try PeerAuditToken.ofPeer(socket: second)

        #expect(after.pid == before.pid)
        #expect(after.pidVersion != before.pidVersion)
        #expect(inspector.describe(after).executablePath == .observed("/usr/bin/nc"))
        // The old token names an image that no longer exists.
        let stale = inspector.describe(before)
        #expect(stale.executablePath == .notDetermined(.processExited))
        #expect(stale.codeIdentity == .notDetermined(.processExited))
        #expect(stale.workingDirectory == .notDetermined(.processExited))
    }
}

/// Scripted facts for the parts of `PeerInspector` that real processes cannot reach on demand.
struct FakeProcessSource: ProcessInfoSource {
    struct Process: Sendable {
        var record: ProcessRecord
        var path: String
        var cwd: String = "/tmp"
    }

    var processes: [pid_t: Process]
    /// Token path lookups that succeed, in order; after that they fail with `processExited`.
    /// `nil` means always succeed.
    var tokenPathSuccesses: Int?
    /// Second and later `processRecord` reads for these pids return this record instead.
    var changedOnReread: [pid_t: ProcessRecord] = [:]
    let counter = Counter()

    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var values: [String: Int] = [:]
        func next(_ key: String) -> Int {
            lock.lock()
            defer { lock.unlock() }
            values[key, default: 0] += 1
            return values[key]!
        }
    }

    func executablePath(of token: PeerAuditToken) -> Observed<String> {
        let call = counter.next("token")
        if let limit = tokenPathSuccesses, call > limit { return .notDetermined(.processExited) }
        return processes[token.pid].map { .observed($0.path) } ?? .notDetermined(.processExited)
    }

    func codeIdentity(of token: PeerAuditToken) -> Observed<CodeIdentity> { .notDetermined(.notInspected) }

    func processRecord(pid: pid_t) -> Observed<ProcessRecord> {
        let call = counter.next("record-\(pid)")
        if call > 1, let changed = changedOnReread[pid] { return .observed(changed) }
        return processes[pid].map { .observed($0.record) } ?? .notDetermined(.processExited)
    }

    func executablePath(pid: pid_t) -> Observed<String> {
        processes[pid].map { .observed($0.path) } ?? .notDetermined(.processExited)
    }

    func workingDirectory(pid: pid_t) -> Observed<String> {
        processes[pid].map { .observed($0.cwd) } ?? .notDetermined(.processExited)
    }

    static func chain(_ entries: [(pid_t, String, UInt64)]) -> [pid_t: Process] {
        var result: [pid_t: Process] = [:]
        for (index, entry) in entries.enumerated() {
            let parent = index + 1 < entries.count ? entries[index + 1].0 : 0
            result[entry.0] = Process(
                record: ProcessRecord(pid: entry.0, parentPID: parent, uid: 501, startTime: ProcessStartTime(seconds: entry.2, microseconds: 0), terminal: .none),
                path: entry.1
            )
        }
        return result
    }
}

@Suite("Peer inspection logic")
struct PeerInspectorLogicTests {
    let token = PeerAuditToken.synthetic(pid: 40, pidVersion: 3, euid: 501)
    let normal = FakeProcessSource.chain([(40, "/usr/bin/ssh", 400), (30, "/bin/zsh", 300), (20, "/usr/bin/login", 200), (1, "/sbin/launchd", 1)])

    @Test func walksToLaunchd() {
        let description = PeerInspector(source: FakeProcessSource(processes: normal)).describe(token)
        #expect(description.ancestors.map(\.pid) == [30, 20, 1])
        #expect(description.ancestors.map(\.executablePath.value) == ["/bin/zsh", "/usr/bin/login", "/sbin/launchd"])
        #expect(description.ancestryEnd == .reachedLaunchd)
        #expect(description.workingDirectory == .observed("/tmp"))
    }

    @Test func execDuringInspectionDiscardsByPidFacts() {
        // The first token check succeeds, the one after the by-pid reads fails.
        let source = FakeProcessSource(processes: normal, tokenPathSuccesses: 1)
        let description = PeerInspector(source: source).describe(token)
        #expect(description.executablePath == .observed("/usr/bin/ssh"))
        #expect(description.terminal == .notDetermined(.changedDuringInspection))
        #expect(description.workingDirectory == .notDetermined(.changedDuringInspection))
        #expect(description.startTime == .notDetermined(.changedDuringInspection))
        #expect(description.ancestors.isEmpty)
        #expect(description.ancestryEnd == .failed(.changedDuringInspection))
    }

    @Test func aReusedParentPidEndsTheChain() {
        var processes = normal
        // pid 30 now belongs to a process that started after its "child".
        processes[30]!.record.startTime = ProcessStartTime(seconds: 500, microseconds: 0)
        processes[30]!.path = "/usr/libexec/sshd-session"
        let description = PeerInspector(source: FakeProcessSource(processes: processes)).describe(token)
        #expect(description.ancestors.isEmpty)
        #expect(description.ancestryEnd == .parentExited)
        #expect(PeerDescriptionFormatter().present(description).requesterLine.hasPrefix("ssh ← (parent exited)"))
    }

    @Test func aParentThatChangesBetweenReadsEndsTheChain() {
        var changed = normal[20]!.record
        changed.startTime = ProcessStartTime(seconds: 250, microseconds: 0)
        let source = FakeProcessSource(processes: normal, changedOnReread: [20: changed])
        let description = PeerInspector(source: source).describe(token)
        #expect(description.ancestors.map(\.pid) == [30])
        #expect(description.ancestryEnd == .parentExited)
    }

    @Test func aMissingParentEndsTheChainAsExited() {
        var processes = normal
        processes[20] = nil
        let description = PeerInspector(source: FakeProcessSource(processes: processes)).describe(token)
        #expect(description.ancestors.map(\.pid) == [30])
        #expect(description.ancestryEnd == .parentExited)
    }

    @Test func depthIsBounded() {
        var entries: [(pid_t, String, UInt64)] = [(40, "/bin/sh", 10_000)]
        for index in 0..<100 { entries.append((pid_t(1000 + index), "/bin/sh", UInt64(9_000 - index))) }
        let description = PeerInspector(source: FakeProcessSource(processes: FakeProcessSource.chain(entries)), maximumAncestorDepth: 8).describe(token)
        #expect(description.ancestors.count == 8)
        #expect(description.ancestryEnd == .depthLimit)
    }

    @Test func aCycleEndsTheChain() {
        var processes = normal
        processes[20]!.record.parentPID = 30
        let description = PeerInspector(source: FakeProcessSource(processes: processes)).describe(token)
        #expect(description.ancestors.map(\.pid) == [30, 20])
        #expect(description.ancestryEnd == .parentExited)
    }

    @Test func aRequesterThatIsAlreadyGoneHasNoByPidFacts() {
        let source = FakeProcessSource(processes: normal, tokenPathSuccesses: 0)
        let description = PeerInspector(source: source).describe(token)
        #expect(description.executablePath == .notDetermined(.processExited))
        #expect(description.workingDirectory == .notDetermined(.processExited))
        #expect(description.ancestryEnd == .failed(.processExited))
    }
}
