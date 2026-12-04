import Darwin
import Foundation
import PassStoreIPC
import Testing

/// `PeerBinding` against real processes: short-lived `nc` and `perl` children on a socket in a
/// fresh `/tmp` directory. Every wait is bounded.
@Suite("Peer binding against real processes", .serialized, .timeLimit(.minutes(1)))
struct PeerBindingTests {
    /// Apple's own code: `nc`, `perl` and `sleep` all satisfy it.
    static func appleSigned(_ token: PeerAuditToken) -> PeerRequirementResult {
        CodeSigning.check(token, satisfiesRequirementText: "anchor apple")
    }

    /// The "genuine" program in the impostor scenario.
    static func sleepBinary(_ token: PeerAuditToken) -> PeerRequirementResult {
        CodeSigning.check(token, satisfiesRequirementText: "anchor apple and identifier \"com.apple.sleep\"")
    }

    @Test func anOrdinaryClientStaysBound() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/nc", ["-U", socket.path])
        defer { child.stop() }
        let connection = try socket.accept()
        defer { close(connection) }
        let binding = try PeerBinding.capture(socket: connection)
        #expect(binding.token.pid == child.pid)

        child.send("hello\n")
        #expect(try readBytes(connection, count: 6) == Array("hello\n".utf8))
        #expect(binding.reverify(socket: connection, requirement: Self.appleSigned) == .intact)
        #expect(binding.reverify(socket: connection, requirement: Self.appleSigned).isIntact)
    }

    /// The attack: connect, fork, `exec` a signed program in the parent, talk from the child. A
    /// check made after the `exec` passes; re-verifying once the child has written does not.
    @Test func aForkedChildTalkingForAnExecdParentIsCaught() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/perl", ["-MIO::Socket::UNIX", "-e", """
            my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die; $s->autoflush(1);
            my $parent = $$;
            my $pid = fork();
            if ($pid) { exec('/bin/sleep', '20'); }
            for (1..500) { last if `/bin/ps -o comm= -p $parent` =~ /sleep/; select(undef, undef, undef, 0.01); }
            # Wait for the test on stdin, not on the socket: a read on the socket would already
            # make the child the peer the kernel reports.
            my $go = <STDIN>;
            print $s "x";
            select(undef, undef, undef, 20);
            """, socket.path])
        defer {
            // The helpers sleep; nothing to wait for.
            kill(child.pid, SIGKILL)
            child.stop()
        }
        let connection = try socket.accept()
        defer { close(connection) }

        // Wait until the parent runs the signed program, then do the one-time check.
        let parent = try #require(PeerAuditToken.ofPeer(socket: connection).pid as pid_t?)
        #expect(waitUntil { SystemProcessInfoSource().executablePath(pid: parent).value == "/bin/sleep" })
        let binding = try PeerBinding.capture(socket: connection)
        #expect(binding.token.pid == parent)
        #expect(Self.sleepBinary(binding.token) == .satisfied, "the one-time check passes")

        // Let the child speak.
        child.send("go\n")
        #expect(try readBytes(connection, count: 1) == Array("x".utf8))

        guard case let .changed(current) = binding.reverify(socket: connection, requirement: Self.sleepBinary) else {
            Issue.record("the impostor child was not caught")
            return
        }
        #expect(current.pid != parent)
        // The pid options follow the writer too; only the token also carries the pid version.
        var peerPID: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        #expect(getsockopt(connection, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &length) == 0)
        #expect(peerPID == current.pid)
    }

    /// The connected process `exec`s in place, keeping the descriptor open: same pid, new pid
    /// version.
    @Test func anExecInPlaceIsCaught() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/perl", ["-MIO::Socket::UNIX", "-e", """
            $^F = 255;  # no close-on-exec for the socket
            my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die; $s->autoflush(1);
            print $s "a";
            my $go; sysread($s, $go, 2);
            exec('/bin/sleep', '20');
            """, socket.path])
        defer {
            // The helpers sleep; nothing to wait for.
            kill(child.pid, SIGKILL)
            child.stop()
        }
        let connection = try socket.accept()
        defer { close(connection) }
        #expect(try readBytes(connection, count: 1) == Array("a".utf8))
        let binding = try PeerBinding.capture(socket: connection)
        #expect(binding.reverify(socket: connection, requirement: Self.appleSigned) == .intact)

        #expect(write(connection, "go", 2) == 2)
        #expect(waitUntil { SystemProcessInfoSource().executablePath(pid: binding.token.pid).value == "/bin/sleep" })

        guard case let .changed(current) = binding.reverify(socket: connection, requirement: Self.appleSigned) else {
            Issue.record("the exec was not caught")
            return
        }
        #expect(current.pid == binding.token.pid)
        #expect(current.pidVersion != binding.token.pidVersion)
        // The pid options cannot tell.
        var peerPID: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        #expect(getsockopt(connection, SOL_LOCAL, LOCAL_PEERPID, &peerPID, &length) == 0)
        #expect(peerPID == binding.token.pid)
    }

    /// Another process blocked in a read on a shared descriptor is the reported peer before it
    /// writes anything, so a check just before answering catches a waiting reader too.
    @Test func aChildWaitingToReadIsCaughtBeforeTheAnswer() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/perl", ["-MIO::Socket::UNIX", "-e", """
            my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die; $s->autoflush(1);
            print $s "q";
            if (fork()) { select(undef, undef, undef, 20); exit 0; }
            my $answer; sysread($s, $answer, 1);
            select(undef, undef, undef, 20);
            """, socket.path])
        defer {
            // The helpers sleep; nothing to wait for.
            kill(child.pid, SIGKILL)
            child.stop()
        }
        let connection = try socket.accept()
        defer { close(connection) }
        #expect(try readBytes(connection, count: 1) == Array("q".utf8))
        let binding = PeerBinding(token: try PeerAuditToken.ofPeer(socket: connection))
        #expect(binding.token.pid == child.pid)
        // The forked child now blocks in its read.
        #expect(waitUntil { (try? PeerAuditToken.ofPeer(socket: connection).pid) != child.pid })
        guard case .changed = binding.reverify(socket: connection, requirement: Self.appleSigned) else {
            Issue.record("a waiting reader was not caught")
            return
        }
    }

    @Test func aPeerThatExitedIsNotIntact() throws {
        let socket = try TemporarySocket()
        defer { socket.close() }
        let child = try Child("/usr/bin/nc", ["-U", socket.path])
        let connection = try socket.accept()
        defer { close(connection) }
        let binding = try PeerBinding.capture(socket: connection)
        child.stop()
        #expect(!child.process.isRunning)
        #expect(!binding.reverify(socket: connection, requirement: Self.appleSigned).isIntact)
    }
}

/// Exactly `count` bytes, or an error after `timeout` seconds.
private func readBytes(_ descriptor: Int32, count: Int, timeout: Int32 = 10) throws -> [UInt8] {
    var result: [UInt8] = []
    while result.count < count {
        var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        guard poll(&poller, 1, timeout * 1000) == 1 else { throw POSIXError(.ETIMEDOUT) }
        var buffer = [UInt8](repeating: 0, count: count - result.count)
        let read = Darwin.read(descriptor, &buffer, buffer.count)
        guard read > 0 else { throw POSIXError(.EPIPE) }
        result += buffer[0..<read]
    }
    return result
}

/// Polls `condition` for up to ten seconds.
private func waitUntil(_ condition: () -> Bool) -> Bool {
    for _ in 0..<1_000 {
        if condition() { return true }
        usleep(10_000)
    }
    return condition()
}
