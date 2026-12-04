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
            for (1..400) { last if getppid() == 1; select(undef, undef, undef, 0.05); }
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
            my $go; sysread($s, $go, 1);
            if (fork()) { for (1..400) { last if getppid() == 1; select(undef, undef, undef, 0.05); } exit 0; }
            my $answer; sysread($s, $answer, 1);
            for (1..400) { last if getppid() == 1; select(undef, undef, undef, 0.05); }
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
        // Only now may the helper fork: before, its child could already be blocked in the read
        // and be the reported peer when the binding is captured.
        #expect(write(connection, "g", 1) == 1)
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


/// M5: which calls on a shared socket make `LOCAL_PEERTOKEN` name the caller. Measured with a
/// forked `perl` child (the parent connected and then stays idle); the same table is in
/// `PeerBinding`'s documentation. Waits that block are read 0.3 s after the child entered them.
/// `poll(2)` and `kqueue` waits (which do name the waiter) were measured with a C program only:
/// Perl's `IO::Poll` does not reach `poll(2)` the same way, and Perl has no `kqueue`.
@Suite("Who the peer token names", .serialized, .timeLimit(.minutes(2)))
struct PeerTokenTableTests {
    enum Credit { case child, connector }

    static let table: [(String, String, Credit, Bool)] = [
        // (name, perl operation on $s in the child, who the token names, does the test write first)
        ("nothing", "1;", .connector, false),
        ("write", "syswrite($s, 'x');", .child, false),
        ("send", "send($s, 'x', 0);", .child, false),
        ("read with data waiting", "sysread($s, my $b, 1);", .child, true),
        ("recv MSG_PEEK with data", "recv($s, my $b, 1, MSG_PEEK);", .child, true),
        ("ioctl FIONREAD", "my $n = pack('L', 0); ioctl($s, 0x4004667f, $n);", .connector, false),
        ("getsockopt", "getsockopt($s, SOL_SOCKET, SO_TYPE);", .connector, false),
        ("setsockopt", "setsockopt($s, SOL_SOCKET, SO_RCVBUF, 65536);", .connector, false),
        ("shutdown(SHUT_WR)", "shutdown($s, 1);", .connector, false),
        ("blocked in select", "WAIT; my $r = ''; vec($r, fileno($s), 1) = 1; select(my $o = $r, undef, undef, 5);", .connector, false),
        ("blocked in read", "WAIT; sysread($s, my $b, 1);", .child, false),
    ]

    @Test(arguments: table.indices)
    func whoTheTokenNames(_ index: Int) throws {
        let (name, operation, expected, writeFirst) = Self.table[index]
        let socket = try TemporarySocket()
        defer { socket.close() }
        let childFile = socket.directory + "/child"
        let doneFile = socket.directory + "/done"
        // `WAIT;` marks a blocking wait: the child says it is about to enter it.
        let marked = operation.hasPrefix("WAIT;")
            ? "open(my $d, '>', $ARGV[2]); close($d);" + operation.dropFirst(5)
            : operation + " open(my $d, '>', $ARGV[2]); close($d);"
        let script = """
            use Socket qw(SOL_SOCKET SO_TYPE SO_RCVBUF MSG_PEEK);
            my $s = IO::Socket::UNIX->new(Peer => $ARGV[0]) or die; $s->autoflush(1);
            my $pid = fork();
            if ($pid) { open(my $f, '>', $ARGV[1]); print $f $pid; close($f); for (1..400) { select(undef, undef, undef, 0.05); } exit 0; }
            for (1..100) { last if -e $ARGV[1]; select(undef, undef, undef, 0.01); }
            \(marked)
            for (1..400) { last if getppid() == 1; select(undef, undef, undef, 0.05); }
            """
        let parent = try Child("/usr/bin/perl", ["-MIO::Socket::UNIX", "-e", script, socket.path, childFile, doneFile])
        defer {
            kill(parent.pid, SIGKILL)
            parent.stop()
        }
        let connection = try socket.accept()
        defer { close(connection) }
        if writeFirst { #expect(write(connection, "y", 1) == 1) }

        #expect(Self.waitForFile(doneFile), "\(name): the child never got there")
        if operation.hasPrefix("WAIT;") { usleep(300_000) }
        let childPID = pid_t((try? String(contentsOfFile: childFile, encoding: .utf8)).flatMap { Int32($0) } ?? -1)
        let token = try PeerAuditToken.ofPeer(socket: connection)
        switch expected {
        case .child: #expect(token.pid == childPID, "\(name): expected the child")
        case .connector: #expect(token.pid == parent.pid, "\(name): expected the connecting parent")
        }
    }

    static func waitForFile(_ path: String) -> Bool {
        for _ in 0..<500 {
            if FileManager.default.fileExists(atPath: path) { return true }
            usleep(10_000)
        }
        return false
    }
}
