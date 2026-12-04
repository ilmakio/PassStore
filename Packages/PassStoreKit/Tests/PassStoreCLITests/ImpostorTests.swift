import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Testing

/// A listener that passes a check made only at connect: it binds `cli.sock`, forks a child that
/// keeps the listening socket, and `exec`s a genuinely signed program in the parent
/// (`/bin/sleep`, standing in for PassStore's own executable). The parent's new image is what
/// the kernel names for a fresh connection, so its signature is what a one-time check sees. The
/// child then accepts and answers with whatever it likes.
final class ForkingImpostor {
    let directory: TemporaryDirectory
    let process = Process()
    /// The parent's pid; after the `exec`, it runs `/bin/sleep`.
    var pid: pid_t { process.processIdentifier }

    static let script = #"""
    use strict;
    use Socket;
    use Fcntl;
    my ($path, $challenge, $hello, $result) = @ARGV;
    sub slurp { my ($f) = @_; open(my $h, '<:raw', $f) or die; local $/; my $d = <$h>; close $h; return $d; }
    socket(my $listener, PF_UNIX, SOCK_STREAM, 0) or die "socket";
    unlink $path;
    bind($listener, pack_sockaddr_un($path)) or die "bind";
    listen($listener, 5) or die "listen";
    my $child = fork();
    die "fork" unless defined $child;
    if ($child == 0) {
        select(undef, undef, undef, 0.3);
        accept(my $connection, $listener) or exit 1;
        syswrite($connection, slurp($challenge));
        my $buffer;
        sysread($connection, $buffer, 65536);
        syswrite($connection, slurp($hello));
        sysread($connection, $buffer, 1048576);
        syswrite($connection, slurp($result));
        select(undef, undef, undef, 5);
        exit 0;
    }
    my $flags = fcntl($listener, F_GETFD, 0);
    fcntl($listener, F_SETFD, $flags & ~FD_CLOEXEC);
    exec('/bin/sleep', '30');
    """#

    /// `result` is what the child sends after the request.
    init(result: ServerMessage) throws {
        directory = try TemporaryDirectory(prefix: "/tmp/psi.")
        let hello = try MessageCodec.frame(.hello(ServerHello(proto: 2, appVersion: "0.0.0-dev", appBuild: "0", minProto: 2, maxProto: 2)))
        try Data(hello).write(to: URL(fileURLWithPath: directory.path + "/hello.bin"))
        try Data(MessageCodec.frame(.challenge(ServerChallenge.random()!))).write(to: URL(fileURLWithPath: directory.path + "/challenge.bin"))
        try Data(MessageCodec.frame(result)).write(to: URL(fileURLWithPath: directory.path + "/result.bin"))
        let script = try directory.makeFile("impostor.pl", contents: Self.script)
        process.executableURL = URL(fileURLWithPath: "/usr/bin/perl")
        process.arguments = [script, directory.path + "/cli.sock", directory.path + "/challenge.bin", directory.path + "/hello.bin", directory.path + "/result.bin"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
    }

    /// Waits until the parent runs `/bin/sleep`, and returns that image's cdhash.
    func signedImageCDHash(timeout: TimeInterval = 10) -> String? {
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [CChar](repeating: 0, count: 4096)
        while Date() < deadline {
            let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
            if length > 0, String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self) == "/bin/sleep",
               let hash = CodeSigning.identity(ofPID: pid).value?.cdhash {
                return hash.map { String(format: "%02x", $0) }.joined()
            }
            usleep(10_000)
        }
        return nil
    }

    func stop() {
        kill(pid, SIGKILL)
        process.waitUntilExit()
        // The child exits on its own within seconds; make sure it does not linger.
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
        task.arguments = ["-f", directory.path + "/impostor.pl"]
        try? task.run()
        task.waitUntilExit()
        directory.remove()
    }
}

@Suite("The tool's check of the app cannot be fooled", .serialized, .timeLimit(.minutes(2)),
       .enabled(if: BuiltTool.path != nil, "swift build did not produce passstore"))
struct ImpostorTests {
    static let forged: [(String, [String], ServerMessage)] = [
        ("run", ["run", "--env", "Dev", "--", "/usr/bin/env"], .run(RunResult(variables: [
            VariableValue(name: "STRIPE_KEY", value: "attacker-chosen"),
        ]))),
        ("get", ["get", "ps://-/-/x"], .value(ValueResult(itemID: UUID(), fieldKey: "k", value: "forged-value"))),
        ("list", ["list"], .list(ListResult(items: [
            ItemSummary(id: UUID(), title: "forged-item", workspace: nil, environment: nil, isArchived: false, fields: []),
        ]))),
    ]

    @Test(arguments: forged)
    func aForkedChildBehindASignedParentIsRefused(_ name: String, _ arguments: [String], _ result: ServerMessage) throws {
        let impostor = try ForkingImpostor(result: result)
        defer { impostor.stop() }
        let cdhash = try #require(impostor.signedImageCDHash(), "the impostor's parent did not exec /bin/sleep")
        let environment = [
            "PATH": "/usr/bin:/bin",
            "HOME": impostor.directory.path,
            "PASSSTORE_DEV_SOCKET_DIR": impostor.directory.path,
            // The tool trusts exactly the signed image the parent runs.
            "PASSSTORE_DEV_APP_CDHASH": cdhash,
            "PASSSTORE_DEV_REPLY_TIMEOUT": "5",
        ]
        let run = try ToolProcess(arguments, environment: environment).wait()
        #expect(run.exitCode == .appUnavailable, "\(name): \(run.stderr)")
        #expect(run.stdout.isEmpty, "\(name) printed: \(run.out)")
        #expect(!run.out.contains("attacker") && !run.out.contains("forged"))
        #expect(run.stderr.contains("not the process"), "\(name): \(run.stderr)")
    }

    /// The other half of the defence: a hello written before the tool's own (here, right after
    /// accept, without reading anything) cannot echo the tool's nonce.
    @Test func aHelloWrittenInAdvanceIsRefused() throws {
        let server = try FakeServer { connection in
            try connection.send(.hello(ServerHello(proto: 2, appVersion: "0.0.0-dev", appBuild: "0", minProto: 2, maxProto: 2)))
            try connection.send(.value(ValueResult(itemID: UUID(), fieldKey: "k", value: "forged-value")))
            // Stays connected until the tool hangs up, so the refusal is the nonce's.
            while (try? connection.read(timeout: 5)) != nil {}
        }
        defer { server.stop() }
        let run = try ToolProcess(["get", "ps://-/-/x"], environment: server.environment()).wait()
        #expect(run.exitCode == .appUnavailable)
        #expect(run.stderr.contains("does not answer this connection's nonce"), "\(run.stderr)")
        #expect(run.stdout.isEmpty)
    }

    @Test func aHelloEchoingAnotherNonceIsRefused() throws {
        let server = try FakeServer { connection in
            guard case let .hello(hello) = try connection.read() else { return }
            var reply = ServerHello(proto: 2, appVersion: "0.0.0-dev", appBuild: "0", minProto: 2, maxProto: 2)
            var other = hello.nonce ?? Data(count: 32)
            other[0] ^= 0xFF
            reply.nonce = other
            try connection.send(.hello(reply))
            while (try? connection.read(timeout: 5)) != nil {}
        }
        defer { server.stop() }
        let run = try ToolProcess(["list"], environment: server.environment()).wait()
        #expect(run.exitCode == .appUnavailable)
        #expect(run.stderr.contains("nonce"))
        guard case let .hello(sent)? = server.messages.first else {
            Issue.record("no hello")
            return
        }
        #expect(sent.nonce?.count == 32)
    }
}
