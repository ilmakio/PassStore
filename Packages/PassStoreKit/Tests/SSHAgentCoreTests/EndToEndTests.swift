import Foundation
import PassStoreIPC
@testable import SSHAgentCore
import Testing

/// Real OpenSSH clients against this package's dispatcher, served from a socket in a scratch
/// directory. `SSH_AUTH_SOCK` is set only in each child's environment; every child has a
/// timeout, and the server's reads time out, so nothing can hang.
@Suite("End to end with OpenSSH", .enabled(if: OpenSSHTools.available, "needs /usr/bin/ssh-add and /usr/bin/ssh-keygen"), .serialized)
struct EndToEndTests {
    private struct Fixture {
        let scratch: ScratchDirectory
        let server: TestAgentServer
        let approver: RecordingApprover
        let keys: [String: SSHPrivateKey]

        init(decision: SignApprovalDecision = .allow) throws {
            scratch = try ScratchDirectory()
            var keys: [String: SSHPrivateKey] = [:]
            var entries: [(AgentIdentity, SSHPrivateKey?)] = []
            for name in TestKeys.supportedSpecs.map(\.name) {
                let key = try TestKeys.key(name).privateKey()
                keys[name] = key
                entries.append((AgentIdentity(publicKey: key.publicKey, comment: "passstore-test-only-\(name)"), key))
            }
            self.keys = keys
            approver = RecordingApprover(decision)
            let dispatcher = AgentDispatcher(keys: FakeKeySource(entries), approver: approver)
            server = try TestAgentServer(path: scratch.file("agent.sock"), dispatcher: dispatcher)
        }

        func run(_ tool: String, _ arguments: [String], stdinFile: String? = nil, timeout: TimeInterval = 60) throws -> OpenSSHTools.Result {
            let result = try OpenSSHTools.run(tool, arguments, home: scratch.path, agentSocket: server.socketPath.path, stdinFile: stdinFile, timeout: timeout)
            #expect(!result.timedOut, "\(tool) \(arguments) timed out")
            return result
        }
    }

    @Test func sshAddListsTheKeys() throws {
        let fixture = try Fixture()
        defer { fixture.server.stop() }
        let listing = try fixture.run(OpenSSHTools.sshAdd, ["-L"])
        #expect(listing.status == 0, "\(listing.stderr)")
        let expected = try TestKeys.supportedSpecs.map { try TestKeys.key($0.name).publicKeyLine() }
        #expect(listing.stdout.split(separator: "\n").map(String.init) == expected)

        let fingerprints = try fixture.run(OpenSSHTools.sshAdd, ["-l", "-E", "sha256"])
        #expect(fingerprints.status == 0)
        for name in TestKeys.supportedSpecs.map(\.name) {
            #expect(fingerprints.stdout.contains(fixture.keys[name]!.publicKey.fingerprint))
        }
    }

    /// `ssh-keygen -Y sign` through the agent (only the `.pub` is given), then
    /// `ssh-keygen -Y verify`, for every key type.
    @Test(arguments: TestKeys.supportedSpecs.map(\.name))
    func gitStyleSigningThroughTheAgent(_ name: String) throws {
        let fixture = try Fixture()
        defer { fixture.server.stop() }
        let key = fixture.keys[name]!
        let publicPath = fixture.scratch.file("key.pub")
        try key.publicKey.openSSHString(comment: "passstore-test-only").write(toFile: publicPath, atomically: true, encoding: .utf8)
        let message = fixture.scratch.file("commit")
        try "tree 0123\nauthor test\n\ntest-only commit\n".write(toFile: message, atomically: true, encoding: .utf8)

        let sign = try fixture.run(OpenSSHTools.sshKeygen, ["-Y", "sign", "-n", "git", "-f", publicPath, message])
        #expect(sign.status == 0, "\(name): \(sign.stderr)")

        let asked = try #require(fixture.approver.requests.last)
        #expect(asked.identity.publicKey == key.publicKey)
        #expect(asked.algorithm == (key.type == .rsa ? .rsaSHA512 : key.publicKey.signatureAlgorithms[0]))
        guard case let .sshSignature(payload) = asked.payload else {
            Issue.record("not classified as SSHSIG")
            return
        }
        #expect(payload.namespace == "git")

        try "test@passstore namespaces=\"git\" \(key.publicKey.openSSHString())\n"
            .write(toFile: fixture.scratch.file("allowed_signers"), atomically: true, encoding: .utf8)
        let verify = try fixture.run(
            OpenSSHTools.sshKeygen,
            ["-Y", "verify", "-f", fixture.scratch.file("allowed_signers"), "-I", "test@passstore", "-n", "git", "-s", message + ".sig"],
            stdinFile: message
        )
        #expect(verify.status == 0, "\(name): \(verify.stderr)")
    }

    @Test func deniedSigningFailsCleanly() throws {
        let fixture = try Fixture(decision: .deny)
        defer { fixture.server.stop() }
        let publicPath = fixture.scratch.file("key.pub")
        try fixture.keys["ed25519"]!.publicKey.openSSHString().write(toFile: publicPath, atomically: true, encoding: .utf8)
        let message = fixture.scratch.file("message")
        try "test-only".write(toFile: message, atomically: true, encoding: .utf8)
        let sign = try fixture.run(OpenSSHTools.sshKeygen, ["-Y", "sign", "-n", "git", "-f", publicPath, message])
        #expect(sign.status != 0)
        #expect(!FileManager.default.fileExists(atPath: message + ".sig"))
        #expect(fixture.approver.requests.count == 1)
    }

    /// `ssh-add <key>`, `ssh-add -d`, `-D`, `-x` are all refused; keys are managed in the app.
    @Test func keyManagementIsRefused() throws {
        let fixture = try Fixture()
        defer { fixture.server.stop() }
        let other = try TestKeys.key("ed25519-other")
        let add = try fixture.run(OpenSSHTools.sshAdd, [other.privatePath])
        #expect(add.status != 0, "\(add.stdout)")
        let remove = try fixture.run(OpenSSHTools.sshAdd, ["-d", try TestKeys.key("ed25519").publicPath])
        #expect(remove.status != 0)
        let removeAll = try fixture.run(OpenSSHTools.sshAdd, ["-D"])
        #expect(removeAll.status != 0)
        // Nothing changed.
        let listing = try fixture.run(OpenSSHTools.sshAdd, ["-L"])
        #expect(listing.stdout.split(separator: "\n").count == TestKeys.supportedSpecs.count)
        #expect(fixture.server.recordedEvents.contains(.unsupported(type: AgentMessageType.addIdentity.rawValue, extensionName: nil)))
        #expect(fixture.server.recordedEvents.contains(.unsupported(type: AgentMessageType.removeAllIdentities.rawValue, extensionName: nil)))
    }

    /// The agent must answer while every thread of Swift's cooperative pool is blocked: a
    /// 3-core CI runner reaches that state whenever CPU-bound tests (key derivation) and tests
    /// waiting on child processes hold all of its pool threads. The server's I/O and dispatch
    /// therefore run on their own executor, never on the shared pool.
    @Test func agentAnswersWhileTheConcurrencyPoolIsSaturated() throws {
        let fixture = try Fixture()
        defer { fixture.server.stop() }
        let key = fixture.keys["ed25519"]!
        let publicPath = fixture.scratch.file("key.pub")
        try key.publicKey.openSSHString().write(toFile: publicPath, atomically: true, encoding: .utf8)
        let message = fixture.scratch.file("message")
        try "test-only".write(toFile: message, atomically: true, encoding: .utf8)

        let saturation = PoolSaturation()
        defer { saturation.release() }
        try #require(saturation.saturate(), "could not fill the cooperative pool")

        // Answers take milliseconds; the timeout only bounds how long a regression takes to fail.
        let listing = try fixture.run(OpenSSHTools.sshAdd, ["-L"], timeout: 30)
        #expect(listing.status == 0, "\(listing.stderr)")
        #expect(listing.stdout.split(separator: "\n").count == TestKeys.supportedSpecs.count)
        let sign = try fixture.run(OpenSSHTools.sshKeygen, ["-Y", "sign", "-n", "git", "-f", publicPath, message], timeout: 30)
        #expect(sign.status == 0, "\(sign.stderr)")
        saturation.release()
        #expect(fixture.approver.requests.count == 1)
    }

    @Test func socketPathLengthIsEnforced() throws {
        let tooLong = "/tmp/" + String(repeating: "p", count: UnixSocketPath.maximumByteCount)
        #expect(throws: UnixSocketPathError.self) {
            try TestAgentServer(path: tooLong, dispatcher: AgentDispatcher(keys: FakeKeySource([]), approver: RecordingApprover(.deny)))
        }
    }
}
