import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// A connection is answered only while the process using it is the one inspected at connect,
/// and only if nothing was written before the app's challenge. Real processes: a `perl` client
/// that forks and `exec`s `/bin/sleep` (Apple-signed, standing in for the genuinely signed tool)
/// while a child does the talking.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct PeerBindingServerTests {
    static let hello = ClientMessage.hello(ClientHello(cliVersion: "2.0.0", cliBuild: "1"))
    static let get = ClientMessage.get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))

    private func makeServer(
        _ directory: TemporarySocketDirectory,
        _ handler: any IPCRequestHandling,
        describer: any IPCPeerDescribing = PeerInspector(),
        beforeCapture: (@Sendable (Int32) -> Void)? = nil
    ) throws -> IPCServer {
        var configuration = IPCServer.Configuration(socketPath: try directory.socketPath, app: BuildIdentity(version: "2.0.0", build: "1"))
        configuration.beforeCapture = beforeCapture
        let server = IPCServer(configuration: configuration, verifier: AppleSignedVerifier(), describer: describer, handler: handler)
        try server.start()
        return server
    }

    /// Stands in for an app that was paused or busy when the connection arrived: capture waits
    /// until the peer's parent has `exec`'d `/bin/sleep` (bounded).
    static let captureAfterExec: @Sendable (Int32) -> Void = { descriptor in
        for _ in 0..<1_000 {
            if let token = try? PeerAuditToken.ofPeer(socket: descriptor),
               SystemProcessInfoSource().executablePath(of: token).value == "/bin/sleep" { return }
            usleep(10_000)
        }
    }

    // MARK: N1: written before the challenge, then exec

    /// The reviewer's attack. The hello and the request are written at once, the parent then
    /// `exec`s a signed program, and the app captures the peer only afterwards: the captured
    /// image passes the code requirement, but bytes were already waiting before the challenge,
    /// so nothing is served. What this proves: capture timing chosen by the attacker no longer
    /// helps, because no frame written before the challenge can carry it.
    @Test func bytesWrittenBeforeTheChallengeAreRefusedEvenIfASignedImageIsCaptured() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        let service = fixture.service
        service.presenter.autoAnswer = .allowOnce
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let server = try makeServer(directory, service.service, describer: FixedDescriber(), beforeCapture: Self.captureAfterExec)
        defer { server.stop() }

        let output = directory.path + "/received"
        let client = try PerlClient(script: PerlClient.writeThenExecParent, socket: try directory.socketPath, messages: [Self.hello, Self.get], output: output)
        #expect(await eventuallyAcrossThreads { FileManager.default.fileExists(atPath: output) })
        let received = String(decoding: (try? Data(contentsOf: URL(fileURLWithPath: output))) ?? Data(), as: UTF8.self)
        #expect(!received.contains(VaultAccessServiceTests.apiKey))
        #expect(!received.contains("\"type\":\"value\""))
        #expect(received.contains("PassStore speaks first"))
        #expect(service.presenter.shownCount == 0)
        let entry = try #require(service.auditLog.timeline.last)
        #expect(entry.reason == "wroteBeforeChallenge")
        #expect(entry.outcome == .denied)
        _ = client
    }

    /// The same attack without writing first: the parent `exec`s before capture, the child
    /// reads the challenge (which makes it the peer the kernel reports) and sends the hello.
    @Test func aChildThatReadsTheChallengeForAnExecdParentIsRefused() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler, beforeCapture: Self.captureAfterExec)
        defer { server.stop() }

        let client = try PerlClient(script: PerlClient.forkThenExecParent, socket: try directory.socketPath, messages: [Self.hello, .status(StatusRequest())])
        #expect(await eventuallyAcrossThreads { handler.brokenBindings.count == 1 })
        let broken = try #require(handler.brokenBindings.first)
        #expect(broken.current.map { $0.pid != client.process.processIdentifier } == true)
        #expect(broken.current?.executablePath.value == "/usr/bin/perl")
        #expect(handler.requests.isEmpty)
    }

    /// Without the late capture: the check at connect sees the parent before its `exec`.
    @Test func aForkedChildTalkingForAnExecdParentIsRefusedAtHello() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler)
        defer { server.stop() }

        let client = try PerlClient(script: PerlClient.forkThenExecParent, socket: try directory.socketPath, messages: [Self.hello, .status(StatusRequest())])
        #expect(await eventuallyAcrossThreads { handler.brokenBindings.count == 1 })
        let broken = try #require(handler.brokenBindings.first)
        #expect(broken.inspected == nil)
        #expect(broken.verb == nil)
        #expect(broken.current.map { $0.pid != client.process.processIdentifier } == true)
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
    }

    /// The hello came from the inspected process, the request from a forked child: refused
    /// before any prompt, logged, counted against the session, and nothing is answered.
    @Test func aRequestFromAnotherProcessIsRefusedLoggedAndCounted() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        let service = fixture.service
        service.presenter.autoAnswer = .allowOnce

        for attempt in 1...3 {
            let output = fixture.directory.path + "/received-\(attempt)"
            let client = try PerlClient(
                script: PerlClient.helloFromParentRequestFromChild,
                socket: try fixture.directory.socketPath,
                messages: [Self.hello, Self.get],
                output: output
            )
            // Aggregated: one summary per requester and reason, counted.
            #expect(await eventuallyAcrossThreads {
                service.auditLog.refusals.first { $0.latest.reason == VaultAccessService.peerChangedReason }?.count == attempt
            })
            #expect(await eventuallyAcrossThreads { FileManager.default.fileExists(atPath: output) })
            let received = (try? Data(contentsOf: URL(fileURLWithPath: output))) ?? Data()
            #expect(!String(decoding: received, as: UTF8.self).contains(VaultAccessServiceTests.apiKey))
            #expect(received.isEmpty, "the impostor got an answer")
            _ = client
        }
        #expect(service.presenter.shownCount == 0)
        let entry = try #require(service.auditLog.timeline.last)
        #expect(entry.verb == .get)
        #expect(entry.outcome == .denied)

        // Three refusals: the terminal the requests were attributed to is now blocked.
        let honest = try fixture.client()
        try honest.send(Self.get)
        let messages = await honest.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected the session to be blocked: \(messages)")
            return
        }
        #expect(error.reason == .rateLimited)
    }

    // MARK: The challenge itself

    @Test func aHelloWithoutTheChallengeIsRefusedLoggedAndCounted() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        for (label, echoed) in [("none", Data?.none), ("wrong", Data(repeating: 7, count: 32))] {
            let client = try TestIPCClient(path: try fixture.directory.socketPath)
            try client.readChallenge()
            try client.send(Self.hello, challenge: echoed)
            let messages = await client.receiveAll()
            #expect(!messages.contains { if case .hello = $0 { true } else { false } }, "\(label)")
            guard case let .error(error)? = messages.last else {
                Issue.record("\(label): expected a refusal")
                continue
            }
            #expect(error.code == .malformedRequest, "\(label)")
            #expect(fixture.service.auditLog.timeline.last?.reason == "challengeMismatch", "\(label)")
        }
    }

    @Test func aRequestWithoutTheChallengeIsRefused() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        _ = await client.receive()
        try client.send(Self.get, challenge: nil)
        let messages = await client.receiveAll()
        #expect(!messages.contains { if case .value = $0 { true } else { false } })
        #expect(fixture.service.presenter.shownCount == 0)
        #expect(fixture.service.auditLog.timeline.last?.reason == "challengeMismatch")
    }

    /// A tool of protocol 1 spoke first. It gets the app's version range and a clear error,
    /// not a hang, and it is not counted as an attack.
    @Test func aProtocolOneToolIsToldItIsOutOfDate() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        let client = try TestIPCClient(path: try fixture.directory.socketPath)
        try client.send(.hello(ClientHello(proto: 1, cliVersion: "2.0.0", cliBuild: "1")), challenge: nil)
        let messages = await client.receiveAll(timeout: 15)
        guard case let .error(error)? = messages.last else {
            Issue.record("expected a version error: \(messages)")
            return
        }
        // Either the app saw the hello already waiting, or it sent its challenge first; both
        // end in the app's version range and the version error.
        #expect(error.code == .incompatibleVersion)
        guard case let .hello(reply)? = messages.first(where: { if case .hello = $0 { true } else { false } }) else {
            Issue.record("no version range: \(messages)")
            return
        }
        #expect(reply.minProto == 2)
        #expect(!fixture.service.auditLog.timeline.contains { $0.reason == "wroteBeforeChallenge" })
    }

    // MARK: N2

    /// One answer, then the app shuts the connection down: nothing further can be read or sent.
    @Test func theConnectionIsShutDownRightAfterTheAnswer() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        try client.send(Self.get)
        _ = await client.receive() // hello
        _ = await client.receive() // awaitingApproval
        guard case .message(.value) = await client.receive() else {
            Issue.record("no value")
            return
        }
        #expect(await client.receive(timeout: 5) == .closed)
        #expect(await eventuallyAcrossThreads { fixture.server.connectionCount == 0 })
    }

    @Test func anOrdinaryClientIsServed() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        try client.send(Self.get)
        let messages = await client.receiveAll()
        #expect(messages.last == .value(ValueResult(itemID: fixture.service.stripeID, fieldKey: "apiKey", value: VaultAccessServiceTests.apiKey)))
        #expect(!fixture.service.auditLog.timeline.contains { $0.reason == VaultAccessService.peerChangedReason })
    }
}
