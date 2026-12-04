import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// The real `VaultAccessService` behind the real `IPCServer`, on a socket in a temporary
/// directory, with a client speaking the real frames. Only the approval panel, Touch ID and the
/// requester description are stand-ins.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct TerminalAccessIntegrationTests {
    @MainActor
    final class Fixture {
        let service: VaultAccessServiceTests.Fixture
        let directory: TemporarySocketDirectory
        let server: IPCServer

        init(configure: (inout IPCServer.Configuration) -> Void = { _ in }) throws {
            service = try VaultAccessServiceTests.Fixture()
            directory = try TemporarySocketDirectory()
            var configuration = IPCServer.Configuration(socketPath: try directory.socketPath, app: BuildIdentity(version: "2.0.0", build: "1"))
            configure(&configuration)
            server = IPCServer(configuration: configuration, verifier: AcceptingVerifier(), describer: FixedDescriber(), handler: service.service)
            try server.start()
        }

        func client() throws -> TestIPCClient {
            let client = try TestIPCClient(path: try directory.socketPath)
            try client.hello()
            return client
        }

        deinit {
            server.stop()
            directory.remove()
        }
    }

    static let get = ClientMessage.get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))

    @Test func aValueIsServedAfterApproval() async throws {
        let fixture = try Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        try client.send(Self.get)
        let messages = await client.receiveAll()
        #expect(messages.dropFirst().first == .event(Event(kind: .awaitingApproval)))
        #expect(messages.last == .value(ValueResult(itemID: fixture.service.stripeID, fieldKey: "apiKey", value: VaultAccessServiceTests.apiKey)))
    }

    /// The tool exits while its prompt is up: the prompt goes away, the attempt is logged as
    /// cancelled and counted like a denial.
    @Test func aToolThatExitsWithdrawsItsPrompt() async throws {
        let fixture = try Fixture()
        var client: TestIPCClient? = try fixture.client()
        try client?.send(Self.get)
        _ = await client?.receive()
        #expect(await client?.receive() == .message(.event(Event(kind: .awaitingApproval))))
        #expect(fixture.service.presenter.currentApproval != nil)

        client = nil

        #expect(await eventuallyAcrossThreads { fixture.service.presenter.current == nil })
        // The log entry is written when the service's wait resumes, after the prompt is gone:
        // wait for it rather than assume it is already there.
        #expect(await eventuallyAcrossThreads { fixture.service.auditLog.timeline.last?.outcome == .cancelled })
        // An ordinary exit is not an impersonation.
        #expect(!fixture.service.auditLog.timeline.contains { $0.reason == VaultAccessService.peerChangedReason })
        #expect(fixture.service.service.approvals.pendingApprovalCount == 0)
        #expect(await eventuallyAcrossThreads { fixture.server.connectionCount == 0 })
    }

    /// Approved, then the screen locks before the value goes out: the tool gets a cancellation.
    @Test func anEventAfterApprovalCancelsOverTheSocket() async throws {
        let fixture = try Fixture()
        let service = fixture.service
        service.presenter.autoAnswer = .allowOnce
        var fired = false
        service.presenter.onPresent = { [weak service] content in
            guard content == nil, !fired, let service, service.authenticator.calls.count == 1 else { return }
            fired = true
            fixture.server.closeAllConnections()
            service.service.handle(.screenLocked)
        }
        let client = try fixture.client()
        try client.send(Self.get)
        let messages = await client.receiveAll()
        #expect(fired)
        #expect(!messages.contains { if case .value = $0 { true } else { false } })
    }

    /// A locked vault answers a staged scan before its upload: the upload is never held.
    @Test func aLockedStagedScanIsAnsweredBeforeTheUpload() async throws {
        let fixture = try Fixture()
        fixture.service.lock()
        let client = try fixture.client()
        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        let messages = await client.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected the locked answer: \(messages)")
            return
        }
        #expect(error.code == .lockedTimeout)
        #expect(fixture.server.scanBytesHeld == 0)
    }

    @Test func aScanReportsLinesWithoutNamingTheSecret() async throws {
        let fixture = try Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        try client.send(.scanChunk(ScanChunk(path: "a.env", data: Data("A=1\nKEY=\(VaultAccessServiceTests.apiKey)\n".utf8), last: true)))
        try client.send(.scanEnd(ScanEnd()))
        let messages = await client.receiveAll()
        #expect(messages.last == .scan(ScanResult(findings: [
            ScanFinding(path: "a.env", line: 2, itemID: VaultAccessService.unknownItem, itemTitle: "a secret stored in PassStore", fieldKey: "", fieldLabel: "")
        ])))
        #expect(await eventuallyAcrossThreads { fixture.server.scanBytesHeld == 0 })
    }
}

/// Server bounds added after the security review, with a scripted handler.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct IPCServerLimitTests {
    private func makeServer(
        _ directory: TemporarySocketDirectory,
        _ handler: ScriptedHandler,
        describer: any IPCPeerDescribing = FixedDescriber(),
        configure: (inout IPCServer.Configuration) -> Void
    ) throws -> IPCServer {
        var configuration = IPCServer.Configuration(socketPath: try directory.socketPath, app: BuildIdentity(version: "2.0.0", build: "1"))
        configure(&configuration)
        let server = IPCServer(configuration: configuration, verifier: AcceptingVerifier(), describer: describer, handler: handler)
        try server.start()
        return server
    }

    /// Every frame used to reset a ten-minute idle deadline; now the whole request has one.
    @Test func aRequestHasAnOverallDeadline() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler) {
            $0.requestTimeout = 0.2
            $0.idleTimeout = 10
        }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        // Keep trickling within the idle timeout; the overall deadline still ends it.
        var index = 0
        while true {
            if (try? client.send(.scanChunk(ScanChunk(path: "f\(index)", data: Data(), last: true)))) == nil { break }
            index += 1
            if case .message(.error) = await client.receive(timeout: 0.02) { break }
            if index > 10_000 { break }
        }
        #expect(index < 10_000)
        #expect(handler.requests.isEmpty)
    }

    /// Scan bytes held at once are bounded across connections, empty chunks included.
    @Test func scanUploadsShareABoundedBudget() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler) { $0.maximumScanBytesInFlight = 10 * ScanLimits.chunkOverhead }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        for index in 0..<20 {
            try? client.send(.scanChunk(ScanChunk(path: "\(index)", data: Data(), last: true)))
        }
        try? client.send(.scanEnd(ScanEnd()))
        let messages = await client.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected a refusal: \(messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 })
    }

    @Test func aPreflightAnswerSkipsTheUpload() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.preflightAnswer = .error(ErrorResponse(code: .denied, message: "no", reason: .remote))
        let server = try makeServer(directory, handler) { _ in }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        let messages = await client.receiveAll()
        #expect(messages.last == .error(ErrorResponse(code: .denied, message: "no", reason: .remote)))
        #expect(handler.requests.isEmpty)
        #expect(handler.preflights == 1)
    }

    /// One terminal cannot hold every connection slot.
    @Test func oneSessionHasAConnectionCap() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(directory, handler) { $0.maximumConnectionsPerSession = 1 }
        defer { server.stop() }

        let first = try TestIPCClient(path: try directory.socketPath)
        try first.hello()
        try first.send(.status(StatusRequest()))
        _ = await first.receive()
        #expect(await first.receive() == .message(.event(Event(kind: .awaitingApproval))))

        // Refused at capture: the app sends no challenge, only the refusal.
        let second = try TestIPCClient(path: try directory.socketPath)
        let messages = await second.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected a refusal: \(messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        handler.releaseAll()
        _ = await first.receiveAll()
    }

    /// No connection outlives `maximumLifetime`, however it is spent.
    @Test func aConnectionHasAMaximumLifetime() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(directory, handler) { $0.maximumLifetime = 0.2 }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.status(StatusRequest()))
        _ = await client.receiveAll()
        #expect(await eventuallyAcrossThreads { handler.cancelled.count == 1 })
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
        #expect(await eventuallyAcrossThreads { handler.finished.count == 1 })
    }

    /// N7: a new pty per request makes a new terminal session every time; the app above them
    /// all has a cap of its own.
    @Test func connectionsAreCappedPerAppAcrossPtys() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        final class Ptys: IPCPeerDescribing, @unchecked Sendable {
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
        let server = try makeServer(directory, handler, describer: Ptys()) {
            $0.maximumConnectionsPerSession = 3
            $0.maximumConnectionsPerApplication = 2
        }
        defer { server.stop() }

        var held: [TestIPCClient] = []
        for _ in 0..<2 {
            let client = try TestIPCClient(path: try directory.socketPath)
            try client.hello()
            try client.send(.status(StatusRequest()))
            _ = await client.receive()
            #expect(await client.receive() == .message(.event(Event(kind: .awaitingApproval))))
            held.append(client)
        }
        let third = try TestIPCClient(path: try directory.socketPath)
        let messages = await third.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected a refusal: \(messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        handler.releaseAll()
    }

    /// M2: the per-session cap applies at capture, before the app sends anything, and the
    /// refusal is reported.
    @Test func capsApplyAtCaptureBeforeTheChallenge() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(directory, handler) { $0.maximumConnectionsPerSession = 1 }
        defer { server.stop() }

        let first = try TestIPCClient(path: try directory.socketPath)
        try first.hello()
        try first.send(.status(StatusRequest()))
        _ = await first.receive()
        #expect(await first.receive() == .message(.event(Event(kind: .awaitingApproval))))

        let second = try TestIPCClient(path: try directory.socketPath)
        let messages = await second.receiveAll()
        #expect(!messages.contains { if case .challenge = $0 { true } else { false } })
        guard case let .error(error)? = messages.last else { Issue.record("expected a refusal: \(messages)"); return }
        #expect(error.reason == .rateLimited)
        #expect(await eventuallyAcrossThreads { handler.refusals.contains { $0.reason == "overConnectionCap" } })
        handler.releaseAll()
    }

    /// M2: a client that passes the code check and then says nothing is refused quickly, and
    /// that is counted.
    @Test func aSilentClientIsRefusedAndCounted() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler) { $0.handshakeTimeout = 0.1 }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        _ = await client.receiveAll()
        #expect(await eventuallyAcrossThreads { handler.refusals.contains { $0.reason == "handshakeTimeout" } })
        #expect(IPCServer.Configuration(socketPath: try directory.socketPath, app: BuildIdentity(version: "1", build: "1")).handshakeTimeout == 2)
    }

    /// The tool's own `hello` nonce is echoed, under a declared capability.
    @Test func theHelloNonceIsEchoed() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(directory, handler) { _ in }
        defer { server.stop() }
        let client = try TestIPCClient(path: try directory.socketPath)
        try client.readChallenge()
        let nonce = Data((0..<32).map { UInt8($0) })
        try client.send(.hello(ClientHello(cliVersion: "2.0.0", cliBuild: "1", nonce: nonce)))
        guard case let .message(.hello(reply)) = await client.receive() else { Issue.record("no hello"); return }
        #expect(reply.nonce == nonce)
        #expect(reply.capabilities.contains(ServerCapability.helloNonce))
    }
}
