import Darwin
import Foundation
@_spi(Testing) import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// The XPC server (protocol 3) against the scripted handler, over a real anonymous listener in
/// this test process. The code requirements are real and checked by XPC on every message: the
/// only one this unsigned host can meet is a pin of its own cdhash. A team requirement stands
/// for "some other program".
///
/// The checks go through `com.apple.CodeSigningHelper`: inside a command sandbox that blocks
/// it every message is dropped, so these tests need an unrestricted process, as on CI.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct XPCTerminalServerTests {
    private let app = BuildIdentity(version: "2.0.0", build: "1")

    nonisolated static func ownPin() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement.developmentPin(cdhash: try #require(CodeSigning.ownIdentity().value?.cdhash))
    }

    private func makeServer(
        handler: ScriptedHandler,
        requirement: XPCPeerCodeRequirement? = nil,
        configure: (inout XPCTerminalServer.Configuration) -> Void = { _ in }
    ) throws -> XPCTerminalServer {
        var configuration = XPCTerminalServer.Configuration(app: app, peerRequirement: try requirement ?? Self.ownPin())
        configure(&configuration)
        let server = XPCTerminalServer(configuration: configuration, describer: FixedDescriber(), handler: handler)
        server.start()
        return server
    }

    // MARK: Served

    @Test func aRequestIsAnsweredAfterTheHelloAndTheConnectionCloses() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        try client.hello()
        #expect(await client.waitForMessages(1))
        guard case let .hello(reply)? = client.messages.first else {
            Issue.record("expected the app's hello, got \(client.messages)")
            return
        }
        #expect(reply.proto == 3 && reply.minProto == 3 && reply.maxProto == 3)
        #expect(reply.capabilities.isEmpty)
        #expect(client.connection.isServerVerified)

        try client.send(.status(StatusRequest()))
        #expect(await client.waitForClose())
        #expect(client.messages.last == .status(StatusResult(isLocked: false)))
        #expect(client.closure == .peerGone)
        #expect(handler.requests.count == 1)
        let id = try #require(handler.contexts.first?.connection)
        #expect(await eventuallyAcrossThreads { handler.finished == [id] })
        #expect(server.connectionCount == 0)
        #expect(server.refusals.isEmpty && server.listenerRefusals.isEmpty)
        #expect(handler.refusals.isEmpty)
    }

    @Test func eventsArriveAheadOfTheResult() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        try client.send(.status(StatusRequest()))

        #expect(await client.waitForMessages(2))
        #expect(client.messages.last == .event(Event(kind: .awaitingApproval)))
        let context = try #require(handler.contexts.first)
        #expect(context.isConnected())
        guard case .intact = context.checkPeerBinding() else {
            Issue.record("the requester should still be bound")
            return
        }
        handler.releaseAll()
        #expect(await client.waitForClose())
        #expect(client.messages.last == .status(StatusResult(isLocked: false)))
    }

    @Test func aScanUploadIsReassembled() async throws {
        let handler = ScriptedHandler()
        handler.response = .scan(ScanResult(findings: []))
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        try client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("first ".utf8), last: false)))
        try client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("half".utf8), last: true)))
        try client.send(.scanChunk(ScanChunk(path: "b.txt", data: Data("other".utf8), last: true)))
        try client.send(.scanEnd(ScanEnd()))

        #expect(await client.waitForClose())
        #expect(client.messages.last == .scan(ScanResult(findings: [])))
        #expect(handler.preflights == 1)
        guard case let .scan(begin, blobs)? = handler.requests.first else {
            Issue.record("no scan request")
            return
        }
        #expect(begin.mode == .staged)
        #expect(blobs == [ScanBlob(path: "a.txt", data: Data("first half".utf8)), ScanBlob(path: "b.txt", data: Data("other".utf8))])
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 })
    }

    @Test func aPreflightAnswerEndsTheScanBeforeItsUploadIsHandedOver() async throws {
        let handler = ScriptedHandler()
        handler.preflightAnswer = .error(ErrorResponse(code: .denied, message: "Denied.", reason: .user))
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        try? client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("x".utf8), last: true)))
        try? client.send(.scanEnd(ScanEnd()))

        #expect(await client.waitForClose())
        #expect(client.messages.last == .error(ErrorResponse(code: .denied, message: "Denied.", reason: .user)))
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 && handler.finished.count == 1 })
    }

    @Test func scanUploadsShareOneBound() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler) { $0.maximumScanBytesInFlight = 1024 }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        try client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data(count: 2048), last: true)))
        #expect(await client.waitForClose())
        guard case let .error(error)? = client.messages.last else {
            Issue.record("expected an error, got \(client.messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 })
    }

    // MARK: Who is asking

    @Test func aHelloWithoutItsTokenIsRefusedAndOnlyCounted() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        try client.send(.hello(ClientHello(proto: 3, cliVersion: "2.0.0", cliBuild: "1")))
        #expect(await client.waitForClose())
        #expect(client.messages.map(\.errorCode) == [.unavailable])
        #expect(server.refusals == [.tokenNotAccepted: 1])
        // Nothing reaches the app: no log entry, no count against a session.
        #expect(handler.refusals.isEmpty && handler.requests.isEmpty && handler.finished.isEmpty)
    }

    @Test func aTokenOfAnotherProcessIsRefused() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        let parent = PeerAuditToken.synthetic(pid: getppid(), pidVersion: 1, euid: getuid())
        try client.hello(token: parent.data)
        #expect(await client.waitForClose())
        #expect(client.messages.map(\.errorCode) == [.unavailable])
        #expect(server.refusals == [.tokenNotAccepted: 1])
        #expect(handler.refusals.isEmpty)
    }

    @Test func aTokenOfAnotherImageOfThisProcessIsRefused() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        // The right pid and user, a stale pid version: what a token from before an `exec`
        // looks like. The real token-keyed lookup refuses it.
        var words = try PeerAuditToken.current().auditToken
        words.val.7 &+= 1
        try client.hello(token: PeerAuditToken(words).data)
        #expect(await client.waitForClose())
        #expect(server.refusals == [.tokenNotAccepted: 1])
        #expect(handler.refusals.isEmpty)
    }

    @Test func aPeerThatFailsTheRequirementNeverReachesTheServer() async throws {
        let handler = ScriptedHandler()
        let other = try XPCPeerCodeRequirement(.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli))
        let server = try makeServer(handler: handler, requirement: other)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        try client.hello()
        #expect(await client.waitForClose())
        #expect(client.messages.isEmpty)
        // Aggregate only (M1): no requester, nothing for the app to log or count.
        #expect(await eventuallyAcrossThreads { server.listenerRefusals == [.requirementNotSatisfied: 1] })
        #expect(server.refusals.isEmpty)
        #expect(handler.refusals.isEmpty && handler.requests.isEmpty)
        #expect(server.connectionCount == 0)
    }

    // MARK: Protocol

    @Test func aSocketProtocolToolIsToldItIsOutOfDate() async throws {
        let server = try makeServer(handler: ScriptedHandler())
        defer { server.stop() }
        let client = try XPCTestClient(server)

        try client.hello(proto: 2)
        #expect(await client.waitForClose())
        guard case let .hello(reply)? = client.messages.first else {
            Issue.record("expected a hello, got \(client.messages)")
            return
        }
        #expect(reply.minProto == 3)
        #expect(client.messages.last?.errorCode == .incompatibleVersion)
    }

    @Test func aRequestInPlaceOfTheHelloIsRefused() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)

        try client.send(.status(StatusRequest()))
        #expect(await client.waitForClose())
        #expect(client.messages.map(\.errorCode) == [.malformedRequest])
        #expect(handler.requests.isEmpty)
    }

    @Test func anUnknownRequestIsUnsupported() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        try client.connection.send(Array(#"{"type":"teleport"}"#.utf8))
        #expect(await client.waitForClose())
        #expect(client.messages.last?.errorCode == .unsupportedRequest)
        #expect(handler.requests.isEmpty)
    }

    @Test func aRequestThatDoesNotArriveInTimeIsRefused() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler) { $0.requestTimeout = 0.2 }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()

        #expect(await client.waitForClose())
        #expect(client.messages.last?.errorCode == .malformedRequest)
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { handler.finished.count == 1 })
    }

    // MARK: Bounds and hang-up

    @Test func oneSessionCannotHoldMoreThanItsShare() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler) { $0.maximumConnectionsPerSession = 1 }
        defer { server.stop() }

        let first = try XPCTestClient(server)
        try first.hello()
        #expect(await first.waitForMessages(1))
        try first.send(.status(StatusRequest()))
        #expect(await eventuallyAcrossThreads { handler.heldCount == 1 })

        let second = try XPCTestClient(server)
        try second.hello()
        #expect(await second.waitForClose())
        guard case let .error(error)? = second.messages.last else {
            Issue.record("expected an error, got \(second.messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        // The requester is authenticated here, so it is reported, with its description.
        #expect(await eventuallyAcrossThreads { handler.refusals.count == 1 })
        #expect(handler.refusals.first?.reason == "overConnectionCap")
        #expect(handler.refusals.first?.observed != nil)

        handler.releaseAll()
        #expect(await first.waitForClose())

        // The slot is free again.
        handler.holdsRequests = false
        let third = try XPCTestClient(server)
        try third.hello()
        #expect(await third.waitForMessages(1))
        try third.send(.status(StatusRequest()))
        #expect(await third.waitForClose())
        #expect(third.messages.last == .status(StatusResult(isLocked: false)))
    }

    @Test func aHangUpCancelsTheRequestAndFinishesAfterTheHandler() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        try client.send(.status(StatusRequest()))
        #expect(await eventuallyAcrossThreads { handler.heldCount == 1 })
        let context = try #require(handler.contexts.first)

        client.connection.cancel()
        #expect(await eventuallyAcrossThreads { handler.cancelled == [context.connection] })
        #expect(!context.isConnected())
        guard case .peerGone = context.checkPeerBinding() else {
            Issue.record("a hung-up requester is gone")
            return
        }
        // The scripted handler returns once cancelled; only then is the connection finished.
        #expect(await eventuallyAcrossThreads { handler.finished == [context.connection] })
        #expect(server.connectionCount == 0)
        #expect(handler.refusals.isEmpty)
    }

    @Test func aMessageWhileTheRequestIsHandledCancelsIt() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        try client.send(.status(StatusRequest()))
        #expect(await eventuallyAcrossThreads { handler.heldCount == 1 })

        try client.send(.status(StatusRequest()))
        #expect(await client.waitForClose())
        #expect(await eventuallyAcrossThreads { handler.cancelled.count == 1 && handler.finished.count == 1 })
        // Only the event went out, no result.
        #expect(client.messages.last == .event(Event(kind: .awaitingApproval)))
    }

    @Test func closingAllConnectionsCancelsEveryRequest() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let clients = try (0..<2).map { _ in try XPCTestClient(server) }
        for client in clients {
            try client.hello()
            #expect(await client.waitForMessages(1))
            try client.send(.status(StatusRequest()))
        }
        #expect(await eventuallyAcrossThreads { handler.heldCount == 2 })

        server.closeAllConnections()
        #expect(await eventuallyAcrossThreads { handler.cancelled.count == 2 && handler.finished.count == 2 })
        for client in clients { #expect(await client.waitForClose()) }
        #expect(server.connectionCount == 0)
    }

    @Test func connectionIDsNeverMeetTheSocketServers() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        try client.send(.status(StatusRequest()))
        #expect(await client.waitForClose())
        let id = try #require(handler.contexts.first?.connection)
        #expect(id.rawValue >= 1 << 63)
    }
}

/// A protocol 3 client: the transport's own client (send order enforced), decoding what the
/// server sends on a private task.
nonisolated final class XPCTestClient: @unchecked Sendable {
    let connection: XPCMessageClient
    private let lock = NSLock()
    private var received: [ServerMessage] = []
    private var closedBecause: XPCPeerClosure?

    init(_ server: XPCTerminalServer) throws {
        connection = try XPCMessageClient(target: .endpoint(server.endpoint()), serverRequirement: XPCTerminalServerTests.ownPin())
        let events = connection.events
        Task.detached { [weak self] in
            for await event in events {
                switch event {
                case let .message(payload):
                    guard let message = try? MessageCodec.decodeServerMessage(payload) else { continue }
                    self?.lock.withLock { self?.received.append(message) }
                case let .closed(closure):
                    self?.lock.withLock { self?.closedBecause = closure }
                }
            }
        }
    }

    var messages: [ServerMessage] { lock.withLock { received } }
    var closure: XPCPeerClosure? { lock.withLock { closedBecause } }

    func send(_ message: ClientMessage) throws {
        try connection.send(MessageCodec.encode(message))
    }

    /// A `hello` with this process's own token unless another is given.
    func hello(proto: Int = ProtocolVersion.xpcCurrent, token: Data? = nil) throws {
        let token = try token ?? PeerAuditToken.current().data
        try send(.hello(ClientHello(proto: proto, cliVersion: "2.0.0", cliBuild: "1", auditToken: token)))
    }

    @MainActor
    func waitForMessages(_ count: Int) async -> Bool {
        await eventuallyAcrossThreads { self.messages.count >= count }
    }

    @MainActor
    func waitForClose() async -> Bool {
        await eventuallyAcrossThreads { self.closure != nil }
    }
}

private extension ServerMessage {
    var errorCode: ErrorCode? {
        if case let .error(error) = self { return error.code }
        return nil
    }
}

/// The real `VaultAccessService` behind the XPC server. Only the approval panel, Touch ID and
/// the requester description are stand-ins.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct XPCTerminalAccessIntegrationTests {
    @MainActor
    final class Fixture {
        let service: VaultAccessServiceTests.Fixture
        let server: XPCTerminalServer

        init() throws {
            service = try VaultAccessServiceTests.Fixture()
            let configuration = XPCTerminalServer.Configuration(
                app: BuildIdentity(version: "2.0.0", build: "1"), peerRequirement: try XPCTerminalServerTests.ownPin()
            )
            server = XPCTerminalServer(configuration: configuration, describer: FixedDescriber(), handler: service.service)
            server.start()
        }

        func client() async throws -> XPCTestClient {
            let client = try XPCTestClient(server)
            try client.hello()
            #expect(await client.waitForMessages(1))
            return client
        }

        deinit {
            server.stop()
        }
    }

    @Test func aValueIsServedAfterApproval() async throws {
        let fixture = try Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try await fixture.client()
        try client.send(TerminalAccessIntegrationTests.get)
        #expect(await client.waitForClose())
        #expect(client.messages.dropFirst().first == .event(Event(kind: .awaitingApproval)))
        #expect(client.messages.last == .value(ValueResult(itemID: fixture.service.stripeID, fieldKey: "apiKey", value: VaultAccessServiceTests.apiKey)))
    }

    /// The tool exits while its prompt is up: the prompt goes away and the attempt is logged as
    /// cancelled, not as an impersonation.
    @Test func aToolThatHangsUpWithdrawsItsPrompt() async throws {
        let fixture = try Fixture()
        let client = try await fixture.client()
        try client.send(TerminalAccessIntegrationTests.get)
        #expect(await client.waitForMessages(2))
        #expect(fixture.service.presenter.currentApproval != nil)

        client.connection.cancel()

        #expect(await eventuallyAcrossThreads { fixture.service.presenter.current == nil })
        #expect(await eventuallyAcrossThreads { fixture.service.auditLog.timeline.last?.outcome == .cancelled })
        #expect(!fixture.service.auditLog.timeline.contains { $0.reason == VaultAccessService.peerChangedReason })
        #expect(fixture.service.service.approvals.pendingApprovalCount == 0)
        #expect(await eventuallyAcrossThreads { fixture.server.connectionCount == 0 })
    }

    @Test func aLockedStagedScanIsAnsweredBeforeTheUpload() async throws {
        let fixture = try Fixture()
        fixture.service.lock()
        let client = try await fixture.client()
        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        try? client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("x".utf8), last: true)))
        #expect(await client.waitForClose())
        guard case let .error(error)? = client.messages.last else {
            Issue.record("expected the locked answer: \(client.messages)")
            return
        }
        #expect(error.code == .lockedTimeout)
        #expect(await eventuallyAcrossThreads { fixture.server.scanBytesHeld == 0 })
    }
}
