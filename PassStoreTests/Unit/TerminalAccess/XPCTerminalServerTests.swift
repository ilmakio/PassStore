import Darwin
import Foundation
@_spi(Testing) import PassStoreIPC
import PassStorePolicy
import Testing
import XPC
@testable import PassStore

/// The XPC server (protocol 3) against the scripted handler, over a real anonymous listener in
/// this test process. The code requirements are real and checked by XPC on every message: the
/// only one this unsigned host can meet is a pin of its own cdhash. A team requirement stands
/// for "some other program".
///
/// The checks go through `com.apple.CodeSigningHelper`: inside a command sandbox that blocks
/// it every message is dropped, so these tests need an unrestricted process, as on CI.
@MainActor
// The limit only catches hangs. It leaves room for a main actor held by other suites: a
// host name lookup in one of them once held it for a full minute on CI.
@Suite(.serialized, .timeLimit(.minutes(3)))
struct XPCTerminalServerTests {
    private let app = BuildIdentity(version: "2.0.0", build: "1")

    nonisolated static func ownPin() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement.developmentPin(cdhash: try #require(CodeSigning.ownIdentity().value?.cdhash))
    }

    private func makeServer(
        handler: ScriptedHandler,
        requirement: XPCPeerCodeRequirement? = nil,
        describer: any IPCPeerDescribing = FixedDescriber(),
        configure: (inout XPCTerminalServer.Configuration) -> Void = { _ in }
    ) throws -> XPCTerminalServer {
        var configuration = XPCTerminalServer.Configuration(app: app, peerRequirement: try requirement ?? Self.ownPin())
        configuration.tolerateStalledTestRunner()
        configure(&configuration)
        let server = XPCTerminalServer(configuration: configuration, describer: describer, handler: handler)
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

        // The preflight runs on the main actor, which this test holds until the chunk is held:
        // every send below reaches a server that has not answered yet.
        let chunk = ScanChunk(path: "a.txt", data: Data("x".utf8), last: true)
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        try client.send(.scanChunk(chunk))
        try client.send(.scanEnd(ScanEnd()))
        #expect(Self.blockingWait { server.scanBytesHeld == ScanLimits.accountedLength(of: chunk) })
        #expect(handler.preflights == 0)

        #expect(await client.waitForClose())
        #expect(client.messages.last == .error(ErrorResponse(code: .denied, message: "Denied.", reason: .user)))
        #expect(handler.preflights == 1)
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 && handler.finished.count == 1 })
    }

    /// The whole upload, `scanEnd` included, arrives while the preflight runs: it is handed over
    /// once the preflight lets it through.
    @Test func anUploadThatEndsDuringThePreflightIsHandedOverAfterIt() async throws {
        let handler = ScriptedHandler()
        handler.response = .scan(ScanResult(findings: []))
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        let chunk = ScanChunk(path: "a.txt", data: Data("whole".utf8), last: true)
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        try client.send(.scanChunk(chunk))
        try client.send(.scanEnd(ScanEnd()))
        #expect(Self.blockingWait { server.scanBytesHeld == ScanLimits.accountedLength(of: chunk) })
        // Room for `scanEnd`, which leaves no trace of its own, before the preflight may run.
        usleep(200_000)
        #expect(handler.preflights == 0)

        #expect(await client.waitForClose())
        #expect(client.messages.last == .scan(ScanResult(findings: [])))
        guard case let .scan(_, blobs)? = handler.requests.first else {
            Issue.record("no scan request: \(client.messages)")
            return
        }
        #expect(blobs == [ScanBlob(path: "a.txt", data: Data("whole".utf8))])
        #expect(await eventuallyAcrossThreads { server.scanBytesHeld == 0 && handler.finished.count == 1 })
    }

    @Test func closingAllConnectionsDuringThePreflightReleasesTheUpload() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        let chunk = ScanChunk(path: "a.txt", data: Data("x".utf8), last: true)
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        try client.send(.scanChunk(chunk))
        #expect(Self.blockingWait { server.scanBytesHeld == ScanLimits.accountedLength(of: chunk) })
        server.closeAllConnections()
        #expect(server.scanBytesHeld == 0)
        #expect(server.connectionCount == 0)

        #expect(await client.waitForClose())
        // The preflight still ran; the connection finishes once it returned, and nothing was
        // being handled, so nothing is cancelled.
        #expect(await eventuallyAcrossThreads { handler.preflights == 1 && handler.finished.count == 1 })
        #expect(handler.requests.isEmpty && handler.cancelled.isEmpty)
    }

    /// S1: each chunk is added in place. A copy of the upload per chunk copied every blob so
    /// far, which made a large scan quadratic on the queue every connection shares.
    @Test func aScanOfManySmallFilesIsReassembledInLinearTime() async throws {
        let handler = ScriptedHandler()
        handler.response = .scan(ScanResult(findings: []))
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        let count = ScanLimits.maximumBlobCount
        let start = ContinuousClock.now
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        for index in 0..<count {
            try client.send(.scanChunk(ScanChunk(path: "Sources/Generated/Module/File\(index).swift", data: Data([0x61]), last: true)))
        }
        try client.send(.scanEnd(ScanEnd()))
        #expect(await eventuallyAcrossThreads({ client.closure != nil }, timeout: 40))
        let elapsed = ContinuousClock.now - start
        #expect(client.messages.last == .scan(ScanResult(findings: [])))
        guard case let .scan(_, blobs)? = handler.requests.first else {
            Issue.record("no scan request")
            return
        }
        #expect(blobs.count == count)
        #expect(elapsed < .seconds(4), "took \(elapsed)")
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

    @Test func aToolOfTheRetiredSocketProtocolIsToldItIsOutOfDate() async throws {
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

    /// N3: the request is due `requestTimeout` after the hello, also while the requester is
    /// still being described.
    @Test func theRequestTimeoutRunsWhileTheRequesterIsDescribed() async throws {
        let handler = ScriptedHandler()
        let describer = GatedDescriber()
        defer { describer.release() }
        let server = try makeServer(handler: handler, describer: describer) { $0.requestTimeout = 0.2 }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await eventuallyAcrossThreads { describer.entered })
        #expect(!describer.enteredOnCooperativePool)

        #expect(await eventuallyAcrossThreads({ client.closure != nil }, timeout: 5))
        #expect(client.messages.map(\.errorCode) == [.malformedRequest])
        #expect(server.connectionCount == 0)
        describer.release()
        try await Task.sleep(for: .milliseconds(200))
        // Never introduced to the handler: nothing to finish, nothing reported.
        #expect(handler.finished.isEmpty && handler.refusals.isEmpty)
    }

    /// The tool waits for the app's hello; a peer that speaks while it is being described is
    /// refused (a raw client, since `XPCMessageClient` cannot break that order).
    @Test func aMessageWhileTheRequesterIsDescribedIsRefused() async throws {
        let handler = ScriptedHandler()
        let describer = GatedDescriber()
        defer { describer.release() }
        let server = try makeServer(handler: handler, describer: describer)
        defer { server.stop() }
        let client = try RawXPCTestClient(server)
        try client.send(.hello(ClientHello(proto: 3, cliVersion: "2.0.0", cliBuild: "1", auditToken: PeerAuditToken.current().data)))
        #expect(await eventuallyAcrossThreads { describer.entered })
        try client.send(.status(StatusRequest()))

        #expect(await eventuallyAcrossThreads { client.isClosed })
        #expect(client.messages.map(\.errorCode) == [.malformedRequest])
        #expect(server.connectionCount == 0)
        describer.release()
        try await Task.sleep(for: .milliseconds(200))
        #expect(handler.finished.isEmpty && handler.refusals.isEmpty && handler.requests.isEmpty)
    }

    /// A description outlives its connection, and each one holds a GCD thread while it waits
    /// (in the app, for the main thread). A requester that says hello and hangs up at once, again
    /// and again, frees its listener slot every time; the descriptions still running must stay
    /// within `maximumConnections`, and a hello beyond that is refused until they come back.
    @Test func descriptionsThatOutliveTheirConnectionsAreBounded() async throws {
        let handler = ScriptedHandler()
        let describer = GatedDescriber()
        defer { describer.release() }
        let server = try makeServer(handler: handler, describer: describer) { $0.maximumConnections = 2 }
        defer { server.stop() }
        let hello = ClientMessage.hello(ClientHello(proto: 3, cliVersion: "2.0.0", cliBuild: "1", auditToken: try PeerAuditToken.current().data))

        for attempt in 1...4 {
            let client = try RawXPCTestClient(server)
            try client.send(hello)
            if attempt <= 2 {
                #expect(await eventuallyAcrossThreads { describer.enteredCount == attempt })
            } else {
                #expect(await eventuallyAcrossThreads { client.isClosed })
                #expect(client.messages.map(\.errorCode) == [.unavailable])
            }
            client.cancel()
            #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
        }
        #expect(describer.enteredCount == 2)
        #expect(server.describesInFlightCount == 2)
        #expect(server.refusals == [.tooManyBeingDescribed: 2])
        // Every hello reached the server: the listener refused nobody.
        #expect(server.listenerRefusals.isEmpty)

        describer.release()
        #expect(await eventuallyAcrossThreads { server.describesInFlightCount == 0 })
        // The connections described are gone: nothing was introduced to the handler.
        #expect(handler.finished.isEmpty && handler.refusals.isEmpty && handler.requests.isEmpty)
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        guard case .hello? = client.messages.first else {
            Issue.record("expected the app's hello, got \(client.messages)")
            return
        }
    }

    /// N1: a message the listener delivers after the server closed its connection (here, the
    /// request timed out while the server's queue was busy) is dropped; it does not open a new
    /// connection that the handler would be told about again.
    @Test func aMessageAfterTheServerClosedTheConnectionIsDropped() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler) { $0.requestTimeout = 0.3 }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        let resume = server.suspendForTesting()
        // The timeout falls due while the queue is busy, then a message queues behind it.
        try await Task.sleep(for: .milliseconds(500))
        try client.hello()
        try await Task.sleep(for: .milliseconds(200))
        resume()

        #expect(await client.waitForClose())
        #expect(client.messages.last?.errorCode == .malformedRequest)
        #expect(await eventuallyAcrossThreads { handler.finished.count == 1 })
        try await Task.sleep(for: .milliseconds(300))
        #expect(handler.finished.count == 1, "finished: \(handler.finished)")
        #expect(server.connectionCount == 0)
        #expect(server.refusals.isEmpty)
    }

    /// N2: connection ids are never reused while the server lives, also across `stop()` and
    /// `start()` (the listener's peer ids start over).
    @Test func connectionIDsAreNotReusedAfterARestart() async throws {
        let handler = ScriptedHandler()
        let server = try makeServer(handler: handler)
        defer { server.stop() }
        for round in 0..<2 {
            if round > 0 {
                server.stop()
                server.start()
            }
            let client = try XPCTestClient(server)
            try client.hello()
            #expect(await client.waitForMessages(1))
            try client.send(.status(StatusRequest()))
            #expect(await client.waitForClose())
        }
        let ids = handler.contexts.map(\.connection)
        #expect(ids.count == 2)
        #expect(Set(ids).count == 2, "ids: \(ids)")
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

    /// S2: other sessions of the same app (a hidden `tmux` window running the genuine tool)
    /// hold the app's share. The requester refused is reported under a reason that never
    /// counts against its own session.
    @Test func oneAppCannotHoldMoreThanItsShareAndTheRefusalIsNotTheRequesters() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(handler: handler, describer: NewPtyPerConnectionDescriber()) {
            $0.maximumConnectionsPerSession = 3
            $0.maximumConnectionsPerApplication = 2
        }
        defer { server.stop() }

        var held: [XPCTestClient] = []
        for _ in 0..<2 {
            let client = try XPCTestClient(server)
            try client.hello()
            #expect(await client.waitForMessages(1))
            try client.send(.status(StatusRequest()))
            held.append(client)
        }
        #expect(await eventuallyAcrossThreads { handler.heldCount == 2 })

        let third = try XPCTestClient(server)
        try third.hello()
        #expect(await third.waitForClose())
        guard case let .error(error)? = third.messages.last else {
            Issue.record("expected an error, got \(third.messages)")
            return
        }
        #expect(error.reason == .rateLimited)
        #expect(await eventuallyAcrossThreads { handler.refusals.count == 1 })
        #expect(handler.refusals.map(\.reason) == [IPCRefusalReason.overApplicationCap])
        #expect(!IPCRefusalReason.countsAgainstSession(IPCRefusalReason.overApplicationCap))

        handler.releaseAll()
        for client in held { #expect(await client.waitForClose()) }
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

    /// A later message from another pid (a child that inherited the connection) ends it and is
    /// reported to the handler as a broken binding, with what was asked, before the connection
    /// is finished. The request held meanwhile gets no answer.
    @Test func aMessageFromAnotherProcessDuringTheRequestIsReported() async throws {
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let impostor = SenderSwitch()
        let server = try makeServer(handler: handler) { $0.senderRewriteForTesting = impostor.rewrite }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))
        try client.send(.status(StatusRequest()))
        #expect(await eventuallyAcrossThreads { handler.heldCount == 1 })
        let id = try #require(handler.contexts.first?.connection)

        impostor.isOn = true
        try client.send(.status(StatusRequest()))

        #expect(await client.waitForClose())
        #expect(await eventuallyAcrossThreads { handler.finished == [id] })
        #expect(server.refusals == [.requesterChanged: 1])
        #expect(handler.brokenBindings.map(\.connection) == [id])
        #expect(handler.brokenBindings.first?.inspected != nil)
        #expect(handler.brokenBindings.first?.verb == .status)
        #expect(handler.cancelled.isEmpty, "the report cancels; no second cancel")
        #expect(client.messages.last == .event(Event(kind: .awaitingApproval)))
    }

    /// The same before the request: reported without a verb, then finished.
    @Test func aMessageFromAnotherProcessBeforeTheRequestIsReported() async throws {
        let handler = ScriptedHandler()
        let impostor = SenderSwitch()
        let server = try makeServer(handler: handler) { $0.senderRewriteForTesting = impostor.rewrite }
        defer { server.stop() }
        let client = try XPCTestClient(server)
        try client.hello()
        #expect(await client.waitForMessages(1))

        impostor.isOn = true
        try client.send(.status(StatusRequest()))

        #expect(await client.waitForClose())
        #expect(await eventuallyAcrossThreads { handler.finished.count == 1 })
        #expect(server.refusals == [.requesterChanged: 1])
        #expect(handler.brokenBindings.map(\.connection) == handler.finished)
        #expect(handler.brokenBindings.first?.verb == nil)
        #expect(handler.requests.isEmpty)
    }

    @Test func connectionIDsNeverMeetTheSSHRelaysTickets() async throws {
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

extension XPCTerminalServer.Configuration {
    /// Wall-clock limits far above any stall. Another test has held the main actor (where the
    /// handler runs) for a full minute on CI, so the default request timeout fell due before a
    /// plain request was answered. Tests of the timeouts set their own.
    mutating func tolerateStalledTestRunner() {
        idleTimeout = 600
        requestTimeout = 600
        maximumLifetime = 1200
    }
}

extension XPCTerminalServerTests {
    /// Waits for `condition` without leaving the main actor, so main-actor work (the handler)
    /// cannot run meanwhile.
    static func blockingWait(timeout: TimeInterval = 5, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            usleep(1000)
        }
        return condition()
    }
}

/// Once on, makes every message look as if another process of the same user had sent it.
nonisolated final class SenderSwitch: @unchecked Sendable {
    private let lock = NSLock()
    private var on = false

    var isOn: Bool {
        get { lock.withLock { on } }
        set { lock.withLock { on = newValue } }
    }

    var rewrite: @Sendable (MessageSender) -> MessageSender {
        { [self] sender in isOn ? MessageSender(pid: sender.pid &+ 1, euid: sender.euid) : sender }
    }
}

/// Holds every description until `release()`.
nonisolated final class GatedDescriber: IPCPeerDescribing, @unchecked Sendable {
    private let gate = DispatchSemaphore(value: 0)
    private let state = NSLock()
    private var entries = 0
    private var hasEnteredOnPool = false
    private var isReleased = false

    var entered: Bool { state.withLock { entries > 0 } }
    /// Descriptions that have started, released or not.
    var enteredCount: Int { state.withLock { entries } }
    /// Whether the description that waits here held a thread of Swift's cooperative pool.
    var enteredOnCooperativePool: Bool { state.withLock { hasEnteredOnPool } }

    func describe(_ token: PeerAuditToken) -> PeerDescription {
        let onPool = isOnCooperativePool()
        state.withLock {
            entries += 1
            if onPool { hasEnteredOnPool = true }
        }
        gate.wait()
        gate.signal()
        return PeerFixture.localTerminal()
    }

    func release() {
        let first = state.withLock { () -> Bool in
            defer { isReleased = true }
            return !isReleased
        }
        if first { gate.signal() }
    }
}

/// A bare XPC connection to the server, free of `XPCMessageClient`'s send order.
nonisolated final class RawXPCTestClient: @unchecked Sendable {
    private let connection: xpc_connection_t
    private let lock = NSLock()
    private var received: [ServerMessage] = []
    private var closed = false

    init(_ server: XPCTerminalServer) throws {
        connection = xpc_connection_create_from_endpoint(try server.endpoint().object)
        xpc_connection_set_event_handler(connection) { [weak self] object in
            guard let self else { return }
            if xpc_get_type(object) == XPC_TYPE_ERROR {
                lock.withLock { self.closed = true }
            } else if case let .success(payload) = XPCEnvelope.payload(of: object, maximumBytes: FrameLimits.cliMaximumPayloadLength),
                      let message = try? MessageCodec.decodeServerMessage(payload) {
                lock.withLock { self.received.append(message) }
            }
        }
        xpc_connection_activate(connection)
    }

    deinit {
        xpc_connection_cancel(connection)
    }

    var messages: [ServerMessage] { lock.withLock { received } }
    var isClosed: Bool { lock.withLock { closed } }

    /// Hangs up.
    func cancel() {
        xpc_connection_cancel(connection)
    }

    func send(_ message: ClientMessage) throws {
        xpc_connection_send_message(connection, XPCEnvelope.message(carrying: try MessageCodec.encode(message)))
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
                case let .message(payload, _):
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
    func hello(proto: Int = ProtocolVersion.current, token: Data? = nil) throws {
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
// The limit only catches hangs. It leaves room for a main actor held by other suites: a
// host name lookup in one of them once held it for a full minute on CI.
@Suite(.serialized, .timeLimit(.minutes(3)))
struct XPCTerminalAccessIntegrationTests {
    @MainActor
    final class Fixture {
        let service: VaultAccessServiceTests.Fixture
        let server: XPCTerminalServer

        init(configure: (inout XPCTerminalServer.Configuration) -> Void = { _ in }) throws {
            service = try VaultAccessServiceTests.Fixture()
            var configuration = XPCTerminalServer.Configuration(
                app: BuildIdentity(version: "2.0.0", build: "1"), peerRequirement: try XPCTerminalServerTests.ownPin()
            )
            configuration.tolerateStalledTestRunner()
            configure(&configuration)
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

    static let get = ClientMessage.get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))

    @Test func aValueIsServedAfterApproval() async throws {
        let fixture = try Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try await fixture.client()
        try client.send(Self.get)
        #expect(await client.waitForClose())
        #expect(client.messages.dropFirst().first == .event(Event(kind: .awaitingApproval)))
        #expect(client.messages.last == .value(ValueResult(itemID: fixture.service.stripeID, fieldKey: "apiKey", value: VaultAccessServiceTests.apiKey)))
    }

    /// The tool exits while its prompt is up: the prompt goes away and the attempt is logged as
    /// cancelled, not as an impersonation.
    @Test func aToolThatHangsUpWithdrawsItsPrompt() async throws {
        let fixture = try Fixture()
        let client = try await fixture.client()
        try client.send(Self.get)
        #expect(await client.waitForMessages(2))
        #expect(fixture.service.presenter.currentApproval != nil)

        client.connection.cancel()

        #expect(await eventuallyAcrossThreads { fixture.service.presenter.current == nil })
        #expect(await eventuallyAcrossThreads { fixture.service.auditLog.timeline.last?.outcome == .cancelled })
        #expect(!fixture.service.auditLog.timeline.contains { $0.reason == VaultAccessService.peerChangedReason })
        #expect(fixture.service.service.approvals.pendingApprovalCount == 0)
        #expect(await eventuallyAcrossThreads { fixture.server.connectionCount == 0 })
    }

    /// Another process speaks on the connection while the prompt is up: the prompt goes away,
    /// nothing is served, and the attempt is logged as an impersonation and counted.
    @Test func aMessageFromAnotherProcessIsLoggedAsAnImpersonation() async throws {
        let impostor = SenderSwitch()
        let fixture = try Fixture { $0.senderRewriteForTesting = impostor.rewrite }
        let client = try await fixture.client()
        try client.send(Self.get)
        #expect(await client.waitForMessages(2))
        #expect(fixture.service.presenter.currentApproval != nil)

        impostor.isOn = true
        try client.send(.status(StatusRequest()))

        #expect(await client.waitForClose())
        #expect(await eventuallyAcrossThreads { fixture.service.presenter.current == nil })
        #expect(await eventuallyAcrossThreads {
            fixture.service.auditLog.timeline.contains { $0.reason == VaultAccessService.peerChangedReason && $0.verb == .get }
        })
        #expect(!client.messages.contains { if case .value = $0 { true } else { false } })
        #expect(fixture.service.service.approvals.pendingApprovalCount == 0)
        #expect(fixture.server.refusals == [.requesterChanged: 1])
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

    /// Approved, then the screen locks before the value goes out: the tool gets no value.
    @Test func anEventAfterApprovalCancelsTheRequest() async throws {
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
        let client = try await fixture.client()
        try client.send(Self.get)
        #expect(await client.waitForClose())
        #expect(fired)
        #expect(!client.messages.contains { if case .value = $0 { true } else { false } })
    }

    @Test func aScanReportsLinesWithoutNamingTheSecret() async throws {
        let fixture = try Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try await fixture.client()
        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        try client.send(.scanChunk(ScanChunk(path: "a.env", data: Data("A=1\nKEY=\(VaultAccessServiceTests.apiKey)\n".utf8), last: true)))
        try client.send(.scanEnd(ScanEnd()))
        #expect(await client.waitForClose())
        #expect(client.messages.last == .scan(ScanResult(findings: [
            ScanFinding(path: "a.env", line: 2, itemID: VaultAccessService.unknownItem, itemTitle: "a secret stored in PassStore", fieldKey: "", fieldLabel: "")
        ])))
        #expect(await eventuallyAcrossThreads { fixture.server.scanBytesHeld == 0 })
    }
}
