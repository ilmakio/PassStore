import Darwin
import Foundation
@_spi(Testing) @testable import PassStoreIPC
import Synchronization
import Testing
import XPC

/// The XPC transport, end to end, inside this test process: an anonymous listener and a client
/// connected through its endpoint. The code requirements are real and checked by XPC on every
/// message; the only requirement this unsigned test process can satisfy is a pin of its own
/// cdhash, and a team requirement stands for "some other program".
///
/// The checks go through `com.apple.CodeSigningHelper`. Inside a command sandbox that blocks
/// that lookup every message is dropped (the transport fails closed), so these tests need an
/// unrestricted process, as on CI.
@Suite("XPC transport", .serialized, .timeLimit(.minutes(1)))
struct XPCTransportTests {
    static func ownCDHash() throws -> Data {
        try #require(CodeSigning.ownIdentity().value?.cdhash)
    }

    static func ownPin() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement.developmentPin(cdhash: ownCDHash())
    }

    /// A pin this process satisfies that also demands the hardened runtime, which this test
    /// process does not run under. Only the internal initialiser can build it.
    static func ownPinRequiringHardenedRuntime() throws -> XPCPeerCodeRequirement {
        let code = PeerCodeRequirement.developmentCDHash(try ownCDHash())
        return try XPCPeerCodeRequirement(code: code, text: code.requirementText, requiresDistributionSigning: true)
    }

    static func otherProgram() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement(.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli))
    }

    // MARK: Accepted

    @Test func aPeerThatMeetsTheRequirementIsServedBothWays() async throws {
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1, 2, 3])
        #expect(await client.waitForMessages(1))
        #expect(client.messages == [[3, 2, 1]])
        #expect(client.connection.isServerVerified)

        // An endpoint connection is a session: once the server has answered, the client may
        // send freely.
        #expect(client.connection.sendPolicy == .session)
        try client.connection.send([4, 5])
        try client.connection.send([6])
        #expect(await client.waitForMessages(3))
        #expect(client.messages == [[3, 2, 1], [5, 4], [6]])

        #expect(server.messages.map(\.payload) == [[1, 2, 3], [4, 5], [6]])
        let peer = try #require(server.peers.first)
        #expect(peer.pid == getpid())
        #expect(peer.euid == getuid())
        // Every message carries the sender XPC reported for it.
        #expect(server.messages.allSatisfy { $0.sender == MessageSender(pid: getpid(), euid: getuid()) })
        #expect(server.listener.connectionCount == 1)
        #expect(server.listener.refusals.isEmpty)
    }

    // MARK: Refused by the server, before the handler

    @Test func aPeerThatFailsTheRequirementNeverReachesTheHandler() async throws {
        let server = try Server(requirement: Self.otherProgram())
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(await client.waitForClose())
        #expect(client.messages.isEmpty)
        // Only an aggregate count: no peer, no closure, nothing to attribute to a session.
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.requirementNotSatisfied: 1])
        #expect(server.events.isEmpty)
        #expect(server.listener.connectionCount == 0)
    }

    @Test func aPeerOfAnotherUserIsClosedBeforeItsFirstMessage() async throws {
        let server = try Server(requirement: Self.ownPin(), expectedUID: getuid() + 1)
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.wrongUser: 1])
        #expect(server.events.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func aPeerWithoutTheHardenedRuntimeIsRefusedWhenDistributionSigningIsRequired() async throws {
        // `admitsSender` reads the kernel's status word of the sender; this test process is
        // not hardened.
        let server = try Server(requirement: Self.ownPinRequiringHardenedRuntime())
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.runtimeNotHardened: 1])
        #expect(server.events.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func anOversizedFirstMessageClosesTheConnection() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumMessageBytes: 4)
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1, 2, 3, 4, 5])
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.invalidMessage: 1])
        #expect(server.events.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func anOversizedLaterMessageClosesAnAdmittedPeer() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumMessageBytes: 4)
        let client = try Client(server, requirement: Self.ownPin(), maximumMessageBytes: 8)

        try client.connection.send([1])
        #expect(await client.waitForMessages(1))
        try client.connection.send([1, 2, 3, 4, 5])
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.invalidMessage(.payloadTooLarge(length: 5, limit: 4))])
        #expect(server.listener.refusals.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func connectionsBeyondTheCapAreRefusedWithoutDisturbingTheOthers() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumConnections: 1)
        let first = try Client(server, requirement: Self.ownPin())
        try first.connection.send([1])
        #expect(await first.waitForMessages(1))

        let second = try Client(server, requirement: Self.ownPin())
        try second.connection.send([2])
        #expect(await second.waitForClose())
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.overConnectionCap: 1])
        #expect(server.closures.isEmpty)

        try first.connection.send([3])
        #expect(await first.waitForMessages(2))
        #expect(server.messages.map(\.payload) == [[1], [3]])
    }

    @Test func aClientThatSendsNothingHoldsNoSlot() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumConnections: 1)
        let idle = try Client(server, requirement: Self.ownPin())
        try await Task.sleep(for: .milliseconds(200))
        #expect(server.listener.connectionCount == 0)

        let active = try Client(server, requirement: Self.ownPin())
        try active.connection.send([1])
        #expect(await active.waitForMessages(1))
        _ = idle
    }

    @Test func aConnectionArrivingAfterCancelIsRefusedNotServed() async throws {
        // The accept path takes the cancelled check, the insertion and the activation under
        // one lock; a connection that finds the listener cancelled is refused and counted.
        let server = try Server(requirement: Self.ownPin())
        let other = try Server(requirement: Self.ownPin())
        server.listener.cancel()
        let connection = xpc_connection_create_from_endpoint(try other.listener.endpoint().object)
        server.listener.acceptForTesting(connection)
        #expect(server.listener.refusals == [.listenerCancelled: 1])
        #expect(server.listener.connectionCount == 0)
        #expect(server.peers.isEmpty)
    }

    // MARK: Refused by the client

    @Test func aClientRefusesAServerThatFailsItsRequirement() async throws {
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.otherProgram())

        try client.connection.send([9])
        #expect(await client.waitForClose())
        #expect(client.messages.isEmpty)
        #expect(client.closure == .requirementNotSatisfied)
        #expect(!client.connection.isServerVerified)
        #expect(client.connection.isConnectionCancelled)
        #expect(throws: XPCTransportError.closed) { try client.connection.send([10]) }
        // The opening message did reach the unverified server: the client-side requirement
        // only filters what the client receives. This is why the opening message must carry
        // nothing sensitive.
        #expect(await server.waitForMessages(1))
        #expect(server.messages.map(\.payload) == [[9]])
    }

    @Test func aClientRefusesAServerWithoutTheHardenedRuntimeWhenRequired() async throws {
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.ownPinRequiringHardenedRuntime())

        try client.connection.send([1])
        #expect(await client.waitForClose())
        #expect(client.closure == .runtimeNotHardened)
        #expect(client.messages.isEmpty)
        #expect(client.connection.isConnectionCancelled)
    }

    @Test func nothingFollowsTheOpeningMessageUntilTheServerHasAnswered() async throws {
        let server = try Server(requirement: Self.ownPin(), replies: 0)
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(throws: XPCTransportError.serverNotYetVerified) { try client.connection.send([2]) }
        #expect(await server.waitForMessages(1))
        #expect(server.messages.map(\.payload) == [[1]])
        #expect(!client.connection.isServerVerified)
    }

    @Test func aSingleExchangeClientSendsNothingAfterTheAnswer() async throws {
        // The default for Mach services, where libxpc may silently reconnect to whoever holds
        // the name next; exercised here through an endpoint.
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.ownPin(), sendPolicy: .singleExchange)

        try client.connection.send([1])
        #expect(await client.waitForMessages(1))
        #expect(client.connection.isServerVerified)
        #expect(throws: XPCTransportError.exchangeComplete) { try client.connection.send([2]) }
        #expect(server.messages.map(\.payload) == [[1]])
    }

    @Test func emptyAndOversizedPayloadsAreNotSent() async throws {
        let server = try Server(requirement: Self.ownPin(), replies: 0)
        let client = try Client(server, requirement: Self.ownPin(), maximumMessageBytes: 2)
        #expect(throws: XPCTransportError.messageTooLarge(length: 0, limit: 2)) { try client.connection.send([]) }
        #expect(throws: XPCTransportError.messageTooLarge(length: 3, limit: 2)) { try client.connection.send([1, 2, 3]) }
        // Neither counted as the opening message.
        try client.connection.send([1])
    }

    @Test func unreadMessagesAreBounded() async throws {
        let server = try Server(requirement: Self.ownPin(), replies: 5)
        let client = try XPCMessageClient(
            target: .endpoint(server.listener.endpoint()),
            serverRequirement: Self.ownPin(),
            maximumPendingMessages: 2
        )
        try client.send([1])
        // Nobody reads `events` while the server sends five answers.
        #expect(await waitUntil { client.isConnectionCancelled })
        var received: [XPCMessageClient.Event] = []
        for await event in client.events { received.append(event) }
        #expect(received.count == 4)
        guard case .closed(.tooManyPendingMessages)? = received.last else {
            Issue.record("expected the connection to close, got \(received)")
            return
        }
    }

    // MARK: Ending

    @Test func aClientHangingUpIsReportedOnce() async throws {
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.ownPin())
        try client.connection.send([1])
        #expect(await client.waitForMessages(1))

        client.connection.cancel()
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.peerGone])
        #expect(server.listener.connectionCount == 0)
        #expect(client.closure == .cancelledLocally)
        #expect(throws: XPCTransportError.closed) { try client.connection.send([2]) }
        try await Task.sleep(for: .milliseconds(100))
        #expect(server.closures.count == 1)
    }

    @Test func cancellingTheListenerClosesEveryConnection() async throws {
        let server = try Server(requirement: Self.ownPin())
        let client = try Client(server, requirement: Self.ownPin())
        try client.connection.send([1])
        #expect(await client.waitForMessages(1))

        server.listener.cancel()
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.cancelledLocally])
        #expect(await server.waitUntilEnded())
        #expect(server.ends == [.cancelled])
        #expect(await client.waitForClose())
        #expect(client.closure == .peerGone)
        #expect(throws: XPCTransportError.closed) { try #require(server.peers.first).send([2]) }
    }

    @Test func releasingTheListenerStillReportsEveryPeerClosed() async throws {
        let events = Recorder<XPCMessageListener.Event>()
        var listener: XPCMessageListener? = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try Self.ownPin(), maximumMessageBytes: 1024),
            handler: { event in
                events.append(event)
                if case let .message(peer, payload, _, _) = event { try? peer.send(payload) }
            }
        )
        listener?.activate()
        let client = try XPCMessageClient(
            target: .endpoint(try #require(listener).endpoint()),
            serverRequirement: Self.ownPin()
        )
        let clientEvents = Recorder<XPCMessageClient.Event>()
        let task = Task { for await event in client.events { clientEvents.append(event) } }
        defer { task.cancel() }
        try client.send([7])
        #expect(await waitUntil { clientEvents.count == 1 })

        listener = nil
        #expect(await waitUntil { events.count == 3 })
        let closures = events.snapshot.compactMap { if case let .closed(_, closure) = $0 { closure } else { nil } }
        #expect(closures == [.cancelledLocally])
        let ends = events.snapshot.compactMap { if case let .listenerEnded(end) = $0 { end } else { nil } }
        #expect(ends == [.cancelled])
    }

    @Test func aMachServiceNobodyServesClosesTheClient() async throws {
        let client = try XPCMessageClient(
            target: .machService("app.makio.PassStore.tests.nobody-serves-this"),
            serverRequirement: Self.ownPin()
        )
        #expect(client.sendPolicy == .singleExchange)
        let events = Recorder<XPCMessageClient.Event>()
        let task = Task { for await event in client.events { events.append(event) } }
        defer { task.cancel() }
        // launchd may refuse the name before or after the first send.
        do { try client.send([1]) } catch { #expect(error == .closed) }
        #expect(await waitUntil { events.count == 1 })
        guard case .closed(.peerGone)? = events.snapshot.first else {
            Issue.record("expected the connection to close, got \(events.snapshot)")
            return
        }
        // Closed by an error, the connection is still cancelled.
        #expect(client.isConnectionCancelled)
    }

    @Test func onlyAnAnonymousListenerHasAnEndpoint() throws {
        let listener = try XPCMessageListener(
            service: .machService("app.makio.PassStore.tests.never-activated"),
            configuration: .init(peerRequirement: Self.ownPin()),
            handler: { _ in }
        )
        #expect(throws: XPCTransportError.notAnonymous) { try listener.endpoint() }
    }

    // MARK: Requirements

    @Test func distributionSigningFollowsThisProcesssOwnSignature() throws {
        // This test process is not signed with Developer ID, so nothing is added unless asked.
        #expect(!XPCPeerCodeRequirement.isOwnSignatureDeveloperID)
        let team = try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli)
        let debug = try XPCPeerCodeRequirement(team)
        #expect(!debug.requiresDistributionSigning)
        #expect(debug.text == team.requirementText)

        let release = try XPCPeerCodeRequirement(team, requiresDistributionSigning: true)
        #expect(release.requiresDistributionSigning)
        #expect(release.text == team.requirementText + " and " + PeerCodeRequirement.releaseDistributionClause)
    }

    @Test func aDevelopmentPinIsOnlyAvailableToTests() throws {
        let hash = Data(repeating: 0xAB, count: 20)
        #expect(throws: XPCTransportError.developmentPinNotAllowed) {
            try XPCPeerCodeRequirement(.developmentCDHash(hash), requiresDistributionSigning: true)
        }
        let pinned = try XPCPeerCodeRequirement.developmentPin(cdhash: hash)
        #expect(!pinned.requiresDistributionSigning)
        #expect(pinned.text == PeerCodeRequirement.developmentCDHash(hash).requirementText)
    }

    @Test func anUnparsableRequirementFailsAtOnce() {
        #expect {
            try XPCPeerCodeRequirement.developmentPin(cdhash: Data(count: 3))
        } throws: { error in
            if case .invalidRequirement = error as? XPCTransportError { true } else { false }
        }
        #expect {
            try XPCPeerCodeRequirement(code: .developmentCDHash(Data(count: 20)), text: "identifier (", requiresDistributionSigning: false)
        } throws: { error in
            if case .invalidRequirement = error as? XPCTransportError { true } else { false }
        }
    }
}

// MARK: - Endpoints

@Suite("XPC transport endpoints", .serialized, .timeLimit(.minutes(1)))
struct XPCEndpointTransportTests {
    /// A listener that did not ask for endpoints refuses a message carrying one before the
    /// handler sees it, as any malformed envelope.
    @Test func aListenerRefusesAnEndpointItDidNotAskFor() async throws {
        let server = try Server(requirement: XPCTransportTests.ownPin())
        let other = try Server(requirement: XPCTransportTests.ownPin())
        let client = try Client(server, requirement: XPCTransportTests.ownPin())
        try client.connection.send([1], endpoint: other.listener.endpoint())
        #expect(await client.waitForClose())
        #expect(await server.waitForRefusals(1))
        #expect(server.listener.refusals == [.invalidMessage: 1])
        #expect(server.events.isEmpty)
    }

    /// Endpoints travel both ways where both ends asked for them, and the endpoint received
    /// leads to the listener it was made from.
    @Test func endpointsTravelWhereAccepted() async throws {
        let target = try Server(requirement: XPCTransportTests.ownPin())
        let handedOver = Recorder<XPCListenerEndpoint>()
        let relay = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try XPCTransportTests.ownPin(), acceptsEndpoints: true),
            handler: { event in
                if case let .message(peer, payload, _, endpoint) = event, let endpoint {
                    handedOver.append(endpoint)
                    try? peer.send(payload, endpoint: endpoint)
                }
            }
        )
        relay.activate()
        defer { relay.cancel() }

        let client = try XPCMessageClient(
            target: .endpoint(relay.endpoint()),
            serverRequirement: XPCTransportTests.ownPin(),
            acceptsEndpoints: true
        )
        let events = Recorder<XPCMessageClient.Event>()
        let stream = client.events
        let task = Task { for await event in stream { events.append(event) } }
        defer { task.cancel() }
        try client.send([9], endpoint: target.listener.endpoint())
        #expect(await waitUntil { events.count >= 1 })
        guard case let .message(payload, endpoint?) = events.snapshot.first else {
            Issue.record("no endpoint came back")
            return
        }
        #expect(payload == [9])
        #expect(handedOver.count == 1)

        let direct = try XPCMessageClient(target: .endpoint(endpoint), serverRequirement: XPCTransportTests.ownPin())
        try direct.send([4, 2])
        #expect(await target.waitForMessages(1))
        #expect(target.messages.map(\.payload) == [[4, 2]])
        direct.cancel()
        client.cancel()
    }

    /// A client that did not ask for endpoints closes on a reply carrying one.
    @Test func aClientRefusesAnEndpointItDidNotAskFor() async throws {
        let target = try Server(requirement: XPCTransportTests.ownPin())
        let endpoint = try target.listener.endpoint()
        let relay = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try XPCTransportTests.ownPin()),
            handler: { event in
                if case let .message(peer, payload, _, _) = event { try? peer.send(payload, endpoint: endpoint) }
            }
        )
        relay.activate()
        defer { relay.cancel() }
        let client = try XPCMessageClient(target: .endpoint(relay.endpoint()), serverRequirement: XPCTransportTests.ownPin())
        let events = Recorder<XPCMessageClient.Event>()
        let stream = client.events
        let task = Task { for await event in stream { events.append(event) } }
        defer { task.cancel() }
        try client.send([1])
        #expect(await waitUntil { events.count >= 1 })
        guard case let .closed(closure) = events.snapshot.first else {
            Issue.record("the reply was delivered")
            return
        }
        #expect(closure == .invalidMessage(.unexpectedKeys))
    }
}

// MARK: - Envelope

@Suite("XPC envelope")
struct XPCEnvelopeTests {
    @Test func roundTrip() throws {
        let payload: [UInt8] = Array("{\"type\":\"hello\"}".utf8)
        let message = XPCEnvelope.message(carrying: payload)
        #expect(try XPCEnvelope.payload(of: message, maximumBytes: 1024).get() == payload)
    }

    @Test func anythingButAnExactEnvelopeIsRefused() {
        func dictionary(_ build: (xpc_object_t) -> Void) -> xpc_object_t {
            let object = xpc_dictionary_create(nil, nil, 0)
            build(object)
            return object
        }
        let bytes: [UInt8] = [1, 2, 3]
        func setPayload(_ object: xpc_object_t, _ value: [UInt8] = bytes) {
            value.withUnsafeBytes { xpc_dictionary_set_data(object, "p", $0.baseAddress ?? UnsafeRawPointer(bitPattern: 1)!, $0.count) }
        }

        #expect(XPCEnvelope.payload(of: xpc_string_create("p"), maximumBytes: 8) == .failure(.notADictionary))
        #expect(XPCEnvelope.payload(of: dictionary { setPayload($0) }, maximumBytes: 8) == .failure(.unexpectedKeys))
        #expect(XPCEnvelope.payload(of: dictionary {
            xpc_dictionary_set_int64($0, "v", XPCEnvelope.version)
            setPayload($0)
            xpc_dictionary_set_string($0, "extra", "x")
        }, maximumBytes: 8) == .failure(.unexpectedKeys))
        #expect(XPCEnvelope.payload(of: dictionary {
            xpc_dictionary_set_int64($0, "v", XPCEnvelope.version + 1)
            setPayload($0)
        }, maximumBytes: 8) == .failure(.unsupportedVersion))
        #expect(XPCEnvelope.payload(of: dictionary {
            xpc_dictionary_set_string($0, "v", "1")
            setPayload($0)
        }, maximumBytes: 8) == .failure(.unsupportedVersion))
        #expect(XPCEnvelope.payload(of: dictionary {
            xpc_dictionary_set_int64($0, "v", XPCEnvelope.version)
            xpc_dictionary_set_string($0, "p", "text")
        }, maximumBytes: 8) == .failure(.missingPayload))
        #expect(XPCEnvelope.payload(of: dictionary {
            xpc_dictionary_set_int64($0, "v", XPCEnvelope.version)
            setPayload($0, [])
        }, maximumBytes: 8) == .failure(.emptyPayload))
        #expect(XPCEnvelope.payload(of: XPCEnvelope.message(carrying: bytes), maximumBytes: 2)
            == .failure(.payloadTooLarge(length: 3, limit: 2)))
    }

    /// An endpoint rides beside the payload only where the receiver asked for one.
    @Test func anEndpointIsAcceptedOnlyWhereAllowed() throws {
        let listener = xpc_connection_create(nil, nil)
        defer {
            xpc_connection_set_event_handler(listener) { _ in }
            xpc_connection_activate(listener)
            xpc_connection_cancel(listener)
        }
        let endpoint = XPCListenerEndpoint(object: xpc_endpoint_create(listener))
        let message = XPCEnvelope.message(carrying: [7], endpoint: endpoint)

        #expect(XPCEnvelope.payload(of: message, maximumBytes: 8) == .failure(.unexpectedKeys))
        #expect(XPCEnvelope.contents(of: message, maximumBytes: 8, allowsEndpoint: false).map(\.payload) == .failure(.unexpectedKeys))
        let contents = try XPCEnvelope.contents(of: message, maximumBytes: 8, allowsEndpoint: true).get()
        #expect(contents.payload == [7])
        #expect(contents.endpoint != nil)
        // Without one, an endpoint-accepting receiver still gets the payload alone.
        #expect(try XPCEnvelope.contents(of: XPCEnvelope.message(carrying: [7]), maximumBytes: 8, allowsEndpoint: true).get().endpoint == nil)

        let wrongType = XPCEnvelope.message(carrying: [7])
        xpc_dictionary_set_string(wrongType, "e", "not an endpoint")
        #expect(XPCEnvelope.contents(of: wrongType, maximumBytes: 8, allowsEndpoint: true).map(\.payload) == .failure(.invalidEndpoint))
        let wrongKey = XPCEnvelope.message(carrying: [7])
        xpc_dictionary_set_value(wrongKey, "x", endpoint.object)
        #expect(XPCEnvelope.contents(of: wrongKey, maximumBytes: 8, allowsEndpoint: true).map(\.payload) == .failure(.unexpectedKeys))
    }
}

// MARK: - Support

private final class Recorder<Element: Sendable>: Sendable {
    private let items = Mutex<[Element]>([])
    func append(_ item: Element) { items.withLock { $0.append(item) } }
    var snapshot: [Element] { items.withLock { $0 } }
    var count: Int { items.withLock { $0.count } }
}

/// Polls `condition` until it holds or `timeout` passes.
private func waitUntil(timeout: Duration = .seconds(5), _ condition: () -> Bool) async -> Bool {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return condition()
}

/// An anonymous listener that records what it sees and answers each message `replies` times
/// with the payload reversed.
private final class Server: Sendable {
    struct Received: Sendable {
        let peerID: UInt64
        let payload: [UInt8]
        let sender: MessageSender
    }

    struct Closed: Sendable {
        let peerID: UInt64
        let closure: XPCPeerClosure
    }

    let listener: XPCMessageListener
    private let recorded = Recorder<XPCMessageListener.Event>()

    init(
        requirement: XPCPeerCodeRequirement,
        expectedUID: uid_t = getuid(),
        maximumConnections: Int = 8,
        maximumMessageBytes: Int = 1024,
        replies: Int = 1
    ) throws {
        let recorded = recorded
        listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(
                peerRequirement: requirement,
                expectedUID: expectedUID,
                maximumConnections: maximumConnections,
                maximumMessageBytes: maximumMessageBytes
            ),
            handler: { event in
                recorded.append(event)
                if case let .message(peer, payload, _, _) = event {
                    for _ in 0 ..< replies { try? peer.send(payload.reversed()) }
                }
            }
        )
        listener.activate()
    }

    var events: [XPCMessageListener.Event] { recorded.snapshot }

    var messages: [Received] {
        events.compactMap { if case let .message(peer, payload, sender, _) = $0 { Received(peerID: peer.id, payload: payload, sender: sender) } else { nil } }
    }

    var closures: [Closed] {
        events.compactMap { if case let .closed(peer, closure) = $0 { Closed(peerID: peer.id, closure: closure) } else { nil } }
    }

    var ends: [XPCListenerEnd] {
        events.compactMap { if case let .listenerEnded(end) = $0 { end } else { nil } }
    }

    var peers: [XPCPeer] {
        var seen: [XPCPeer] = []
        for case let .message(peer, _, _, _) in events where !seen.contains(where: { $0 === peer }) { seen.append(peer) }
        return seen
    }

    func waitForMessages(_ count: Int) async -> Bool { await waitUntil { messages.count >= count } }
    func waitForClosures(_ count: Int) async -> Bool { await waitUntil { closures.count >= count } }
    func waitUntilEnded() async -> Bool { await waitUntil { !ends.isEmpty } }
    func waitForRefusals(_ count: Int) async -> Bool {
        await waitUntil { listener.refusals.values.reduce(0, +) >= count }
    }

    deinit { listener.cancel() }
}

/// A client connected to a `Server`'s endpoint, recording its events.
private final class Client: Sendable {
    let connection: XPCMessageClient
    private let events = Recorder<XPCMessageClient.Event>()
    private let task: Task<Void, Never>

    init(
        _ server: Server,
        requirement: XPCPeerCodeRequirement,
        sendPolicy: XPCMessageClient.SendPolicy? = nil,
        maximumMessageBytes: Int = 1024
    ) throws {
        connection = try XPCMessageClient(
            target: .endpoint(server.listener.endpoint()),
            serverRequirement: requirement,
            sendPolicy: sendPolicy,
            maximumMessageBytes: maximumMessageBytes
        )
        let events = events, stream = connection.events
        task = Task { for await event in stream { events.append(event) } }
    }

    var messages: [[UInt8]] {
        events.snapshot.compactMap { if case let .message(payload, _) = $0 { payload } else { nil } }
    }

    var closure: XPCPeerClosure? {
        events.snapshot.lazy.compactMap { if case let .closed(closure) = $0 { closure } else { nil } }.first
    }

    func waitForMessages(_ count: Int) async -> Bool { await waitUntil { messages.count >= count } }
    func waitForClose() async -> Bool { await waitUntil { closure != nil } }

    deinit {
        connection.cancel()
        task.cancel()
    }
}
