import Darwin
import Foundation
import PassStoreIPC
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
    static func ownPin() throws -> XPCPeerCodeRequirement {
        let cdhash = try #require(CodeSigning.ownIdentity().value?.cdhash)
        return try XPCPeerCodeRequirement(.developmentCDHash(cdhash), requiresDistributionSigning: false)
    }

    static func otherProgram() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement(
            .team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli),
            requiresDistributionSigning: false
        )
    }

    // MARK: Accepted

    @Test func aPeerThatMeetsTheRequirementIsServedBothWays() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: { $0.reversed() })
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1, 2, 3])
        #expect(await client.waitForMessages(1))
        #expect(client.messages == [[3, 2, 1]])
        #expect(client.connection.isServerVerified)

        // Once the server has answered, the client may send freely.
        try client.connection.send([4, 5])
        try client.connection.send([6])
        #expect(await client.waitForMessages(3))
        #expect(client.messages == [[3, 2, 1], [5, 4], [6]])

        #expect(server.messages.map(\.payload) == [[1, 2, 3], [4, 5], [6]])
        let peer = try #require(server.peers.first)
        #expect(peer.pid == getpid())
        #expect(peer.euid == getuid())
        #expect(server.listener.connectionCount == 1)
    }

    // MARK: Refused by the server

    @Test func aPeerThatFailsTheRequirementNeverReachesTheHandler() async throws {
        let server = try Server(requirement: Self.otherProgram(), reply: { $0 })
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(await client.waitForClose())
        #expect(server.messages.isEmpty)
        #expect(client.messages.isEmpty)
        // The listener saw the connection and reports why it ended.
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.requirementNotSatisfied])
        #expect(server.listener.connectionCount == 0)
    }

    @Test func aPeerOfAnotherUserIsClosedBeforeItsFirstMessage() async throws {
        let server = try Server(requirement: Self.ownPin(), expectedUID: getuid() + 1, reply: { $0 })
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.wrongUser(euid: getuid())])
        #expect(server.messages.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func anOversizedMessageClosesTheConnection() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumMessageBytes: 4, reply: { $0 })
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1, 2, 3, 4, 5])
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.invalidMessage(.payloadTooLarge(length: 5, limit: 4))])
        #expect(server.messages.isEmpty)
        #expect(await client.waitForClose())
    }

    @Test func connectionsBeyondTheCapAreRefusedWithoutDisturbingTheOthers() async throws {
        let server = try Server(requirement: Self.ownPin(), maximumConnections: 1, reply: { $0 })
        let first = try Client(server, requirement: Self.ownPin())
        try first.connection.send([1])
        #expect(await first.waitForMessages(1))

        let second = try Client(server, requirement: Self.ownPin())
        try second.connection.send([2])
        #expect(await second.waitForClose())
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.overConnectionCap])
        #expect(server.closures.map(\.peerID) == [0])

        try first.connection.send([3])
        #expect(await first.waitForMessages(2))
        #expect(server.messages.map(\.payload) == [[1], [3]])
    }

    // MARK: Refused by the client

    @Test func aClientRefusesAServerThatFailsItsRequirement() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: { $0 })
        let client = try Client(server, requirement: Self.otherProgram())

        try client.connection.send([9])
        #expect(await client.waitForClose())
        #expect(client.messages.isEmpty)
        #expect(client.closure == .requirementNotSatisfied)
        #expect(!client.connection.isServerVerified)
        #expect(throws: XPCTransportError.closed) { try client.connection.send([10]) }
        // The opening message did reach the unverified server: the client-side requirement
        // only filters what the client receives. This is why the opening message must carry
        // nothing sensitive.
        #expect(await server.waitForMessages(1))
        #expect(server.messages.map(\.payload) == [[9]])
    }

    @Test func nothingFollowsTheOpeningMessageUntilTheServerHasAnswered() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: nil)
        let client = try Client(server, requirement: Self.ownPin())

        try client.connection.send([1])
        #expect(throws: XPCTransportError.serverNotYetVerified) { try client.connection.send([2]) }
        #expect(await server.waitForMessages(1))
        #expect(server.messages.map(\.payload) == [[1]])
        #expect(!client.connection.isServerVerified)
    }

    @Test func emptyAndOversizedPayloadsAreNotSent() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: nil)
        let client = try Client(server, requirement: Self.ownPin(), maximumMessageBytes: 2)
        #expect(throws: XPCTransportError.messageTooLarge(length: 0, limit: 2)) { try client.connection.send([]) }
        #expect(throws: XPCTransportError.messageTooLarge(length: 3, limit: 2)) { try client.connection.send([1, 2, 3]) }
        // Neither counted as the opening message.
        try client.connection.send([1])
    }

    // MARK: Ending

    @Test func aClientHangingUpIsReportedOnce() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: { $0 })
        let client = try Client(server, requirement: Self.ownPin())
        try client.connection.send([1])
        #expect(await client.waitForMessages(1))

        client.connection.cancel()
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.peerGone])
        #expect(server.listener.connectionCount == 0)
        #expect(client.closure == .cancelledLocally)
        #expect(throws: XPCTransportError.closed) { try client.connection.send([2]) }
    }

    @Test func cancellingTheListenerClosesEveryConnection() async throws {
        let server = try Server(requirement: Self.ownPin(), reply: { $0 })
        let client = try Client(server, requirement: Self.ownPin())
        try client.connection.send([1])
        #expect(await client.waitForMessages(1))

        server.listener.cancel()
        #expect(await server.waitForClosures(1))
        #expect(server.closures.map(\.closure) == [.cancelledLocally])
        #expect(await client.waitForClose())
        #expect(client.closure == .peerGone)
    }

    @Test func aMachServiceNobodyServesClosesTheClient() async throws {
        let client = try XPCMessageClient(
            target: .machService("app.makio.PassStore.tests.nobody-serves-this"),
            serverRequirement: Self.ownPin()
        )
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
    }

    @Test func onlyAnAnonymousListenerHasAnEndpoint() throws {
        let listener = try XPCMessageListener(
            service: .machService("app.makio.PassStore.tests.never-activated"),
            configuration: .init(peerRequirement: Self.ownPin()),
            handler: { _, _ in }
        )
        #expect(throws: XPCTransportError.notAnonymous) { try listener.endpoint() }
    }

    // MARK: Requirements

    @Test func theDistributionClauseAppliesOnlyToTeamRequirements() throws {
        let team = try PeerCodeRequirement.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli)
        let release = try XPCPeerCodeRequirement(team, requiresDistributionSigning: true)
        #expect(release.requiresDistributionSigning)
        #expect(release.text == team.requirementText + " and " + PeerCodeRequirement.releaseDistributionClause)

        let debug = try XPCPeerCodeRequirement(team, requiresDistributionSigning: false)
        #expect(debug.text == team.requirementText)

        let pin = PeerCodeRequirement.developmentCDHash(Data(repeating: 0xAB, count: 20))
        let pinned = try XPCPeerCodeRequirement(pin, requiresDistributionSigning: true)
        #expect(!pinned.requiresDistributionSigning)
        #expect(pinned.text == pin.requirementText)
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

/// An anonymous listener that records what it sees and optionally answers each message.
private final class Server: Sendable {
    struct Received: Sendable {
        let peerID: UInt64
        let payload: [UInt8]
    }

    struct Closed: Sendable {
        let peerID: UInt64
        let closure: XPCPeerClosure
    }

    let listener: XPCMessageListener
    private let received = Recorder<Received>()
    private let closed = Recorder<Closed>()
    private let seenPeers = Recorder<XPCPeer>()

    init(
        requirement: XPCPeerCodeRequirement,
        expectedUID: uid_t = getuid(),
        maximumConnections: Int = 8,
        maximumMessageBytes: Int = 1024,
        reply: (@Sendable ([UInt8]) -> [UInt8])?
    ) throws {
        let received = received, closed = closed, seenPeers = seenPeers
        listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(
                peerRequirement: requirement,
                expectedUID: expectedUID,
                maximumConnections: maximumConnections,
                maximumMessageBytes: maximumMessageBytes
            ),
            handler: { peer, event in
                switch event {
                case let .message(payload):
                    if !seenPeers.snapshot.contains(where: { $0 === peer }) { seenPeers.append(peer) }
                    received.append(Received(peerID: peer.id, payload: payload))
                    if let reply { try? peer.send(reply(payload)) }
                case let .closed(closure):
                    closed.append(Closed(peerID: peer.id, closure: closure))
                }
            }
        )
        listener.activate()
    }

    var messages: [Received] { received.snapshot }
    var closures: [Closed] { closed.snapshot }
    var peers: [XPCPeer] { seenPeers.snapshot }

    func waitForMessages(_ count: Int) async -> Bool { await waitUntil { received.count >= count } }
    func waitForClosures(_ count: Int) async -> Bool { await waitUntil { closed.count >= count } }

    deinit { listener.cancel() }
}

/// A client connected to a `Server`'s endpoint, recording its events.
private final class Client: Sendable {
    let connection: XPCMessageClient
    private let events = Recorder<XPCMessageClient.Event>()
    private let task: Task<Void, Never>

    init(_ server: Server, requirement: XPCPeerCodeRequirement, maximumMessageBytes: Int = 1024) throws {
        connection = try XPCMessageClient(
            target: .endpoint(server.listener.endpoint()),
            serverRequirement: requirement,
            maximumMessageBytes: maximumMessageBytes
        )
        let events = events, stream = connection.events
        task = Task { for await event in stream { events.append(event) } }
    }

    var messages: [[UInt8]] {
        events.snapshot.compactMap { if case let .message(payload) = $0 { payload } else { nil } }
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
