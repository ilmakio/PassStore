import Darwin
import Foundation
@testable import PassStoreAgentCore
@_spi(Testing) import PassStoreIPC
import Synchronization
import Testing
import XPC

/// PassStore Agent's two services, end to end inside this test process. The agent's listeners
/// are anonymous instead of launchd Mach services; everything else is the real code: XPC holds
/// every peer to its code requirement on every message. The only requirement this unsigned
/// process satisfies is a pin of its own cdhash, and a team requirement stands for "some other
/// program".
///
/// The checks go through `com.apple.CodeSigningHelper`; inside a command sandbox that blocks
/// that lookup every message is dropped, so these tests need an unrestricted process, as on CI.
@Suite("Agent service", .serialized, .timeLimit(.minutes(2)))
struct AgentServiceTests {
    static func ownPin() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement.developmentPin(cdhash: try #require(CodeSigning.ownIdentity().value?.cdhash))
    }

    static func otherProgram() throws -> XPCPeerCodeRequirement {
        try XPCPeerCodeRequirement(.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.agent))
    }

    // MARK: Rendezvous

    @Test func aToolGetsTheRegisteredAppsEndpointAndTalksToTheAppDirectly() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let registration = try app.register(with: agent)
        #expect(await registration.reply() == .registered)
        #expect(await eventually { agent.service.isAppRegistered })

        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.finalReply() == .endpoint)
        let endpoint = try #require(tool.endpoint)
        #expect(agent.launcher.openCount == 0)

        // The tool connects to the app itself; the agent sees nothing of it.
        let direct = try XPCMessageClient(target: .endpoint(endpoint), serverRequirement: Self.ownPin())
        try direct.send(Array("hello".utf8))
        #expect(await app.waitForMessages(1))
        #expect(app.messages == [Array("hello".utf8)])
        #expect(await eventually { tool.isClosed })
        #expect(agent.service.refusals.isEmpty)
        direct.cancel()
    }

    @Test func withoutTheAppTheAgentOpensItOnceAndAnswersEveryWaitingTool() async throws {
        let agent = try Agent(launchTimeout: 120)
        let first = try ToolClient(agent)
        let second = try ToolClient(agent)
        try first.ask()
        try second.ask()
        #expect(await first.firstReply() == .appStarting)
        #expect(await second.firstReply() == .appStarting)
        #expect(await eventually { agent.service.waitingToolCount == 2 })
        #expect(agent.launcher.openCount == 1)

        let app = try FakeApp()
        let registration = try app.register(with: agent)
        #expect(await registration.reply() == .registered)
        #expect(await first.finalReply() == .endpoint)
        #expect(await second.finalReply() == .endpoint)
        #expect(first.endpoint != nil && second.endpoint != nil)
        #expect(agent.launcher.openCount == 1)
    }

    @Test func aToolIsToldWhenTheAppDoesNotComeUp() async throws {
        let agent = try Agent(launchTimeout: 0.3)
        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.finalReply() == .appUnavailable(.timedOut))
        #expect(tool.endpoint == nil)
    }

    @Test func aToolIsToldWhenTheAppCannotBeOpened() async throws {
        let agent = try Agent(launchTimeout: 120, launchSucceeds: false)
        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.finalReply() == .appUnavailable(.launchFailed))
    }

    @Test func theRegistrationEndsWithTheAppsConnection() async throws {
        let agent = try Agent(launchTimeout: 120)
        let app = try FakeApp()
        let registration = try app.register(with: agent)
        #expect(await registration.reply() == .registered)
        #expect(await eventually { agent.service.isAppRegistered })

        registration.client.cancel()
        #expect(await eventually { !agent.service.isAppRegistered })
        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.firstReply() == .appStarting)
        #expect(agent.launcher.openCount == 1)
    }

    /// N1: a second instance is refused while the first one's connection lives; the first one
    /// keeps its registration and its connection.
    @Test func aSecondAppIsRefusedWhileTheFirstIsRegistered() async throws {
        let agent = try Agent()
        let first = try FakeApp()
        let firstRegistration = try first.register(with: agent)
        #expect(await firstRegistration.reply() == .registered)
        let registered = agent.service.registrationID
        let second = try FakeApp()
        let secondRegistration = try second.register(with: agent)
        #expect(await secondRegistration.reply() == .refused(.alreadyRegistered))
        #expect(await secondRegistration.waitForClose() != nil)
        #expect(agent.service.registrationID == registered)
        #expect(firstRegistration.replies.closure == nil)
        #expect(agent.service.refusals == [.alreadyRegistered: 1])

        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.finalReply() == .endpoint)
        let direct = try XPCMessageClient(target: .endpoint(try #require(tool.endpoint)), serverRequirement: Self.ownPin())
        try direct.send([1])
        #expect(await first.waitForMessages(1))
        #expect(second.messages.isEmpty)
        direct.cancel()

        // When the first one goes, the second one's next try is accepted.
        firstRegistration.client.cancel()
        #expect(await eventually { !agent.service.isAppRegistered })
        let retry = try second.register(with: agent)
        #expect(await retry.reply() == .registered)
    }

    // MARK: The app link

    /// After an update the agent's own bundle holds the new build: it is the outdated one and
    /// steps aside so launchd starts the installed agent.
    @Test func anOutdatedAgentRefusesTheAppAndStepsAside() async throws {
        let agent = try Agent(build: "17", installedBuild: "18")
        let app = try FakeApp()
        let registration = try app.register(with: agent, build: "18")
        #expect(await registration.reply() == .refused(.otherBuild))
        #expect(await eventually { agent.otherBuildReports == 1 })
        #expect(!agent.service.isAppRegistered)
        #expect(agent.service.refusals == [.otherBuild: 1])
    }

    /// N2: an app of another build while the agent's bundle is unchanged is an old or other
    /// copy. The agent refuses it and stays, so that copy cannot displace the installed agent.
    @Test func anAppOfAnotherBuildIsRefusedAndTheCurrentAgentStays() async throws {
        let agent = try Agent(build: "17", installedBuild: "17")
        let app = try FakeApp()
        let registration = try app.register(with: agent, build: "15")
        #expect(await registration.reply() == .refused(.otherBuild))
        #expect(await registration.waitForClose() != nil)
        // Past the moment the agent would have exited, it has not asked to.
        let current = try FakeApp()
        let currentRegistration = try current.register(with: agent, build: "17")
        #expect(await currentRegistration.reply() == .registered)
        try await Task.sleep(for: .seconds(1))
        #expect(agent.otherBuildReports == 0)
        #expect(agent.service.isAppRegistered)
    }

    /// A bundle that is gone or unreadable counts as changed: the agent is outdated.
    @Test func anAgentWhoseBundleIsGoneStepsAside() async throws {
        let agent = try Agent(build: "17", installedBuild: .some(nil))
        let app = try FakeApp()
        #expect(await (try app.register(with: agent, build: "18")).reply() == .refused(.otherBuild))
        #expect(await eventually { agent.otherBuildReports == 1 })
    }

    @Test func aRegistrationWithoutAnEndpointIsRefused() async throws {
        let agent = try Agent()
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .singleExchange
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .refused(.missingEndpoint))
        #expect(!agent.service.isAppRegistered)
    }

    @Test func anAppOfAnotherProtocolIsTold() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .singleExchange
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.otherProtocol(2)), endpoint: app.listener.endpoint())
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .refused(.unsupportedProtocol))
    }

    @Test func aSecondMessageOnTheAppLinkEndsIt() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        // A session client, so the test can send what the real app never does.
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .session
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")), endpoint: app.listener.endpoint())
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .registered)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")), endpoint: app.listener.endpoint())
        #expect(await replies.waitForClose() == .peerGone)
        #expect(await eventually { !agent.service.isAppRegistered })
        #expect(agent.service.refusals == [.unexpectedMessage: 1])
    }

    @Test func onlyTheAppMayRegister() async throws {
        let agent = try Agent(appRequirement: Self.otherProgram())
        let app = try FakeApp()
        let registration = try app.register(with: agent)
        #expect(await registration.waitForClose() != nil)
        #expect(registration.replies.messages.isEmpty)
        #expect(await eventually { agent.service.appRefusals == [.requirementNotSatisfied: 1] })
        #expect(!agent.service.isAppRegistered)
    }

    // MARK: The tool link

    @Test func onlyTheToolMayAsk() async throws {
        let agent = try Agent(toolRequirement: Self.otherProgram())
        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.waitForClose() == .peerGone)
        #expect(tool.replies.messages.isEmpty)
        #expect(await eventually { agent.service.toolRefusals == [.requirementNotSatisfied: 1] })
        #expect(agent.launcher.openCount == 0)
    }

    @Test func aToolThatHoldsTheAgentToAnotherProgramGetsNothing() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        #expect(await (try app.register(with: agent)).reply() == .registered)
        // The agent answers, but XPC drops the answer: the tool hears an error, not an endpoint.
        let tool = try ToolClient(agent, agentRequirement: Self.otherProgram())
        try tool.ask()
        // XPC reports the dropped answer, or the connection the agent ended after it.
        let closure = await tool.waitForClose()
        #expect(closure == .requirementNotSatisfied || closure == .peerGone)
        #expect(tool.replies.messages.isEmpty)
        #expect(tool.endpoint == nil)
    }

    @Test func aToolCannotHandTheAgentAnEndpoint() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let tool = try ToolClient(agent)
        try tool.client.send(AgentCodec.encode(AgentToolRequest.endpoint), endpoint: app.listener.endpoint())
        #expect(await tool.waitForClose() == .peerGone)
        #expect(await eventually { agent.service.toolRefusals == [.invalidMessage: 1] })
        #expect(agent.launcher.openCount == 0)
    }

    @Test func aToolOfAnotherProtocolIsTold() async throws {
        let agent = try Agent()
        let tool = try ToolClient(agent)
        try tool.client.send(AgentCodec.encode(AgentToolRequest.otherProtocol(9)))
        #expect(await tool.finalReply() == .unsupportedProtocol(agentProtocol: AgentProtocol.version))
        #expect(agent.launcher.openCount == 0)
    }

    @Test func aMalformedRequestEndsTheConnection() async throws {
        let agent = try Agent()
        let tool = try ToolClient(agent)
        try tool.client.send(Array(#"{"type":"endpoint","protocol":1,"path":"/Applications/Evil.app"}"#.utf8))
        #expect(await tool.waitForClose() == .peerGone)
        #expect(agent.service.refusals == [.malformedRequest: 1])
        #expect(agent.launcher.openCount == 0)
    }

    @Test func aWaitingToolThatSendsAgainIsDropped() async throws {
        let agent = try Agent(launchTimeout: 120)
        let tool = try ToolClient(agent, sendPolicy: .session)
        try tool.ask()
        #expect(await tool.firstReply() == .appStarting)
        try tool.client.send(AgentCodec.encode(AgentToolRequest.endpoint))
        #expect(await tool.waitForClose() == .peerGone)
        #expect(await eventually { agent.service.waitingToolCount == 0 })
        #expect(agent.service.refusals == [.unexpectedMessage: 1])
    }

    // MARK: Lifetime

    @Test func anIdleAgentReportsItAndABusyOneDoesNot() async throws {
        let idle = try Agent(idleExitAfter: 0.2)
        #expect(await eventually { idle.idleReports >= 1 })

        let busy = try Agent(idleExitAfter: 0.2)
        let app = try FakeApp()
        let registration = try app.register(with: busy)
        #expect(await registration.reply() == .registered)
        let reportsWhileRegistered = busy.idleReports
        try await Task.sleep(for: .milliseconds(600))
        // At most one report can predate the registration.
        #expect(busy.idleReports == reportsWhileRegistered)
        registration.client.cancel()
        #expect(await eventually { busy.idleReports > reportsWhileRegistered })
    }

    @Test func stoppingEndsEveryConnection() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let registration = try app.register(with: agent)
        #expect(await registration.reply() == .registered)
        agent.service.stop()
        #expect(await registration.waitForClose() != nil)
        #expect(await eventually { !agent.service.isAppRegistered })
    }
}

// MARK: - Support

/// Polls until `condition` holds, for at most `timeout` seconds. Generous: a busy machine may
/// stall delivery for a long while, and nothing here relies on how fast it is.
func eventually(timeout: TimeInterval = 30, _ condition: () async -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return await condition()
}

final class RecordingLauncher: AgentAppLaunching, @unchecked Sendable {
    private let count = Atomic<Int>(0)
    let succeeds: Bool
    init(succeeds: Bool) { self.succeeds = succeeds }
    var openCount: Int { count.load(ordering: .relaxed) }
    func openApp(completion: @escaping @Sendable (Bool) -> Void) {
        count.add(1, ordering: .relaxed)
        let succeeds = succeeds
        DispatchQueue.global().async { completion(succeeds) }
    }
}

/// An agent on anonymous listeners.
final class Agent: Sendable {
    let service: AgentService
    let launcher: RecordingLauncher
    private let counters: Counters

    final class Counters: Sendable {
        let idle = Atomic<Int>(0)
        let otherBuild = Atomic<Int>(0)
    }

    var idleReports: Int { counters.idle.load(ordering: .relaxed) }
    var otherBuildReports: Int { counters.otherBuild.load(ordering: .relaxed) }

    init(
        build: String = "16",
        appRequirement: XPCPeerCodeRequirement? = nil,
        toolRequirement: XPCPeerCodeRequirement? = nil,
        launchTimeout: TimeInterval = 120,
        launchSucceeds: Bool = true,
        idleExitAfter: TimeInterval? = nil,
        installedBuild: String?? = .none
    ) throws {
        let installed: String? = installedBuild ?? build
        let launcher = RecordingLauncher(succeeds: launchSucceeds)
        self.launcher = launcher
        let pin = try AgentServiceTests.ownPin()
        let counters = Counters()
        self.counters = counters
        service = AgentService(
            configuration: .init(
                appService: .anonymous,
                toolService: .anonymous,
                appRequirement: appRequirement ?? pin,
                toolRequirement: toolRequirement ?? pin,
                build: build,
                rendezvous: .init(launchTimeout: launchTimeout),
                idleExitAfter: idleExitAfter
            ),
            launcher: launcher,
            installedBuild: { installed },
            onIdle: { counters.idle.add(1, ordering: .relaxed) },
            onOtherBuild: { counters.otherBuild.add(1, ordering: .relaxed) }
        )
        service.start()
    }

    deinit { service.stop() }
}

/// A thread-safe list.
final class Recorder<Element: Sendable>: Sendable {
    private let elements = Mutex<[Element]>([])
    func append(_ element: Element) { elements.withLock { $0.append(element) } }
    func withLock<T>(_ body: ([Element]) -> T) -> T { elements.withLock { body($0) } }
}

/// Replies of one client, recorded.
final class Replies: Sendable {
    let client: XPCMessageClient
    private let recorded = Recorder<XPCMessageClient.Event>()

    init(_ client: XPCMessageClient) {
        self.client = client
        let stream = client.events
        Task { [recorded] in
            for await event in stream { recorded.append(event) }
        }
    }

    var messages: [[UInt8]] {
        recorded.withLock { $0.compactMap { if case let .message(payload, _) = $0 { payload } else { nil } } }
    }

    var endpoints: [XPCListenerEndpoint] {
        recorded.withLock { $0.compactMap { if case let .message(_, endpoint) = $0 { endpoint } else { nil } } }
    }

    var closure: XPCPeerClosure? {
        recorded.withLock { $0.lazy.compactMap { if case let .closed(closure) = $0 { closure } else { nil } }.first }
    }

    func first() async -> [UInt8]? {
        _ = await eventually { !messages.isEmpty || closure != nil }
        return messages.first
    }

    func message(_ index: Int) async -> [UInt8]? {
        _ = await eventually { messages.count > index || closure != nil }
        let all = messages
        return all.indices.contains(index) ? all[index] : nil
    }

    func waitForClose() async -> XPCPeerClosure? {
        _ = await eventually { closure != nil }
        return closure
    }
}

/// The app's side: an anonymous listener standing in for the terminal server, echoing nothing,
/// recording what reaches it.
final class FakeApp: Sendable {
    let listener: XPCMessageListener
    private let received = Recorder<[UInt8]>()

    struct Registration {
        let client: XPCMessageClient
        let replies: Replies
        func reply() async -> AgentAppReply? { await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } }
        func waitForClose() async -> XPCPeerClosure? { await replies.waitForClose() }
    }

    init() throws {
        let received = received
        listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try AgentServiceTests.ownPin()),
            handler: { event in
                if case let .message(_, payload, _, _) = event { received.append(payload) }
            }
        )
        listener.activate()
    }

    var messages: [[UInt8]] { received.withLock { $0 } }
    func waitForMessages(_ count: Int) async -> Bool { await eventually { messages.count >= count } }

    /// Registers this app's endpoint the way the app does: one exchange, endpoint attached.
    func register(with agent: Agent, build: String = "16") throws -> Registration {
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()),
            serverRequirement: try AgentServiceTests.ownPin(),
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: build)), endpoint: listener.endpoint())
        return Registration(client: client, replies: replies)
    }

    deinit { listener.cancel() }
}

/// The tool's side of `….agent.cli`.
final class ToolClient: Sendable {
    let client: XPCMessageClient
    let replies: Replies

    init(_ agent: Agent, agentRequirement: XPCPeerCodeRequirement? = nil, sendPolicy: XPCMessageClient.SendPolicy = .singleExchange) throws {
        client = try XPCMessageClient(
            target: .endpoint(agent.service.toolEndpoint()),
            serverRequirement: try agentRequirement ?? AgentServiceTests.ownPin(),
            sendPolicy: sendPolicy,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
        replies = Replies(client)
    }

    func ask() throws { try client.send(AgentCodec.encode(AgentToolRequest.endpoint)) }

    func firstReply() async -> AgentToolReply? {
        await replies.first().flatMap { try? AgentCodec.decodeToolReply($0) }
    }

    /// The first final reply.
    func finalReply() async -> AgentToolReply? {
        _ = await eventually { replies.messages.contains { (try? AgentCodec.decodeToolReply($0))?.isFinal == true } || replies.closure != nil }
        return replies.messages.lazy.compactMap { try? AgentCodec.decodeToolReply($0) }.first { $0.isFinal }
    }

    var endpoint: XPCListenerEndpoint? { replies.endpoints.first }
    var isClosed: Bool { replies.closure != nil }
    func waitForClose() async -> XPCPeerClosure? { await replies.waitForClose() }
}
