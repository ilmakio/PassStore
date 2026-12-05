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
        let registration = try await app.register(with: agent)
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
        let registration = try await app.register(with: agent)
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

    @Test func aToolThatMustNotOpenTheAppIsToldItIsNotRunning() async throws {
        let agent = try Agent(launchTimeout: 120)
        let tool = try ToolClient(agent)
        try tool.client.send(AgentCodec.encode(AgentToolRequest.endpointIfRunning))
        #expect(await tool.firstReply() == .appUnavailable(.notRunning))
        #expect(await tool.waitForClose() != nil)
        #expect(agent.launcher.openCount == 0)
        #expect(agent.service.waitingToolCount == 0)

        // Once the app is registered, the same request gets the endpoint.
        let app = try FakeApp()
        let registration = try await app.register(with: agent)
        #expect(registration.isAttached)
        let second = try ToolClient(agent)
        try second.client.send(AgentCodec.encode(AgentToolRequest.endpointIfRunning))
        #expect(await second.finalReply() == .endpoint)
        #expect(second.endpoint != nil)
        #expect(agent.launcher.openCount == 0)
    }

    @Test func theRegistrationEndsWithTheAppsConnection() async throws {
        let agent = try Agent(launchTimeout: 120)
        let app = try FakeApp()
        let registration = try await app.register(with: agent)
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
        let firstRegistration = try await first.register(with: agent)
        #expect(await firstRegistration.reply() == .registered)
        let registered = agent.service.registrationID
        let second = try FakeApp()
        let secondRegistration = try await second.register(with: agent)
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
        let retry = try await second.register(with: agent)
        #expect(await retry.reply() == .registered)
    }

    // MARK: The app link

    /// After an update the agent's own bundle holds the new build: it is the outdated one and
    /// steps aside so launchd starts the installed agent.
    @Test func anOutdatedAgentRefusesTheAppAndStepsAside() async throws {
        let agent = try Agent(build: "17", installedBuild: "18")
        let app = try FakeApp()
        let registration = try await app.register(with: agent, build: "18")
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
        let registration = try await app.register(with: agent, build: "15")
        #expect(await registration.reply() == .refused(.otherBuild))
        #expect(await registration.waitForClose() != nil)
        // Past the moment the agent would have exited, it has not asked to.
        let current = try FakeApp()
        let currentRegistration = try await current.register(with: agent, build: "17")
        #expect(await currentRegistration.reply() == .registered)
        try await Task.sleep(for: .seconds(1))
        #expect(agent.otherBuildReports == 0)
        #expect(agent.service.isAppRegistered)
    }

    /// A bundle that is gone or unreadable counts as changed: the agent is outdated.
    @Test func anAgentWhoseBundleIsGoneStepsAside() async throws {
        let agent = try Agent(build: "17", installedBuild: .some(nil))
        let app = try FakeApp()
        #expect(await (try await app.register(with: agent, build: "18")).reply() == .refused(.otherBuild))
        #expect(await eventually { agent.otherBuildReports == 1 })
    }

    /// F1: the app's endpoint never travels on the Mach service. A `register` carrying one is
    /// refused by the transport before the agent reads it.
    @Test func aRegistrationCarryingAnEndpointIsRefused() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .singleExchange
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")), endpoint: app.listener.endpoint())
        #expect(await replies.waitForClose() == .peerGone)
        #expect(replies.messages.isEmpty)
        #expect(await eventually { agent.service.appRefusals == [.invalidMessage: 1] })
        #expect(!agent.service.isAppRegistered)
    }

    /// F1: `registered` carries the link's endpoint, the Mach exchange then ends, and the app
    /// is registered only once it has attached on the link.
    @Test func theRegistrationStartsOnlyWhenTheAppAttachesOnTheLink() async throws {
        let agent = try Agent()
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .session,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes, acceptsEndpoints: true
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .registered)
        let endpoint = try #require(replies.endpoints.first)
        // One exchange: the agent ends the Mach connection after its answer.
        #expect(await replies.waitForClose() == .peerGone)
        #expect(!agent.service.isAppRegistered)

        let app = try FakeApp()
        let link = try LinkClient(endpoint)
        try link.send(.hello)
        #expect(await link.message(0) == .ready)
        #expect(!agent.service.isAppRegistered)
        try link.send(.attach(terminal: true), endpoint: app.listener.endpoint())
        #expect(await link.message(1) == .attached)
        #expect(await eventually { agent.service.isAppRegistered })

        link.client.cancel()
        #expect(await eventually { !agent.service.isAppRegistered })
    }

    @Test func aRegistrationThatIsNeverAttachedLapses() async throws {
        let agent = try Agent(attachTimeout: 0.3)
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes, acceptsEndpoints: true
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .registered)
        #expect(await eventually { agent.service.refusals == [.attachTimedOut: 1] })
        // The link is gone: connecting to it now reaches nobody.
        let link = try LinkClient(try #require(replies.endpoints.first))
        // XPC may already have told the client the listener is gone.
        try? link.send(.hello)
        #expect(await link.replies.waitForClose() != nil)
        #expect(link.messages.isEmpty)
        // And another instance may register.
        let app = try FakeApp()
        let registration = try await app.register(with: agent)
        #expect(await registration.reply() == .registered)
        #expect(registration.isAttached)
    }

    /// The link's order: `hello`, then `attach`, with the endpoint exactly when it says so.
    @Test(arguments: [
        [LinkStep.attach(terminal: true, endpoint: true)],
        [LinkStep.hello(endpoint: true)],
        [LinkStep.hello(endpoint: false), .attach(terminal: true, endpoint: false)],
        [LinkStep.hello(endpoint: false), .attach(terminal: false, endpoint: true)],
        [LinkStep.hello(endpoint: false), .hello(endpoint: false)],
    ])
    func aLinkOutOfOrderEnds(_ steps: [LinkStep]) async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let endpoint = try await app.requestLink(from: agent)
        let link = try LinkClient(endpoint)
        for (index, step) in steps.enumerated() {
            switch step {
            case let .hello(withEndpoint):
                try link.send(.hello, endpoint: withEndpoint ? app.listener.endpoint() : nil)
            case let .attach(terminal, withEndpoint):
                try link.send(.attach(terminal: terminal), endpoint: withEndpoint ? app.listener.endpoint() : nil)
            }
            if index < steps.count - 1 { #expect(await link.message(index) == .ready) }
        }
        #expect(await link.replies.waitForClose() != nil)
        #expect(!agent.service.isAppRegistered)
        #expect(agent.service.refusals == [.unexpectedMessage: 1])
    }

    @Test func anAppOfAnotherProtocolIsTold() async throws {
        let agent = try Agent()
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .singleExchange
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.otherProtocol(2)))
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .refused(.unsupportedProtocol))
    }

    @Test func aSecondMessageOnTheMachExchangeIsNotRead() async throws {
        let agent = try Agent()
        // A session client, so the test can send what the real app never does.
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()), serverRequirement: Self.ownPin(), sendPolicy: .session,
            acceptsEndpoints: true
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        #expect(await replies.first().flatMap { try? AgentCodec.decodeAppReply($0) } == .registered)
        try? client.send(AgentCodec.encode(AgentAppRequest.register(build: "16")))
        #expect(await replies.waitForClose() == .peerGone)
        #expect(!agent.service.isAppRegistered)
        #expect(replies.messages.count == 1)
    }

    /// With the SSH agent on and terminal access off, the app attaches without an endpoint and
    /// a tool is told so.
    @Test func aToolIsToldWhenTerminalAccessIsOff() async throws {
        let agent = try Agent()
        let app = try FakeApp()
        let registration = try await app.register(with: agent, terminal: false)
        #expect(registration.isAttached)
        let tool = try ToolClient(agent)
        try tool.ask()
        #expect(await tool.finalReply() == .appUnavailable(.terminalAccessOff))
        #expect(tool.endpoint == nil)
        #expect(agent.launcher.openCount == 0)
    }

    /// The same with `launch: false` (`status`, `scan --staged`) and with `launch` (any other
    /// command): an SSH-only registration answers `terminalAccessOff` at once, and nothing is
    /// opened or waited for.
    @Test func anSSHOnlyAppAnswersTerminalAccessOffWithoutOpening() async throws {
        let agent = try Agent(launchTimeout: 120)
        let app = try FakeApp()
        let registration = try await app.register(with: agent, terminal: false)
        #expect(registration.isAttached)
        for request in [AgentToolRequest.endpointIfRunning, .endpoint] {
            let tool = try ToolClient(agent)
            try tool.client.send(AgentCodec.encode(request))
            #expect(await tool.firstReply() == .appUnavailable(.terminalAccessOff))
            #expect(await tool.waitForClose() != nil)
            #expect(tool.endpoint == nil)
        }
        #expect(agent.launcher.openCount == 0)
        #expect(agent.service.waitingToolCount == 0)
    }

    @Test func onlyTheAppMayRegister() async throws {
        let agent = try Agent(appRequirement: Self.otherProgram())
        let app = try FakeApp()
        let registration = try await app.register(with: agent)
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
        #expect(await (try await app.register(with: agent)).reply() == .registered)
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
        let registration = try await app.register(with: busy)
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
        let registration = try await app.register(with: agent)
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
        installedBuild: String?? = .none,
        attachTimeout: TimeInterval = 120,
        sshDirectory: String? = nil,
        socketCheckInterval: TimeInterval = 30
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
                idleExitAfter: idleExitAfter,
                attachTimeout: attachTimeout,
                sshSocket: sshDirectory.map { SSHSocketServer.Configuration(directory: $0, socketCheckInterval: socketCheckInterval) }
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
        /// The `register` exchange on `….agent.app`.
        let mach: Replies
        /// The link, once `registered` arrived; its connection is the registration.
        let link: LinkClient?
        let isAttached: Bool
        /// Ending it ends the registration.
        var client: XPCMessageClient { link?.client ?? mach.client }
        var replies: Replies { link?.replies ?? mach }
        func reply() async -> AgentAppReply? { await mach.first().flatMap { try? AgentCodec.decodeAppReply($0) } }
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

    /// Asks for a registration and returns the link's endpoint, without connecting to it.
    func requestLink(from agent: Agent, build: String = "16") async throws -> XPCListenerEndpoint {
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()),
            serverRequirement: try AgentServiceTests.ownPin(),
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
        let replies = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: build)))
        _ = await replies.first()
        return try #require(replies.endpoints.first)
    }

    /// Registers the way the app does: `register` on the Mach service; on `registered`, the
    /// link: `hello`, `ready`, `attach` (with this app's endpoint when `terminal`), `attached`.
    func register(with agent: Agent, build: String = "16", terminal: Bool = true) async throws -> Registration {
        let client = try XPCMessageClient(
            target: .endpoint(agent.service.appEndpoint()),
            serverRequirement: try AgentServiceTests.ownPin(),
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
        let mach = Replies(client)
        try client.send(AgentCodec.encode(AgentAppRequest.register(build: build)))
        guard let first = await mach.first(), (try? AgentCodec.decodeAppReply(first)) == .registered,
              let endpoint = mach.endpoints.first
        else { return Registration(mach: mach, link: nil, isAttached: false) }
        let link = try LinkClient(endpoint)
        try link.send(.hello)
        guard await link.message(0) == .ready else { return Registration(mach: mach, link: link, isAttached: false) }
        try link.send(.attach(terminal: terminal), endpoint: terminal ? listener.endpoint() : nil)
        let attached = await link.message(1) == .attached
        return Registration(mach: mach, link: link, isAttached: attached)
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

/// The app's end of the link.
final class LinkClient: Sendable {
    let client: XPCMessageClient
    let replies: Replies

    init(_ endpoint: XPCListenerEndpoint) throws {
        client = try XPCMessageClient(
            target: .endpoint(endpoint),
            serverRequirement: try AgentServiceTests.ownPin(),
            sendPolicy: .session,
            maximumMessageBytes: AgentLinkProtocol.maximumMessageBytes
        )
        replies = Replies(client)
    }

    func send(_ message: AgentLinkAppMessage, endpoint: XPCListenerEndpoint? = nil) throws {
        try client.send(AgentLinkCodec.encode(message), endpoint: endpoint)
    }

    func message(_ index: Int) async -> AgentLinkAgentMessage? {
        await replies.message(index).flatMap { try? AgentLinkCodec.decodeAgentMessage($0) }
    }

    var messages: [AgentLinkAgentMessage] { replies.messages.compactMap { try? AgentLinkCodec.decodeAgentMessage($0) } }

    func waitForMessages(_ count: Int) async -> Bool { await eventually { messages.count >= count } }
}

enum LinkStep: Sendable, CustomTestStringConvertible {
    case hello(endpoint: Bool)
    case attach(terminal: Bool, endpoint: Bool)

    var testDescription: String {
        switch self {
        case let .hello(endpoint): "hello\(endpoint ? "+endpoint" : "")"
        case let .attach(terminal, endpoint): "attach(terminal: \(terminal))\(endpoint ? "+endpoint" : "")"
        }
    }
}
