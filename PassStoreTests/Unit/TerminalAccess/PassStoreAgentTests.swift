import Darwin
import Foundation
import PassStoreAgentCore
@_spi(Testing) import PassStoreIPC
import Testing
import XPC
@testable import PassStore

// PassStore Agent from the app's side: its registration with launchd (against a stand-in for
// `SMAppService`: nothing here ever registers a LaunchAgent), the app's registration with the
// agent, and the whole rendezvous through the real terminal server. The agent is the real
// `AgentService` from PassStoreAgentCore, on anonymous listeners in this test process instead of
// launchd Mach services. Code requirements are real and checked by XPC on every message: the
// only one this unsigned host meets is a pin of its own cdhash, and a team requirement stands
// for "some other program".
//
// The checks go through `com.apple.CodeSigningHelper`: inside a command sandbox that blocks it
// every message is dropped, so these tests need an unrestricted process, as on CI.

// MARK: - Registration with launchd (X5)

@MainActor
final class FakeAgentServiceManager: AgentServiceManaging {
    var status: AgentServiceStatus
    var statusAfterRegister: AgentServiceStatus = .enabled
    var registerError: (any Error)?
    var unregisterError: (any Error)?
    private(set) var calls: [String] = []

    init(status: AgentServiceStatus = .notRegistered) {
        self.status = status
    }

    func register() throws {
        calls.append("register")
        if let registerError { throw registerError }
        status = statusAfterRegister
    }

    func unregister() throws {
        calls.append("unregister")
        if let unregisterError { throw unregisterError }
        status = .notRegistered
    }
}

@MainActor
@Suite(.serialized)
struct AgentRegistrationTests {
    let defaults = UserDefaults(suiteName: "PassStoreAgentRegistrationTests-\(UUID().uuidString)")!

    func registration(_ fake: FakeAgentServiceManager, build: String = "16") -> AgentRegistration {
        AgentRegistration(service: { fake }, defaults: defaults, build: build)
    }

    var registeredBuild: String? { defaults.string(forKey: AgentRegistration.registeredBuildKey) }

    @Test func turningOnRegistersOnceAndRemembersTheBuild() {
        let fake = FakeAgentServiceManager()
        let registration = registration(fake)
        #expect(registration.turnOn() == .enabled)
        #expect(fake.calls == ["register"])
        #expect(registeredBuild == "16")
        // Already registered by this build: macOS is not asked again (no second notification).
        #expect(registration.turnOn() == .enabled)
        #expect(fake.calls == ["register"])
    }

    /// After an update, `SMAppService` wants the old registration removed first.
    @Test func anotherBuildIsReRegistered() {
        defaults.set("15", forKey: AgentRegistration.registeredBuildKey)
        let fake = FakeAgentServiceManager(status: .enabled)
        #expect(registration(fake).turnOn() == .enabled)
        #expect(fake.calls == ["unregister", "register"])
        #expect(registeredBuild == "16")
    }

    @Test func waitingForTheOwnersApprovalIsReportedAndNotRetried() {
        let fake = FakeAgentServiceManager()
        fake.statusAfterRegister = .requiresApproval
        let registration = registration(fake)
        #expect(registration.turnOn() == .requiresApproval)
        #expect(registration.turnOn() == .requiresApproval)
        #expect(fake.calls == ["register"])
        #expect(registeredBuild == "16")
    }

    @Test func aFailedRegistrationIsReportedAndNotRemembered() {
        let fake = FakeAgentServiceManager()
        fake.registerError = POSIXError(.EPERM)
        #expect(registration(fake).turnOn() == .failed(POSIXError(.EPERM).localizedDescription))
        #expect(registeredBuild == nil)
    }

    @Test func turningOffUnregistersWhatThisAppRegistered() {
        let fake = FakeAgentServiceManager()
        let registration = registration(fake)
        registration.turnOn()
        #expect(registration.turnOff() == .off)
        #expect(fake.calls == ["register", "unregister"])
        #expect(registeredBuild == nil)
    }

    /// A user who never turned terminal access on never has ServiceManagement asked anything.
    @Test func turningOffWhenNeverOnTouchesNothing() {
        var made = 0
        let registration = AgentRegistration(
            service: { made += 1; return FakeAgentServiceManager(status: .enabled) },
            defaults: defaults,
            build: "16"
        )
        #expect(registration.turnOff() == .off)
        #expect(made == 0)
    }

    @Test func aRegistrationRemovedInSystemSettingsIsForgotten() {
        defaults.set("16", forKey: AgentRegistration.registeredBuildKey)
        let fake = FakeAgentServiceManager(status: .notRegistered)
        #expect(registration(fake).turnOff() == .off)
        #expect(fake.calls.isEmpty)
        #expect(registeredBuild == nil)
    }

    @Test func aFailedUnregistrationIsKeptForTheNextTry() {
        defaults.set("16", forKey: AgentRegistration.registeredBuildKey)
        let fake = FakeAgentServiceManager(status: .enabled)
        fake.unregisterError = POSIXError(.EBUSY)
        #expect(registration(fake).turnOff() == .failed(POSIXError(.EBUSY).localizedDescription))
        #expect(registeredBuild == "16")
    }
}

// MARK: - The app's link to the agent

/// An in-process agent the tests can replace, as launchd would start a new one.
@MainActor
final class InProcessAgent {
    private(set) var service: AgentService
    private(set) var clientsMade = 0
    var agentRequirement: XPCPeerCodeRequirement
    let build: String

    init(build: String? = nil) throws {
        let build = build ?? TerminalAccessController.buildIdentity().build
        self.build = build
        agentRequirement = try XPCTerminalServerTests.ownPin()
        service = try Self.makeService(build: build)
    }

    static func makeService(build: String) throws -> AgentService {
        let pin = try XPCTerminalServerTests.ownPin()
        let service = AgentService(
            configuration: .init(
                appService: .anonymous, toolService: .anonymous, appRequirement: pin, toolRequirement: pin, build: build,
                rendezvous: .init(launchTimeout: 600), idleExitAfter: nil
            ),
            launcher: NeverLaunches()
        )
        service.start()
        return service
    }

    /// What `TerminalAgentEnvironment.makeClient` does, against this agent's endpoint.
    func makeClient(_ requirement: XPCPeerCodeRequirement? = nil) throws -> XPCMessageClient {
        clientsMade += 1
        return try XPCMessageClient(
            target: .endpoint(service.appEndpoint()),
            serverRequirement: requirement ?? agentRequirement,
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes
        )
    }

    /// The agent exits; launchd starts a new one on the next lookup.
    func restart() throws {
        service.stop()
        service = try Self.makeService(build: build)
    }

    func stop() { service.stop() }

    /// Asks for the app's endpoint as the tool does.
    func askForEndpoint() async throws -> (AgentToolReply?, XPCListenerEndpoint?) {
        let client = try XPCMessageClient(
            target: .endpoint(service.toolEndpoint()),
            serverRequirement: try XPCTerminalServerTests.ownPin(),
            sendPolicy: .singleExchange,
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
        defer { client.cancel() }
        try client.send(AgentCodec.encode(AgentToolRequest.endpoint))
        for await event in client.events {
            switch event {
            case let .message(payload, endpoint):
                let reply = try? AgentCodec.decodeToolReply(payload)
                if reply?.isFinal == true { return (reply, endpoint) }
            case .closed:
                return (nil, nil)
            }
        }
        return (nil, nil)
    }
}

nonisolated struct NeverLaunches: AgentAppLaunching {
    func openApp(completion: @escaping @Sendable (Bool) -> Void) { completion(false) }
}

@MainActor
@Suite(.serialized, .timeLimit(.minutes(3)))
struct AgentLinkTests {
    static let fastRetry = AgentLink.RetryPolicy(initialDelay: .milliseconds(20), maximumDelay: .milliseconds(100), maximumOtherBuildAttempts: 3)

    /// An anonymous listener standing in for the terminal server's.
    static func appListener() throws -> XPCMessageListener {
        let listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(peerRequirement: try XPCTerminalServerTests.ownPin()),
            handler: { _ in }
        )
        listener.activate()
        return listener
    }

    @Test func theAppRegistersItsEndpointAndStaysRegistered() async throws {
        let agent = try InProcessAgent()
        defer { agent.stop() }
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: agent.build, retry: Self.fastRetry) { try agent.makeClient() }
        link.start(endpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ link.status == .registered }, timeout: 60))
        #expect(await eventuallyAcrossThreads({ agent.service.isAppRegistered }, timeout: 60))
        #expect(agent.clientsMade == 1)

        link.stop()
        #expect(link.status == .idle)
        #expect(await eventuallyAcrossThreads({ !agent.service.isAppRegistered }, timeout: 60))
    }

    @Test func theAppRegistersAgainWhenTheAgentRestarts() async throws {
        let agent = try InProcessAgent()
        defer { agent.stop() }
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: agent.build, retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(endpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ link.status == .registered }, timeout: 60))

        try agent.restart()
        // The new agent records the registration before its answer reaches the link.
        #expect(await eventuallyAcrossThreads({ agent.service.isAppRegistered && link.status == .registered }, timeout: 60))
        #expect(agent.clientsMade >= 2)
    }

    /// Check C7 in-process: something that is not our agent answers. XPC drops its answer; the
    /// app says so and keeps trying.
    @Test func anImpostorIsReported() async throws {
        let agent = try InProcessAgent()
        defer { agent.stop() }
        agent.agentRequirement = try XPCPeerCodeRequirement(.team("ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.agent))
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: agent.build, retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(endpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ link.status == .impostor }, timeout: 60))
        #expect(await eventuallyAcrossThreads({ agent.clientsMade >= 2 }, timeout: 60))
        #expect(link.status != .registered)
    }

    @Test func anAgentOfAnotherBuildIsRetriedAFewTimesThenLeftAlone() async throws {
        let agent = try InProcessAgent(build: "999")
        defer { agent.stop() }
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: "16", retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(endpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ agent.clientsMade == 3 }, timeout: 60))
        #expect(await eventuallyAcrossThreads({ link.status == .otherBuild }, timeout: 60))
        try await Task.sleep(for: .milliseconds(400))
        #expect(agent.clientsMade == 3)
        #expect(!agent.service.isAppRegistered)
    }

    @Test func noAgentIsReportedAndRetried() async throws {
        let listener = try Self.appListener()
        defer { listener.cancel() }
        var attempts = 0
        let link = AgentLink(build: "16", retry: Self.fastRetry) {
            attempts += 1
            throw XPCTransportError.closed
        }
        defer { link.stop() }
        link.start(endpoint: try listener.endpoint())
        #expect(link.status == .agentUnavailable)
        #expect(await eventuallyAcrossThreads({ attempts >= 3 }, timeout: 60))
    }

    @Test func retriesSlowDownUpToTheLimit() {
        let link = AgentLink(build: "16", retry: .init(initialDelay: .seconds(1), maximumDelay: .seconds(60))) {
            throw XPCTransportError.closed
        }
        #expect(link.retryDelay(afterFailures: 1) == .seconds(1))
        #expect(link.retryDelay(afterFailures: 2) == .seconds(2))
        #expect(link.retryDelay(afterFailures: 6) == .seconds(32))
        #expect(link.retryDelay(afterFailures: 7) == .seconds(60))
        #expect(link.retryDelay(afterFailures: 100) == .seconds(60))
    }
}

// MARK: - Terminal access, end to end through the agent

@MainActor
@Suite(.serialized, .timeLimit(.minutes(3)))
struct TerminalAccessAgentTests {
    @MainActor
    final class Fixture {
        let container: AppContainer
        let controller: TerminalAccessController
        let agent: InProcessAgent
        let manager = FakeAgentServiceManager()
        let defaults: UserDefaults
        private(set) var managersMade = 0

        init(ownIdentity: Observed<CodeIdentity>? = nil) throws {
            defaults = UserDefaults(suiteName: "PassStoreTerminalAccessAgentTests-\(UUID().uuidString)")!
            container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
            container.sessionManager.createVaultSynchronously(password: "test-password-1")
            let agent = try InProcessAgent()
            self.agent = agent
            let pin = try XPCTerminalServerTests.ownPin()
            let manager = manager
            var environment = TerminalAgentEnvironment(
                resolveRequirements: {
                    if let ownIdentity { return TerminalAgentRequirements.resolve(ownIdentity: ownIdentity) }
                    return .success(TerminalAgentRequirements(tool: pin, agent: pin))
                },
                makeServiceManager: { manager },
                makeClient: { requirement in try MainActor.assumeIsolated { try agent.makeClient(requirement) } },
                defaults: defaults
            )
            environment.retry = AgentLinkTests.fastRetry
            let counting = environment.makeServiceManager
            weak var weakSelf: Fixture?
            environment.makeServiceManager = {
                weakSelf?.managersMade += 1
                return counting()
            }
            controller = TerminalAccessController(
                settings: container.settings,
                sessionManager: container.sessionManager,
                itemRepository: container.itemRepository,
                clipboard: container.clipboard,
                // No socket: only the XPC path runs.
                makeSetup: { .failure(.needsSandboxContainer) },
                makePresenter: { RecordingPresenter() },
                makeAuthenticator: { FakeAuthenticator() },
                describer: FixedDescriber(),
                readSessionState: { SystemSessionState() },
                agentEnvironment: environment
            )
            weakSelf = self
        }

        isolated deinit {
            controller.shutdown()
            agent.stop()
        }
    }

    @Test func theFlagRegistersTheAgentAndTheToolReachesTheApp() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()

        #expect(fixture.controller.server == nil)
        #expect(fixture.controller.xpcServer != nil)
        #expect(fixture.manager.calls == ["register"])
        #expect(await eventuallyAcrossThreads({ fixture.agent.service.isAppRegistered }, timeout: 60))
        #expect(await eventuallyAcrossThreads({
            fixture.controller.agentStatus == .active(registration: .enabled, link: .registered)
        }, timeout: 60))

        // The tool's path: the agent hands over the endpoint, the tool talks to the app itself.
        let (reply, endpoint) = try await fixture.agent.askForEndpoint()
        #expect(reply == .endpoint)
        let tool = try XPCMessageClient(target: .endpoint(try #require(endpoint)), serverRequirement: XPCTerminalServerTests.ownPin())
        defer { tool.cancel() }
        try tool.send(MessageCodec.encode(.hello(ClientHello(
            proto: ProtocolVersion.xpcCurrent, cliVersion: "2.0.0", cliBuild: "1", auditToken: try PeerAuditToken.current().data
        ))))
        var answer: ServerMessage?
        for await event in tool.events {
            if case let .message(payload, _) = event { answer = try? MessageCodec.decodeServerMessage(payload) }
            break
        }
        guard case let .hello(hello)? = answer else {
            Issue.record("the app did not answer the tool's hello: \(String(describing: answer))")
            return
        }
        #expect(hello.proto == ProtocolVersion.xpcCurrent)
    }

    @Test func turningTheFlagOffUnregistersTheAgent() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        #expect(await eventuallyAcrossThreads({ fixture.agent.service.isAppRegistered }, timeout: 60))

        fixture.container.settings.terminalAccessEnabled = false
        fixture.controller.refresh()
        #expect(fixture.controller.xpcServer == nil)
        #expect(fixture.controller.agentStatus == .off)
        #expect(fixture.manager.calls == ["register", "unregister"])
        #expect(fixture.defaults.string(forKey: AgentRegistration.registeredBuildKey) == nil)
        #expect(await eventuallyAcrossThreads({ !fixture.agent.service.isAppRegistered }, timeout: 60))
        let (reply, _) = try await fixture.agent.askForEndpoint()
        #expect(reply == .appUnavailable(.launchFailed))
    }

    /// Quitting keeps the agent registered: it opens the app for the next request (X4).
    @Test func quittingKeepsTheAgentRegistered() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        #expect(await eventuallyAcrossThreads({ fixture.agent.service.isAppRegistered }, timeout: 60))

        fixture.controller.shutdown()
        #expect(fixture.manager.calls == ["register"])
        #expect(fixture.defaults.string(forKey: AgentRegistration.registeredBuildKey) != nil)
        #expect(await eventuallyAcrossThreads({ !fixture.agent.service.isAppRegistered }, timeout: 60))
    }

    @Test func lockingClosesTheToolsConnections() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        let server = try #require(fixture.controller.xpcServer)
        let tool = try XPCMessageClient(target: .endpoint(server.endpoint()), serverRequirement: XPCTerminalServerTests.ownPin())
        defer { tool.cancel() }
        try tool.send(MessageCodec.encode(.hello(ClientHello(
            proto: ProtocolVersion.xpcCurrent, cliVersion: "2.0.0", cliBuild: "1", auditToken: try PeerAuditToken.current().data
        ))))
        #expect(await eventuallyAcrossThreads({ server.connectionCount == 1 }, timeout: 60))
        fixture.container.sessionManager.lock()
        fixture.controller.vaultDidLock()
        #expect(await eventuallyAcrossThreads({ server.connectionCount == 0 }, timeout: 60))
    }

    /// X7: an unsigned build serves nothing over XPC and registers nothing.
    @Test func anUnsignedBuildRegistersNothing() throws {
        let adHoc = CodeIdentity(
            signingIdentifier: "app.makio.PassStore", teamIdentifier: nil, validityError: nil,
            anchor: .adHoc, isPlatformBinary: false, isHardenedRuntime: false, cdhash: nil
        )
        let fixture = try Fixture(ownIdentity: .observed(adHoc))
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        #expect(fixture.controller.agentStatus == .unavailable(TerminalAccessUnavailable.needsSignedBuild.description))
        #expect(fixture.controller.xpcServer == nil)
        #expect(fixture.controller.service == nil)
        #expect(fixture.managersMade == 0)
        #expect(fixture.manager.calls.isEmpty)
    }

    /// With the flag off, launch never asks ServiceManagement anything.
    @Test func theFlagOffAtLaunchTouchesNothing() throws {
        let fixture = try Fixture()
        fixture.controller.activate()
        #expect(fixture.controller.agentStatus == .off)
        #expect(fixture.managersMade == 0)
    }

    /// The team requirements the live app derives (X7): the tool and the agent by identifier.
    @Test func aSignedAppHoldsTheToolAndTheAgentToItsTeam() throws {
        let signed = CodeIdentity(
            signingIdentifier: "app.makio.PassStore", teamIdentifier: "ABCDE12345", validityError: nil,
            anchor: .developerTeam, isPlatformBinary: false, isHardenedRuntime: true, cdhash: nil
        )
        let requirements = try TerminalAgentRequirements.resolve(ownIdentity: .observed(signed)).get()
        #expect(requirements.tool.code == .teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore.cli"))
        #expect(requirements.agent.code == .teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: "app.makio.PassStore.agent"))
    }
}

// MARK: - What the build ships

/// The bundle this test host runs in is the app being built, so these read what ships.
@MainActor
@Suite
struct PassStoreAgentBundleTests {
    static let repository = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()

    static func plist(at url: URL) throws -> [String: Any] {
        let data = try Data(contentsOf: url)
        return try #require(try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    @Test func theAgentAndItsLaunchdPlistAreEmbedded() throws {
        let app = Bundle.main.bundleURL
        let agent = app.appendingPathComponent(PassStoreAgentNames.bundleProgram)
        #expect(FileManager.default.isExecutableFile(atPath: agent.path))

        let plist = try Self.plist(at: app.appendingPathComponent("Contents/Library/LaunchAgents/\(PassStoreAgentNames.plistName)"))
        #expect(plist["Label"] as? String == PassStoreAgentNames.label)
        #expect(plist["BundleProgram"] as? String == PassStoreAgentNames.bundleProgram)
        #expect(plist["AssociatedBundleIdentifiers"] as? [String] == [PassStoreSigningIdentifier.app])
        #expect(plist["MachServices"] as? [String: Bool] == [PassStoreAgentNames.appService: true, PassStoreAgentNames.toolService: true])
        #expect(plist["LimitLoadToSessionType"] as? String == "Aqua")
        #expect(plist["ProcessType"] as? String == "Interactive")
        #expect(plist["KeepAlive"] as? [String: Bool] == ["SuccessfulExit": false])
        // Nothing else: no program arguments, environment or sockets the design did not ask for.
        #expect(Set(plist.keys) == [
            "Label", "BundleProgram", "AssociatedBundleIdentifiers", "MachServices", "LimitLoadToSessionType", "ProcessType", "KeepAlive",
        ])
        // The agent is found where its own code looks for itself.
        #expect(AgentHostApp.locate(executablePath: agent.path).map(\.build) == .success(TerminalAccessController.buildIdentity().build))
    }

    /// X2: one more mach-lookup exception, for the agent's app-facing service only.
    @Test func theAppMayLookUpTheAgentsAppServiceOnly() throws {
        let entitlements = try Self.plist(at: Self.repository.appendingPathComponent("PassStore/PassStore.entitlements"))
        let names = try #require(entitlements["com.apple.security.temporary-exception.mach-lookup.global-name"] as? [String])
        #expect(names.contains("$(PRODUCT_BUNDLE_IDENTIFIER).agent.app"))
        #expect(!names.contains { $0.hasSuffix(".agent.cli") })
        #expect(entitlements["com.apple.security.app-sandbox"] as? Bool == true)
        #expect(entitlements["com.apple.security.application-groups"] == nil)
    }

    /// The agent runs unsandboxed with no entitlements at all; its hardened runtime is a build
    /// setting, checked on signed builds by `scripts/xcode/verify-embedded-helpers.sh`.
    @Test func theAgentHasNoEntitlements() throws {
        let entitlements = try Self.plist(at: Self.repository.appendingPathComponent("PassStoreAgent/PassStoreAgent.entitlements"))
        #expect(entitlements.isEmpty)
    }

    @Test func aBackgroundRequestIsRecognisedOnlyAsAnArgument() {
        #expect(PassStoreScene.isBackgroundRequest(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore", "--background-request"]))
        #expect(!PassStoreScene.isBackgroundRequest(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore"]))
        #expect(!PassStoreScene.isBackgroundRequest(arguments: ["--background-request"]))
    }
}
