import CoreServices
import Darwin
import Foundation
import PassStoreAgentCore
@_spi(Testing) import PassStoreIPC
import Synchronization
import ServiceManagement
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

/// A stand-in for `SMAppService`. Like launchd, it finishes an unregistration later than the
/// call that starts it: `register` while the old job is still being removed fails, so only an
/// `unregister` that is awaited to the end lets the next `register` through.
nonisolated final class FakeAgentServiceManager: AgentServiceManaging, @unchecked Sendable {
    private struct State {
        var status: AgentServiceStatus
        var statusAfterRegister: AgentServiceStatus = .enabled
        var registerError: (any Error)?
        /// What launchd reports after `register` threw (`requiresApproval` when the owner has
        /// not allowed the item yet).
        var statusAfterFailedRegister: AgentServiceStatus?
        var unregisterError: (any Error)?
        var calls: [String] = []
        var callsOnMainThread = 0
        var removing = false
        var holdUnregister = false
        var heldUnregisters: [CheckedContinuation<Void, Never>] = []
    }

    private let state: Mutex<State>
    private let made = Atomic<Int>(0)

    init(status: AgentServiceStatus = .notRegistered) {
        state = Mutex(State(status: status))
    }

    var status: AgentServiceStatus {
        state.withLock {
            if pthread_main_np() != 0 { $0.callsOnMainThread += 1 }
            return $0.status
        }
    }

    var statusAfterRegister: AgentServiceStatus {
        get { state.withLock { $0.statusAfterRegister } }
        set { state.withLock { $0.statusAfterRegister = newValue } }
    }

    var registerError: (any Error)? {
        get { state.withLock { $0.registerError } }
        set { state.withLock { $0.registerError = newValue } }
    }

    var statusAfterFailedRegister: AgentServiceStatus? {
        get { state.withLock { $0.statusAfterFailedRegister } }
        set { state.withLock { $0.statusAfterFailedRegister = newValue } }
    }

    var unregisterError: (any Error)? {
        get { state.withLock { $0.unregisterError } }
        set { state.withLock { $0.unregisterError = newValue } }
    }

    /// `unregister` stays in progress until `finishUnregister()`.
    var holdsUnregister: Bool {
        get { state.withLock { $0.holdUnregister } }
        set { state.withLock { $0.holdUnregister = newValue } }
    }

    var calls: [String] { state.withLock { $0.calls } }
    /// Calls that reached ServiceManagement on the main thread.
    var callsOnMainThread: Int { state.withLock { $0.callsOnMainThread } }
    var isUnregisterHeld: Bool { state.withLock { !$0.heldUnregisters.isEmpty } }
    /// How many times a registration asked for this service.
    var managersMade: Int { made.load(ordering: .relaxed) }

    /// What `TerminalAgentEnvironment.makeServiceManager` returns.
    func make() -> any AgentServiceManaging {
        made.add(1, ordering: .relaxed)
        return self
    }

    func register() throws {
        try state.withLock {
            $0.calls.append("register")
            if pthread_main_np() != 0 { $0.callsOnMainThread += 1 }
            if let error = $0.registerError {
                if let status = $0.statusAfterFailedRegister { $0.status = status }
                throw error
            }
            // launchd still removing the old job: the new registration collides with it.
            if $0.removing { throw POSIXError(.EBUSY) }
            $0.status = $0.statusAfterRegister
        }
    }

    func unregister() async throws {
        let hold = try state.withLock {
            $0.calls.append("unregister")
            if pthread_main_np() != 0 { $0.callsOnMainThread += 1 }
            if let error = $0.unregisterError { throw error }
            $0.status = .notRegistered
            $0.removing = true
            return $0.holdUnregister
        }
        if hold {
            await withCheckedContinuation { continuation in
                state.withLock { $0.heldUnregisters.append(continuation) }
            }
        }
        state.withLock { $0.removing = false }
    }

    func finishUnregister() {
        let held = state.withLock { state in
            defer { state.heldUnregisters.removeAll() }
            return state.heldUnregisters
        }
        for continuation in held { continuation.resume() }
    }
}

@Suite(.serialized, .timeLimit(.minutes(3)))
struct AgentRegistrationTests {
    let defaults = UserDefaults(suiteName: "PassStoreAgentRegistrationTests-\(UUID().uuidString)")!

    static let installed = AgentRegistrationRecord(build: "16", bundlePath: "/Applications/PassStore.app", signing: "developerTeam:ABCDE12345")
    static let oldCopy = AgentRegistrationRecord(build: "15", bundlePath: "/Users/someone/Downloads/PassStore.app", signing: "developerTeam:ABCDE12345")

    /// The SSH job, never registered here: these tests are about the on-demand one.
    let sshJob = FakeAgentServiceManager()

    func registration(
        _ fake: FakeAgentServiceManager,
        current: AgentRegistrationRecord = Self.installed,
        gone: Set<String> = []
    ) -> AgentRegistration {
        let sshJob = sshJob
        return AgentRegistration(
            service: { $0 == .onDemand ? fake.make() : sshJob.make() },
            defaults: defaults, current: { current }, copyIsGone: { gone.contains($0.bundlePath) }
        )
    }

    var recorded: AgentRegistrationRecord? { AgentRegistrationRecord(defaults.dictionary(forKey: AgentRegistration.recordKey)) }
    func record(_ record: AgentRegistrationRecord) { defaults.set(record.dictionary, forKey: AgentRegistration.recordKey) }

    @Test func turningOnRegistersOnceAndRemembersTheCopy() async {
        let fake = FakeAgentServiceManager()
        let registration = registration(fake)
        #expect(await registration.turnOn() == .enabled)
        #expect(fake.calls == ["register"])
        #expect(recorded == Self.installed)
        // Already registered by this copy: macOS is not asked again (no second notification).
        #expect(await registration.turnOn() == .enabled)
        #expect(fake.calls == ["register"])
    }

    /// After an update in place, `SMAppService` wants the old registration removed first, and
    /// removed completely: `register` waits until launchd has finished the removal (F4).
    @Test func anUpdateInPlaceIsReRegisteredAfterTheRemovalFinished() async {
        record(AgentRegistrationRecord(build: "15", bundlePath: Self.installed.bundlePath, signing: Self.installed.signing))
        let fake = FakeAgentServiceManager(status: .enabled)
        fake.holdsUnregister = true
        let registration = registration(fake)
        let turningOn = Task { await registration.turnOn() }
        #expect(await eventuallyAcrossThreads({ fake.isUnregisterHeld }, timeout: 60))
        // launchd is still removing the old job: nothing registers in the meantime.
        #expect(fake.calls == ["unregister"])
        fake.finishUnregister()
        #expect(await turningOn.value == .enabled)
        #expect(fake.calls == ["unregister", "register"])
        #expect(recorded == Self.installed)
    }

    /// N2: an old copy opened from elsewhere never moves the agent to its own bundle while the
    /// copy that registered it is still there.
    @Test func anotherCopyThatIsStillThereKeepsTheRegistration() async {
        record(Self.installed)
        let fake = FakeAgentServiceManager(status: .enabled)
        #expect(await registration(fake, current: Self.oldCopy).turnOn() == .registeredByAnotherCopy)
        #expect(fake.calls.isEmpty)
        #expect(recorded == Self.installed)
        // Not even a newer build elsewhere takes it over (only turning the flag off and on does).
        let newerElsewhere = AgentRegistrationRecord(build: "17", bundlePath: "/Users/someone/Desktop/PassStore.app", signing: Self.installed.signing)
        #expect(await registration(fake, current: newerElsewhere).turnOn() == .registeredByAnotherCopy)
        #expect(fake.calls.isEmpty)
    }

    /// The copy that registered the agent was deleted or replaced: this one takes over.
    @Test func aCopyThatIsGoneLeavesTheRegistrationToThisOne() async {
        record(Self.oldCopy)
        let fake = FakeAgentServiceManager(status: .enabled)
        #expect(await registration(fake, gone: [Self.oldCopy.bundlePath]).turnOn() == .enabled)
        #expect(fake.calls == ["unregister", "register"])
        #expect(recorded == Self.installed)
    }

    @Test func theDecisionTable() {
        let installed = Self.installed
        let decide = { (status: AgentServiceStatus, recorded: AgentRegistrationRecord?, current: AgentRegistrationRecord, gone: Bool) in
            AgentRegistration.decide(status: status, recorded: recorded, current: current, copyIsGone: { _ in gone })
        }
        // Missing: register, whoever recorded what.
        #expect(decide(.notRegistered, installed, Self.oldCopy, false) == .register)
        #expect(decide(.notFound, nil, installed, false) == .register)
        // Registered with no record (a copy that left none): take it.
        #expect(decide(.enabled, nil, installed, false) == .reregister)
        #expect(decide(.enabled, installed, installed, false) == .keep)
        #expect(decide(.requiresApproval, installed, installed, false) == .keep)
        // Same path, other build or signing: the registered copy was replaced by this one.
        var rebuilt = installed
        rebuilt.signing = "developerTeam:ZYXWV98765"
        #expect(decide(.enabled, installed, rebuilt, false) == .reregister)
        #expect(decide(.enabled, Self.oldCopy, AgentRegistrationRecord(build: "14", bundlePath: Self.oldCopy.bundlePath, signing: Self.oldCopy.signing), false) == .reregister)
        // Another path: only when that copy is gone.
        #expect(decide(.enabled, installed, Self.oldCopy, false) == .leaveToOtherCopy)
        #expect(decide(.enabled, Self.oldCopy, installed, false) == .leaveToOtherCopy)
        #expect(decide(.enabled, Self.oldCopy, installed, true) == .reregister)
    }

    /// A copy whose bundle cannot be read (as the sandbox answers for a path it does not
    /// allow) is not gone; one that is deleted, or now holds another build, is.
    @Test func aCopyIsGoneOnlyWhenItSurelyIs() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("AgentRegistrationTests-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("PassStore.app")
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents"), withIntermediateDirectories: true)
        let plist = app.appendingPathComponent("Contents/Info.plist")
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "app.makio.PassStore", "CFBundleVersion": "16"], format: .xml, options: 0).write(to: plist)
        let record = AgentRegistrationRecord(build: "16", bundlePath: app.path, signing: "x")
        #expect(!AgentRegistrationRecord.copyIsGone(record))
        #expect(AgentRegistrationRecord.copyIsGone(AgentRegistrationRecord(build: "15", bundlePath: app.path, signing: "x")))
        // Unreadable (permission denied): not gone.
        try FileManager.default.setAttributes([.posixPermissions: 0o000], ofItemAtPath: app.appendingPathComponent("Contents").path)
        #expect(!AgentRegistrationRecord.copyIsGone(record))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: app.appendingPathComponent("Contents").path)
        try FileManager.default.removeItem(at: app)
        #expect(AgentRegistrationRecord.copyIsGone(record))
    }

    @Test func waitingForTheOwnersApprovalIsReportedAndNotRetried() async {
        let fake = FakeAgentServiceManager()
        fake.statusAfterRegister = .requiresApproval
        let registration = registration(fake)
        #expect(await registration.turnOn() == .requiresApproval)
        #expect(await registration.turnOn() == .requiresApproval)
        #expect(fake.calls == ["register"])
        #expect(recorded == Self.installed)
    }

    @Test func aFailedRegistrationIsReportedAndNotRemembered() async {
        let fake = FakeAgentServiceManager()
        fake.registerError = POSIXError(.EPERM)
        #expect(await registration(fake).turnOn() == .failed(AgentRegistration.reason(for: POSIXError(.EPERM), removing: false)))
        #expect(recorded == nil)
    }

    /// macOS refuses with `EPERM` when it will not register the agent at all (an agent that is
    /// not sandboxed like the app, seen on a signed build). Settings says what to do instead of
    /// "The operation couldn’t be completed. Operation not permitted".
    @Test func aRefusedRegistrationSaysWhatToDo() {
        let refused = [
            POSIXError(.EPERM) as any Error,
            NSError(domain: SMAppServiceErrorDomain, code: Int(EPERM)),
            NSError(domain: SMAppServiceErrorDomain, code: kSMErrorInternalFailure, userInfo: [NSUnderlyingErrorKey: POSIXError(.EPERM) as NSError]),
        ]
        for error in refused {
            let reason = AgentRegistration.reason(for: error, removing: false)
            #expect(reason.hasPrefix("macOS did not allow PassStore Agent to run in the background"))
            #expect(reason.contains("Install PassStore again"))
            #expect(!reason.contains("couldn’t be completed"))
        }
        let denied = AgentRegistration.reason(for: NSError(domain: SMAppServiceErrorDomain, code: kSMErrorLaunchDeniedByUser), removing: false)
        #expect(denied.contains("System Settings › General › Login Items"))
        #expect(AgentRegistration.reason(for: NSError(domain: SMAppServiceErrorDomain, code: kSMErrorInvalidSignature), removing: false)
            .hasPrefix("macOS did not accept PassStore Agent’s signature."))
        #expect(AgentRegistration.reason(for: NSError(domain: SMAppServiceErrorDomain, code: kSMErrorJobPlistNotFound), removing: false)
            .hasPrefix("This copy of PassStore is missing part of PassStore Agent."))
        // Anything else keeps macOS's own words, after what PassStore was doing.
        #expect(AgentRegistration.reason(for: POSIXError(.EBUSY), removing: true)
            == "macOS could not remove PassStore Agent: \(POSIXError(.EBUSY).localizedDescription)")
    }

    /// Settings shows the sentence, and approval in Login Items stays its own state.
    @Test func aRefusedRegistrationIsShownInSettings() async {
        let fake = FakeAgentServiceManager()
        fake.registerError = NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM))
        let state = await registration(fake).turnOn()
        let shown = TerminalAgentStatusPresentation.make(.active(registration: state, link: .connecting))
        #expect(shown.title == "Could not register PassStore Agent")
        #expect(shown.detail.hasPrefix("macOS did not allow PassStore Agent to run in the background"))
        #expect(!shown.detail.contains("couldn’t be completed"))

        // macOS refusing because the owner has not allowed it yet is "Needs your approval".
        let waiting = FakeAgentServiceManager()
        waiting.registerError = NSError(domain: SMAppServiceErrorDomain, code: kSMErrorLaunchDeniedByUser)
        waiting.statusAfterFailedRegister = .requiresApproval
        let approval = await registration(waiting).turnOn()
        #expect(approval == .requiresApproval)
        #expect(TerminalAgentStatusPresentation.make(.active(registration: approval, link: .connecting)).title == "Needs your approval")
    }

    @Test func turningOffUnregistersWhatThisAppRegistered() async {
        let fake = FakeAgentServiceManager()
        let registration = registration(fake)
        await registration.turnOn()
        #expect(await registration.turnOff() == .off)
        #expect(fake.calls == ["register", "unregister"])
        #expect(recorded == nil)
    }

    /// A user who never turned terminal access on never has ServiceManagement asked anything.
    @Test func turningOffWhenNeverOnTouchesNothing() async {
        let fake = FakeAgentServiceManager(status: .enabled)
        #expect(await registration(fake).turnOff() == .off)
        #expect(fake.managersMade == 0)
    }

    @Test func aRegistrationRemovedInSystemSettingsIsForgotten() async {
        record(Self.installed)
        let fake = FakeAgentServiceManager(status: .notRegistered)
        #expect(await registration(fake).turnOff() == .off)
        #expect(fake.calls.isEmpty)
        #expect(recorded == nil)
    }

    @Test func aFailedUnregistrationIsKeptForTheNextTry() async {
        record(Self.installed)
        let fake = FakeAgentServiceManager(status: .enabled)
        fake.unregisterError = POSIXError(.EBUSY)
        #expect(await registration(fake).turnOff() == .failed(AgentRegistration.reason(for: POSIXError(.EBUSY), removing: true)))
        #expect(recorded == Self.installed)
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
    /// The SSH socket's folder, when this agent serves one.
    let sshDirectory: String?

    init(build: String? = nil, sshDirectory: String? = nil) throws {
        let build = build ?? TerminalAccessController.buildIdentity().build
        self.build = build
        self.sshDirectory = sshDirectory
        agentRequirement = try XPCTerminalServerTests.ownPin()
        service = try Self.makeService(build: build, sshDirectory: sshDirectory)
    }

    static func makeService(build: String, sshDirectory: String? = nil) throws -> AgentService {
        let pin = try XPCTerminalServerTests.ownPin()
        let service = AgentService(
            configuration: .init(
                appService: .anonymous, toolService: .anonymous, appRequirement: pin, toolRequirement: pin, build: build,
                rendezvous: .init(launchTimeout: 600), idleExitAfter: nil,
                sshSocket: sshDirectory.map { SSHSocketServer.Configuration(directory: $0) }
            ),
            launcher: NeverLaunches(),
            installedBuild: { build }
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
            maximumMessageBytes: AgentProtocol.maximumMessageBytes,
            acceptsEndpoints: true
        )
    }

    /// The agent exits; launchd starts a new one on the next lookup.
    func restart() throws {
        service.stop()
        service = try Self.makeService(build: build, sshDirectory: sshDirectory)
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
        let link = AgentLink(build: agent.build, agentRequirement: agent.agentRequirement, retry: Self.fastRetry) { try agent.makeClient() }
        link.start(toolEndpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ link.status == .registered }, timeout: 60))
        #expect(await eventuallyAcrossThreads({ agent.service.isAppRegistered }, timeout: 60))
        // Once registered, the link keeps its client: no new one for many retry periods. On a
        // loaded runner the first attempt may legitimately time out and be retried before the
        // registration lands, so the count is taken at registration, not assumed to be 1.
        let clientsAtRegistration = agent.clientsMade
        try await Task.sleep(for: .seconds(1))
        #expect(agent.clientsMade == clientsAtRegistration)
        #expect(link.status == .registered)

        link.stop()
        #expect(link.status == .idle)
        #expect(await eventuallyAcrossThreads({ !agent.service.isAppRegistered }, timeout: 60))
    }

    @Test func theAppRegistersAgainWhenTheAgentRestarts() async throws {
        let agent = try InProcessAgent()
        defer { agent.stop() }
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: agent.build, agentRequirement: agent.agentRequirement, retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(toolEndpoint: try listener.endpoint())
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
        let link = AgentLink(build: agent.build, agentRequirement: agent.agentRequirement, retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(toolEndpoint: try listener.endpoint())
        #expect(await eventuallyAcrossThreads({ link.status == .impostor }, timeout: 60))
        #expect(await eventuallyAcrossThreads({ agent.clientsMade >= 2 }, timeout: 60))
        #expect(link.status != .registered)
    }

    /// N1: a second instance of the app (`open -n`) against the same agent. The first keeps its
    /// registration and its one connection; the second is told to wait, asks again with growing
    /// delays, and takes over only once the first is gone. No churn.
    @Test func twoInstancesDoNotTakeTheRegistrationFromEachOther() async throws {
        let agent = try InProcessAgent()
        defer { agent.stop() }
        let firstListener = try Self.appListener()
        defer { firstListener.cancel() }
        let secondListener = try Self.appListener()
        defer { secondListener.cancel() }
        var firstClients = 0
        var secondClients = 0
        let first = AgentLink(build: agent.build, agentRequirement: agent.agentRequirement, retry: Self.fastRetry) {
            firstClients += 1
            return try agent.makeClient()
        }
        defer { first.stop() }
        let second = AgentLink(build: agent.build, agentRequirement: agent.agentRequirement, retry: Self.fastRetry) {
            secondClients += 1
            return try agent.makeClient()
        }
        defer { second.stop() }

        first.start(toolEndpoint: try firstListener.endpoint())
        #expect(await eventuallyAcrossThreads({ first.status == .registered && agent.service.isAppRegistered }, timeout: 60))
        let registration = agent.service.registrationID
        second.start(toolEndpoint: try secondListener.endpoint())
        #expect(await eventuallyAcrossThreads({ second.status == .anotherInstanceRegistered }, timeout: 60))
        // Several of the second one's retries later, nothing has moved.
        #expect(await eventuallyAcrossThreads({ secondClients >= 3 }, timeout: 60))
        #expect(first.status == .registered)
        #expect(firstClients == 1)
        #expect(agent.service.registrationID == registration)
        #expect(second.status == .anotherInstanceRegistered)

        // The first instance quits: the second one gets the registration on its next try.
        first.stop()
        #expect(await eventuallyAcrossThreads({ second.status == .registered }, timeout: 60))
        #expect(agent.service.registrationID != registration)
        #expect(agent.service.isAppRegistered)
    }

    @Test func anAgentOfAnotherBuildIsRetriedAFewTimesThenLeftAlone() async throws {
        let agent = try InProcessAgent(build: "999")
        defer { agent.stop() }
        let listener = try Self.appListener()
        defer { listener.cancel() }
        let link = AgentLink(build: "16", agentRequirement: try XPCTerminalServerTests.ownPin(), retry: Self.fastRetry) { try agent.makeClient() }
        defer { link.stop() }
        link.start(toolEndpoint: try listener.endpoint())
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
        let link = AgentLink(build: "16", agentRequirement: try XPCTerminalServerTests.ownPin(), retry: Self.fastRetry) {
            attempts += 1
            throw XPCTransportError.closed
        }
        defer { link.stop() }
        link.start(toolEndpoint: try listener.endpoint())
        #expect(link.status == .agentUnavailable)
        #expect(await eventuallyAcrossThreads({ attempts >= 3 }, timeout: 60))
    }

    @Test func retriesSlowDownUpToTheLimit() throws {
        let link = AgentLink(build: "16", agentRequirement: try XPCTerminalServerTests.ownPin(), retry: .init(initialDelay: .seconds(1), maximumDelay: .seconds(60))) {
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
        /// The SSH job's registration (`AgentJob.sshAgent`).
        let sshManager = FakeAgentServiceManager()
        let defaults: UserDefaults
        /// What the owner confirmed in Settings; a flag counts only with it (F7).
        let consent: InMemoryTerminalAccessConsentStore
        var managersMade: Int { manager.managersMade }

        let presenter = RecordingPresenter()

        init(
            ownIdentity: Observed<CodeIdentity>? = nil,
            sshDirectory: String? = nil,
            describer: any IPCPeerDescribing = FixedDescriber(),
            confirmed: Set<TerminalAccessFeature> = [.terminalAccess, .sshAgent]
        ) throws {
            consent = InMemoryTerminalAccessConsentStore(TerminalAccessConsent(confirmedFeatures: confirmed))
            defaults = UserDefaults(suiteName: "PassStoreTerminalAccessAgentTests-\(UUID().uuidString)")!
            // Format 2: the SSH tests keep keys in Key Pair items, which format 1 vaults gate off.
            container = FormatTestContainers.formatV2(defaults: defaults, password: "test-password-1", pasteboard: PrivatePasteboard())
            let agent = try InProcessAgent(sshDirectory: sshDirectory)
            self.agent = agent
            let pin = try XPCTerminalServerTests.ownPin()
            let manager = manager
            let sshManager = sshManager
            let presenter = presenter
            var environment = TerminalAgentEnvironment(
                resolveRequirements: {
                    if let ownIdentity { return TerminalAgentRequirements.resolve(ownIdentity: ownIdentity) }
                    return .success(TerminalAgentRequirements(tool: pin, agent: pin))
                },
                makeServiceManager: { job in job == .sshAgent ? sshManager.make() : manager.make() },
                makeClient: { requirement in try MainActor.assumeIsolated { try agent.makeClient(requirement) } },
                defaults: defaults
            )
            environment.retry = AgentLinkTests.fastRetry
            environment.currentCopy = { AgentRegistrationTests.installed }
            environment.copyIsGone = { _ in false }
            controller = TerminalAccessController(
                settings: container.settings,
                sessionManager: container.sessionManager,
                itemRepository: container.itemRepository,
                clipboard: container.clipboard,
                makePresenter: { presenter },
                makeAuthenticator: { FakeAuthenticator() },
                describer: describer,
                readSessionState: { SystemSessionState() },
                agentEnvironment: environment,
                consent: consent
            )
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

        #expect(fixture.controller.xpcServer != nil)
        await fixture.controller.registrationSettled()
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
            proto: ProtocolVersion.current, cliVersion: "2.0.0", cliBuild: "1", auditToken: try PeerAuditToken.current().data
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
        #expect(hello.proto == ProtocolVersion.current)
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
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister"])
        #expect(fixture.defaults.dictionary(forKey: AgentRegistration.recordKey) == nil)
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
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register"])
        #expect(fixture.defaults.dictionary(forKey: AgentRegistration.recordKey) != nil)
        #expect(await eventuallyAcrossThreads({ !fixture.agent.service.isAppRegistered }, timeout: 60))
    }

    /// F4: launch does not wait for ServiceManagement. The link starts at once, and every
    /// `SMAppService` call happens off the main thread.
    @Test func registeringWithLaunchdNeverBlocksTheMainThread() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        // Nothing has asked launchd yet, but the link is already on its way.
        #expect(fixture.manager.calls.isEmpty)
        #expect(fixture.controller.agentLink != nil)
        guard case .active(registration: .checking, link: _) = fixture.controller.agentStatus else {
            Issue.record("unexpected status \(fixture.controller.agentStatus)")
            return
        }
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register"])
        #expect(fixture.manager.callsOnMainThread == 0)
        #expect(await eventuallyAcrossThreads({
            fixture.controller.agentStatus == .active(registration: .enabled, link: .registered)
        }, timeout: 60))

        // Off and on again quickly: the changes run one after the other, never overlapping.
        fixture.container.settings.terminalAccessEnabled = false
        fixture.controller.refresh()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister", "register"])
        #expect(fixture.manager.callsOnMainThread == 0)
    }

    @Test func lockingClosesTheToolsConnections() async throws {
        let fixture = try Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        let server = try #require(fixture.controller.xpcServer)
        let tool = try XPCMessageClient(target: .endpoint(server.endpoint()), serverRequirement: XPCTerminalServerTests.ownPin())
        defer { tool.cancel() }
        try tool.send(MessageCodec.encode(.hello(ClientHello(
            proto: ProtocolVersion.current, cliVersion: "2.0.0", cliBuild: "1", auditToken: try PeerAuditToken.current().data
        ))))
        #expect(await eventuallyAcrossThreads({ server.connectionCount == 1 }, timeout: 60))
        fixture.container.sessionManager.lock()
        fixture.controller.vaultDidLock()
        #expect(await eventuallyAcrossThreads({ server.connectionCount == 0 }, timeout: 60))
    }

    /// X7: an unsigned build serves nothing over XPC and registers nothing.
    @Test func anUnsignedBuildRegistersNothing() async throws {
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
        await fixture.controller.registrationSettled()
        #expect(fixture.managersMade == 0)
        #expect(fixture.manager.calls.isEmpty)
    }

    /// Resetting settings turns terminal access off, and the flag is not part of a backup.
    @Test func resettingSettingsTurnsTerminalAccessOff() async throws {
        let fixture = try Fixture()
        fixture.controller.activate()
        fixture.container.settings.terminalAccessEnabled = true
        #expect(await eventually { fixture.controller.xpcServer != nil })

        fixture.container.settings.resetToDefaults()
        #expect(await eventually { fixture.controller.xpcServer == nil })
        #expect(fixture.controller.agentStatus == .off)
        // Not part of a backup: it opens a door on this Mac only.
        #expect(!String(describing: fixture.container.settings.makeSettingsSnapshot()).contains("terminalAccess"))
    }

    /// A build without PassStore Agent (the App Store variant) serves nothing, even with the
    /// flag on and confirmed in Settings.
    @Test func aBuildWithoutTheAgentServesNothing() throws {
        let defaults = UserDefaults(suiteName: "PassStoreTerminalAccessAgentTests-\(UUID().uuidString)")!
        let container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
        let controller = container.terminalAccess
        // Without the confirmation the flag would not count at all (F7), and the status would be
        // `.off` whether the agent is there or not.
        try controller.consent.update { $0.confirmedFeatures.insert(.terminalAccess) }
        container.settings.terminalAccessEnabled = true
        controller.refresh()
        guard case .unavailable = controller.agentStatus else {
            Issue.record("unexpected status \(controller.agentStatus)")
            return
        }
        #expect(controller.xpcServer == nil)
        #expect(controller.service == nil)
    }

    /// With the flag off, launch never asks ServiceManagement anything.
    @Test func theFlagOffAtLaunchTouchesNothing() async throws {
        let fixture = try Fixture()
        fixture.controller.activate()
        await fixture.controller.registrationSettled()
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
        // Nothing else: no program arguments, environment or sockets the design did not ask for,
        // and no `KeepAlive` or `RunAtLoad` (either one would start the agent without a lookup,
        // against X5's launch on demand).
        #expect(Set(plist.keys) == [
            "Label", "BundleProgram", "AssociatedBundleIdentifiers", "MachServices", "LimitLoadToSessionType", "ProcessType",
        ])
        // The agent is found where its own code looks for itself.
        #expect(AgentHostApp.locate(executablePath: agent.path).map(\.build) == .success(TerminalAccessController.buildIdentity().build))
    }

    /// The job registered while the SSH agent is on: the same program and services, plus the
    /// argument that serves the socket, started at login and restarted only after a failure (its
    /// socket must exist while the app is closed, X3/X5).
    @Test func theSSHJobsPlistKeepsTheAgentRunning() throws {
        let app = Bundle.main.bundleURL
        let plist = try Self.plist(at: app.appendingPathComponent("Contents/Library/LaunchAgents/\(PassStoreAgentNames.sshPlistName)"))
        #expect(plist["Label"] as? String == PassStoreAgentNames.sshLabel)
        #expect(plist["BundleProgram"] as? String == PassStoreAgentNames.bundleProgram)
        #expect(plist["ProgramArguments"] as? [String] == ["PassStoreAgent", PassStoreAgentNames.sshAgentArgument])
        #expect(plist["AssociatedBundleIdentifiers"] as? [String] == [PassStoreSigningIdentifier.app])
        #expect(plist["MachServices"] as? [String: Bool] == [PassStoreAgentNames.appService: true, PassStoreAgentNames.toolService: true])
        #expect(plist["RunAtLoad"] as? Bool == true)
        #expect(plist["KeepAlive"] as? [String: Bool] == ["SuccessfulExit": false])
        #expect(plist["LimitLoadToSessionType"] as? String == "Aqua")
        #expect(plist["ProcessType"] as? String == "Interactive")
        #expect(Set(plist.keys) == [
            "Label", "BundleProgram", "ProgramArguments", "AssociatedBundleIdentifiers", "MachServices", "RunAtLoad", "KeepAlive",
            "LimitLoadToSessionType", "ProcessType",
        ])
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

    /// R7: the App Store variant's entitlements are the app's, without the agent's service. The
    /// build setting `PASSSTORE_APP_STORE = YES` selects them, and
    /// `scripts/xcode/strip-agent-for-app-store.sh` removes the agent and its plist.
    @Test func theAppStoreVariantMayNotLookUpTheAgent() throws {
        var direct = try Self.plist(at: Self.repository.appendingPathComponent("PassStore/PassStore.entitlements"))
        let appStore = try Self.plist(at: Self.repository.appendingPathComponent("PassStore/PassStore-AppStore.entitlements"))
        let key = "com.apple.security.temporary-exception.mach-lookup.global-name"
        let names = try #require(appStore[key] as? [String])
        #expect(!names.contains { $0.contains(".agent.") })
        // Nothing else differs, so the two files cannot drift apart unnoticed.
        direct[key] = (direct[key] as? [String])?.filter { !$0.hasSuffix(".agent.app") }
        #expect(NSDictionary(dictionary: direct).isEqual(to: appStore))
    }

    /// The agent is sandboxed: macOS refuses `SMAppService.agent(...).register()` for a sandboxed
    /// app whose agent is not ("SMAppService target executable must be sandboxed because the app
    /// is sandboxed"). It gets exactly the SSH socket's folder, binding and connecting sockets
    /// there, and reading an app's Info.plist in ~/Applications (its own app's build). Nothing
    /// else: no network, no other file. `scripts/xcode/verify-embedded-helpers.sh` checks the
    /// signed agent against this file; its hardened runtime is a build setting.
    @Test func theAgentIsSandboxedWithOnlyItsOwnExceptions() throws {
        let entitlements = try Self.plist(at: Self.repository.appendingPathComponent("PassStoreAgent/PassStoreAgent.entitlements"))
        let folder = "com.apple.security.temporary-exception.files.home-relative-path.read-write"
        let rules = "com.apple.security.temporary-exception.sbpl"
        #expect(Set(entitlements.keys) == ["com.apple.security.app-sandbox", folder, rules])
        #expect(entitlements["com.apple.security.app-sandbox"] as? Bool == true)
        #expect(entitlements[folder] as? [String] == ["/" + PassStoreAgentNames.socketDirectoryName + "/"])
        let socketFolder = #"(string-append (param "_HOME") "/.passstore")"#
        #expect(entitlements[rules] as? [String] == [
            #"(allow network-bind (local unix-socket (subpath \#(socketFolder))))"#,
            #"(allow network-outbound (remote unix-socket (subpath \#(socketFolder))))"#,
            #"(allow file-read* (require-all (subpath (string-append (param "_HOME") "/Applications")) (regex #"\.app/Contents/Info\.plist$")))"#,
        ])
    }

    /// The agent target is built with the App Sandbox on, so Xcode's own entitlement processing
    /// agrees with the file.
    @Test func theAgentTargetEnablesTheSandbox() throws {
        let project = try String(contentsOf: Self.repository.appendingPathComponent("PassStore.xcodeproj/project.pbxproj"), encoding: .utf8)
        let blocks = project.components(separatedBy: "isa = XCBuildConfiguration;")
            .filter { $0.contains("CODE_SIGN_ENTITLEMENTS = PassStoreAgent/PassStoreAgent.entitlements;") }
        #expect(blocks.count == 2)
        for block in blocks {
            #expect(block.contains("ENABLE_APP_SANDBOX = YES;"))
        }
    }

    /// PassStore Agent marks its launches in the opening Apple event: LaunchServices drops the
    /// arguments of a sandboxed caller.
    @Test func aBackgroundRequestEventSuppressesTheWindow() {
        let launch = BackgroundLaunch(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore"])
        #expect(!launch.isRequested)
        launch.noteOpenEvent(NSAppleEventDescriptor(
            eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEOpenApplication), targetDescriptor: nil,
            returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID)
        ))
        #expect(!launch.isRequested)
        launch.noteOpenEvent(BackgroundRequestEvent.make())
        #expect(launch.isRequested)
        #expect(BackgroundLaunch(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore", "--background-request"]).isRequested)
    }

    @Test func aBackgroundRequestIsRecognisedOnlyAsAnArgument() {
        #expect(PassStoreScene.isBackgroundRequest(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore", "--background-request"]))
        #expect(!PassStoreScene.isBackgroundRequest(arguments: ["/Applications/PassStore.app/Contents/MacOS/PassStore"]))
        #expect(!PassStoreScene.isBackgroundRequest(arguments: ["--background-request"]))
    }
}
