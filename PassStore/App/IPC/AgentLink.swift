import Foundation
import PassStoreAgentCore
import PassStoreIPC

/// The app's registration with PassStore Agent (rendezvous, §2.3 step 1), and its link to the
/// agent, which also carries the SSH relay (§5).
///
/// - **Register: one exchange, nothing to give away.** `register {build}`, carrying no endpoint,
///   on a single-exchange client of `….agent.app` (a Mach service: libxpc would reconnect a
///   second message to whoever holds the name then). A client's opening message reaches
///   whoever answers the name, verified or not (spike case 3), so it carries only the build.
/// - **The link.** The agent answers `registered` with the endpoint of a listener it made for
///   this registration. The app connects there holding the agent to `agentRequirement`, says
///   `hello` (nothing), and only once the agent's `ready` has arrived (XPC held it to that
///   requirement) sends `attach` with the terminal server's endpoint, if terminal access is on
///   (review F1 of PR 3). An endpoint connection is never re-established by XPC, so this is a
///   session for as long as the agent lives: the registration, then the SSH relay
///   (`onRelayMessage`, `send`). When it ends (the agent exited: idle, crash, update), the
///   app registers again on new clients.
/// - **The agent must be ours.** Both clients hold the agent to our team and identifier.
///   Another process answering the name (a squatter, check C7) is refused by XPC; the status
///   says so and the app keeps retrying, with growing delays. The endpoint never reaches it.
/// - **Another build.** An agent of another build answers `refused(.otherBuild)`. If the agent
///   is the outdated one it exits, so launchd starts the agent of the bundle installed now;
///   otherwise this app is an old copy. After `maximumOtherBuildAttempts` in a row the link
///   stops trying.
/// - **Another instance.** While another instance of the app is registered, the agent answers
///   `refused(.alreadyRegistered)` and leaves that one alone. This link keeps asking, with the
///   same growing delays, and is registered once the other instance quits. Nothing is ever
///   taken from the registered instance, so two instances cannot displace each other.
@MainActor
final class AgentLink {
    enum Status: Equatable, Sendable {
        case idle
        case connecting
        case registered
        /// The agent's name could not be reached, or the agent went away before answering.
        case agentUnavailable
        /// Something that is not our agent answered its name.
        case impostor
        case otherBuild
        case unsupportedProtocol
        /// Another instance of the app holds the registration; this one waits for its turn.
        case anotherInstanceRegistered
    }

    nonisolated struct RetryPolicy: Sendable {
        var initialDelay: Duration = .seconds(1)
        var maximumDelay: Duration = .seconds(60)
        var maximumOtherBuildAttempts = 3
    }

    /// Link messages the app has read but not yet handled. The agent serves at most 32 SSH
    /// clients, each a request at a time, so this is never reached in normal use; reaching it
    /// ends the link (and the relayed connections) rather than growing without bound.
    static let maximumPendingLinkMessages = 256

    private(set) var status: Status = .idle {
        didSet { if status != oldValue { onStatusChange?(status) } }
    }

    var onStatusChange: ((Status) -> Void)?
    /// SSH relay messages from the agent, while registered.
    var onRelayMessage: ((AgentLinkAgentMessage) -> Void)?
    /// A registered link ended: every relayed SSH connection ended with it.
    var onLinkEnded: (() -> Void)?
    /// The agent found `~/.passstore/agent.sock` unlinked or replaced by another program.
    var onSSHSocketReplaced: (() -> Void)?

    private let build: String
    private let agentRequirement: XPCPeerCodeRequirement
    private let retry: RetryPolicy
    private let makeClient: () throws -> XPCMessageClient
    private var toolEndpoint: XPCListenerEndpoint?
    private var client: XPCMessageClient?
    private var linkClient: XPCMessageClient?
    private var eventsTask: Task<Void, Never>?
    private var retryTask: Task<Void, Never>?
    /// Bumped by `start` and `stop`: work of an older run finds it changed and does nothing.
    private var generation = 0
    private var isRunning = false
    private var consecutiveFailures = 0
    private var otherBuildAttempts = 0

    /// - Parameter makeClient: a single-exchange client of `….agent.app` holding the agent to
    ///   `agentRequirement` and accepting an endpoint in the answer.
    init(
        build: String,
        agentRequirement: XPCPeerCodeRequirement,
        retry: RetryPolicy = RetryPolicy(),
        makeClient: @escaping () throws -> XPCMessageClient
    ) {
        self.build = build
        self.agentRequirement = agentRequirement
        self.retry = retry
        self.makeClient = makeClient
    }

    /// Registers with the agent, and again whenever the agent restarts. `toolEndpoint`: the
    /// terminal server's listener, or `nil` when terminal access is off (the SSH agent only).
    func start(toolEndpoint: XPCListenerEndpoint?) {
        stop()
        self.toolEndpoint = toolEndpoint
        isRunning = true
        status = .connecting
        connect(generation)
    }

    /// Ends the registration: the agent sees the link end and forgets the endpoint.
    func stop() {
        let wasRegistered = status == .registered
        generation += 1
        retryTask?.cancel()
        retryTask = nil
        eventsTask?.cancel()
        eventsTask = nil
        client?.cancel()
        client = nil
        linkClient?.cancel()
        linkClient = nil
        toolEndpoint = nil
        isRunning = false
        consecutiveFailures = 0
        otherBuildAttempts = 0
        status = .idle
        if wasRegistered { onLinkEnded?() }
    }

    /// Sends an SSH relay message to the agent. Dropped unless registered.
    func send(_ message: AgentLinkAppMessage) {
        guard status == .registered, let linkClient else { return }
        try? linkClient.send(AgentLinkCodec.encode(message))
    }

    // MARK: Registering

    private func connect(_ run: Int) {
        guard run == generation, isRunning else { return }
        let client: XPCMessageClient
        do {
            client = try makeClient()
            try client.send(AgentCodec.encode(AgentAppRequest.register(build: build)))
        } catch {
            status = .agentUnavailable
            scheduleRetry(run)
            return
        }
        self.client = client
        let events = client.events
        eventsTask = Task { [weak self] in
            for await event in events {
                guard let self, run == generation else { return }
                switch event {
                case let .message(payload, endpoint):
                    // One answer: the exchange is over either way.
                    client.cancel()
                    self.client = nil
                    answered(payload, endpoint: endpoint, run: run)
                    return
                case let .closed(closure):
                    self.client = nil
                    closedWithoutAnswer(closure, run: run)
                    return
                }
            }
        }
    }

    private func answered(_ payload: [UInt8], endpoint: XPCListenerEndpoint?, run: Int) {
        switch try? AgentCodec.decodeAppReply(payload) {
        case .registered?:
            guard let endpoint else {
                status = .agentUnavailable
                scheduleRetry(run)
                return
            }
            openLink(endpoint, run: run)
            return
        case .refused(.otherBuild)?:
            otherBuildAttempts += 1
            status = .otherBuild
            if otherBuildAttempts >= retry.maximumOtherBuildAttempts { return }
        case .refused(.unsupportedProtocol)?:
            status = .unsupportedProtocol
        case .refused(.alreadyRegistered)?:
            status = .anotherInstanceRegistered
        case nil:
            status = .agentUnavailable
        }
        scheduleRetry(run)
    }

    private func closedWithoutAnswer(_ closure: XPCPeerClosure, run: Int) {
        switch closure {
        case .requirementNotSatisfied, .runtimeNotHardened, .wrongUser:
            status = .impostor
        case .peerGone, .invalidMessage, .tooManyPendingMessages, .cancelledLocally:
            status = .agentUnavailable
        }
        scheduleRetry(run)
    }

    // MARK: The link

    private func openLink(_ endpoint: XPCListenerEndpoint, run: Int) {
        let link: XPCMessageClient
        do {
            link = try XPCMessageClient(
                target: .endpoint(endpoint),
                serverRequirement: agentRequirement,
                sendPolicy: .session,
                maximumMessageBytes: AgentLinkProtocol.maximumMessageBytes,
                maximumPendingMessages: Self.maximumPendingLinkMessages,
                label: "app.makio.PassStore.agent-link.session"
            )
            try link.send(AgentLinkCodec.encode(AgentLinkAppMessage.hello))
        } catch {
            status = .agentUnavailable
            scheduleRetry(run)
            return
        }
        linkClient = link
        let events = link.events
        eventsTask = Task { [weak self] in
            var attached = false
            for await event in events {
                guard let self, run == generation else { return }
                switch event {
                case let .message(payload, _):
                    guard let message = try? AgentLinkCodec.decodeAgentMessage(payload) else {
                        link.cancel()
                        continue
                    }
                    switch message {
                    case .ready where !attached:
                        // The agent has answered on this connection: now it may have the endpoint.
                        do {
                            try link.send(AgentLinkCodec.encode(AgentLinkAppMessage.attach(terminal: toolEndpoint != nil)), endpoint: toolEndpoint)
                        } catch {
                            link.cancel()
                        }
                    case .attached where !attached:
                        attached = true
                        consecutiveFailures = 0
                        otherBuildAttempts = 0
                        status = .registered
                    case .sshOpened, .sshData, .sshClosed:
                        if attached { onRelayMessage?(message) }
                    case .sshSocketReplaced:
                        if attached { onSSHSocketReplaced?() }
                    case .ready, .attached:
                        link.cancel()
                    }
                case let .closed(closure):
                    linkClient = nil
                    if attached {
                        // The agent exited (idle, crash, update): register again with the next one.
                        status = .connecting
                        consecutiveFailures = 0
                        onLinkEnded?()
                    } else {
                        closedWithoutAnswerOnLink(closure)
                    }
                    scheduleRetry(run)
                    return
                }
            }
        }
    }

    private func closedWithoutAnswerOnLink(_ closure: XPCPeerClosure) {
        switch closure {
        case .requirementNotSatisfied, .runtimeNotHardened, .wrongUser:
            status = .impostor
        case .peerGone, .invalidMessage, .tooManyPendingMessages, .cancelledLocally:
            status = .agentUnavailable
        }
    }

    private func scheduleRetry(_ run: Int) {
        guard run == generation else { return }
        consecutiveFailures += 1
        let delay = retryDelay(afterFailures: consecutiveFailures)
        retryTask?.cancel()
        retryTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, run == generation else { return }
            connect(run)
        }
    }

    /// `initialDelay`, doubling with every failure in a row, at most `maximumDelay`.
    func retryDelay(afterFailures failures: Int) -> Duration {
        var delay = retry.initialDelay
        for _ in 1 ..< max(1, failures) {
            delay *= 2
            if delay >= retry.maximumDelay { return retry.maximumDelay }
        }
        return min(delay, retry.maximumDelay)
    }
}
