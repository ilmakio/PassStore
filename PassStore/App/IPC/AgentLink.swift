import Foundation
import PassStoreAgentCore
import PassStoreIPC

/// The app's registration with PassStore Agent (rendezvous, §2.3 step 1): hands the agent the
/// endpoint of the terminal server's anonymous listener, so the agent can give it to the tool.
///
/// - **One exchange.** `register {build}` with the endpoint attached, answered `registered` or
///   `refused`, on a single-exchange client of `….agent.app` (a Mach service: libxpc would
///   reconnect a second message to whoever holds the name then). The finished client is kept
///   open without sending, only to see the agent exit; then the app registers again on a new
///   client.
/// - **The agent must be ours.** The client holds the agent to our team and identifier
///   (`agentRequirement`). Another process answering the name (a squatter, check C7) is refused
///   by XPC; the status says so and the app keeps retrying, with growing delays.
/// - **What the opening message gives away.** A client's opening message reaches whoever
///   answers the name, verified or not (spike case 3). It carries the build number and the
///   endpoint. The endpoint is a capability, not a secret: every message on it is held by XPC
///   to the `passstore` tool's requirement, so a squatter holding it can open nothing.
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

    private(set) var status: Status = .idle {
        didSet { if status != oldValue { onStatusChange?(status) } }
    }

    var onStatusChange: ((Status) -> Void)?

    private let build: String
    private let retry: RetryPolicy
    private let makeClient: () throws -> XPCMessageClient
    private var endpoint: XPCListenerEndpoint?
    private var client: XPCMessageClient?
    private var eventsTask: Task<Void, Never>?
    private var retryTask: Task<Void, Never>?
    /// Bumped by `start` and `stop`: work of an older run finds it changed and does nothing.
    private var generation = 0
    private var consecutiveFailures = 0
    private var otherBuildAttempts = 0

    init(build: String, retry: RetryPolicy = RetryPolicy(), makeClient: @escaping () throws -> XPCMessageClient) {
        self.build = build
        self.retry = retry
        self.makeClient = makeClient
    }

    /// Registers `endpoint` with the agent, and again whenever the agent restarts.
    func start(endpoint: XPCListenerEndpoint) {
        stop()
        self.endpoint = endpoint
        status = .connecting
        connect(generation)
    }

    /// Ends the registration: the agent sees the connection end and forgets the endpoint.
    func stop() {
        generation += 1
        retryTask?.cancel()
        retryTask = nil
        eventsTask?.cancel()
        eventsTask = nil
        client?.cancel()
        client = nil
        endpoint = nil
        consecutiveFailures = 0
        otherBuildAttempts = 0
        status = .idle
    }

    // MARK: Connecting

    private func connect(_ run: Int) {
        guard run == generation, let endpoint else { return }
        let client: XPCMessageClient
        do {
            client = try makeClient()
            try client.send(AgentCodec.encode(AgentAppRequest.register(build: build)), endpoint: endpoint)
        } catch {
            status = .agentUnavailable
            scheduleRetry(run)
            return
        }
        self.client = client
        let events = client.events
        eventsTask = Task { [weak self] in
            // The agent's answer on this client, if any.
            var answer: Status?
            for await event in events {
                guard let self, run == generation else { return }
                switch event {
                case let .message(payload, _):
                    answer = receive(payload)
                case let .closed(closure):
                    self.client = nil
                    closed(closure, answer: answer, run: run)
                    return
                }
            }
        }
    }

    /// The status the agent's reply leads to.
    private func receive(_ payload: [UInt8]) -> Status {
        switch try? AgentCodec.decodeAppReply(payload) {
        case .registered?:
            consecutiveFailures = 0
            otherBuildAttempts = 0
            status = .registered
        case .refused(.otherBuild)?:
            otherBuildAttempts += 1
            status = .otherBuild
        case .refused(.unsupportedProtocol)?:
            status = .unsupportedProtocol
        case .refused(.alreadyRegistered)?:
            status = .anotherInstanceRegistered
        case .refused(.missingEndpoint)?, nil:
            status = .agentUnavailable
        }
        return status
    }

    private func closed(_ closure: XPCPeerClosure, answer: Status?, run: Int) {
        if answer == .registered {
            // The agent exited (idle, crash, update): register again with the next one.
            status = .connecting
            consecutiveFailures = 0
            scheduleRetry(run)
            return
        }
        if let answer {
            // A refusal: its status stands.
            status = answer
            if answer == .otherBuild, otherBuildAttempts >= retry.maximumOtherBuildAttempts { return }
        } else {
            switch closure {
            case .requirementNotSatisfied, .runtimeNotHardened, .wrongUser:
                status = .impostor
            case .peerGone, .invalidMessage, .tooManyPendingMessages, .cancelledLocally:
                status = .agentUnavailable
            }
        }
        scheduleRetry(run)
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
