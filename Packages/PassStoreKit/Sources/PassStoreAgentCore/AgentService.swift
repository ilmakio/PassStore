import Darwin
import Dispatch
import Foundation
import PassStoreIPC

/// Opens the app the agent belongs to, in the background. The live one is in the agent's
/// executable (AppKit); tests use a double.
public protocol AgentAppLaunching: Sendable {
    /// Opens the app without activating it and calls `completion` once with whether it was
    /// opened (or already running).
    func openApp(completion: @escaping @Sendable (Bool) -> Void)
}

/// PassStore Agent's two services, wired to `AgentRendezvous`.
///
/// - `….agent.app` (`appService`): every peer is held to `Configuration.appRequirement` (the
///   app, our team) by XPC on every message. One message per connection: `register` with the
///   app's listener endpoint attached, answered `registered` or `refused`. The connection then
///   stays open without traffic; its end ends the registration. A second message ends it too.
///   While a registration is alive, another app instance is answered
///   `refused(.alreadyRegistered)`; the registered one is never displaced (N1).
/// - `….agent.cli` (`toolService`): every peer is held to `Configuration.toolRequirement` (the
///   `passstore` tool, our team). One message per connection: `endpoint`, answered with the
///   endpoint, or `appStarting` and later the endpoint or `appUnavailable`. The agent ends the
///   connection after its final reply; a second message from the tool ends it at once.
///
/// The agent never sees what the tool asks the app: the tool connects to the endpoint itself
/// and holds the app to the app's requirement. Refused connections are counted by the listeners
/// in aggregate only (`appRefusals`, `toolRefusals`).
///
/// **Lifetime.** While no app is registered, no tool waits and no launch runs for
/// `idleExitAfter`, `onIdle` is called (the executable exits; launchd starts it again on the next
/// lookup). After answering `refused(.otherBuild)`, the agent asks `installedBuild` what its own
/// bundle holds on disk now. Only if that differs from the build it started from (it is the
/// outdated one) is `onOtherBuild` called, so the executable can exit and launchd start the
/// agent of the build now installed. Otherwise the app is the other build (an old copy opened
/// from elsewhere) and the agent stays: exiting would only let that copy displace it.
///
/// All state lives on one serial queue.
public final class AgentService: @unchecked Sendable {
    public struct Configuration: Sendable {
        public var appService: XPCMessageListener.Service
        public var toolService: XPCMessageListener.Service
        public var appRequirement: XPCPeerCodeRequirement
        public var toolRequirement: XPCPeerCodeRequirement
        /// This agent's build (`CFBundleVersion` of the app it lives in).
        public var build: String
        public var expectedUID: uid_t
        public var rendezvous: AgentRendezvous<XPCListenerEndpoint, UInt64>.Configuration
        /// `nil`: never report idle.
        public var idleExitAfter: TimeInterval?
        /// Connections each service holds at once.
        public var maximumAppConnections: Int
        public var maximumToolConnections: Int

        public init(
            appService: XPCMessageListener.Service = .machService(PassStoreAgentNames.appService),
            toolService: XPCMessageListener.Service = .machService(PassStoreAgentNames.toolService),
            appRequirement: XPCPeerCodeRequirement,
            toolRequirement: XPCPeerCodeRequirement,
            build: String,
            expectedUID: uid_t = getuid(),
            rendezvous: AgentRendezvous<XPCListenerEndpoint, UInt64>.Configuration = .init(),
            idleExitAfter: TimeInterval? = 60,
            maximumAppConnections: Int = 4,
            maximumToolConnections: Int = 32
        ) {
            self.appService = appService
            self.toolService = toolService
            self.appRequirement = appRequirement
            self.toolRequirement = toolRequirement
            self.build = build
            self.expectedUID = expectedUID
            self.rendezvous = rendezvous
            self.idleExitAfter = idleExitAfter
            self.maximumAppConnections = maximumAppConnections
            self.maximumToolConnections = maximumToolConnections
        }
    }

    /// Why a connection admitted by a listener was ended by the agent. Aggregate only.
    public enum Refusal: Hashable, Sendable {
        case malformedRequest
        case unsupportedProtocol
        case otherBuild
        case missingEndpoint
        /// A message after the one the link carries.
        case unexpectedMessage
        /// Another app instance holds the registration.
        case alreadyRegistered
    }

    public let configuration: Configuration
    private let launcher: any AgentAppLaunching
    private let now: @Sendable () -> Date
    private let onIdle: @Sendable () -> Void
    private let installedBuild: @Sendable () -> String?
    private let onOtherBuild: @Sendable () -> Void
    private let onListenerFailed: @Sendable (XPCMessageListener.Service) -> Void
    private let queue = DispatchQueue(label: "app.makio.PassStore.agent.service")

    // Only touched on `queue`.
    private var appListener: XPCMessageListener?
    private var toolListener: XPCMessageListener?
    private var rendezvous: AgentRendezvous<XPCListenerEndpoint, UInt64>
    /// App connections that registered, by peer object, with their registration id.
    private var registrations: [ObjectIdentifier: (peer: XPCPeer, id: UInt64)] = [:]
    /// Tool connections that asked, by tool key (the peer id on the tool listener).
    private var tools: [UInt64: XPCPeer] = [:]
    /// Peers whose one message has been taken: any further message ends them.
    private var answered: Set<ObjectIdentifier> = []
    private var nextRegistrationID: UInt64 = 1
    private var idleGeneration: UInt64 = 0
    private var refusalCounts: [Refusal: Int] = [:]

    public init(
        configuration: Configuration,
        launcher: any AgentAppLaunching,
        now: @escaping @Sendable () -> Date = Date.init,
        installedBuild: @escaping @Sendable () -> String?,
        onIdle: @escaping @Sendable () -> Void = {},
        onOtherBuild: @escaping @Sendable () -> Void = {},
        onListenerFailed: @escaping @Sendable (XPCMessageListener.Service) -> Void = { _ in }
    ) {
        self.configuration = configuration
        self.launcher = launcher
        self.now = now
        self.onIdle = onIdle
        self.installedBuild = installedBuild
        self.onOtherBuild = onOtherBuild
        self.onListenerFailed = onListenerFailed
        self.rendezvous = AgentRendezvous(configuration: configuration.rendezvous)
    }

    deinit {
        appListener?.cancel()
        toolListener?.cancel()
    }

    // MARK: Start and stop

    public func start() {
        queue.sync {
            guard appListener == nil else { return }
            let appListener = XPCMessageListener(
                service: configuration.appService,
                configuration: .init(
                    peerRequirement: configuration.appRequirement,
                    expectedUID: configuration.expectedUID,
                    maximumConnections: configuration.maximumAppConnections,
                    maximumMessageBytes: AgentProtocol.maximumMessageBytes,
                    acceptsEndpoints: true
                ),
                label: "app.makio.PassStore.agent.app-listener",
                handler: { [weak self] event in self?.queue.sync { self?.receiveFromApp(event) } }
            )
            let toolListener = XPCMessageListener(
                service: configuration.toolService,
                configuration: .init(
                    peerRequirement: configuration.toolRequirement,
                    expectedUID: configuration.expectedUID,
                    maximumConnections: configuration.maximumToolConnections,
                    maximumMessageBytes: AgentProtocol.maximumMessageBytes
                ),
                label: "app.makio.PassStore.agent.cli-listener",
                handler: { [weak self] event in self?.queue.sync { self?.receiveFromTool(event) } }
            )
            self.appListener = appListener
            self.toolListener = toolListener
            appListener.activate()
            toolListener.activate()
            scheduleIdleCheck()
        }
    }

    /// Stops both services and ends every connection.
    public func stop() {
        let listeners = queue.sync { () -> [XPCMessageListener] in
            defer {
                appListener = nil
                toolListener = nil
                idleGeneration += 1
            }
            return [appListener, toolListener].compactMap { $0 }
        }
        for listener in listeners { listener.cancel() }
    }

    /// The endpoint of an anonymous `appService`. For tests.
    public func appEndpoint() throws -> XPCListenerEndpoint {
        guard let listener = queue.sync(execute: { appListener }) else { throw XPCTransportError.closed }
        return try listener.endpoint()
    }

    /// The endpoint of an anonymous `toolService`. For tests.
    public func toolEndpoint() throws -> XPCListenerEndpoint {
        guard let listener = queue.sync(execute: { toolListener }) else { throw XPCTransportError.closed }
        return try listener.endpoint()
    }

    public var isAppRegistered: Bool { queue.sync { rendezvous.isAppRegistered } }
    /// The id of the current registration (each accepted `register` gets a new one).
    public var registrationID: UInt64? { queue.sync { rendezvous.registrationID } }
    public var waitingToolCount: Int { queue.sync { rendezvous.waitingToolCount } }
    public var refusals: [Refusal: Int] { queue.sync { refusalCounts } }
    public var appRefusals: [XPCRefusalReason: Int] { queue.sync { appListener?.refusals ?? [:] } }
    public var toolRefusals: [XPCRefusalReason: Int] { queue.sync { toolListener?.refusals ?? [:] } }

    // MARK: App link (on `queue`)

    private func receiveFromApp(_ event: XPCMessageListener.Event) {
        switch event {
        case let .message(peer, payload, _, endpoint):
            let key = ObjectIdentifier(peer)
            guard answered.insert(key).inserted else {
                refuse(peer, .unexpectedMessage)
                return
            }
            let request: AgentAppRequest
            do {
                request = try AgentCodec.decodeAppRequest(payload)
            } catch {
                refuse(peer, .malformedRequest)
                return
            }
            switch request {
            case .otherProtocol:
                answer(peer, .refused(.unsupportedProtocol), refusal: .unsupportedProtocol)
            case let .register(build) where build != configuration.build:
                answer(peer, .refused(.otherBuild), refusal: .otherBuild)
                // Step aside only for the build now installed in this agent's own bundle. An app
                // of another build while the bundle is unchanged is an old (or other) copy:
                // exiting would let launchd start that copy's agent, if it re-registered one.
                guard installedBuild() != configuration.build else { return }
                // Give XPC a moment to deliver the answer before the process goes.
                queue.asyncAfter(deadline: .now() + 0.5) { [onOtherBuild] in onOtherBuild() }
            case .register:
                guard let endpoint else {
                    answer(peer, .refused(.missingEndpoint), refusal: .missingEndpoint)
                    return
                }
                let id = nextRegistrationID
                switch rendezvous.appRegistered(id: id, endpoint: endpoint) {
                case .alreadyRegistered:
                    answer(peer, .refused(.alreadyRegistered), refusal: .alreadyRegistered)
                case let .accepted(actions):
                    nextRegistrationID += 1
                    registrations[key] = (peer, id)
                    try? peer.send(AgentCodec.encode(AgentAppReply.registered))
                    perform(actions)
                }
            }
        case let .closed(peer, _):
            let key = ObjectIdentifier(peer)
            answered.remove(key)
            if let registration = registrations.removeValue(forKey: key) {
                rendezvous.appConnectionEnded(id: registration.id)
            }
            scheduleIdleCheck()
        case .listenerEnded(.failed):
            onListenerFailed(configuration.appService)
        case .listenerEnded(.cancelled):
            break
        }
    }

    private func answer(_ peer: XPCPeer, _ reply: AgentAppReply, refusal: Refusal) {
        refusalCounts[refusal, default: 0] += 1
        try? peer.send(AgentCodec.encode(reply))
        peer.cancel()
    }

    // MARK: Tool link (on `queue`)

    private func receiveFromTool(_ event: XPCMessageListener.Event) {
        switch event {
        case let .message(peer, payload, _, _):
            guard answered.insert(ObjectIdentifier(peer)).inserted else {
                rendezvous.toolGone(peer.id)
                tools[peer.id] = nil
                refuse(peer, .unexpectedMessage)
                return
            }
            let request: AgentToolRequest
            do {
                request = try AgentCodec.decodeToolRequest(payload)
            } catch {
                refuse(peer, .malformedRequest)
                return
            }
            switch request {
            case .otherProtocol:
                refusalCounts[.unsupportedProtocol, default: 0] += 1
                try? peer.send(AgentCodec.encode(AgentToolReply.unsupportedProtocol(agentProtocol: AgentProtocol.version)))
                peer.cancel()
            case .endpoint:
                tools[peer.id] = peer
                perform(rendezvous.toolRequested(peer.id, now: now()))
            }
        case let .closed(peer, _):
            answered.remove(ObjectIdentifier(peer))
            tools[peer.id] = nil
            rendezvous.toolGone(peer.id)
            scheduleIdleCheck()
        case .listenerEnded(.failed):
            onListenerFailed(configuration.toolService)
        case .listenerEnded(.cancelled):
            break
        }
    }

    // MARK: Actions (on `queue`)

    private func perform(_ actions: [AgentRendezvous<XPCListenerEndpoint, UInt64>.Action]) {
        for action in actions {
            switch action {
            case let .giveEndpoint(tool, endpoint):
                guard let peer = tools.removeValue(forKey: tool) else { continue }
                try? peer.send(AgentCodec.encode(AgentToolReply.endpoint), endpoint: endpoint)
                peer.cancel()
            case let .tellStarting(tool):
                try? tools[tool]?.send(AgentCodec.encode(AgentToolReply.appStarting))
            case let .tellUnavailable(tool, reason):
                guard let peer = tools.removeValue(forKey: tool) else { continue }
                try? peer.send(AgentCodec.encode(AgentToolReply.appUnavailable(reason)))
                peer.cancel()
            case let .openApp(attempt):
                launcher.openApp { [weak self] succeeded in
                    guard let self else { return }
                    queue.async { [weak self] in
                        guard let self else { return }
                        perform(rendezvous.launchFinished(attempt: attempt, succeeded: succeeded))
                        scheduleIdleCheck()
                    }
                }
            case let .wake(date):
                let delay = max(0, date.timeIntervalSince(now()))
                queue.asyncAfter(deadline: .now() + delay) { [weak self] in
                    guard let self else { return }
                    perform(rendezvous.deadlinePassed(now: now()))
                    scheduleIdleCheck()
                }
            }
        }
    }

    private func refuse(_ peer: XPCPeer, _ reason: Refusal) {
        refusalCounts[reason, default: 0] += 1
        peer.cancel()
    }

    // MARK: Idle exit (on `queue`)

    private func scheduleIdleCheck() {
        guard let interval = configuration.idleExitAfter, appListener != nil else { return }
        idleGeneration += 1
        let generation = idleGeneration
        queue.asyncAfter(deadline: .now() + interval) { [weak self] in
            guard let self, generation == idleGeneration, appListener != nil, isIdleNow else { return }
            onIdle()
        }
    }

    private var isIdleNow: Bool {
        rendezvous.isIdle && registrations.isEmpty && tools.isEmpty
            && (appListener?.connectionCount ?? 0) == 0 && (toolListener?.connectionCount ?? 0) == 0
    }
}
