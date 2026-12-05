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

/// PassStore Agent's two services and the SSH relay, wired to `AgentRendezvous`.
///
/// - `….agent.app` (`appService`): every peer is held to `Configuration.appRequirement` (the
///   app, our team) by XPC on every message. One message per connection: `register`, which
///   carries no endpoint, answered `registered` with the endpoint of an anonymous listener made
///   for this registration (the *link*), or `refused`. The agent ends the connection after its
///   answer. While a registration is alive or waiting to be attached, another app instance is
///   answered `refused(.alreadyRegistered)`; the registered one is never displaced (N1).
/// - **The link** (one per registration, at most one connection, held to the app's
///   requirement): `hello` → `ready`, then `attach` with the terminal server's endpoint (when
///   terminal access is on) → `attached`, then the SSH relay (`AgentLinkProtocol`). The
///   registration lives exactly as long as this connection; one not attached within
///   `attachTimeout` lapses. The app's endpoint therefore reaches only the process that
///   proved, on the link, to be our agent (review F1 of PR 3).
/// - `….agent.cli` (`toolService`): every peer is held to `Configuration.toolRequirement` (the
///   `passstore` tool, our team). One message per connection: `endpoint`, answered with the
///   endpoint, or `appStarting` and later the endpoint or `appUnavailable` (`endpoint` with
///   `launch: false` never opens the app: `appUnavailable(.notRunning)` instead). The agent ends the
///   connection after its final reply; a second message from the tool ends it at once.
/// - **SSH** (`Configuration.sshSocket`, only while the SSH agent is on): the agent serves
///   `~/.passstore/agent.sock` and relays each frame to the app over the link, and the app's
///   answers back. A client that writes while no app is attached waits like a tool (the app
///   is opened, X4); if the app does not come, the client's connection is closed and ssh
///   falls back to its other keys. Each connection has at most one request with the app at a
///   time (`SSHSocketServer`): the next is read once the app answered. The agent reads only a
///   frame's type byte: requests other than those the app serves (`relayedSSHMessageTypes`)
///   are answered `SSH_AGENT_FAILURE` here and never cross to the app, so a key someone tries
///   to add (`ssh-add`) never leaves the agent. It never signs or keeps anything.
///
/// The agent never sees what the tool asks the app: the tool connects to the endpoint itself
/// and holds the app to the app's requirement. Refused connections are counted by the listeners
/// in aggregate only (`appRefusals`, `toolRefusals`).
///
/// **Lifetime.** Without an SSH socket: while no app is registered, no tool waits and no launch
/// runs for `idleExitAfter`, `onIdle` is called (the executable exits; launchd starts it again
/// on the next lookup). With an SSH socket the agent never reports idle: launchd keeps that job
/// running so the socket exists while the app is closed. After answering
/// `refused(.otherBuild)`, the agent asks `installedBuild` what its own bundle holds on disk
/// now. Only if that differs from the build it started from (it is the outdated one) is
/// `onOtherBuild` called, so the executable can exit and launchd start the agent of the build
/// now installed. Otherwise the app is the other build (an old copy opened from elsewhere) and
/// the agent stays: exiting would only let that copy displace it.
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
        public var rendezvous: AgentRendezvous<XPCListenerEndpoint?, UInt64>.Configuration
        /// `nil`: never report idle. Ignored while an SSH socket is served.
        public var idleExitAfter: TimeInterval?
        /// Connections each service holds at once.
        public var maximumAppConnections: Int
        public var maximumToolConnections: Int
        /// How long a `registered` answer waits for the app to attach on the link.
        public var attachTimeout: TimeInterval
        /// The SSH socket to serve, or `nil` (terminal access only).
        public var sshSocket: SSHSocketServer.Configuration?
        /// Frame bytes kept for one SSH client while it waits for the app.
        public var maximumWaitingSSHBytes: Int

        public init(
            appService: XPCMessageListener.Service = .machService(PassStoreAgentNames.appService),
            toolService: XPCMessageListener.Service = .machService(PassStoreAgentNames.toolService),
            appRequirement: XPCPeerCodeRequirement,
            toolRequirement: XPCPeerCodeRequirement,
            build: String,
            expectedUID: uid_t = getuid(),
            rendezvous: AgentRendezvous<XPCListenerEndpoint?, UInt64>.Configuration = .init(),
            idleExitAfter: TimeInterval? = 60,
            maximumAppConnections: Int = 4,
            maximumToolConnections: Int = 32,
            attachTimeout: TimeInterval = 10,
            sshSocket: SSHSocketServer.Configuration? = nil,
            maximumWaitingSSHBytes: Int = 2 * AgentLinkProtocol.maximumFrameBytes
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
            self.attachTimeout = attachTimeout
            self.sshSocket = sshSocket
            self.maximumWaitingSSHBytes = maximumWaitingSSHBytes
        }
    }

    /// Why a connection admitted by a listener was ended by the agent. Aggregate only.
    public enum Refusal: Hashable, Sendable {
        case malformedRequest
        case unsupportedProtocol
        case otherBuild
        /// A message after the one the link carries, or out of the link's order.
        case unexpectedMessage
        /// Another app instance holds the registration.
        case alreadyRegistered
        /// A registration whose app did not attach in time.
        case attachTimedOut
    }

    /// Rendezvous keys of SSH clients waiting for the app. Tool keys are listener peer ids,
    /// which never reach this bit.
    static let sshWaiterBit: UInt64 = 1 << 63

    /// The agent-protocol requests relayed to the app: `REQUEST_IDENTITIES` (11),
    /// `SIGN_REQUEST` (13) and `EXTENSION` (27). Everything else (adding, removing, locking,
    /// smartcards, unknown types) the app would refuse anyway; adding a key and smartcard
    /// requests carry a private key or a PIN.
    public static let relayedSSHMessageTypes: Set<UInt8> = [11, 13, 27]
    /// `SSH_AGENT_FAILURE`, framed.
    static let sshFailureFrame: [UInt8] = [0, 0, 0, 1, 5]

    public let configuration: Configuration
    private let launcher: any AgentAppLaunching
    private let now: @Sendable () -> Date
    private let onIdle: @Sendable () -> Void
    private let installedBuild: @Sendable () -> String?
    private let onOtherBuild: @Sendable () -> Void
    private let onListenerFailed: @Sendable (XPCMessageListener.Service) -> Void
    private let onSSHSocketFailed: @Sendable (SSHSocketServer.StartError) -> Void
    private let queue = DispatchQueue(label: "app.makio.PassStore.agent.service")

    /// One registration: its link listener and, once the app connected, its connection.
    private final class Link {
        enum Phase { case awaitingHello, awaitingAttach, attached }
        let id: UInt64
        let listener: XPCMessageListener
        var peer: XPCPeer?
        var phase = Phase.awaitingHello

        init(id: UInt64, listener: XPCMessageListener) {
            self.id = id
            self.listener = listener
        }
    }

    /// One client of the SSH socket.
    private struct SSHClient {
        var token: PeerAuditToken
        /// Frames read while no app was attached, in order.
        var waiting: [[UInt8]] = []
        var waitingBytes = 0
        /// Whether the app was told of it (`sshOpened`) on the current link.
        var relayed = false
        var isWaiterRegistered = false
    }

    // Only touched on `queue`.
    private var appListener: XPCMessageListener?
    private var toolListener: XPCMessageListener?
    private var sshServer: SSHSocketServer?
    /// The socket path stopped naming the agent's socket (`SSHSocketServer.Event.socketReplaced`).
    private var sshSocketReplaced = false
    private var rendezvous: AgentRendezvous<XPCListenerEndpoint?, UInt64>
    private var link: Link?
    /// Tool connections that asked, by tool key (the peer id on the tool listener).
    private var tools: [UInt64: XPCPeer] = [:]
    private var sshClients: [UInt64: SSHClient] = [:]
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
        onListenerFailed: @escaping @Sendable (XPCMessageListener.Service) -> Void = { _ in },
        onSSHSocketFailed: @escaping @Sendable (SSHSocketServer.StartError) -> Void = { _ in }
    ) {
        self.configuration = configuration
        self.launcher = launcher
        self.now = now
        self.onIdle = onIdle
        self.installedBuild = installedBuild
        self.onOtherBuild = onOtherBuild
        self.onListenerFailed = onListenerFailed
        self.onSSHSocketFailed = onSSHSocketFailed
        self.rendezvous = AgentRendezvous(configuration: configuration.rendezvous)
    }

    deinit {
        appListener?.cancel()
        toolListener?.cancel()
        link?.listener.cancel()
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
                    maximumMessageBytes: AgentProtocol.maximumMessageBytes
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
            if let socket = configuration.sshSocket {
                let server = SSHSocketServer(configuration: socket, queue: queue) { [weak self] event in
                    self?.receiveFromSSH(event)
                }
                do throws(SSHSocketServer.StartError) {
                    try server.start()
                    sshServer = server
                } catch {
                    onSSHSocketFailed(error)
                }
            }
            scheduleIdleCheck()
        }
    }

    /// Stops both services and the SSH socket (removing it), and ends every connection.
    public func stop() {
        let listeners = queue.sync { () -> [XPCMessageListener] in
            defer {
                appListener = nil
                toolListener = nil
                if let link { rendezvous.appConnectionEnded(id: link.id) }
                link = nil
                sshServer?.stop()
                sshServer = nil
                sshClients.removeAll()
                idleGeneration += 1
            }
            return [appListener, toolListener, link?.listener].compactMap { $0 }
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
    /// The id of the current registration (each attached link gets a new one).
    public var registrationID: UInt64? { queue.sync { rendezvous.registrationID } }
    public var waitingToolCount: Int { queue.sync { rendezvous.waitingToolCount } }
    public var refusals: [Refusal: Int] { queue.sync { refusalCounts } }
    public var appRefusals: [XPCRefusalReason: Int] { queue.sync { appListener?.refusals ?? [:] } }
    public var toolRefusals: [XPCRefusalReason: Int] { queue.sync { toolListener?.refusals ?? [:] } }
    /// Whether the SSH socket is being served.
    public var isServingSSH: Bool { queue.sync { sshServer?.isListening ?? false } }
    public var sshConnectionCount: Int { queue.sync { sshServer?.connectionCount ?? 0 } }
    /// Whether the SSH socket path was found unlinked or replaced by another program.
    public var isSSHSocketReplaced: Bool { queue.sync { sshSocketReplaced } }

    // MARK: Registration (on `queue`)

    private func receiveFromApp(_ event: XPCMessageListener.Event) {
        switch event {
        case let .message(peer, payload, _, _):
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
                guard link == nil else {
                    answer(peer, .refused(.alreadyRegistered), refusal: .alreadyRegistered)
                    return
                }
                openLink(answering: peer)
            }
        case let .closed(peer, _):
            answered.remove(ObjectIdentifier(peer))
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

    /// Makes this registration's link listener and answers `registered` with its endpoint.
    private func openLink(answering peer: XPCPeer) {
        let id = nextRegistrationID
        nextRegistrationID += 1
        let listener = XPCMessageListener(
            service: .anonymous,
            configuration: .init(
                peerRequirement: configuration.appRequirement,
                expectedUID: configuration.expectedUID,
                maximumConnections: 1,
                maximumMessageBytes: AgentLinkProtocol.maximumMessageBytes,
                acceptsEndpoints: true
            ),
            label: "app.makio.PassStore.agent.link-\(id)",
            handler: { [weak self] event in self?.queue.sync { self?.receiveFromLink(id, event) } }
        )
        listener.activate()
        guard let endpoint = try? listener.endpoint() else {
            listener.cancel()
            peer.cancel()
            return
        }
        link = Link(id: id, listener: listener)
        try? peer.send(AgentCodec.encode(AgentAppReply.registered), endpoint: endpoint)
        peer.cancel()
        queue.asyncAfter(deadline: .now() + configuration.attachTimeout) { [weak self] in
            guard let self, let link, link.id == id, link.phase != .attached else { return }
            refusalCounts[.attachTimedOut, default: 0] += 1
            endLink(id)
        }
    }

    // MARK: The link (on `queue`)

    private func receiveFromLink(_ id: UInt64, _ event: XPCMessageListener.Event) {
        guard let link, link.id == id else {
            if case let .message(peer, _, _, _) = event { peer.cancel() }
            return
        }
        switch event {
        case let .message(peer, payload, _, endpoint):
            if link.peer == nil { link.peer = peer }
            guard link.peer === peer else {
                peer.cancel()
                return
            }
            guard let message = try? AgentLinkCodec.decodeAppMessage(payload) else {
                refusalCounts[.malformedRequest, default: 0] += 1
                endLink(id)
                return
            }
            switch (link.phase, message) {
            case (.awaitingHello, .hello) where endpoint == nil:
                link.phase = .awaitingAttach
                try? peer.send(AgentLinkCodec.encode(AgentLinkAgentMessage.ready))
            case let (.awaitingAttach, .attach(terminal)) where terminal == (endpoint != nil):
                attach(link, toolEndpoint: endpoint)
            case let (.attached, .sshReply(connection, bytes)) where endpoint == nil:
                guard sshClients[connection]?.relayed == true else { return }
                sshServer?.write(bytes, to: connection)
                // The request is answered: the client's next one may go to the app.
                sshServer?.frameAnswered(connection)
            case let (.attached, .sshClose(connection)) where endpoint == nil:
                guard sshClients[connection]?.relayed == true else { return }
                sshServer?.close(connection)
            default:
                refusalCounts[.unexpectedMessage, default: 0] += 1
                endLink(id)
            }
        case .closed:
            endLink(id)
        case .listenerEnded:
            endLink(id)
        }
    }

    private func attach(_ link: Link, toolEndpoint: XPCListenerEndpoint?) {
        switch rendezvous.appRegistered(id: link.id, endpoint: toolEndpoint) {
        case .alreadyRegistered:
            // Only one link exists at a time, so this cannot happen; end it rather than guess.
            refusalCounts[.alreadyRegistered, default: 0] += 1
            endLink(link.id)
        case let .accepted(actions):
            link.phase = .attached
            try? link.peer?.send(AgentLinkCodec.encode(AgentLinkAgentMessage.attached))
            if sshSocketReplaced { sendToLink(.sshSocketReplaced) }
            perform(actions)
            // Clients that connected but have not written yet are the app's from now on too.
            for connection in sshClients.keys.sorted() where sshClients[connection]?.relayed == false {
                relay(connection)
            }
        }
    }

    /// Ends registration `id`: its listener, its rendezvous entry, and the SSH connections the
    /// app was serving on it (their per-connection state lived in the app).
    private func endLink(_ id: UInt64) {
        guard let link, link.id == id else { return }
        self.link = nil
        link.listener.cancel()
        rendezvous.appConnectionEnded(id: id)
        for (connection, client) in sshClients where client.relayed {
            sshClients[connection]?.relayed = false
            sshServer?.close(connection)
        }
        scheduleIdleCheck()
    }

    private func sendToLink(_ message: AgentLinkAgentMessage) {
        guard let link, link.phase == .attached, let peer = link.peer else { return }
        do {
            try peer.send(AgentLinkCodec.encode(message))
        } catch {
            endLink(link.id)
        }
    }

    // MARK: The tool link (on `queue`)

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
            case .endpoint, .endpointIfRunning:
                tools[peer.id] = peer
                perform(rendezvous.toolRequested(peer.id, now: now(), opensApp: request == .endpoint))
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

    // MARK: SSH (on `queue`)

    private func receiveFromSSH(_ event: SSHSocketServer.Event) {
        switch event {
        case let .opened(connection, token):
            sshClients[connection] = SSHClient(token: token)
            if link?.phase == .attached { relay(connection) }
        case let .frame(connection, frame):
            guard var client = sshClients[connection] else { return }
            // A frame holds at least its 4-byte length and a type byte (the reader refuses an
            // empty one).
            guard frame.count > 4, Self.relayedSSHMessageTypes.contains(frame[4]) else {
                sshServer?.write(Self.sshFailureFrame, to: connection)
                sshServer?.frameAnswered(connection)
                return
            }
            if client.relayed {
                sendToLink(.sshData(connection: connection, frame: frame))
                return
            }
            guard client.waitingBytes + frame.count <= configuration.maximumWaitingSSHBytes else {
                sshServer?.close(connection)
                return
            }
            client.waiting.append(frame)
            client.waitingBytes += frame.count
            let startsWaiting = !client.isWaiterRegistered
            client.isWaiterRegistered = true
            sshClients[connection] = client
            // The app is opened for the client, as for the tool (X4).
            if startsWaiting { perform(rendezvous.toolRequested(Self.sshWaiterBit | connection, now: now())) }
        case let .closed(connection):
            guard let client = sshClients.removeValue(forKey: connection) else { return }
            if client.relayed { sendToLink(.sshClosed(connection: connection)) }
            if client.isWaiterRegistered { rendezvous.toolGone(Self.sshWaiterBit | connection) }
        case .socketReplaced:
            // The app shows it in Settings; a later link hears it on attach.
            sshSocketReplaced = true
            sendToLink(.sshSocketReplaced)
        }
    }

    /// Tells the app of SSH client `connection` and hands it what the client wrote so far.
    private func relay(_ connection: UInt64) {
        guard var client = sshClients[connection], !client.relayed, link?.phase == .attached else { return }
        client.relayed = true
        let waiting = client.waiting
        client.waiting = []
        client.waitingBytes = 0
        sshClients[connection] = client
        sendToLink(.sshOpened(connection: connection, auditToken: Array(client.token.data)))
        for frame in waiting { sendToLink(.sshData(connection: connection, frame: frame)) }
    }

    // MARK: Actions (on `queue`)

    private func perform(_ actions: [AgentRendezvous<XPCListenerEndpoint?, UInt64>.Action]) {
        for action in actions {
            switch action {
            case let .giveEndpoint(key, _) where key & Self.sshWaiterBit != 0:
                let connection = key & ~Self.sshWaiterBit
                sshClients[connection]?.isWaiterRegistered = false
                relay(connection)
            case let .giveEndpoint(tool, endpoint):
                guard let peer = tools.removeValue(forKey: tool) else { continue }
                if let endpoint {
                    try? peer.send(AgentCodec.encode(AgentToolReply.endpoint), endpoint: endpoint)
                } else {
                    try? peer.send(AgentCodec.encode(AgentToolReply.appUnavailable(.terminalAccessOff)))
                }
                peer.cancel()
            case let .tellStarting(key) where key & Self.sshWaiterBit != 0:
                break
            case let .tellStarting(tool):
                try? tools[tool]?.send(AgentCodec.encode(AgentToolReply.appStarting))
            case let .tellUnavailable(key, _) where key & Self.sshWaiterBit != 0:
                let connection = key & ~Self.sshWaiterBit
                sshClients[connection]?.isWaiterRegistered = false
                // ssh then falls back to its other keys.
                sshServer?.close(connection)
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
        // The SSH job is kept running by launchd: its socket must exist while the app is closed.
        guard let interval = configuration.idleExitAfter, configuration.sshSocket == nil, appListener != nil else { return }
        idleGeneration += 1
        let generation = idleGeneration
        queue.asyncAfter(deadline: .now() + interval) { [weak self] in
            guard let self, generation == idleGeneration, appListener != nil, isIdleNow else { return }
            onIdle()
        }
    }

    private var isIdleNow: Bool {
        rendezvous.isIdle && link == nil && tools.isEmpty
            && (appListener?.connectionCount ?? 0) == 0 && (toolListener?.connectionCount ?? 0) == 0
    }
}
