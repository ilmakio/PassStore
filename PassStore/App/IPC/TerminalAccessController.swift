import AppKit
import Darwin
import Foundation
import Observation
import os
import PassStoreAgentCore
import PassStoreIPC
import PassStorePolicy

/// Where the server listens and which peer it accepts, worked out when it starts.
nonisolated struct TerminalAccessSetup: Sendable {
    var socketPath: UnixSocketPath
    var requirement: PeerCodeRequirement
}

nonisolated enum TerminalAccessUnavailable: Error, Equatable, Sendable, CustomStringConvertible {
    /// No verified team signature and no development pin (§2.2: "needs a signed build").
    case needsSignedBuild
    /// The socket lives in the app's sandbox container; an unsandboxed build has none.
    case needsSandboxContainer
    case socketPath(UnixSocketPathError)
    case server(IPCServerError)

    var description: String {
        switch self {
        case .needsSignedBuild: "Terminal access needs a signed build of PassStore."
        case .needsSandboxContainer: "Terminal access needs the sandboxed app."
        case let .socketPath(error): error.description
        case let .server(error): error.description
        }
    }
}

nonisolated enum TerminalAccessSetupResolver {
    /// §1.2 and §2.2.
    ///
    /// - The socket is `<container>/Data/sock/cli.sock`. Without a sandbox container there is
    ///   no socket, unless a DEBUG build names a directory for development.
    /// - The peer must be the `passstore` tool signed by our own team. A build without a
    ///   verified team accepts only an explicit development pin; with none, the server stays off.
    static func resolve(
        ownIdentity: Observed<CodeIdentity>,
        developmentPin: DevelopmentPin?,
        sandboxContainerData: String?,
        developmentSocketDirectory: String?
    ) -> Result<TerminalAccessSetup, TerminalAccessUnavailable> {
        let requirement: PeerCodeRequirement
        switch PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.cli,
            ownIdentity: ownIdentity,
            developmentPin: developmentPin
        ) {
        case let .success(value): requirement = value
        case .failure: return .failure(.needsSignedBuild)
        }
        do {
            if let sandboxContainerData {
                return .success(TerminalAccessSetup(
                    socketPath: try SocketLocation.path(inContainerData: sandboxContainerData, socketName: SocketLocation.cliSocketName),
                    requirement: requirement
                ))
            }
            if let developmentSocketDirectory {
                return .success(TerminalAccessSetup(
                    socketPath: try UnixSocketPath(developmentSocketDirectory + "/" + SocketLocation.cliSocketName),
                    requirement: requirement
                ))
            }
            return .failure(.needsSandboxContainer)
        } catch {
            return .failure(.socketPath(error))
        }
    }

    /// This process. The development options exist only in DEBUG builds:
    /// `--ipc-dev-cdhash` pins the cdhash of `Contents/Helpers/passstore` in this bundle, and
    /// `--ipc-dev-socket-dir <path>` puts the socket there when the app is not sandboxed.
    static func live() -> Result<TerminalAccessSetup, TerminalAccessUnavailable> {
        let isSandboxed = ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil
        var pin: DevelopmentPin?
        var socketDirectory: String?
        #if DEBUG
        let arguments = ProcessInfo.processInfo.arguments
        if arguments.contains("--ipc-dev-cdhash") {
            let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/passstore").path
            pin = try? DevelopmentPin.ofCode(atPath: helper)
        }
        if let index = arguments.firstIndex(of: "--ipc-dev-socket-dir"), arguments.indices.contains(index + 1) {
            socketDirectory = arguments[index + 1]
        }
        #endif
        return resolve(
            ownIdentity: CodeSigning.ownIdentity(),
            developmentPin: pin,
            sandboxContainerData: isSandboxed ? NSHomeDirectory() : nil,
            developmentSocketDirectory: socketDirectory
        )
    }
}

enum TerminalAccessStatus: Equatable {
    case off
    case listening(path: String)
    case unavailable(String)
}

/// The requirements of the XPC path (protocol 3): the tool the terminal server accepts, and
/// the agent the app registers with. Both derive from the app's own signature.
nonisolated struct TerminalAgentRequirements: Sendable {
    var tool: XPCPeerCodeRequirement
    var agent: XPCPeerCodeRequirement

    /// §3, X7: our team and the peer's identifier, from a verified team signature only. An
    /// unsigned or ad-hoc build gets `.needsSignedBuild`: no pin, flag or argument can stand in.
    static func resolve(ownIdentity: Observed<CodeIdentity>) -> Result<TerminalAgentRequirements, TerminalAccessUnavailable> {
        guard case let .success(tool) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.cli, ownIdentity: ownIdentity, developmentPin: nil
        ), case let .success(agent) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.agent, ownIdentity: ownIdentity, developmentPin: nil
        ), let toolRequirement = try? XPCPeerCodeRequirement(tool), let agentRequirement = try? XPCPeerCodeRequirement(agent)
        else { return .failure(.needsSignedBuild) }
        return .success(TerminalAgentRequirements(tool: toolRequirement, agent: agentRequirement))
    }
}

/// What the XPC path of terminal access needs from outside, so tests never reach launchd.
struct TerminalAgentEnvironment {
    var resolveRequirements: () -> Result<TerminalAgentRequirements, TerminalAccessUnavailable>
    /// Called off the main thread, by `AgentRegistration`.
    var makeServiceManager: @Sendable (AgentJob) -> any AgentServiceManaging
    /// A single-exchange client of the agent's `….agent.app` service, holding the agent to
    /// `requirement` and accepting the link's endpoint in its answer.
    var makeClient: (_ requirement: XPCPeerCodeRequirement) throws -> XPCMessageClient
    /// Where the copy that registered the agent (build, path, signing) is remembered.
    var defaults: UserDefaults
    var retry = AgentLink.RetryPolicy()
    /// This copy of the app, as `AgentRegistration` remembers who registered the agent.
    var currentCopy: @Sendable () -> AgentRegistrationRecord = { AgentRegistrationRecord.current(identity: CodeSigning.ownIdentity()) }
    var copyIsGone: @Sendable (AgentRegistrationRecord) -> Bool = AgentRegistrationRecord.copyIsGone

    /// PassStore Agent through launchd. `nil` in the App Store variant, which ships no agent.
    static func live(defaults: UserDefaults) -> TerminalAgentEnvironment? {
        #if PASSSTORE_APP_STORE
        return nil
        #else
        return TerminalAgentEnvironment(
            resolveRequirements: { TerminalAgentRequirements.resolve(ownIdentity: CodeSigning.ownIdentity()) },
            makeServiceManager: { LaunchAgentService(job: $0) },
            makeClient: { requirement in
                try XPCMessageClient(
                    target: .machService(PassStoreAgentNames.appService),
                    serverRequirement: requirement,
                    sendPolicy: .singleExchange,
                    maximumMessageBytes: AgentProtocol.maximumMessageBytes,
                    acceptsEndpoints: true,
                    label: "app.makio.PassStore.agent-link"
                )
            },
            defaults: defaults
        )
        #endif
    }
}

/// The XPC path of terminal access: PassStore Agent's registration and the app's link to it.
enum TerminalAgentStatus: Equatable {
    case off
    case unavailable(String)
    case active(registration: AgentRegistration.State, link: AgentLink.Status)
}

/// Owns terminal access and the SSH agent: starts the `cli.sock` server when
/// `labs.terminalAccess` is on, stops it (and removes the socket) when it is turned off or the
/// app quits, and ends every connection, prompt and approval window on lock, sleep, screen lock
/// and session switch.
///
/// With an agent environment (the live app, signed), the flags also start the XPC path (not
/// used by any shipped tool yet): PassStore Agent's registration with launchd (as the job the
/// flags ask for, `AgentJob`) and the app's link to the agent; with terminal access, the
/// terminal server's anonymous listener; with `labs.sshAgent`, the SSH relay
/// (`SSHAgentRelay`), which answers what the agent reads from `~/.passstore/agent.sock`. Both
/// share one `VaultAccessService`: one policy, one prompt queue, one log. Turning both flags
/// off unregisters the agent; quitting the app does not, so the agent can open the app for the
/// tool and for ssh (X4, X5).
@MainActor
@Observable
final class TerminalAccessController {
    private(set) var status: TerminalAccessStatus = .off
    private(set) var agentStatus: TerminalAgentStatus = .off {
        // States only (no requester, no reference): what the signed-build checks read with
        // `log show --predicate 'subsystem == "app.makio.PassStore" AND category == "terminal-agent"'`.
        didSet {
            if agentStatus != oldValue { Self.agentLog.notice("agent: \(String(describing: self.agentStatus), privacy: .public)") }
        }
    }
    @ObservationIgnored let auditLog = InMemoryAccessLog()
    @ObservationIgnored private(set) var service: VaultAccessService?
    @ObservationIgnored private(set) var server: IPCServer?
    @ObservationIgnored private(set) var xpcServer: XPCTerminalServer?
    @ObservationIgnored private(set) var agentLink: AgentLink?
    @ObservationIgnored private(set) var sshRelay: SSHAgentRelay?
    /// What is running: the flags `start` was called with, `nil` when stopped.
    @ObservationIgnored private var running: (terminal: Bool, ssh: Bool)?
    /// The SSH keys the agent offers; Settings changes them.
    @ObservationIgnored let sshKeySettings: SSHAgentKeySettings
    /// What the owner confirmed in Settings. A flag without its confirmation counts as off
    /// (F7): `defaults write` alone never registers PassStore Agent.
    @ObservationIgnored let consent: any TerminalAccessConsentStoring
    @ObservationIgnored private let agentEnvironment: TerminalAgentEnvironment?
    @ObservationIgnored private var registrationStore: AgentRegistration?
    /// The registration's last answer, mirrored on the main actor.
    @ObservationIgnored private var registrationState: AgentRegistration.State = .off
    /// The latest registration change. Each one waits for the one before, so turning the flag
    /// on and off quickly never runs `register` and `unregister` at the same time.
    @ObservationIgnored private var registrationTask: Task<Void, Never>?

    @ObservationIgnored private let settings: AppSettingsStore
    @ObservationIgnored private let sessionManager: VaultSessionManager
    @ObservationIgnored private let itemRepository: SecretItemRepository
    @ObservationIgnored private let clipboard: ClipboardService
    @ObservationIgnored private let monitor: SystemSessionMonitor
    @ObservationIgnored private let makeSetup: () -> Result<TerminalAccessSetup, TerminalAccessUnavailable>
    @ObservationIgnored private let makePresenter: () -> any ApprovalPresenting
    @ObservationIgnored private let makeAuthenticator: () -> any ApprovalAuthenticating
    @ObservationIgnored private let describer: any IPCPeerDescribing
    @ObservationIgnored private var isActive = false

    init(
        settings: AppSettingsStore,
        sessionManager: VaultSessionManager,
        itemRepository: SecretItemRepository,
        clipboard: ClipboardService,
        makeSetup: @escaping () -> Result<TerminalAccessSetup, TerminalAccessUnavailable> = TerminalAccessSetupResolver.live,
        makePresenter: @escaping @MainActor () -> any ApprovalPresenting = { ApprovalPanelPresenter() },
        makeAuthenticator: @escaping @MainActor () -> any ApprovalAuthenticating = { LocalAuthenticationApprovalAuthenticator() },
        describer: any IPCPeerDescribing = PeerInspector(source: AppProcessInfoSource()),
        readSessionState: @escaping () -> SystemSessionState = SystemSessionMonitor.currentSessionState,
        agentEnvironment: TerminalAgentEnvironment? = nil,
        consent: (any TerminalAccessConsentStoring)? = nil,
        sshKeySettings: SSHAgentKeySettings? = nil
    ) {
        let consent = consent ?? InMemoryTerminalAccessConsentStore()
        self.agentEnvironment = agentEnvironment
        self.consent = consent
        self.sshKeySettings = sshKeySettings ?? SSHAgentKeySettings(store: consent)
        // An earlier build kept these in defaults. Only a narrowing is carried over: any program
        // could have written the old key.
        if settings.takeLegacyTerminalSettings() == false {
            try? consent.update { $0.allowsPasswordFallback = false }
        }
        self.monitor = SystemSessionMonitor(readState: readSessionState)
        self.settings = settings
        self.sessionManager = sessionManager
        self.itemRepository = itemRepository
        self.clipboard = clipboard
        self.makeSetup = makeSetup
        self.makePresenter = makePresenter
        self.makeAuthenticator = makeAuthenticator
        self.describer = describer
    }

    /// Follows the flag from now on. Called once, for the live app only.
    func activate() {
        guard !isActive else { return }
        isActive = true
        observeFlag()
        observeLockState()
        refresh()
    }

    /// Starts or stops what the flags ask for. With both off, PassStore Agent is unregistered
    /// too (if this app registered it). A change of either flag while running restarts the
    /// whole path with the new set, and moves the agent to the job it now needs.
    ///
    /// A flag counts only with the owner's confirmation from Settings (`consent`, F7). The
    /// confirmation is read only when a flag is on, so with both off nothing is asked of the
    /// keychain either.
    func refresh() {
        let (terminal, ssh) = effectiveFlags()
        guard terminal || ssh else {
            stop(unregisteringAgent: true)
            return
        }
        if let running {
            guard running.terminal != terminal || running.ssh != ssh else { return }
            stop(unregisteringAgent: false)
        }
        start(terminal: terminal, ssh: ssh)
    }

    /// The flags as they count: each one on and confirmed in Settings.
    func effectiveFlags() -> (terminal: Bool, ssh: Bool) {
        let terminal = settings.terminalAccessEnabled
        let ssh = settings.sshAgentEnabled
        guard terminal || ssh else { return (false, false) }
        let consent = consent.load()
        return (terminal && consent.isConfirmed(.terminalAccess), ssh && consent.isConfirmed(.sshAgent))
    }

    /// Erase Vault: forgets every confirmation and SSH key choice, so a flag set later
    /// (`defaults write`) registers nothing. The flags themselves are already off
    /// (`AppSettingsStore.resetToDefaults`). A record the keychain will not remove is
    /// overwritten with an empty one.
    func forgetConsent() {
        do {
            try consent.erase()
        } catch {
            do {
                try consent.save(TerminalAccessConsent())
            } catch {
                Self.agentLog.error("Could not remove the terminal access confirmation: \(error.localizedDescription, privacy: .public)")
            }
        }
        refresh()
    }

    /// Asks launchd again about PassStore Agent (the owner may have allowed it in System
    /// Settings since), while terminal access or the SSH agent runs. Registers only what is
    /// already on: the same call as turning it on, which keeps a registration that is fine.
    func recheckRegistration() {
        guard let running, let agentEnvironment, agentLink != nil else { return }
        registrationState = .checking
        updateAgentStatus()
        changeRegistration(agentEnvironment, job: AgentJob.wanted(terminalAccess: running.terminal, sshAgent: running.ssh))
    }

    /// The vault locked (including auto-lock): every connection, prompt and window ends, SSH
    /// clients' too.
    func vaultDidLock() {
        server?.closeAllConnections()
        xpcServer?.closeAllConnections()
        sshRelay?.closeAll()
        service?.handle(.vaultLocked)
    }

    /// Clears every rate-limit block terminal access has set (for Settings, which comes
    /// later; unlocking the vault does it too).
    func resetRateLimits() {
        service?.resetRateLimits()
    }

    /// The app is quitting. PassStore Agent stays registered: it opens the app for the tool.
    func shutdown() {
        service?.handle(.appWillTerminate)
        stop(unregisteringAgent: false)
    }

    // MARK: Start and stop

    private func start(terminal: Bool, ssh: Bool) {
        guard service == nil else { return }
        // The socket server serves terminal access only; the SSH agent exists only through
        // PassStore Agent.
        let socketSetup = terminal ? makeSetup() : nil
        let agentRequirements = agentEnvironment.map { $0.resolveRequirements() }
        if case let .failure(reason)? = socketSetup { status = .unavailable(reason.description) }
        if case let .failure(reason)? = agentRequirements { agentStatus = .unavailable(reason.description) }
        if agentEnvironment == nil, ssh, !terminal { agentStatus = .unavailable("The SSH agent needs PassStore Agent, which this build does not include.") }
        let socket = try? socketSetup?.get()
        let requirements = try? agentRequirements?.get()
        guard socket != nil || requirements != nil else { return }

        let monitor = self.monitor
        let authenticator = makeAuthenticator()
        let vault = LiveVaultAccessReader(sessionManager: sessionManager, itemRepository: itemRepository)
        let service = VaultAccessService(
            vault: vault,
            presenter: makePresenter(),
            authenticator: authenticator,
            timers: RunLoopApprovalTimers(),
            auditLog: auditLog,
            clipboard: clipboard,
            clipboardClearInterval: { [settings] in settings.clipboardClearInterval },
            sessionState: { monitor.state },
            formatter: PeerDescriptionFormatter(homeDirectory: Self.realHomeDirectory())
        )
        service.approvals.allowsPasswordFallback = { [consent] in consent.load().allowsPasswordFallback }
        service.approvals.openMainWindow = { MainWindowPresenter.present() }
        service.onApprovedInteraction = { [sessionManager] in sessionManager.touchInteraction() }
        if let authenticator = authenticator as? LocalAuthenticationApprovalAuthenticator {
            authenticator.onDomainStateChange = { [weak self] in self?.handleSystemEvent(.authenticationDomainChanged) }
        }

        if let setup = socket {
            let server = IPCServer(
                configuration: IPCServer.Configuration(socketPath: setup.socketPath, app: Self.buildIdentity()),
                verifier: CodeRequirementPeerVerifier(requirement: setup.requirement),
                describer: describer,
                handler: service
            )
            do {
                try server.start()
                self.server = server
                status = .listening(path: setup.socketPath.path)
            } catch {
                status = .unavailable(TerminalAccessUnavailable.server(error).description)
            }
        }
        if let requirements, let agentEnvironment {
            startAgentPath(requirements, environment: agentEnvironment, service: service, vault: vault, terminal: terminal, ssh: ssh)
        }
        guard server != nil || agentLink != nil else { return }

        self.service = service
        running = (terminal, ssh)
        monitor.onEvent = { [weak self] event in self?.handleSystemEvent(event) }
        monitor.start()
    }

    /// The agent's registration with launchd, the app's link to the agent, and what it serves:
    /// the terminal server's anonymous listener, the SSH relay.
    private func startAgentPath(
        _ requirements: TerminalAgentRequirements,
        environment: TerminalAgentEnvironment,
        service: VaultAccessService,
        vault: any VaultAccessReading,
        terminal: Bool,
        ssh: Bool
    ) {
        let build = Self.buildIdentity()
        var toolEndpoint: XPCListenerEndpoint?
        if terminal {
            let xpcServer = XPCTerminalServer(
                configuration: .init(app: build, peerRequirement: requirements.tool),
                describer: describer,
                handler: service
            )
            xpcServer.start()
            do {
                toolEndpoint = try xpcServer.endpoint()
            } catch {
                xpcServer.stop()
                agentStatus = .unavailable(String(describing: error))
                return
            }
            self.xpcServer = xpcServer
        }

        // The link first: registering with launchd happens off the main thread and may take
        // seconds; an agent that is already registered gets the endpoint meanwhile (F4).
        let link = AgentLink(build: build.build, agentRequirement: requirements.agent, retry: environment.retry) {
            try environment.makeClient(requirements.agent)
        }
        link.onStatusChange = { [weak self] _ in self?.updateAgentStatus() }
        if ssh {
            let relay = SSHAgentRelay(
                access: service,
                keyring: SSHAgentKeyring(vault: vault, settings: sshKeySettings),
                describer: describer
            ) { [weak link] message in
                link?.send(message)
            }
            link.onRelayMessage = { [weak relay] message in relay?.receive(message) }
            link.onLinkEnded = { [weak relay] in relay?.linkEnded() }
            sshRelay = relay
        }
        agentLink = link
        registrationState = .checking
        link.start(toolEndpoint: toolEndpoint)
        updateAgentStatus()
        changeRegistration(environment, job: AgentJob.wanted(terminalAccess: terminal, sshAgent: ssh))
    }

    private func agentRegistration(_ environment: TerminalAgentEnvironment) -> AgentRegistration {
        if let registrationStore { return registrationStore }
        let registration = AgentRegistration(
            service: environment.makeServiceManager,
            defaults: environment.defaults,
            current: environment.currentCopy,
            copyIsGone: environment.copyIsGone
        )
        registrationStore = registration
        return registration
    }

    /// Registers PassStore Agent as `job`, or unregisters it (`nil`), after any change still
    /// under way.
    private func changeRegistration(_ environment: TerminalAgentEnvironment, job: AgentJob?) {
        let registration = agentRegistration(environment)
        let previous = registrationTask
        registrationTask = Task { [weak self] in
            await previous?.value
            let state = if let job { await registration.turnOn(job) } else { await registration.turnOff() }
            self?.registrationChanged(to: state, on: job != nil)
        }
    }

    private func registrationChanged(to state: AgentRegistration.State, on: Bool) {
        registrationState = state
        if on {
            updateAgentStatus()
        } else if case let .failed(reason) = state, agentLink == nil {
            agentStatus = .unavailable(reason)
        }
    }

    /// Returns once every registration change asked for so far is done. For tests.
    func registrationSettled() async {
        await registrationTask?.value
    }

    private func updateAgentStatus() {
        guard let agentLink else { return }
        agentStatus = .active(registration: registrationState, link: agentLink.status)
    }

    private func stop(unregisteringAgent: Bool) {
        monitor.stop()
        monitor.onEvent = nil
        server?.stop()
        server = nil
        agentLink?.stop()
        agentLink = nil
        sshRelay?.linkEnded()
        sshRelay = nil
        running = nil
        xpcServer?.stop()
        xpcServer = nil
        service?.approvals.expireAll()
        service = nil
        status = .off
        agentStatus = .off
        if unregisteringAgent, let agentEnvironment {
            changeRegistration(agentEnvironment, job: nil)
        }
    }

    private func handleSystemEvent(_ event: PolicyEvent) {
        server?.closeAllConnections()
        xpcServer?.closeAllConnections()
        sshRelay?.closeAll()
        service?.handle(event)
    }

    // MARK: Observation

    private func observeFlag() {
        withObservationTracking {
            _ = settings.terminalAccessEnabled
            _ = settings.sshAgentEnabled
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                self?.refresh()
                self?.observeFlag()
            }
        }
    }

    private func observeLockState() {
        withObservationTracking {
            _ = sessionManager.lockState
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.sessionManager.lockState == .unlocked { self.service?.vaultDidUnlock() }
                self.observeLockState()
            }
        }
    }

    // MARK: Facts about this app

    nonisolated private static let agentLog = Logger(subsystem: "app.makio.PassStore", category: "terminal-agent")

    static func buildIdentity(bundle: Bundle = .main) -> BuildIdentity {
        BuildIdentity(
            version: bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0",
            build: bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "0"
        )
    }

    /// The user's real home, for abbreviating paths in prompts (inside the sandbox,
    /// `NSHomeDirectory()` is the container).
    static func realHomeDirectory() -> String? {
        guard let entry = getpwuid(getuid()), let directory = entry.pointee.pw_dir else { return nil }
        return String(cString: directory)
    }
}
