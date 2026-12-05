import AppKit
import Darwin
import Foundation
import Observation
import os
import PassStoreAgentCore
import PassStoreIPC
import PassStorePolicy

nonisolated enum TerminalAccessUnavailable: Error, Equatable, Sendable, CustomStringConvertible {
    /// No verified team signature (§2.2: "needs a signed build").
    case needsSignedBuild

    var description: String {
        switch self {
        case .needsSignedBuild: "Terminal access needs a signed build of PassStore."
        }
    }
}

/// The folder the retired socket server (protocols 1 and 2, development builds only) left in
/// the sandbox container: `Data/sock`, holding `cli.sock` and `ssh.sock`. Removed at launch
/// when it holds nothing else: a private folder of ours with only those sockets in it.
nonisolated enum RetiredSocketFolder {
    static let name = "sock"
    static let socketNames: Set<String> = ["cli.sock", "ssh.sock"]

    /// Removes `<containerData>/sock` if it is a real folder owned by this user that holds only
    /// sockets named in `socketNames`. Anything else there leaves it all in place.
    /// Returns whether the folder is gone.
    @discardableResult
    static func remove(inContainerData containerData: String, uid: uid_t = getuid()) -> Bool {
        let folder = (containerData as NSString).appendingPathComponent(name)
        var status = stat()
        guard lstat(folder, &status) == 0 else { return errno == ENOENT }
        guard status.st_mode & S_IFMT == S_IFDIR, status.st_uid == uid,
              let entries = try? FileManager.default.contentsOfDirectory(atPath: folder)
        else { return false }
        var sockets: [String] = []
        for entry in entries {
            let path = (folder as NSString).appendingPathComponent(entry)
            var entryStatus = stat()
            guard socketNames.contains(entry), lstat(path, &entryStatus) == 0,
                  entryStatus.st_mode & S_IFMT == S_IFSOCK, entryStatus.st_uid == uid
            else { return false }
            sockets.append(path)
        }
        for path in sockets { unlink(path) }
        return rmdir(folder) == 0
    }
}

/// The requirements of terminal access: the tool the terminal server accepts, and the agent the
/// app registers with. Both derive from the app's own signature.
nonisolated struct TerminalAgentRequirements: Sendable {
    var tool: XPCPeerCodeRequirement
    var agent: XPCPeerCodeRequirement

    /// §3, X7: our team and the peer's identifier, from a verified team signature only. An
    /// unsigned or ad-hoc build gets `.needsSignedBuild`: no pin, flag or argument can stand in.
    static func resolve(ownIdentity: Observed<CodeIdentity>) -> Result<TerminalAgentRequirements, TerminalAccessUnavailable> {
        guard case let .success(tool) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.cli, ownIdentity: ownIdentity
        ), case let .success(agent) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.agent, ownIdentity: ownIdentity
        ), let toolRequirement = try? XPCPeerCodeRequirement(tool), let agentRequirement = try? XPCPeerCodeRequirement(agent)
        else { return .failure(.needsSignedBuild) }
        return .success(TerminalAgentRequirements(tool: toolRequirement, agent: agentRequirement))
    }
}

/// What terminal access needs from outside, so tests never reach launchd.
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

/// Terminal access and the SSH agent: PassStore Agent's registration and the app's link to it.
enum TerminalAgentStatus: Equatable {
    case off
    case unavailable(String)
    case active(registration: AgentRegistration.State, link: AgentLink.Status)
}

/// Owns terminal access and the SSH agent. With an agent environment (the live app, signed),
/// the flags start PassStore Agent's registration with launchd (as the job the flags ask for,
/// `AgentJob`) and the app's link to the agent; with `labs.terminalAccess`, the terminal
/// server's anonymous listener (`XPCTerminalServer`), whose endpoint the agent hands the
/// `passstore` tool; with `labs.sshAgent`, the SSH relay (`SSHAgentRelay`), which answers what
/// the agent reads from `~/.passstore/agent.sock`. Both share one `VaultAccessService`: one
/// policy, one prompt queue, one log. Lock, sleep, screen lock and session switch end every
/// connection, prompt and approval window. Turning both flags off unregisters the agent;
/// quitting the app does not, so the agent can open the app for the tool and for ssh (X4, X5).
@MainActor
@Observable
final class TerminalAccessController {
    private(set) var agentStatus: TerminalAgentStatus = .off {
        // States only (no requester, no reference): what the signed-build checks read with
        // `log show --predicate 'subsystem == "app.makio.PassStore" AND category == "terminal-agent"'`.
        didSet {
            if agentStatus != oldValue { Self.agentLog.notice("agent: \(String(describing: self.agentStatus), privacy: .public)") }
        }
    }
    /// PassStore Agent reported that `~/.passstore/agent.sock` no longer names its socket:
    /// another program of this user unlinked or replaced it, and ssh may now be talking to
    /// that program (security review of #62, M4). Cleared when the agent registers again; an
    /// agent that still finds it replaced reports it again.
    private(set) var isSSHSocketReplaced = false
    @ObservationIgnored let auditLog = InMemoryAccessLog()
    @ObservationIgnored private(set) var service: VaultAccessService?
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
    @ObservationIgnored private let makePresenter: () -> any ApprovalPresenting
    @ObservationIgnored private let makeAuthenticator: () -> any ApprovalAuthenticating
    @ObservationIgnored private let describer: any IPCPeerDescribing
    @ObservationIgnored private var isActive = false

    init(
        settings: AppSettingsStore,
        sessionManager: VaultSessionManager,
        itemRepository: SecretItemRepository,
        clipboard: ClipboardService,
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
        self.makePresenter = makePresenter
        self.makeAuthenticator = makeAuthenticator
        self.describer = describer
        self.sshKeySettings.onApprovalChange = { [weak self] fingerprint in
            self?.service?.revokeSSHWindows(keyFingerprint: fingerprint)
        }
    }

    /// Follows the flag from now on. Called once, for the live app only.
    func activate() {
        guard !isActive else { return }
        isActive = true
        if ProcessInfo.processInfo.environment["APP_SANDBOX_CONTAINER_ID"] != nil {
            RetiredSocketFolder.remove(inContainerData: NSHomeDirectory())
        }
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
        guard let agentEnvironment else {
            agentStatus = .unavailable("Terminal access and the SSH agent need PassStore Agent, which this build does not include.")
            return
        }
        let requirements: TerminalAgentRequirements
        switch agentEnvironment.resolveRequirements() {
        case let .success(value): requirements = value
        case let .failure(reason):
            agentStatus = .unavailable(reason.description)
            return
        }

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

        startAgentPath(requirements, environment: agentEnvironment, service: service, vault: vault, terminal: terminal, ssh: ssh)
        guard agentLink != nil else { return }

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
        link.onStatusChange = { [weak self] status in
            // A new registration: the agent says again if the socket is still not its own.
            if status == .registered { self?.isSSHSocketReplaced = false }
            self?.updateAgentStatus()
        }
        link.onSSHSocketReplaced = { [weak self] in
            Self.agentLog.error("agent: the SSH agent socket was replaced by another program")
            self?.isSSHSocketReplaced = true
        }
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
        agentLink?.stop()
        agentLink = nil
        sshRelay?.linkEnded()
        sshRelay = nil
        running = nil
        xpcServer?.stop()
        xpcServer = nil
        service?.approvals.expireAll()
        service = nil
        isSSHSocketReplaced = false
        agentStatus = .off
        if unregisteringAgent, let agentEnvironment {
            changeRegistration(agentEnvironment, job: nil)
        }
    }

    private func handleSystemEvent(_ event: PolicyEvent) {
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
