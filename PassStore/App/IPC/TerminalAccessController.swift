import AppKit
import Darwin
import Foundation
import Observation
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

/// Owns terminal access: starts the `cli.sock` server when `labs.terminalAccess` is on, stops
/// it (and removes the socket) when it is turned off or the app quits, and ends every
/// connection, prompt and approval window on lock, sleep, screen lock and session switch.
@MainActor
@Observable
final class TerminalAccessController {
    private(set) var status: TerminalAccessStatus = .off
    @ObservationIgnored let auditLog = InMemoryAccessLog()
    @ObservationIgnored private(set) var service: VaultAccessService?
    @ObservationIgnored private(set) var server: IPCServer?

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
        readSessionState: @escaping () -> SystemSessionState = SystemSessionMonitor.currentSessionState
    ) {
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

    /// Starts or stops the server to match the flag.
    func refresh() {
        if settings.terminalAccessEnabled {
            start()
        } else {
            stop()
        }
    }

    /// The vault locked (including auto-lock): every connection, prompt and window ends.
    func vaultDidLock() {
        server?.closeAllConnections()
        service?.handle(.vaultLocked)
    }

    /// Clears every rate-limit block terminal access has set (for Settings, which comes
    /// later; unlocking the vault does it too).
    func resetRateLimits() {
        service?.resetRateLimits()
    }

    /// The app is quitting.
    func shutdown() {
        service?.handle(.appWillTerminate)
        stop()
    }

    // MARK: Start and stop

    private func start() {
        guard server == nil else { return }
        let setup: TerminalAccessSetup
        switch makeSetup() {
        case let .success(value): setup = value
        case let .failure(reason):
            status = .unavailable(reason.description)
            return
        }

        let monitor = self.monitor
        let authenticator = makeAuthenticator()
        let service = VaultAccessService(
            vault: LiveVaultAccessReader(sessionManager: sessionManager, itemRepository: itemRepository),
            presenter: makePresenter(),
            authenticator: authenticator,
            timers: RunLoopApprovalTimers(),
            auditLog: auditLog,
            clipboard: clipboard,
            clipboardClearInterval: { [settings] in settings.clipboardClearInterval },
            sessionState: { monitor.state },
            formatter: PeerDescriptionFormatter(homeDirectory: Self.realHomeDirectory())
        )
        service.approvals.allowsPasswordFallback = { [settings] in settings.terminalAccessAllowsPasswordFallback }
        service.approvals.openMainWindow = { MainWindowPresenter.present() }
        service.onApprovedInteraction = { [sessionManager] in sessionManager.touchInteraction() }
        if let authenticator = authenticator as? LocalAuthenticationApprovalAuthenticator {
            authenticator.onDomainStateChange = { [weak self] in self?.handleSystemEvent(.authenticationDomainChanged) }
        }

        let server = IPCServer(
            configuration: IPCServer.Configuration(socketPath: setup.socketPath, app: Self.buildIdentity()),
            verifier: CodeRequirementPeerVerifier(requirement: setup.requirement),
            describer: describer,
            handler: service
        )
        do {
            try server.start()
        } catch {
            status = .unavailable(TerminalAccessUnavailable.server(error).description)
            return
        }
        self.service = service
        self.server = server
        monitor.onEvent = { [weak self] event in self?.handleSystemEvent(event) }
        monitor.start()
        status = .listening(path: setup.socketPath.path)
    }

    private func stop() {
        monitor.stop()
        monitor.onEvent = nil
        server?.stop()
        server = nil
        service?.approvals.expireAll()
        service = nil
        status = .off
    }

    private func handleSystemEvent(_ event: PolicyEvent) {
        server?.closeAllConnections()
        service?.handle(event)
    }

    // MARK: Observation

    private func observeFlag() {
        withObservationTracking {
            _ = settings.terminalAccessEnabled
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
