import AppKit
import Foundation
import Observation
import PassStoreAgentCore
import ServiceManagement
import SSHAgentCore

/// What Settings says about PassStore Agent: its background item (launchd, Login Items) and the
/// app's link to it.
struct TerminalAgentStatusPresentation: Equatable {
    var title: String
    var detail: String
    var tone: VaultNoteTone
    /// macOS waits for the owner in System Settings › General › Login Items.
    var offersLoginItems = false

    static func make(_ status: TerminalAgentStatus) -> TerminalAgentStatusPresentation {
        switch status {
        case .off:
            TerminalAgentStatusPresentation(
                title: "Not registered",
                detail: "PassStore Agent is a background item only while terminal access or the SSH agent is on.",
                tone: .neutral
            )
        case let .unavailable(reason):
            TerminalAgentStatusPresentation(title: "Unavailable", detail: reason, tone: .warning)
        case let .active(registration, link):
            make(registration: registration, link: link)
        }
    }

    private static func make(registration: AgentRegistration.State, link: AgentLink.Status) -> TerminalAgentStatusPresentation {
        switch registration {
        case .requiresApproval:
            return TerminalAgentStatusPresentation(
                title: "Needs your approval",
                detail: "macOS keeps PassStore Agent off until you allow it in System Settings › General › Login Items.",
                tone: .warning,
                offersLoginItems: true
            )
        case .registeredByAnotherCopy:
            return TerminalAgentStatusPresentation(
                title: "Registered by another copy",
                detail: "Another copy of PassStore on this Mac registered PassStore Agent, and keeps it. To move it to this copy, turn the feature off and on again here.",
                tone: .warning
            )
        case let .failed(reason):
            return TerminalAgentStatusPresentation(
                title: "Could not register PassStore Agent",
                detail: reason,
                tone: .warning,
                offersLoginItems: true
            )
        case .off, .checking, .enabled:
            // The link can be up before launchd answers (an agent registered earlier).
            return make(link: link, checking: registration != .enabled)
        }
    }

    private static func make(link: AgentLink.Status, checking: Bool) -> TerminalAgentStatusPresentation {
        switch link {
        case .registered:
            return TerminalAgentStatusPresentation(
                title: "Running",
                // While launchd has not answered, Login Items is not known to allow it yet.
                detail: checking
                    ? "PassStore Agent is connected to PassStore."
                    : "PassStore Agent is allowed in Login Items and connected to PassStore.",
                tone: .success
            )
        case .idle, .connecting:
            return TerminalAgentStatusPresentation(
                title: checking ? "Checking…" : "Connecting…",
                detail: "PassStore is reaching PassStore Agent.",
                tone: .neutral
            )
        case .agentUnavailable:
            return TerminalAgentStatusPresentation(
                title: "Not answering",
                detail: "PassStore Agent did not answer. PassStore keeps trying, waiting longer each time.",
                tone: .warning
            )
        case .impostor:
            // F5: the same answer comes back when macOS could not check the signature at all
            // (its code-signing service was unreachable), so this says what is known only.
            return TerminalAgentStatusPresentation(
                title: "Could not be verified",
                detail: "The program answering for PassStore Agent did not pass PassStore's signature check. Another program may be using its name, or macOS could not check signatures just now. PassStore sends it nothing and keeps trying.",
                tone: .warning
            )
        case .otherBuild:
            return TerminalAgentStatusPresentation(
                title: "Another version",
                detail: "PassStore Agent belongs to another version of PassStore. Quit PassStore and open the copy in your Applications folder.",
                tone: .warning
            )
        case .unsupportedProtocol:
            return TerminalAgentStatusPresentation(
                title: "Another version",
                detail: "PassStore Agent speaks another version of the protocol. Quit PassStore and open it again; if this stays, reinstall PassStore.",
                tone: .warning
            )
        case .anotherInstanceRegistered:
            return TerminalAgentStatusPresentation(
                title: "In use by another PassStore",
                detail: "Another running copy of PassStore is connected to PassStore Agent. This one connects once that one quits.",
                tone: .warning
            )
        }
    }
}

/// How the `passstore` command gets onto the PATH (D7): `passstore install` links it from inside
/// the app, so updates follow. Offered only from the Applications folder, where the link stays
/// valid.
enum TerminalToolInstallation: Equatable {
    case command(String)
    /// Translocated, on a disk image, in Downloads…: the link would break.
    case moveToApplications

    static func make(bundlePath: String, homeDirectory: String?) -> TerminalToolInstallation {
        guard !bundlePath.contains("/AppTranslocation/") else { return .moveToApplications }
        var folders = ["/Applications/"]
        if let homeDirectory { folders.append((homeDirectory.hasSuffix("/") ? homeDirectory : homeDirectory + "/") + "Applications/") }
        guard folders.contains(where: bundlePath.hasPrefix) else { return .moveToApplications }
        return .command(shellQuoted(bundlePath + "/Contents/Helpers/passstore") + " install")
    }

    /// One shell word, whatever the path holds.
    static func shellQuoted(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}

/// What SSH clients need to use the agent. The app never edits `~/.ssh/config` itself.
enum SSHClientSnippet {
    static let socketPath = "~/\(PassStoreAgentNames.socketDirectoryName)/\(PassStoreAgentNames.socketName)"

    /// For `~/.ssh/config`.
    static let sshConfig = """
    Host *
        IdentityAgent \(socketPath)
    """

    /// For the shell profile: `ssh-keygen -Y sign` (git commit signing) reads only
    /// `SSH_AUTH_SOCK`, not `IdentityAgent`.
    static let shellExport = "export SSH_AUTH_SOCK=\"$HOME/\(PassStoreAgentNames.socketDirectoryName)/\(PassStoreAgentNames.socketName)\""
}

/// The Settings pane for terminal access and the SSH agent.
///
/// - **Turning on is confirmed in the app** (F7). A switch asks first, then records the
///   confirmation in `TerminalAccessConsent` (the keychain) and sets the flag. A flag set some
///   other way (`defaults write`) stays without effect, and the pane offers to confirm it.
/// - **Offering a key, or allowing its 10-minute window, asks for Touch ID** (or the login
///   password), #51's follow-up 5. Withdrawing a key or going back to asking every time does
///   not. The same holds for the password fallback: turning it on asks, turning it off does not.
/// - **Keys are listed only while the vault is unlocked**; the list follows the lock state.
@MainActor
@Observable
final class TerminalAccessSettingsViewModel {
    enum CopyTarget: Equatable {
        case installCommand
        case sshConfig
        case shellExport
    }

    struct KeyRow: Identifiable, Equatable {
        var id: String { fingerprint }
        let title: String
        let fingerprint: String
        let keyType: String
        let approval: SSHKeyApproval?
    }

    /// The feature whose confirmation is on screen.
    var pendingConfirmation: TerminalAccessFeature?
    /// The last thing that went wrong, for the pane to show.
    var message: String?
    private(set) var keys: [KeyRow] = []
    private(set) var copied: CopyTarget?
    /// The key whose change waits for Touch ID.
    private(set) var authenticatingKey: String?
    /// The password fallback's change waits for Touch ID.
    private(set) var isAuthenticatingFallback = false
    private(set) var consent = TerminalAccessConsent()
    /// The keys can be listed only from an unlocked vault.
    private(set) var isVaultUnlocked = false

    let installation: TerminalToolInstallation

    @ObservationIgnored let settings: AppSettingsStore
    @ObservationIgnored private let controller: TerminalAccessController
    @ObservationIgnored private let makeKeyring: () -> SSHAgentKeyring
    @ObservationIgnored private let authenticator: any ApprovalAuthenticating
    @ObservationIgnored private let copyText: (String) -> Void
    @ObservationIgnored private let openLoginItemsPane: () -> Void
    @ObservationIgnored private let lockState: () -> VaultLockState
    @ObservationIgnored private var copiedReset: Task<Void, Never>?

    init(
        settings: AppSettingsStore,
        controller: TerminalAccessController,
        makeKeyring: @escaping () -> SSHAgentKeyring,
        authenticator: any ApprovalAuthenticating,
        installation: TerminalToolInstallation,
        copyText: @escaping (String) -> Void,
        openLoginItems: @escaping () -> Void,
        lockState: @escaping () -> VaultLockState
    ) {
        self.settings = settings
        self.controller = controller
        self.makeKeyring = makeKeyring
        self.authenticator = authenticator
        self.installation = installation
        self.copyText = copyText
        self.openLoginItemsPane = openLoginItems
        self.lockState = lockState
        observeLockState()
    }

    static func live(container: AppContainer) -> TerminalAccessSettingsViewModel {
        let controller = container.terminalAccess
        let vault = LiveVaultAccessReader(sessionManager: container.sessionManager, itemRepository: container.itemRepository)
        return TerminalAccessSettingsViewModel(
            settings: container.settings,
            controller: controller,
            makeKeyring: { SSHAgentKeyring(vault: vault, settings: controller.sshKeySettings) },
            authenticator: LocalAuthenticationApprovalAuthenticator(),
            installation: .make(
                bundlePath: Bundle.main.bundleURL.resolvingSymlinksInPath().path,
                homeDirectory: TerminalAccessController.realHomeDirectory()
            ),
            copyText: { text in
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            },
            openLoginItems: { SMAppService.openSystemSettingsLoginItems() },
            lockState: { [sessionManager = container.sessionManager] in sessionManager.lockState }
        )
    }

    /// Reads the confirmation and the keys again (the pane appeared, the vault locked or
    /// unlocked, or something changed).
    func reload() {
        consent = controller.consent.load()
        isVaultUnlocked = lockState() == .unlocked
        keys = isVaultUnlocked ? makeKeyring().availableKeys().map { key in
            KeyRow(title: key.title, fingerprint: key.publicKey.fingerprint, keyType: key.publicKey.type.rawValue, approval: key.approval)
        } : []
    }

    /// Reloads whenever the vault locks or unlocks, for as long as this model lives.
    private func observeLockState() {
        withObservationTracking {
            _ = lockState()
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                self?.reload()
                self?.observeLockState()
            }
        }
    }

    // MARK: Features

    /// On and confirmed: what actually runs.
    func isOn(_ feature: TerminalAccessFeature) -> Bool {
        flag(feature) && consent.isConfirmed(feature)
    }

    /// The flag is on, but not by the owner in Settings: it has no effect until confirmed.
    func needsConfirmation(_ feature: TerminalAccessFeature) -> Bool {
        flag(feature) && !consent.isConfirmed(feature)
    }

    /// The switch: turning on asks first; turning off is immediate.
    func setOn(_ isOn: Bool, _ feature: TerminalAccessFeature) {
        message = nil
        if isOn {
            pendingConfirmation = feature
        } else {
            turnOff(feature)
        }
    }

    /// The owner said yes in the confirmation.
    func confirm() {
        guard let feature = pendingConfirmation else { return }
        pendingConfirmation = nil
        do {
            try controller.consent.update { $0.confirmedFeatures.insert(feature) }
        } catch {
            message = error.localizedDescription
            return
        }
        setFlag(true, feature)
        consent = controller.consent.load()
        controller.refresh()
    }

    func cancelConfirmation() {
        pendingConfirmation = nil
    }

    /// A flag set outside Settings: the owner turns it back off.
    func turnOffUnconfirmed(_ feature: TerminalAccessFeature) {
        message = nil
        turnOff(feature)
    }

    private func turnOff(_ feature: TerminalAccessFeature) {
        // The flag first: even if the keychain refuses the change, the feature is off.
        setFlag(false, feature)
        do {
            try controller.consent.update { $0.confirmedFeatures.remove(feature) }
        } catch {
            message = error.localizedDescription
        }
        consent = controller.consent.load()
        controller.refresh()
    }

    private func flag(_ feature: TerminalAccessFeature) -> Bool {
        switch feature {
        case .terminalAccess: settings.terminalAccessEnabled
        case .sshAgent: settings.sshAgentEnabled
        }
    }

    private func setFlag(_ value: Bool, _ feature: TerminalAccessFeature) {
        switch feature {
        case .terminalAccess: settings.terminalAccessEnabled = value
        case .sshAgent: settings.sshAgentEnabled = value
        }
    }

    // MARK: PassStore Agent

    var agentStatus: TerminalAgentStatusPresentation {
        .make(controller.agentStatus)
    }

    /// The warning Settings shows when PassStore Agent found its SSH socket replaced.
    static let socketReplacedWarning = "The SSH agent socket was replaced by another program. ssh may be talking to that program instead of PassStore: don't approve SSH requests you did not expect. To take it back, find out what replaced it, delete ~/.passstore/agent.sock, then turn the SSH agent off and on again."

    var sshSocketWarning: String? {
        controller.isSSHSocketReplaced && isOn(.sshAgent) ? Self.socketReplacedWarning : nil
    }

    var isAgentWanted: Bool {
        isOn(.terminalAccess) || isOn(.sshAgent)
    }

    func openLoginItems() {
        openLoginItemsPane()
    }

    func recheckAgent() {
        controller.recheckRegistration()
    }

    // MARK: SSH keys

    /// Offering a key, or allowing a window where it asked every time, needs the owner.
    static func needsAuthentication(from current: SSHKeyApproval?, to new: SSHKeyApproval?) -> Bool {
        switch (current, new) {
        case (_, nil): false
        case (nil, _?): true
        case (.everySignature?, .tenMinuteWindow?): true
        case (.everySignature?, .everySignature?), (.tenMinuteWindow?, _?): false
        }
    }

    func setApproval(_ approval: SSHKeyApproval?, for key: KeyRow) async {
        guard authenticatingKey == nil else { return }
        // What is stored now, not what the row showed when it was drawn: the row can be stale.
        let current = controller.sshKeySettings.approval(forFingerprint: key.fingerprint)
        guard approval != current else { return reload() }
        message = nil
        if Self.needsAuthentication(from: current, to: approval) {
            authenticatingKey = key.id
            let result = await authenticator.authenticate(
                reason: Self.authenticationReason(approval, title: key.title),
                // A choice made in Settings by the owner: the login password is always enough.
                allowsPasswordFallback: true
            )
            authenticatingKey = nil
            switch result {
            case .success: break
            case .cancelled: return
            case let .failed(reason), let .unavailable(reason):
                message = reason
                return
            }
        }
        do {
            try controller.sshKeySettings.setApproval(approval, forFingerprint: key.fingerprint)
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    // MARK: Password fallback

    var allowsPasswordFallback: Bool { consent.allowsPasswordFallback }

    /// Turning the fallback on lets the login password approve requests: it asks for Touch ID
    /// (or the password) first. Turning it off asks nothing.
    func setPasswordFallback(_ allows: Bool) async {
        guard !isAuthenticatingFallback else { return }
        let current = controller.consent.load().allowsPasswordFallback
        guard allows != current else { return reload() }
        message = nil
        if allows {
            isAuthenticatingFallback = true
            let result = await authenticator.authenticate(
                reason: "let your login password approve terminal and SSH requests",
                allowsPasswordFallback: true
            )
            isAuthenticatingFallback = false
            switch result {
            case .success: break
            case .cancelled: return
            case let .failed(reason), let .unavailable(reason):
                message = reason
                return
            }
        }
        do {
            try controller.consent.update { $0.allowsPasswordFallback = allows }
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    /// Completes "PassStore is trying to …" in the Touch ID sheet.
    static func authenticationReason(_ approval: SSHKeyApproval?, title: String) -> String {
        approval == .tenMinuteWindow
            ? "allow 10-minute SSH approvals for “\(title)”"
            : "offer “\(title)” to SSH clients"
    }

    // MARK: Copying

    func copy(_ target: CopyTarget) {
        let text: String
        switch target {
        case .installCommand:
            guard case let .command(command) = installation else { return }
            text = command
        case .sshConfig: text = SSHClientSnippet.sshConfig
        case .shellExport: text = SSHClientSnippet.shellExport
        }
        copyText(text)
        copied = target
        copiedReset?.cancel()
        copiedReset = Task { [weak self] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled else { return }
            self?.copied = nil
        }
    }
}
