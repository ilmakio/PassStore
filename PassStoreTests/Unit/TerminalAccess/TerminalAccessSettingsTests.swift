import Foundation
import PassStoreAgentCore
import Security
import SSHAgentCore
import Testing
@testable import PassStore

/// Settings › Terminal: the confirmation gate (F7), the status wording (F5), per-key SSH
/// choices behind Touch ID (#51 follow-up 5), the install command and the snippets.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(3)))
struct TerminalAccessSettingsTests {
    /// A view model over an in-memory container, with no PassStore Agent and no socket.
    @MainActor
    final class Fixture {
        let container: AppContainer
        let defaults: UserDefaults
        let consent: InMemoryTerminalAccessConsentStore
        let controller: TerminalAccessController
        let authenticator: FakeAuthenticator
        let model: TerminalAccessSettingsViewModel
        var copied: [String] = []
        var loginItemsOpened = 0

        init(installation: TerminalToolInstallation = .command("'/Applications/PassStore.app/Contents/Helpers/passstore' install")) {
            let defaults = UserDefaults(suiteName: "PassStoreTerminalSettingsTests-\(UUID().uuidString)")!
            let consent = InMemoryTerminalAccessConsentStore()
            let authenticator = FakeAuthenticator()
            self.defaults = defaults
            self.consent = consent
            self.authenticator = authenticator
            container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
            container.sessionManager.createVaultSynchronously(password: "test-password-1")
            controller = TerminalAccessController(
                settings: container.settings,
                sessionManager: container.sessionManager,
                itemRepository: container.itemRepository,
                clipboard: container.clipboard,
                makeSetup: { .failure(.needsSandboxContainer) },
                makePresenter: { RecordingPresenter() },
                makeAuthenticator: { FakeAuthenticator() },
                describer: FixedDescriber(),
                readSessionState: { SystemSessionState() },
                consent: consent
            )
            model = Self.model(container: container, controller: controller, authenticator: authenticator, installation: installation)
            model.reload()
        }

        static func model(
            container: AppContainer,
            controller: TerminalAccessController,
            authenticator: FakeAuthenticator,
            installation: TerminalToolInstallation,
            fixture: Fixture? = nil
        ) -> TerminalAccessSettingsViewModel {
            let vault = LiveVaultAccessReader(sessionManager: container.sessionManager, itemRepository: container.itemRepository)
            return TerminalAccessSettingsViewModel(
                settings: container.settings,
                controller: controller,
                makeKeyring: { SSHAgentKeyring(vault: vault, settings: controller.sshKeySettings) },
                authenticator: authenticator,
                installation: installation,
                copyText: { [weak fixture] in fixture?.copied.append($0) },
                openLoginItems: { [weak fixture] in fixture?.loginItemsOpened += 1 }
            )
        }

        /// A Key Pair item holding a new Ed25519 key, not offered.
        @discardableResult
        func addKey(title: String) throws -> SSHPublicKey {
            let values = KeyPairItemContent.values(consuming: try KeyPairGenerator.generate(.ed25519, comment: "test@example.test"))
            var draft = SecretItemDraft(
                title: title, type: .keyPair, workspaceID: nil, environment: .preset(.local),
                notes: "", tags: [], isFavorite: false, fieldDrafts: []
            )
            draft.templateID = KeyPairItemFields.template.id
            KeyPairItemContent.apply(values, to: &draft)
            _ = try container.itemRepository.saveItem(draft)
            model.reload()
            return try SSHPublicKey(openSSHString: values.publicKey)
        }

        func row(_ publicKey: SSHPublicKey) throws -> TerminalAccessSettingsViewModel.KeyRow {
            try #require(model.keys.first { $0.fingerprint == publicKey.fingerprint })
        }

        isolated deinit {
            controller.shutdown()
        }
    }

    // MARK: Confirmation gate (F7)

    /// `defaults write` of both flags, with nothing confirmed: launchd is never asked.
    @Test func aFlagSetOutsideSettingsRegistersNothing() async throws {
        let fixture = try TerminalAccessAgentTests.Fixture(confirmed: [])
        fixture.container.settings.terminalAccessEnabled = true
        fixture.container.settings.sshAgentEnabled = true
        fixture.controller.refresh()
        await fixture.controller.registrationSettled()

        #expect(fixture.controller.agentStatus == .off)
        #expect(fixture.controller.xpcServer == nil)
        #expect(fixture.controller.agentLink == nil)
        #expect(fixture.managersMade == 0)
        #expect(fixture.sshManager.managersMade == 0)
    }

    /// The switch asks first; only "Turn On" registers the agent. Turning off unregisters it
    /// and withdraws the confirmation, so the flag alone cannot bring it back.
    @Test func turningOnRegistersOnlyAfterTheOwnerConfirms() async throws {
        let fixture = try TerminalAccessAgentTests.Fixture(confirmed: [])
        let model = Fixture.model(
            container: fixture.container, controller: fixture.controller,
            authenticator: FakeAuthenticator(), installation: .moveToApplications
        )
        model.reload()

        model.setOn(true, .terminalAccess)
        #expect(model.pendingConfirmation == .terminalAccess)
        #expect(!fixture.container.settings.terminalAccessEnabled)
        #expect(!model.isOn(.terminalAccess))
        await fixture.controller.registrationSettled()
        #expect(fixture.managersMade == 0)

        model.confirm()
        #expect(model.pendingConfirmation == nil)
        #expect(fixture.container.settings.terminalAccessEnabled)
        #expect(fixture.consent.load().isConfirmed(.terminalAccess))
        #expect(model.isOn(.terminalAccess))
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register"])

        model.setOn(false, .terminalAccess)
        #expect(!fixture.container.settings.terminalAccessEnabled)
        #expect(!fixture.consent.load().isConfirmed(.terminalAccess))
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister"])

        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister"])
    }

    @Test func cancellingLeavesTheFeatureOff() {
        let fixture = Fixture()
        fixture.model.setOn(true, .sshAgent)
        fixture.model.cancelConfirmation()

        #expect(fixture.model.pendingConfirmation == nil)
        #expect(!fixture.container.settings.sshAgentEnabled)
        #expect(fixture.consent.load().confirmedFeatures.isEmpty)
    }

    @Test func aFlagSetOutsideSettingsAsksToBeConfirmed() {
        let fixture = Fixture()
        fixture.container.settings.sshAgentEnabled = true
        fixture.model.reload()

        #expect(fixture.model.needsConfirmation(.sshAgent))
        #expect(!fixture.model.isOn(.sshAgent))
        #expect(!fixture.model.isAgentWanted)
        #expect(fixture.controller.effectiveFlags() == (false, false))

        fixture.model.setOn(true, .sshAgent)
        fixture.model.confirm()
        #expect(!fixture.model.needsConfirmation(.sshAgent))
        #expect(fixture.model.isOn(.sshAgent))
        #expect(fixture.controller.effectiveFlags() == (false, true))
    }

    @Test func aConfirmationTheKeychainRefusesLeavesTheFlagOff() {
        let fixture = Fixture()
        fixture.consent.failsToSave = true
        fixture.model.setOn(true, .terminalAccess)
        fixture.model.confirm()

        #expect(!fixture.container.settings.terminalAccessEnabled)
        #expect(!fixture.model.isOn(.terminalAccess))
        #expect(fixture.model.message == TerminalAccessConsentError.keychain(errSecMissingEntitlement).errorDescription)
    }

    @Test func confirmingOneFeatureDoesNotConfirmTheOther() {
        let fixture = Fixture()
        fixture.model.setOn(true, .terminalAccess)
        fixture.model.confirm()
        fixture.container.settings.sshAgentEnabled = true
        fixture.model.reload()

        #expect(fixture.model.isOn(.terminalAccess))
        #expect(fixture.model.needsConfirmation(.sshAgent))
        #expect(fixture.controller.effectiveFlags() == (true, false))
    }

    // MARK: Status (F5)

    @Test func statusWording() {
        typealias P = TerminalAgentStatusPresentation
        #expect(P.make(.off).title == "Not registered")
        #expect(P.make(.unavailable("Terminal access needs a signed build of PassStore.")) == P(
            title: "Unavailable", detail: "Terminal access needs a signed build of PassStore.", tone: .warning
        ))

        let approval = P.make(.active(registration: .requiresApproval, link: .connecting))
        #expect(approval.title == "Needs your approval")
        #expect(approval.offersLoginItems)
        #expect(approval.detail.contains("System Settings › General › Login Items"))

        let running = P.make(.active(registration: .enabled, link: .registered))
        #expect(running.title == "Running")
        #expect(running.tone == .success)
        #expect(!running.offersLoginItems)

        // An agent registered earlier answers before launchd does.
        #expect(P.make(.active(registration: .checking, link: .registered)).title == "Running")
        #expect(P.make(.active(registration: .checking, link: .connecting)).title == "Checking…")
        #expect(P.make(.active(registration: .enabled, link: .connecting)).title == "Connecting…")

        let failed = P.make(.active(registration: .failed("Operation not permitted"), link: .connecting))
        #expect(failed.detail == "Operation not permitted")
        #expect(failed.offersLoginItems)

        #expect(P.make(.active(registration: .registeredByAnotherCopy, link: .otherBuild)).title == "Registered by another copy")
        #expect(P.make(.active(registration: .enabled, link: .agentUnavailable)).title == "Not answering")
        #expect(P.make(.active(registration: .enabled, link: .otherBuild)).title == "Another version")
        #expect(P.make(.active(registration: .enabled, link: .unsupportedProtocol)).title == "Another version")
        #expect(P.make(.active(registration: .enabled, link: .anotherInstanceRegistered)).title == "In use by another PassStore")
    }

    /// F5: a refused peer is also what an unreachable code-signing service looks like, so the
    /// wording does not claim an impostor.
    @Test func anUnverifiedAgentIsWordedNeutrally() {
        let status = TerminalAgentStatusPresentation.make(.active(registration: .enabled, link: .impostor))
        #expect(status.title == "Could not be verified")
        #expect(status.tone == .warning)
        #expect(status.detail.contains("Another program may be using its name, or macOS could not check signatures"))
        #expect(!status.detail.lowercased().contains("impostor"))
    }

    @Test func openLoginItemsGoesThrough() {
        let fixture = Fixture()
        let model = Fixture.model(
            container: fixture.container, controller: fixture.controller,
            authenticator: fixture.authenticator, installation: .moveToApplications, fixture: fixture
        )
        model.openLoginItems()
        #expect(fixture.loginItemsOpened == 1)
    }

    // MARK: SSH keys (#51 follow-up 5)

    @Test func whichChangesNeedTouchID() {
        typealias M = TerminalAccessSettingsViewModel
        #expect(M.needsAuthentication(from: nil, to: .everySignature))
        #expect(M.needsAuthentication(from: nil, to: .tenMinuteWindow))
        #expect(M.needsAuthentication(from: .everySignature, to: .tenMinuteWindow))
        #expect(!M.needsAuthentication(from: .tenMinuteWindow, to: .everySignature))
        #expect(!M.needsAuthentication(from: .everySignature, to: nil))
        #expect(!M.needsAuthentication(from: .tenMinuteWindow, to: nil))
        #expect(!M.needsAuthentication(from: nil, to: nil))
    }

    @Test func keysAreListedEvenWhenNotOffered() throws {
        let fixture = Fixture()
        let key = try fixture.addKey(title: "Deploy")
        let row = try fixture.row(key)
        #expect(row.title == "Deploy")
        #expect(row.approval == nil)
        #expect(row.keyType == "ssh-ed25519")
        let keyring = SSHAgentKeyring(
            vault: LiveVaultAccessReader(sessionManager: fixture.container.sessionManager, itemRepository: fixture.container.itemRepository),
            settings: fixture.controller.sshKeySettings
        )
        #expect(keyring.offeredKeys().isEmpty)
    }

    @Test func offeringAKeyAsksForTouchIDFirst() async throws {
        let fixture = Fixture()
        let key = try fixture.addKey(title: "Deploy")

        await fixture.model.setApproval(.everySignature, for: try fixture.row(key))
        #expect(fixture.authenticator.calls.count == 1)
        #expect(fixture.authenticator.calls.first?.reason == "offer “Deploy” to SSH clients")
        #expect(fixture.authenticator.calls.first?.allowsPasswordFallback == true)
        #expect(fixture.consent.load().sshKeys == [key.fingerprint: .everySignature])
        #expect(try fixture.row(key).approval == .everySignature)

        await fixture.model.setApproval(.tenMinuteWindow, for: try fixture.row(key))
        #expect(fixture.authenticator.calls.count == 2)
        #expect(fixture.authenticator.calls.last?.reason == "allow 10-minute SSH approvals for “Deploy”")
        #expect(try fixture.row(key).approval == .tenMinuteWindow)

        // Lowering asks nothing.
        await fixture.model.setApproval(.everySignature, for: try fixture.row(key))
        await fixture.model.setApproval(nil, for: try fixture.row(key))
        #expect(fixture.authenticator.calls.count == 2)
        #expect(fixture.consent.load().sshKeys.isEmpty)
    }

    @Test func aCancelledOrFailedTouchIDChangesNothing() async throws {
        let fixture = Fixture()
        let key = try fixture.addKey(title: "Deploy")
        fixture.authenticator.results = [.cancelled, .failed("Touch ID failed."), .unavailable("No Touch ID.")]

        await fixture.model.setApproval(.everySignature, for: try fixture.row(key))
        #expect(fixture.model.message == nil)
        await fixture.model.setApproval(.everySignature, for: try fixture.row(key))
        #expect(fixture.model.message == "Touch ID failed.")
        await fixture.model.setApproval(.tenMinuteWindow, for: try fixture.row(key))
        #expect(fixture.model.message == "No Touch ID.")

        #expect(fixture.consent.load().sshKeys.isEmpty)
        #expect(try fixture.row(key).approval == nil)
    }

    /// Opting a key in with `defaults write`, as #51 documented for labs, no longer works.
    @Test func keysOptedInThroughDefaultsAreNotOffered() throws {
        let fixture = Fixture()
        let key = try fixture.addKey(title: "Deploy")
        fixture.defaults.set([key.fingerprint: "everySignature"], forKey: "sshAgent.keys")
        fixture.model.reload()

        #expect(fixture.controller.sshKeySettings.approval(forFingerprint: key.fingerprint) == nil)
        #expect(try fixture.row(key).approval == nil)
    }

    // MARK: Install command and snippets

    @Test func theInstallCommandIsOfferedFromTheApplicationsFolders() {
        #expect(TerminalToolInstallation.make(bundlePath: "/Applications/PassStore.app", homeDirectory: "/Users/a") == .command(
            "'/Applications/PassStore.app/Contents/Helpers/passstore' install"
        ))
        #expect(TerminalToolInstallation.make(bundlePath: "/Users/a/Applications/PassStore.app", homeDirectory: "/Users/a") == .command(
            "'/Users/a/Applications/PassStore.app/Contents/Helpers/passstore' install"
        ))
        #expect(TerminalToolInstallation.make(bundlePath: "/Users/a/Downloads/PassStore.app", homeDirectory: "/Users/a") == .moveToApplications)
        #expect(TerminalToolInstallation.make(bundlePath: "/Volumes/PassStore/PassStore.app", homeDirectory: "/Users/a") == .moveToApplications)
        #expect(TerminalToolInstallation.make(
            bundlePath: "/private/var/folders/x/AppTranslocation/1234/d/Applications/PassStore.app", homeDirectory: "/Users/a"
        ) == .moveToApplications)
        #expect(TerminalToolInstallation.make(bundlePath: "/Users/b/Applications/PassStore.app", homeDirectory: "/Users/a") == .moveToApplications)
    }

    @Test func theInstallCommandQuotesThePath() {
        #expect(TerminalToolInstallation.make(bundlePath: "/Applications/Pass Store's.app", homeDirectory: nil) == .command(
            #"'/Applications/Pass Store'\''s.app/Contents/Helpers/passstore' install"#
        ))
    }

    @Test func snippets() {
        #expect(SSHClientSnippet.sshConfig == "Host *\n    IdentityAgent ~/.passstore/agent.sock")
        #expect(SSHClientSnippet.shellExport == #"export SSH_AUTH_SOCK="$HOME/.passstore/agent.sock""#)
    }

    @Test func copyingPutsTheTextOnThePasteboard() {
        let fixture = Fixture()
        let model = Fixture.model(
            container: fixture.container, controller: fixture.controller, authenticator: fixture.authenticator,
            installation: .command("'/Applications/PassStore.app/Contents/Helpers/passstore' install"), fixture: fixture
        )
        model.copy(.installCommand)
        model.copy(.sshConfig)
        model.copy(.shellExport)
        #expect(fixture.copied == [
            "'/Applications/PassStore.app/Contents/Helpers/passstore' install",
            SSHClientSnippet.sshConfig,
            SSHClientSnippet.shellExport,
        ])
        #expect(model.copied == .shellExport)

        let elsewhere = Fixture.model(
            container: fixture.container, controller: fixture.controller, authenticator: fixture.authenticator,
            installation: .moveToApplications, fixture: fixture
        )
        elsewhere.copy(.installCommand)
        #expect(fixture.copied.count == 3)
    }
}
