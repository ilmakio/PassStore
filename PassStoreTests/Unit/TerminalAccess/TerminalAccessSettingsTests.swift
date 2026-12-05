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
            // Format 2: the key list reads Key Pair items, which format 1 vaults gate off.
            container = FormatTestContainers.formatV2(defaults: defaults, password: "test-password-1", pasteboard: PrivatePasteboard())
            controller = TerminalAccessController(
                settings: container.settings,
                sessionManager: container.sessionManager,
                itemRepository: container.itemRepository,
                clipboard: container.clipboard,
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
                openLoginItems: { [weak fixture] in fixture?.loginItemsOpened += 1 },
                lockState: { [sessionManager = container.sessionManager] in sessionManager.lockState }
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

    /// A keychain that refuses to withdraw the confirmation: the switch still ends up off,
    /// and the flag alone does not bring the feature back.
    @Test func turningOffWhenTheKeychainRefusesLeavesTheFlagOff() {
        let fixture = Fixture()
        fixture.model.setOn(true, .terminalAccess)
        fixture.model.confirm()
        #expect(fixture.model.isOn(.terminalAccess))

        fixture.consent.failsToSave = true
        fixture.model.setOn(false, .terminalAccess)

        #expect(!fixture.container.settings.terminalAccessEnabled)
        #expect(!fixture.model.isOn(.terminalAccess))
        #expect(fixture.model.message == TerminalAccessConsentError.keychain(errSecMissingEntitlement).errorDescription)
        #expect(fixture.controller.effectiveFlags() == (false, false))
    }

    /// A flag set outside Settings can be turned back off from its note.
    @Test func aFlagSetOutsideSettingsCanBeTurnedOff() {
        let fixture = Fixture()
        fixture.container.settings.terminalAccessEnabled = true
        fixture.model.reload()
        #expect(fixture.model.needsConfirmation(.terminalAccess))

        fixture.model.turnOffUnconfirmed(.terminalAccess)

        #expect(!fixture.container.settings.terminalAccessEnabled)
        #expect(!fixture.model.needsConfirmation(.terminalAccess))
        #expect(fixture.consent.load().confirmedFeatures.isEmpty)
    }

    // MARK: Erase Vault forgets the confirmations (S1)

    /// The container's own wiring: resetting the settings (what Erase Vault does) empties the
    /// keychain record, so a flag written afterwards counts for nothing.
    @Test func resettingTheSettingsForgetsTheConsent() throws {
        let defaults = UserDefaults(suiteName: "PassStoreTerminalSettingsTests-\(UUID().uuidString)")!
        let container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
        let controller = container.terminalAccess
        try controller.consent.update {
            $0.confirmedFeatures = [.terminalAccess, .sshAgent]
            $0.sshKeys = ["SHA256:abc": .tenMinuteWindow]
            $0.allowsPasswordFallback = false
        }
        container.settings.terminalAccessEnabled = true
        container.settings.sshAgentEnabled = true
        #expect(controller.effectiveFlags() == (true, true))

        container.settings.resetToDefaults()

        #expect(controller.consent.load() == TerminalAccessConsent())
        #expect(!container.settings.terminalAccessEnabled && !container.settings.sshAgentEnabled)
        container.settings.terminalAccessEnabled = true
        container.settings.sshAgentEnabled = true
        #expect(controller.effectiveFlags() == (false, false))
    }

    @Test func erasingTheVaultForgetsTheConsent() throws {
        let defaults = UserDefaults(suiteName: "PassStoreTerminalSettingsTests-\(UUID().uuidString)")!
        let container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())
        container.sessionManager.createVaultSynchronously(password: "test-password-1")
        let controller = container.terminalAccess
        try controller.consent.update {
            $0.confirmedFeatures = [.terminalAccess, .sshAgent]
            $0.sshKeys = ["SHA256:abc": .everySignature]
        }
        container.settings.sshAgentEnabled = true

        try container.sessionManager.resetVaultDestroyingAllData()

        #expect(controller.consent.load() == TerminalAccessConsent())
        #expect(!container.settings.sshAgentEnabled)
        container.settings.sshAgentEnabled = true
        #expect(controller.effectiveFlags() == (false, false))
    }

    /// With launchd in the loop: after a reset, and after Erase Vault, `defaults write` of the
    /// flags registers nothing.
    @Test(arguments: [false, true])
    func afterAnEraseAFlagWrittenLaterRegistersNothing(_ throughErase: Bool) async throws {
        let fixture = try TerminalAccessAgentTests.Fixture()
        let controller = fixture.controller
        // This fixture's controller stands in for the container's own.
        fixture.container.settings.onResetToDefaults = { [weak controller] in controller?.forgetConsent() }
        fixture.container.settings.terminalAccessEnabled = true
        fixture.controller.refresh()
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register"])

        if throughErase {
            try fixture.container.sessionManager.resetVaultDestroyingAllData()
        } else {
            fixture.container.settings.resetToDefaults()
        }
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister"])
        #expect(fixture.consent.load() == TerminalAccessConsent())

        fixture.container.settings.terminalAccessEnabled = true
        fixture.container.settings.sshAgentEnabled = true
        fixture.controller.refresh()
        await fixture.controller.registrationSettled()
        #expect(fixture.manager.calls == ["register", "unregister"])
        #expect(!fixture.sshManager.calls.contains("register"))
    }

    /// A record the keychain will not delete is overwritten with an empty one.
    @Test func aConsentThatCannotBeDeletedIsEmptied() throws {
        let fixture = Fixture()
        try fixture.consent.update { $0.confirmedFeatures = [.sshAgent] }
        fixture.consent.failsToErase = true

        fixture.controller.forgetConsent()

        #expect(fixture.consent.stored == TerminalAccessConsent())
    }

    // MARK: Reading the record (N1)

    /// A record from a later version: an unknown approval or feature drops that entry only.
    @Test func aRecordWithUnknownValuesKeepsTheRest() throws {
        let json = #"{"confirmedFeatures":["sshAgent","futureFeature"],"sshKeys":{"SHA256:a":"everySignature","SHA256:b":"fiveMinutes"}}"#
        let consent = try KeychainTerminalAccessConsentStore.decode(Data(json.utf8))
        #expect(consent.confirmedFeatures == [.sshAgent])
        #expect(consent.sshKeys == ["SHA256:a": .everySignature])
        #expect(consent.allowsPasswordFallback)

        let written = try JSONEncoder().encode(TerminalAccessConsent(confirmedFeatures: [.terminalAccess], sshKeys: ["SHA256:c": .tenMinuteWindow], allowsPasswordFallback: false))
        #expect(try KeychainTerminalAccessConsentStore.decode(written) == TerminalAccessConsent(
            confirmedFeatures: [.terminalAccess], sshKeys: ["SHA256:c": .tenMinuteWindow], allowsPasswordFallback: false
        ))
        #expect(throws: TerminalAccessConsentError.unreadable) { try KeychainTerminalAccessConsentStore.decode(Data("[]".utf8)) }
    }

    /// A record that cannot be read just now is never replaced by a change: the keys and
    /// confirmations in it survive, and the change is refused.
    @Test func aChangeIsRefusedWhenTheRecordCannotBeRead() throws {
        let fixture = Fixture()
        let kept = TerminalAccessConsent(confirmedFeatures: [.terminalAccess], sshKeys: ["SHA256:a": .everySignature])
        try fixture.consent.save(kept)
        fixture.consent.failsToRead = true

        #expect(throws: TerminalAccessConsentError.self) { try fixture.consent.update { $0.confirmedFeatures.insert(.sshAgent) } }
        fixture.model.setOn(true, .sshAgent)
        fixture.model.confirm()

        #expect(fixture.consent.stored == kept)
        #expect(!fixture.container.settings.sshAgentEnabled)
        #expect(fixture.model.message != nil)
        // Decisions fail closed meanwhile, the password fallback included (security review
        // of #62, Low 1).
        #expect(fixture.consent.load() == TerminalAccessConsent.unreadable)
        #expect(!fixture.consent.load().allowsPasswordFallback)
        #expect(fixture.consent.load().confirmedFeatures.isEmpty && fixture.consent.load().sshKeys.isEmpty)
    }

    /// Low 1: no record yet is the documented first-run default (the fallback on); only a
    /// record that cannot be read fails closed.
    @Test func noRecordYetKeepsTheFirstRunDefault() {
        let store = InMemoryTerminalAccessConsentStore()
        #expect(store.load().allowsPasswordFallback)
        store.failsToRead = true
        #expect(!store.load().allowsPasswordFallback)
    }

    /// Settings no longer keeps the old defaults keys: they are removed on first load.
    @Test func theOldDefaultsKeysAreRemovedAndOnlyANarrowingIsKept() {
        let defaults = UserDefaults(suiteName: "PassStoreTerminalSettingsTests-\(UUID().uuidString)")!
        defaults.set(["SHA256:a": "everySignature"], forKey: AppSettingsStore.LegacyKeys.sshAgentKeys)
        defaults.set(false, forKey: AppSettingsStore.LegacyKeys.terminalAccessAllowsPasswordFallback)

        let container = AppContainer(inMemory: true, defaults: defaults, pasteboard: PrivatePasteboard())

        #expect(defaults.object(forKey: AppSettingsStore.LegacyKeys.sshAgentKeys) == nil)
        #expect(defaults.object(forKey: AppSettingsStore.LegacyKeys.terminalAccessAllowsPasswordFallback) == nil)
        #expect(container.terminalAccess.consent.load() == TerminalAccessConsent(allowsPasswordFallback: false))

        let widened = UserDefaults(suiteName: "PassStoreTerminalSettingsTests-\(UUID().uuidString)")!
        widened.set(true, forKey: AppSettingsStore.LegacyKeys.terminalAccessAllowsPasswordFallback)
        let other = AppContainer(inMemory: true, defaults: widened, pasteboard: PrivatePasteboard())
        #expect(other.terminalAccess.consent.load() == TerminalAccessConsent())
    }

    // MARK: Password fallback (N4)

    @Test func turningOnThePasswordFallbackAsksFirst() async throws {
        let fixture = Fixture()
        try fixture.consent.update { $0.allowsPasswordFallback = false }
        fixture.model.reload()
        fixture.authenticator.results = [.cancelled]

        await fixture.model.setPasswordFallback(true)
        #expect(fixture.authenticator.calls.count == 1)
        #expect(!fixture.consent.load().allowsPasswordFallback)

        await fixture.model.setPasswordFallback(true)
        #expect(fixture.authenticator.calls.count == 2)
        #expect(fixture.consent.load().allowsPasswordFallback)
        #expect(fixture.model.allowsPasswordFallback)

        // Narrowing asks nothing.
        await fixture.model.setPasswordFallback(false)
        #expect(fixture.authenticator.calls.count == 2)
        #expect(!fixture.consent.load().allowsPasswordFallback)
    }

    // MARK: Locked vault (F1)

    @Test func keysFollowTheLockState() async throws {
        let fixture = Fixture()
        try fixture.addKey(title: "Deploy")
        #expect(fixture.model.isVaultUnlocked)
        #expect(fixture.model.keys.count == 1)

        fixture.container.sessionManager.lock()
        #expect(await eventually { !fixture.model.isVaultUnlocked })
        #expect(fixture.model.keys.isEmpty)

        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password-1"))
        #expect(await eventually { fixture.model.isVaultUnlocked && fixture.model.keys.count == 1 })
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
        // Until launchd answers, nothing is claimed about Login Items.
        #expect(!P.make(.active(registration: .checking, link: .registered)).detail.contains("Login Items"))
        #expect(running.detail.contains("Login Items"))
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

    /// The row on screen is stale (the key was withdrawn meanwhile): choosing "every
    /// signature" from it is an offer, so it asks for Touch ID.
    @Test func aStaleRowCannotSkipTouchID() async throws {
        let fixture = Fixture()
        let key = try fixture.addKey(title: "Deploy")
        try fixture.controller.sshKeySettings.setApproval(.tenMinuteWindow, forFingerprint: key.fingerprint)
        fixture.model.reload()
        let stale = try fixture.row(key)
        try fixture.controller.sshKeySettings.setApproval(nil, forFingerprint: key.fingerprint)

        await fixture.model.setApproval(.everySignature, for: stale)

        #expect(fixture.authenticator.calls.count == 1)
        #expect(fixture.authenticator.calls.first?.reason == "offer “Deploy” to SSH clients")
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
