import Foundation
import Testing
@testable import PassStore

/// Settings is a window of its own rather than a sheet on the main window. These pin what it may
/// show as the vault locks and during setup, that every entry point opens it on the right tab,
/// and that it keeps the item commands, the list's keys and alerts to the window they belong to.
@MainActor
struct SettingsWindowTests {

    private func makeContainer(_ label: String, createsVault: Bool = true) -> AppContainer {
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "SettingsWindow-\(label)-\(UUID().uuidString)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
        if createsVault {
            container.sessionManager.createVaultSynchronously(password: "test-password")
        }
        return container
    }

    private func itemDraft(_ title: String) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.type = .generic
        draft.fieldDrafts = [
            FieldDraft(key: "token", label: "Token", value: "tok-\(title)", kind: .secret, isSensitive: true, isMasked: true)
        ]
        return draft
    }

    // MARK: - Lock and setup

    @Test func panesAreShownOnlyWhileTheVaultIsOpenAndSetupIsOver() {
        let viewModel = VaultViewModel(container: makeContainer("Availability"))
        #expect(viewModel.settingsAvailability == .available)

        viewModel.isOnboardingPresented = true
        #expect(viewModel.settingsAvailability == .setupRequired)
        viewModel.isOnboardingPresented = false

        viewModel.container.sessionManager.lock()
        #expect(viewModel.settingsAvailability == .locked)
    }

    /// A vault that does not exist yet is setup, whatever the onboarding flag says — Settings was
    /// never meant to reach a vault before there is one.
    @Test func withoutAVaultSettingsWaitsForSetup() {
        let viewModel = VaultViewModel(container: makeContainer("NoVault", createsVault: false))
        #expect(viewModel.container.sessionManager.lockState == .setupRequired)
        #expect(viewModel.settingsAvailability == .setupRequired)
    }

    /// Locking swaps the panes for the placeholder, and the panes come back rebuilt: they are
    /// keyed on the lock generation, so a sheet a pane had open (change password, sharing key,
    /// erase) and the draft it held are gone, as they were when the old sheet was dismissed.
    @Test func lockingTakesThePanesAndAnythingTheyPresentedAway() {
        let container = makeContainer("Lock")
        let viewModel = VaultViewModel(container: container)
        viewModel.settingsTab = .data
        viewModel.settingsWindowKeyStatusChanged(isKey: true)
        viewModel.presentFailure("Couldn’t Move Vault", message: "The folder is read-only.")
        let generationBefore = viewModel.lockGeneration

        container.sessionManager.lock()

        #expect(viewModel.settingsAvailability == .locked)
        #expect(viewModel.lockGeneration != generationBefore)
        // An alert a pane raised does not survive the lock either.
        #expect(viewModel.alertMessage == nil)

        #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        #expect(viewModel.settingsAvailability == .available)
        // Only the tab is remembered, which says nothing about the vault.
        #expect(viewModel.settingsTab == .data)
    }

    // MARK: - Entry points

    @Test func everyEntryPointOpensTheWindowOnTheRequestedTab() {
        let viewModel = VaultViewModel(container: makeContainer("EntryPoints"))
        var opened = 0
        viewModel.opensSettingsWindow = { opened += 1 }

        viewModel.presentSettings(.templates)
        #expect(opened == 1)
        #expect(viewModel.settingsTab == .templates)

        // The app menu's Settings… and the menu bar panel ask for no tab: Settings opens where
        // it was left.
        viewModel.presentSettings()
        #expect(opened == 2)
        #expect(viewModel.settingsTab == .templates)

        // The command palette's "Settings…" row.
        viewModel.presentCommandPalette()
        let entry = viewModel.makeCommandPaletteEntries().first { $0.id == "cmd.settings" }
        #expect(entry?.isEnabled == true)
        entry?.perform()
        #expect(opened == 3)
        #expect(!viewModel.isCommandPalettePresented)
    }

    // MARK: - Settings in front

    /// Typing in a Settings field must not reach the vault: with Settings the window in front, the
    /// item commands — and the shortcuts and palette rows built on them — stand down.
    @Test func itemCommandsStandDownWhileSettingsIsTheKeyWindow() throws {
        let container = makeContainer("Commands")
        let item = try container.itemRepository.saveItem(itemDraft("Stripe"))
        let viewModel = VaultViewModel(container: container)
        viewModel.select(viewModel.items.first { $0.id == item.id })
        #expect(viewModel.canPerform(.moveToRecentlyDeleted))

        viewModel.settingsWindowKeyStatusChanged(isKey: true)
        for command in ItemCommand.allCases {
            #expect(!viewModel.canPerform(command))
        }
        #expect(!viewModel.editSelectionFromKeyboard())
        viewModel.perform(.moveToRecentlyDeleted)
        #expect(viewModel.items.contains { $0.id == item.id })

        // Clicking back into the main window makes it key again.
        viewModel.settingsWindowKeyStatusChanged(isKey: false)
        #expect(viewModel.canPerform(.moveToRecentlyDeleted))

        // Closing Settings counts the same.
        viewModel.settingsWindowKeyStatusChanged(isKey: true)
        viewModel.settingsWindowDidClose()
        #expect(viewModel.canPerform(.moveToRecentlyDeleted))
    }

    /// An error raised from a pane is shown on the Settings window, not on a main window that may
    /// be behind it or closed; one raised from the main window stays there.
    @Test func alertsAreShownOnTheWindowInFront() {
        let viewModel = VaultViewModel(container: makeContainer("Alerts"))

        viewModel.alertMessage = "From the main window."
        #expect(!viewModel.alertPresentsInSettings)
        viewModel.alertMessage = nil

        viewModel.settingsWindowKeyStatusChanged(isKey: true)
        viewModel.presentFailure("Couldn’t Move Vault", message: "The folder is read-only.")
        #expect(viewModel.alertPresentsInSettings)
        #expect(viewModel.alertTitle == "Couldn’t Move Vault")

        // Settings closed with the alert still up: it moves to the main window, never lost.
        viewModel.settingsWindowDidClose()
        #expect(viewModel.alertMessage != nil)
        #expect(!viewModel.alertPresentsInSettings)
    }
}
