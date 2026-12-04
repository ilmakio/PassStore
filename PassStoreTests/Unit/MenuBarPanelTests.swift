import Foundation
import Testing
@testable import PassStore

/// The menu bar panel lists favourites and recently used items, opens the command palette and
/// locks — and never holds a value, and never lists a title while the vault is not open.
@MainActor
struct MenuBarPanelTests {

    // MARK: - Harness

    private func makeContainer(
        _ pasteboard: PrivatePasteboard? = nil,
        label: String = #function
    ) -> AppContainer {
        let pasteboard = pasteboard ?? PrivatePasteboard()
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "MenuBarPanel-\(label)-\(UUID().uuidString)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore(),
            pasteboard: pasteboard
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        return container
    }

    private static let secretValue = "example-menu-secret-value"

    @discardableResult
    private func addItem(
        _ title: String,
        favorite: Bool = false,
        usedMinutesAgo: Int? = nil,
        archived: Bool = false,
        in viewModel: VaultViewModel
    ) throws -> SecretItemEntity {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.isFavorite = favorite
        draft.isArchived = archived
        draft.fieldDrafts = [
            FieldDraft(key: "username", label: "Username", value: "deploy", kind: .text, isSensitive: false, sortOrder: 0),
            FieldDraft(key: "token", label: "Token", value: Self.secretValue, kind: .secret, isSensitive: true, isMasked: true, sortOrder: 1)
        ]
        viewModel.saveItem(draft)
        let item = try #require(viewModel.items.first { $0.title == title })
        // Saving a new item stamps it as used just now; each test says when it was really used.
        item.lastAccessedAt = usedMinutesAgo.map { Date().addingTimeInterval(TimeInterval(-$0 * 60)) }
        return item
    }

    /// Every string reachable from `value`, however deeply nested.
    private func strings(in value: Any) -> [String] {
        if let string = value as? String { return [string] }
        return Mirror(reflecting: value).children.flatMap { strings(in: $0.value) }
    }

    // MARK: - Sections and caps

    @Test func favoritesAreCappedAndRecentHoldsTheNewestNonFavourites() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        for index in 0..<10 {
            try addItem("Favourite \(index)", favorite: true, usedMinutesAgo: index, in: viewModel)
        }
        for index in 0..<7 {
            try addItem("Used \(index)", usedMinutesAgo: index, in: viewModel)
        }
        try addItem("Never Used", in: viewModel)
        try addItem("Archived And Used", usedMinutesAgo: 0, archived: true, in: viewModel)

        #expect(menu.favoriteEntries.count == MenuBarViewModel.quickItemLimit)
        #expect(menu.recentEntries.map(\.title) == (0..<MenuBarViewModel.recentItemLimit).map { "Used \($0)" })
    }

    @Test func aFavouriteIsNeverRepeatedUnderRecent() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        // Used more recently than anything else, and still only listed once.
        try addItem("Pinned", favorite: true, usedMinutesAgo: 0, in: viewModel)
        try addItem("Ordinary", usedMinutesAgo: 5, in: viewModel)

        #expect(menu.favoriteEntries.map(\.title) == ["Pinned"])
        #expect(menu.recentEntries.map(\.title) == ["Ordinary"])
    }

    @Test func recentRowsOfferTheSameFieldsAsFavourites() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        let item = try addItem("Ordinary", usedMinutesAgo: 1, in: viewModel)

        let entry = try #require(menu.recentEntries.first)
        #expect(entry.id == item.id)
        #expect(entry.fields == menu.quickFieldEntries(for: item))
        #expect(entry.fields.map(\.label) == ["Username", "Token"])
    }

    // MARK: - No plaintext

    @Test func noRowModelHoldsAValue() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        try addItem("Pinned", favorite: true, in: viewModel)
        try addItem("Ordinary", usedMinutesAgo: 1, in: viewModel)

        let entries = menu.favoriteEntries + menu.recentEntries
        #expect(entries.count == 2)
        for entry in entries {
            let reachable = strings(in: entry)
            #expect(!reachable.contains(Self.secretValue))
            #expect(!reachable.contains("deploy"))
        }
    }

    // MARK: - Locked

    @Test func nothingIsListedWhileLocked() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        try addItem("Pinned", favorite: true, in: viewModel)
        try addItem("Ordinary", usedMinutesAgo: 1, in: viewModel)

        container.sessionManager.lock()

        #expect(menu.favoriteEntries.isEmpty)
        #expect(menu.recentEntries.isEmpty)
        #expect(menu.quickItems.isEmpty)
        #expect(menu.recentItems.isEmpty)
        #expect(menu.lockedEntry != nil)
    }

    /// A menu built while unlocked and clicked after the lock copies nothing — Recent included.
    @Test func aCopyFromRecentAfterALockDoesNothing() throws {
        let pasteboard = PrivatePasteboard()
        let container = makeContainer(pasteboard)
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        try addItem("Ordinary", usedMinutesAgo: 1, in: viewModel)
        let entry = try #require(menu.recentEntries.first)
        let field = try #require(entry.fields.first { $0.label == "Token" })

        container.sessionManager.lock()
        let changeCount = pasteboard.changeCount
        menu.copy(fieldID: field.id, fromItemID: entry.id)

        #expect(pasteboard.changeCount == changeCount)
        #expect(pasteboard.string == nil)
    }

    @Test func lockedWithTouchIDAvailableOffersTouchID() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        container.sessionManager.lock()
        container.settings.biometricsEnabled = true
        container.sessionManager.isBiometricAvailable = true

        #expect(menu.lockedEntry == .unlockWithTouchID)
    }

    @Test func lockedWithoutTouchIDOffersToOpenTheWindow() throws {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        container.sessionManager.lock()
        container.sessionManager.isBiometricAvailable = false
        #expect(menu.lockedEntry == .openToUnlock)

        // Hardware that could, with the setting turned off, is the same as no Touch ID.
        container.settings.biometricsEnabled = false
        container.sessionManager.isBiometricAvailable = true
        #expect(menu.lockedEntry == .openToUnlock)
    }

    @Test func aVaultThatIsNotSetUpOffersSetupAndNothingElse() {
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "MenuBarPanel-setup-\(UUID().uuidString)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: true),
            encryptedVaultStore: InMemoryEncryptedVaultStore(),
            pasteboard: PrivatePasteboard()
        )
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        #expect(container.sessionManager.lockState == .setupRequired)
        #expect(menu.lockedEntry == .openToSetUp)
        #expect(!menu.canOpenCommandPalette)
        #expect(!menu.canLock)
        #expect(menu.favoriteEntries.isEmpty)
    }

    // MARK: - Commands

    @Test func unlockedOffersThePaletteAndLock() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        #expect(menu.lockedEntry == nil)
        #expect(menu.canOpenCommandPalette)
        #expect(menu.canLock)
    }

    @Test func openingThePaletteBringsTheWindowAndPresentsIt() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        var windowRequests = 0

        menu.openCommandPalette(presentingMainWindow: { windowRequests += 1 }, schedule: { $0() })

        #expect(windowRequests == 1)
        #expect(viewModel.isCommandPalettePresented)
    }

    @Test func thePaletteIsNotOfferedWhileLocked() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        container.sessionManager.lock()
        var windowRequests = 0

        #expect(!menu.canOpenCommandPalette)
        #expect(!menu.canLock)
        menu.openCommandPalette(presentingMainWindow: { windowRequests += 1 }, schedule: { $0() })

        #expect(windowRequests == 0)
        #expect(!viewModel.isCommandPalettePresented)
    }

    @Test func thePaletteIsNotOfferedDuringSetup() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        viewModel.isOnboardingPresented = true

        #expect(!menu.canOpenCommandPalette)
        menu.openCommandPalette(presentingMainWindow: {}, schedule: { $0() })
        #expect(!viewModel.isCommandPalettePresented)
    }

    /// The vault locks between the click and the deferred presentation: nothing is presented.
    @Test func aLockBeforeThePaletteAppearsCancelsIt() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)
        var deferred: (@MainActor () -> Void)?

        menu.openCommandPalette(presentingMainWindow: {}, schedule: { deferred = $0 })
        container.sessionManager.lock()
        deferred?()

        #expect(!viewModel.isCommandPalettePresented)
    }

    @Test func lockFromTheMenuLocks() {
        let container = makeContainer()
        let viewModel = VaultViewModel(container: container)
        let menu = MenuBarViewModel(vault: viewModel)

        menu.lock()

        #expect(container.sessionManager.lockState == .locked)
        #expect(!menu.canLock)
    }
}
