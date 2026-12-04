import Foundation
import Testing
@testable import PassStore

/// Searching past the edge of the current view, and coming back to the same place after a lock.
@MainActor
struct SearchScopeAndLockPlaceTests {
    private struct Fixture {
        let container: AppContainer
        let viewModel: VaultViewModel
        let defaults: UserDefaults
        let acmeID: UUID
        let betaID: UUID
    }

    /// Two workspaces. "Stripe" matches one live item in each, one archived and one in the trash.
    private func makeFixture(_ label: String) throws -> Fixture {
        let defaults = UserDefaults(suiteName: "SearchScope-\(label)-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        let viewModel = VaultViewModel(container: container)
        let acme = try #require(viewModel.createWorkspace(WorkspaceDraft(
            name: "Acme",
            icon: "server.rack",
            colorHex: "#4A7AFF",
            notes: "",
            environments: [
                WorkspaceEnvironment(name: "Dev", kind: .dev, sortOrder: 0),
                WorkspaceEnvironment(name: "Prod", kind: .prod, sortOrder: 1)
            ]
        )))
        let beta = try #require(viewModel.createWorkspace(WorkspaceDraft(
            name: "Beta",
            icon: "shippingbox",
            colorHex: "#4A7AFF",
            notes: ""
        )))
        let entries: [(String, SecretItemType, UUID, EnvironmentValue, [String], Bool)] = [
            ("Stripe live key", .generic, acme.id, .preset(.prod), ["billing"], false),
            ("Stripe test key", .generic, beta.id, .preset(.dev), ["billing"], false),
            ("Stripe archived key", .generic, beta.id, .preset(.dev), [], true),
            ("Stripe trashed key", .generic, acme.id, .preset(.dev), [], false),
            ("Postgres", .database, acme.id, .preset(.dev), ["db"], false)
        ]
        for (title, type, workspaceID, environment, tags, isArchived) in entries {
            _ = try container.itemRepository.saveItem(SecretItemDraft(
                title: title,
                type: type,
                workspaceID: workspaceID,
                environment: environment,
                notes: "",
                tags: tags,
                isFavorite: false,
                isArchived: isArchived,
                fieldDrafts: [
                    FieldDraft(key: "token", label: "Token", value: "v-\(title)", kind: .secret, isSensitive: true, sortOrder: 0)
                ],
                templateID: nil
            ))
        }
        let trashed = try #require(try container.itemRepository.fetchAll(includeArchived: true)
            .first { $0.title == "Stripe trashed key" })
        try container.itemRepository.trashItem(trashed)
        viewModel.reload()
        return Fixture(container: container, viewModel: viewModel, defaults: defaults, acmeID: acme.id, betaID: beta.id)
    }

    private func item(_ title: String, in viewModel: VaultViewModel) throws -> SecretItemEntity {
        try #require(viewModel.items.first { $0.title == title })
    }

    /// What the AppView does when the session reports `.unlocked`.
    private func lockAndUnlock(_ fixture: Fixture) {
        fixture.container.sessionManager.lock()
        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        fixture.viewModel.reload()
    }

    // MARK: - Search beyond the current view

    @Test func aScopedSearchCountsTheMatchesItIsHidingAndWidensKeepingTheQuery() throws {
        let fixture = try makeFixture("Widen")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.searchText = "stripe"
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe live key"])
        // The Beta one; never the archived or the trashed one.
        #expect(viewModel.searchMatchesOutsideView == 1)

        viewModel.searchAllItems()

        #expect(viewModel.selectedDestination == .library(.allItems))
        #expect(viewModel.searchText == "stripe")
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe live key", "Stripe test key"])
        #expect(viewModel.searchMatchesOutsideView == 0)
    }

    @Test func noMatchesHereButSomeElsewhereIsReported() throws {
        let fixture = try makeFixture("EmptyHere")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspace(fixture.betaID))
        viewModel.searchText = "postgres"
        #expect(viewModel.filteredItems.isEmpty)
        #expect(viewModel.searchMatchesOutsideView == 1)
    }

    @Test func noMatchesAnywhereReportsNothingElsewhere() throws {
        let fixture = try makeFixture("Nowhere")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.searchText = "kubernetes"
        #expect(viewModel.filteredItems.isEmpty)
        #expect(viewModel.searchMatchesOutsideView == 0)

        // A query that only matches archived or deleted items is not "elsewhere" either.
        viewModel.searchText = "archived"
        #expect(viewModel.searchMatchesOutsideView == 0)
        viewModel.searchText = "trashed"
        #expect(viewModel.searchMatchesOutsideView == 0)
    }

    @Test func unscopedSearchOffersNothingMore() throws {
        let fixture = try makeFixture("Unscoped")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.library(.allItems))
        viewModel.searchText = "stripe"
        #expect(!viewModel.isSearchScopedToView)
        #expect(viewModel.searchMatchesOutsideView == 0)

        // Nothing typed: nothing to count, wherever you are.
        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.searchText = "  "
        #expect(viewModel.searchMatchesOutsideView == 0)
    }

    @Test func archivedAndRecentlyDeletedOnlyEverPointAtAllItems() throws {
        let fixture = try makeFixture("ArchiveTrash")
        let viewModel = fixture.viewModel
        viewModel.searchText = "stripe"

        viewModel.selectDestination(.library(.archived))
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe archived key"])
        #expect(viewModel.searchMatchesOutsideView == 2)

        viewModel.selectDestination(.library(.recentlyDeleted))
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe trashed key"])
        #expect(viewModel.searchMatchesOutsideView == 2)

        viewModel.searchAllItems()
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe live key", "Stripe test key"])
    }

    @Test func tagEnvironmentAndTypeFiltersAreScopesToo() throws {
        let fixture = try makeFixture("Filters")
        let viewModel = fixture.viewModel
        viewModel.searchText = "stripe"

        // Both live Stripe keys carry the tag: nothing is hiding.
        viewModel.selectDestination(.tag("billing"))
        #expect(viewModel.filteredItems.count == 2)
        #expect(viewModel.searchMatchesOutsideView == 0)

        viewModel.selectDestination(.environment("Prod"))
        #expect(viewModel.filteredItems.map(\.title) == ["Stripe live key"])
        #expect(viewModel.searchMatchesOutsideView == 1)

        viewModel.selectDestination(.workspaceEnvironment(fixture.acmeID, "Prod"))
        #expect(viewModel.searchMatchesOutsideView == 1)

        // A type filter in All Items scopes the search as much as a destination does, and
        // widening drops it.
        viewModel.selectDestination(.library(.allItems))
        viewModel.setSelectedType(.database)
        #expect(viewModel.filteredItems.isEmpty)
        #expect(viewModel.searchMatchesOutsideView == 2)
        viewModel.searchAllItems()
        #expect(viewModel.selectedType == nil)
        #expect(viewModel.searchText == "stripe")
        #expect(viewModel.filteredItems.count == 2)
    }

    @Test func theCountFollowsTheVaultAndTheQuery() throws {
        let fixture = try makeFixture("Fresh")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.searchText = "stripe"
        #expect(viewModel.searchMatchesOutsideView == 1)

        viewModel.archive(try item("Stripe test key", in: viewModel))
        #expect(viewModel.searchMatchesOutsideView == 0)

        viewModel.searchText = "postgres"
        #expect(viewModel.searchMatchesOutsideView == 0)
    }

    // MARK: - Keeping your place across a lock

    @Test func destinationSelectionTypeAndSortSurviveALock() throws {
        let fixture = try makeFixture("Place")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.setSelectedType(.database)
        let postgres = try item("Postgres", in: viewModel)
        viewModel.select(postgres)
        viewModel.sortOrder = .newestFirst

        fixture.container.sessionManager.lock()
        // While locked: nothing that names or shows an item.
        #expect(viewModel.items.isEmpty)
        #expect(viewModel.selectedItemID == nil)
        #expect(viewModel.selectedItem == nil)
        #expect(viewModel.selectedDestination == .library(.allItems))
        #expect(viewModel.filteredItems.isEmpty)

        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()

        #expect(viewModel.selectedDestination == .workspace(fixture.acmeID))
        #expect(viewModel.selectedType == .database)
        #expect(viewModel.selectedItemID == postgres.id)
        #expect(viewModel.selectedItem?.title == "Postgres")
        #expect(viewModel.sortOrder == .newestFirst)
    }

    @Test func searchMultiSelectionAndRevealDoNotSurviveALock() throws {
        let fixture = try makeFixture("Forgotten")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.tag("billing"))
        viewModel.searchText = "stripe"
        viewModel.toggleMultiSelect(try item("Stripe live key", in: viewModel))
        viewModel.toggleMultiSelect(try item("Stripe test key", in: viewModel))
        #expect(viewModel.isMultiSelecting)
        let generation = viewModel.lockGeneration

        fixture.container.sessionManager.lock()
        #expect(viewModel.searchText.isEmpty)
        #expect(viewModel.multiSelectedIDs.isEmpty)
        // Detail views are keyed on this, so a pinned reveal starts over.
        #expect(viewModel.lockGeneration != generation)

        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()

        #expect(viewModel.selectedDestination == .tag("billing"))
        #expect(viewModel.searchText.isEmpty)
        #expect(viewModel.multiSelectedIDs.isEmpty)
        #expect(!viewModel.isMultiSelecting)
    }

    @Test func anEnvironmentOfAWorkspaceIsPutBack() throws {
        let fixture = try makeFixture("Environment")
        let viewModel = fixture.viewModel

        viewModel.selectDestination(.workspaceEnvironment(fixture.acmeID, "Prod"))
        lockAndUnlock(fixture)
        #expect(viewModel.selectedDestination == .workspaceEnvironment(fixture.acmeID, "Prod"))

        viewModel.selectDestination(.environment("Dev"))
        lockAndUnlock(fixture)
        #expect(viewModel.selectedDestination == .environment("Dev"))
    }

    @Test func aSelectionThatWasTrashedMeanwhileFallsBack() throws {
        let fixture = try makeFixture("Trashed")
        let viewModel = fixture.viewModel
        viewModel.selectDestination(.workspace(fixture.acmeID))
        let live = try item("Stripe live key", in: viewModel)
        let liveID = live.id
        viewModel.select(live)

        fixture.container.sessionManager.lock()
        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        // The vault opened differently from how it was left, as when another copy changed it.
        let reopened = try #require(try fixture.container.itemRepository.fetchAll(includeArchived: true)
            .first { $0.id == liveID })
        try fixture.container.itemRepository.trashItem(reopened)
        viewModel.reload()

        #expect(viewModel.selectedDestination == .workspace(fixture.acmeID))
        #expect(viewModel.selectedItemID == nil)
        #expect(viewModel.selectedItem == nil)
    }

    @Test func aDestinationThatIsGoneFallsBackToAllItems() throws {
        let fixture = try makeFixture("Gone")
        let viewModel = fixture.viewModel
        viewModel.selectDestination(.workspace(fixture.betaID))

        fixture.container.sessionManager.lock()
        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        let beta = try #require(try fixture.container.workspaceRepository.fetchAll(includeArchived: false)
            .first { $0.id == fixture.betaID })
        try fixture.container.workspaceRepository.deleteWorkspace(beta)
        viewModel.reload()

        #expect(viewModel.selectedDestination == .library(.allItems))
    }

    @Test func aTagThatChangedMeanwhileFallsBackToAllItems() throws {
        let fixture = try makeFixture("TagGone")
        let viewModel = fixture.viewModel
        viewModel.selectDestination(.tag("db"))

        fixture.container.sessionManager.lock()
        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        // Remembered by position only, so a different set of tags is not trusted.
        _ = try fixture.container.itemRepository.saveItem(SecretItemDraft(
            title: "Redis",
            type: .generic,
            workspaceID: nil,
            environment: .preset(.dev),
            notes: "",
            tags: ["cache"],
            isFavorite: false,
            fieldDrafts: [],
            templateID: nil
        ))
        viewModel.reload()

        #expect(viewModel.selectedDestination == .library(.allItems))
    }

    /// Ids go to `UserDefaults`; names never do.
    @Test func onlyIdentifiersArePersisted() throws {
        let fixture = try makeFixture("Persisted")
        let viewModel = fixture.viewModel
        let postgres = try item("Postgres", in: viewModel)

        viewModel.selectDestination(.workspaceEnvironment(fixture.acmeID, "Dev"))
        viewModel.select(postgres)
        fixture.container.sessionManager.lock()
        #expect(fixture.container.settings.lastListDestinationToken == "workspace:\(fixture.acmeID.uuidString)")
        #expect(fixture.container.settings.lastSelectedItemID == postgres.id)

        #expect(fixture.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()
        viewModel.selectDestination(.tag("db"))
        fixture.container.sessionManager.lock()
        #expect(fixture.container.settings.lastListDestinationToken == nil)

        let stored = fixture.defaults.dictionaryRepresentation()
            .filter { $0.key.hasPrefix("settings.list.") }
            .compactMap { $0.value as? String }
        #expect(!stored.contains { $0.contains("db") || $0.contains("Dev") || $0.contains("Postgres") })
    }

    @Test func thePlaceIsRestoredOnTheNextLaunch() throws {
        let fixture = try makeFixture("Relaunch")
        let viewModel = fixture.viewModel
        let postgres = try item("Postgres", in: viewModel)
        viewModel.selectDestination(.workspace(fixture.acmeID))
        viewModel.select(postgres)
        viewModel.rememberPlace()

        // A fresh view model reads the same settings, as the next launch would.
        let relaunched = VaultViewModel(container: fixture.container)
        #expect(relaunched.selectedDestination == .workspace(fixture.acmeID))
        #expect(relaunched.selectedItemID == postgres.id)
    }

    @Test func erasingTheVaultForgetsThePlace() throws {
        let fixture = try makeFixture("Erase")
        fixture.viewModel.selectDestination(.workspace(fixture.acmeID))
        fixture.container.sessionManager.lock()

        try fixture.container.sessionManager.resetVaultDestroyingAllData()
        #expect(fixture.container.settings.lastListDestinationToken == nil)
        #expect(fixture.container.settings.lastSelectedItemID == nil)
    }
}
