#if !PASSSTORE_APP_STORE
import Foundation
import Testing
@testable import PassStore

/// The update coordinator decides when PassStore shows its own "update available" notice instead
/// of Sparkle's window, and when it may post a system notification. These drive it with a fake
/// updater and a fake notification centre: nothing here touches Sparkle's feed, the real
/// notification centre or the app's activation.
@MainActor
struct UpdateNoticeTests {

    @MainActor
    final class FakeUpdater: PassStoreUpdaterControlling {
        var automaticallyChecksForUpdates: Bool
        private(set) var checks = 0

        init(automaticallyChecksForUpdates: Bool = true) {
            self.automaticallyChecksForUpdates = automaticallyChecksForUpdates
        }

        func checkForUpdates() { checks += 1 }
    }

    @MainActor
    final class FakeNotifier: PassStoreUpdateNotifying {
        var onActivate: (() -> Void)?
        var currentPermission: PassStoreUpdateNotificationPermission
        private(set) var permissionRequests = 0
        private(set) var posted: [String] = []
        private(set) var removed: [String] = []

        init(permission: PassStoreUpdateNotificationPermission) {
            currentPermission = permission
        }

        func permission() async -> PassStoreUpdateNotificationPermission { currentPermission }

        func requestPermission() async -> Bool {
            permissionRequests += 1
            currentPermission = .allowed
            return true
        }

        func post(identifier: String, body: String) async -> Bool {
            posted.append(identifier)
            return true
        }

        func removeNotifications(withIdentifier identifier: String) {
            removed.append(identifier)
        }
    }

    private struct Harness {
        let coordinator: PassStoreSparkleCoordinator
        let updater: FakeUpdater
        let notifier: FakeNotifier
        let startedWith: () -> Bool?
        let activations: () -> Int
        let notifierCreated: () -> Bool
    }

    private func makeHarness(
        startingUpdater: Bool = true,
        automaticChecks: Bool = true,
        permission: PassStoreUpdateNotificationPermission = .allowed
    ) -> Harness {
        let defaults = UserDefaults(suiteName: "UpdateNotice-\(UUID().uuidString)")!
        let updater = FakeUpdater(automaticallyChecksForUpdates: automaticChecks)
        let notifier = FakeNotifier(permission: permission)
        var startedWith: Bool?
        var activations = 0
        var notifierCreated = false
        let coordinator = PassStoreSparkleCoordinator(
            defaults: defaults,
            makeUpdater: { start, _ in startedWith = start; return updater },
            makeNotifier: { notifierCreated = true; return notifier },
            activateApp: { activations += 1 }
        )
        coordinator.bootstrapUpdater(startingUpdater: startingUpdater)
        return Harness(
            coordinator: coordinator,
            updater: updater,
            notifier: notifier,
            startedWith: { startedWith },
            activations: { activations },
            notifierCreated: { notifierCreated }
        )
    }

    private func update(_ version: String, informationOnly: Bool = false) -> PassStoreAvailableUpdate {
        PassStoreAvailableUpdate(version: version, displayVersion: "1.\(version)", isInformationOnly: informationOnly)
    }

    // MARK: Gentle reminders

    @Test func aScheduledUpdateSetsTheNoticeAndNotifiesOncePerVersion() async {
        let h = makeHarness(permission: .allowed)

        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value
        #expect(h.coordinator.availableUpdate == update("50"))
        #expect(h.notifier.posted == ["PassStore.update.50"])

        // The same version again, even after the session ended and a later check found it, does
        // not post a second notification.
        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value
        h.coordinator.handleUpdateSessionFinished()
        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value
        #expect(h.notifier.posted == ["PassStore.update.50"])

        await h.coordinator.handleWillShowUpdate(update("51"), appShowsUpdate: true)?.value
        #expect(h.notifier.posted == ["PassStore.update.50", "PassStore.update.51"])
    }

    @Test(arguments: [PassStoreUpdateNotificationPermission.notRequested, .denied])
    func withoutPermissionTheNoticeShowsButNothingIsPostedOrAsked(
        permission: PassStoreUpdateNotificationPermission
    ) async {
        let h = makeHarness(permission: permission)

        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value

        #expect(h.coordinator.availableUpdate == update("50"))
        #expect(h.notifier.posted.isEmpty)
        #expect(h.notifier.permissionRequests == 0)
    }

    @Test func permissionIsOnlyRequestedFromTheExplicitClick() async {
        let h = makeHarness(permission: .notRequested)

        await h.coordinator.refreshSettingsState()
        #expect(h.coordinator.notificationPermission == .notRequested)
        #expect(h.notifier.permissionRequests == 0)

        await h.coordinator.requestNotificationPermission()
        #expect(h.notifier.permissionRequests == 1)
        #expect(h.coordinator.notificationPermission == .allowed)

        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value
        #expect(h.notifier.posted == ["PassStore.update.50"])
    }

    @Test func aCriticalUpdateKeepsSparklesWindowAndPostsNothing() async {
        let h = makeHarness(permission: .allowed)

        #expect(h.coordinator.sparkleShouldShowScheduledUpdate(isCritical: true))
        #expect(!h.coordinator.sparkleShouldShowScheduledUpdate(isCritical: false))

        // Sparkle shows it itself, so the app only mirrors it in the notice.
        let task = h.coordinator.handleWillShowUpdate(update("60"), appShowsUpdate: false)
        await task?.value
        #expect(task == nil)
        #expect(h.coordinator.availableUpdate == update("60"))
        #expect(h.notifier.posted.isEmpty)
    }

    // MARK: Clearing the notice

    @Test func aLaterCheckWithNoUpdateClearsTheNotice() {
        let h = makeHarness()

        h.coordinator.handleFoundUpdate(update("50"))
        #expect(h.coordinator.availableUpdate == update("50"))

        h.coordinator.handleNoUpdateFound()
        #expect(h.coordinator.availableUpdate == nil)
    }

    @Test func endingTheUpdateSessionClearsTheNoticeAndItsNotification() async {
        let h = makeHarness(permission: .allowed)
        await h.coordinator.handleWillShowUpdate(update("50"), appShowsUpdate: true)?.value

        h.coordinator.handleUpdateSessionFinished()

        #expect(h.coordinator.availableUpdate == nil)
        #expect(h.notifier.removed == ["PassStore.update.50"])
    }

    @Test func aNotificationClickOnlyOpensSparklesCheck() {
        let h = makeHarness()

        h.notifier.onActivate?()

        #expect(h.updater.checks == 1)
        #expect(h.activations() == 1)
    }

    // MARK: Automatic checks setting

    @Test func theToggleReflectsAndSetsSparklesOwnSetting() {
        let h = makeHarness(automaticChecks: true)
        #expect(h.coordinator.automaticallyChecksForUpdates)

        h.coordinator.automaticallyChecksForUpdates = false
        #expect(!h.updater.automaticallyChecksForUpdates)
        #expect(!h.coordinator.automaticallyChecksForUpdates)

        // Check Now still works with automatic checks off.
        h.coordinator.presentUpdateCheck()
        #expect(h.updater.checks == 1)

        h.coordinator.automaticallyChecksForUpdates = true
        #expect(h.updater.automaticallyChecksForUpdates)
    }

    @Test func theToggleFollowsAChangeMadeOutsideTheApp() async {
        let h = makeHarness(automaticChecks: true)

        h.updater.automaticallyChecksForUpdates = false
        await h.coordinator.refreshSettingsState()

        #expect(!h.coordinator.automaticallyChecksForUpdates)
    }

    @Test func aTestInstanceKeepsTheUpdaterOff() {
        #expect(!PassStoreSparkleCoordinator.startsUpdater(arguments: ["PassStore", "--uitesting"], environment: [:]))
        #expect(!PassStoreSparkleCoordinator.startsUpdater(
            arguments: ["PassStore"],
            environment: ["XCTestConfigurationFilePath": "/tmp/config.xctestconfiguration"]
        ))
        #expect(PassStoreSparkleCoordinator.startsUpdater(arguments: ["PassStore"], environment: [:]))

        let h = makeHarness(startingUpdater: false, automaticChecks: true)
        #expect(h.startedWith() == false)
        #expect(!h.notifierCreated())
        // Sparkle's stored preference says yes, but nothing is checking, so the status says off
        // and the toggle cannot change it.
        #expect(!h.coordinator.automaticallyChecksForUpdates)
        h.coordinator.automaticallyChecksForUpdates = false
        #expect(h.updater.automaticallyChecksForUpdates)
    }
}
#endif
