#if !PASSSTORE_APP_STORE
import AppKit
import Foundation
import Observation
import Sparkle
@preconcurrency import UserNotifications

/// The update found by Sparkle, reduced to the values the app needs to display in its own UI.
struct PassStoreAvailableUpdate: Equatable, Sendable {
    let version: String
    let displayVersion: String
    let isInformationOnly: Bool
}

/// Owns Sparkle for direct-download builds and publishes update state to SwiftUI.
///
/// Sparkle's standard UI remains responsible for the actual download, verification and install.
/// This coordinator only adds a gentle reminder around it, so a scheduled background check does
/// not interrupt somebody who is using the vault. Define PASSSTORE_APP_STORE for App Store builds
/// to strip Sparkle and all direct-download update UI.
@MainActor
@Observable
final class PassStoreSparkleCoordinator: NSObject, SPUUpdaterDelegate, SPUStandardUserDriverDelegate, UNUserNotificationCenterDelegate {
    static let shared = PassStoreSparkleCoordinator()

    private(set) var availableUpdate: PassStoreAvailableUpdate?
    private(set) var lastUpdateCheckDate: Date?
    private(set) var automaticChecksEnabled = false

    private var updaterController: SPUStandardUpdaterController?
    private let notificationCenter = UNUserNotificationCenter.current()
    private let notifiedVersionKey = "PassStore.lastNotifiedUpdateVersion"

    private override init() {
        super.init()
    }

    static var isEnabled: Bool { shared.isEnabled }

    var isEnabled: Bool { updaterController != nil }

    static func bootstrap(automaticChecks: Bool) {
        shared.bootstrapUpdater(automaticChecks: automaticChecks)
    }

    private func bootstrapUpdater(automaticChecks: Bool) {
        guard updaterController == nil else { return }
        automaticChecksEnabled = automaticChecks
        notificationCenter.delegate = self
        updaterController = SPUStandardUpdaterController(
            startingUpdater: automaticChecks,
            updaterDelegate: self,
            userDriverDelegate: self
        )
    }

    static func checkForUpdates() {
        shared.presentUpdateCheck()
    }

    /// Brings Sparkle's standard update window into focus. The window owns the download,
    /// signature verification and install confirmation, including informational-only updates.
    func presentUpdateCheck() {
        guard let updaterController else { return }
        NSApp.activate(ignoringOtherApps: true)
        updaterController.checkForUpdates(nil)
    }

    // MARK: SPUUpdaterDelegate

    func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
        publishAvailableUpdate(from: item)
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater, error: Error) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
    }

    func updater(
        _ updater: SPUUpdater,
        didFinishUpdateCycleFor updateCheck: SPUUpdateCheck,
        error: Error?
    ) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? lastUpdateCheckDate ?? .now
    }

    func updater(
        _ updater: SPUUpdater,
        userDidMake choice: SPUUserUpdateChoice,
        forUpdate updateItem: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        switch choice {
        case .install, .skip:
            availableUpdate = nil
            removeNotification(forVersion: updateItem.versionString)
        case .dismiss:
            // Keep the in-app reminder visible. Sparkle may show the update again later and the
            // user should not have to remember where the manual menu item lives in the meantime.
            break
        @unknown default:
            break
        }
    }

    func updater(_ updater: SPUUpdater, willInstallUpdate item: SUAppcastItem) {
        availableUpdate = nil
        removeNotification(forVersion: item.versionString)
    }

    // MARK: Gentle scheduled reminders

    /// Scheduled checks are surfaced by the app's banner/notification. User-initiated checks
    /// still use Sparkle's standard, explicit update window.
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem,
        andInImmediateFocus immediateFocus: Bool
    ) -> Bool {
        // Critical updates keep Sparkle's immediate native alert. Everything else is a gentle
        // reminder that the user can open when ready.
        update.isCriticalUpdate
    }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool,
        forUpdate update: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        // This also covers an already-downloaded update that Sparkle surfaces without a fresh
        // didFindValidUpdate callback.
        publishAvailableUpdate(from: update)
    }

    func standardUserDriverDidReceiveUserAttention(forUpdate update: SUAppcastItem) {
        removeNotification(forVersion: update.versionString)
    }

    // MARK: Notification bridge

    private func publishAvailableUpdate(from item: SUAppcastItem) {
        let update = PassStoreAvailableUpdate(
            version: item.versionString,
            displayVersion: item.displayVersionString,
            isInformationOnly: item.isInformationOnlyUpdate
        )
        let shouldNotify = availableUpdate?.version != update.version
        availableUpdate = update

        if shouldNotify {
            postNotification(for: update)
        }
    }

    private func postNotification(for update: PassStoreAvailableUpdate) {
        guard UserDefaults.standard.string(forKey: notifiedVersionKey) != update.version else { return }

        let content = UNMutableNotificationContent()
        content.title = "PassStore"
        content.body = update.isInformationOnly
            ? "PassStore \(update.displayVersion) is available. Open PassStore to learn more."
            : "PassStore \(update.displayVersion) is available. Click to download and install it."
        content.sound = .default
        content.userInfo = ["kind": "passstore.update", "version": update.version]

        let request = UNNotificationRequest(
            identifier: notificationIdentifier(forVersion: update.version),
            content: content,
            trigger: nil
        )

        notificationCenter.requestAuthorization(options: [.alert, .sound]) { [notificationCenter, notifiedVersionKey] granted, _ in
            guard granted else { return }
            notificationCenter.add(request) { error in
                guard error == nil else { return }
                UserDefaults.standard.set(update.version, forKey: notifiedVersionKey)
            }
        }
    }

    private func notificationIdentifier(forVersion version: String) -> String {
        "PassStore.update.\(version)"
    }

    private func removeNotification(forVersion version: String) {
        let identifier = notificationIdentifier(forVersion: version)
        notificationCenter.removeDeliveredNotifications(withIdentifiers: [identifier])
        notificationCenter.removePendingNotificationRequests(withIdentifiers: [identifier])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        completionHandler()
        Task { @MainActor [weak self] in
            self?.presentUpdateCheck()
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}
#endif
