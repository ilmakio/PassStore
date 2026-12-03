#if !PASSSTORE_APP_STORE
import AppKit
import Foundation
import Observation
import Sparkle
import UserNotifications

/// The update found by Sparkle, reduced to the values the app needs to display in its own UI.
///
/// Nothing here comes from the vault, so it is safe to show while the vault is locked.
struct PassStoreAvailableUpdate: Equatable, Sendable {
    let version: String
    let displayVersion: String
    let isInformationOnly: Bool
}

/// Whether PassStore may post a system notification when an update is found.
enum PassStoreUpdateNotificationPermission: Equatable, Sendable {
    /// Not looked up yet.
    case unknown
    /// macOS has never asked; only an explicit click in Settings asks.
    case notRequested
    case allowed
    case denied
}

/// The part of Sparkle's updater the coordinator drives, so tests can stand in for it.
@MainActor
protocol PassStoreUpdaterControlling: AnyObject {
    /// Sparkle's own setting, persisted by Sparkle.
    var automaticallyChecksForUpdates: Bool { get set }
    /// Opens Sparkle's standard update window (a user-initiated check).
    func checkForUpdates()
}

/// The part of the notification centre the coordinator uses, so tests never touch the real one.
@MainActor
protocol PassStoreUpdateNotifying: AnyObject {
    /// Called when the user clicks one of PassStore's notifications. The payload is ignored.
    var onActivate: (() -> Void)? { get set }
    func permission() async -> PassStoreUpdateNotificationPermission
    /// Shows the macOS permission prompt. Only ever called from an explicit click.
    func requestPermission() async -> Bool
    /// Returns whether the notification was handed to the system.
    func post(identifier: String, body: String) async -> Bool
    func removeNotifications(withIdentifier identifier: String)
}

/// Owns Sparkle for direct-download builds and publishes update state to SwiftUI.
///
/// Sparkle's standard UI remains responsible for the actual download, verification and install.
/// This coordinator only adds a gentle reminder around it, so a scheduled background check does
/// not interrupt somebody who is using the vault. Define PASSSTORE_APP_STORE for App Store builds
/// to strip Sparkle and all direct-download update UI.
@MainActor
@Observable
final class PassStoreSparkleCoordinator: NSObject, SPUUpdaterDelegate, SPUStandardUserDriverDelegate {
    static let shared = PassStoreSparkleCoordinator()

    private(set) var availableUpdate: PassStoreAvailableUpdate?
    private(set) var lastUpdateCheckDate: Date?
    private(set) var notificationPermission: PassStoreUpdateNotificationPermission = .unknown

    /// Whether the updater was started this launch. UI-test and unit-test hosts never start it.
    private(set) var isUpdaterRunning = false
    /// Last value read from Sparkle; the updater remains the source of truth.
    private var automaticChecksSetting = false

    @ObservationIgnored private var updater: PassStoreUpdaterControlling?
    @ObservationIgnored private var notifier: PassStoreUpdateNotifying?
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let makeUpdater: (_ startingUpdater: Bool, _ delegate: PassStoreSparkleCoordinator) -> PassStoreUpdaterControlling
    @ObservationIgnored private let makeNotifier: () -> PassStoreUpdateNotifying
    @ObservationIgnored private let activateApp: () -> Void
    private let notifiedVersionKey = "PassStore.lastNotifiedUpdateVersion"

    init(
        defaults: UserDefaults,
        makeUpdater: @escaping (_ startingUpdater: Bool, _ delegate: PassStoreSparkleCoordinator) -> PassStoreUpdaterControlling,
        makeNotifier: @escaping () -> PassStoreUpdateNotifying,
        activateApp: @escaping () -> Void
    ) {
        self.defaults = defaults
        self.makeUpdater = makeUpdater
        self.makeNotifier = makeNotifier
        self.activateApp = activateApp
        super.init()
    }

    private convenience override init() {
        self.init(
            defaults: .standard,
            makeUpdater: { startingUpdater, delegate in
                LiveSparkleUpdater(startingUpdater: startingUpdater, delegate: delegate)
            },
            makeNotifier: { LiveUpdateNotifier() },
            activateApp: { NSApp?.activate() }
        )
    }

    static var isEnabled: Bool { shared.isEnabled }

    var isEnabled: Bool { updater != nil }

    /// UI-test instances, and the app when it only hosts unit tests, never start the updater,
    /// so they never contact the feed.
    nonisolated static func startsUpdater(arguments: [String], environment: [String: String]) -> Bool {
        !arguments.contains("--uitesting") && environment["XCTestConfigurationFilePath"] == nil
    }

    static func bootstrap(startingUpdater: Bool) {
        shared.bootstrapUpdater(startingUpdater: startingUpdater)
    }

    func bootstrapUpdater(startingUpdater: Bool) {
        guard updater == nil else { return }
        if startingUpdater {
            // Only a running updater can find an update to notify about, and a test instance
            // must not become the notification centre's delegate.
            let notifier = makeNotifier()
            notifier.onActivate = { [weak self] in self?.presentUpdateCheck() }
            self.notifier = notifier
        }
        let updater = makeUpdater(startingUpdater, self)
        self.updater = updater
        isUpdaterRunning = startingUpdater
        automaticChecksSetting = updater.automaticallyChecksForUpdates
    }

    static func checkForUpdates() {
        shared.presentUpdateCheck()
    }

    /// Brings Sparkle's standard update window into focus. The window owns the download,
    /// signature verification and install confirmation, including informational-only updates.
    func presentUpdateCheck() {
        guard let updater else { return }
        activateApp()
        updater.checkForUpdates()
    }

    // MARK: Settings

    /// Sparkle's real "check automatically" setting. Off whenever the updater is not running,
    /// because then nothing is checked whatever the stored preference says.
    var automaticallyChecksForUpdates: Bool {
        get { isUpdaterRunning && automaticChecksSetting }
        set {
            guard isUpdaterRunning, let updater else { return }
            updater.automaticallyChecksForUpdates = newValue
            automaticChecksSetting = updater.automaticallyChecksForUpdates
        }
    }

    /// Re-reads Sparkle's setting and the notification permission, e.g. when Settings appears.
    func refreshSettingsState() async {
        if let updater {
            automaticChecksSetting = updater.automaticallyChecksForUpdates
        }
        guard let notifier else { return }
        notificationPermission = await notifier.permission()
    }

    /// The only place PassStore asks macOS for notification permission: an explicit click.
    func requestNotificationPermission() async {
        guard let notifier else { return }
        _ = await notifier.requestPermission()
        notificationPermission = await notifier.permission()
    }

    // MARK: Update state

    /// A check found an update. Sets the in-app notice only; notifications come from
    /// `handleWillShowUpdate` so a check the user started does not also post one.
    func handleFoundUpdate(_ update: PassStoreAvailableUpdate) {
        availableUpdate = update
    }

    /// A later check found nothing (for instance the release was pulled), so the notice goes.
    func handleNoUpdateFound() {
        availableUpdate = nil
    }

    /// Sparkle is about to show an update. When the app shows it instead (`appShowsUpdate`),
    /// this is the gentle reminder: the notice, plus one system notification per version if
    /// the user has already allowed notifications.
    /// The notice is set at once; the returned task posts the notification, if any.
    @discardableResult
    func handleWillShowUpdate(_ update: PassStoreAvailableUpdate, appShowsUpdate: Bool) -> Task<Void, Never>? {
        availableUpdate = update
        guard appShowsUpdate else { return nil }
        return Task { await postNotificationIfAllowed(for: update) }
    }

    /// Critical updates keep Sparkle's immediate window; everything else is a gentle reminder.
    func sparkleShouldShowScheduledUpdate(isCritical: Bool) -> Bool {
        isCritical
    }

    /// Sparkle's update session ended (installed, skipped, "Remind Me Later" or an error).
    /// A dismissed update comes back with the next scheduled check.
    func handleUpdateSessionFinished() {
        if let update = availableUpdate {
            removeNotification(forVersion: update.version)
        }
        availableUpdate = nil
    }

    // MARK: SPUUpdaterDelegate

    func updater(_ updater: SPUUpdater, didFindValidUpdate item: SUAppcastItem) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
        handleFoundUpdate(PassStoreAvailableUpdate(item))
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater, error: Error) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
        handleNoUpdateFound()
    }

    func updaterDidNotFindUpdate(_ updater: SPUUpdater) {
        lastUpdateCheckDate = updater.lastUpdateCheckDate ?? .now
        handleNoUpdateFound()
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
            // "Remind Me Later": Sparkle ends the session next, which clears the notice in
            // `standardUserDriverWillFinishUpdateSession`; the next scheduled check brings it back.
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

    /// Scheduled checks are surfaced by the app's notice/notification. User-initiated checks
    /// still use Sparkle's standard, explicit update window.
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem,
        andInImmediateFocus immediateFocus: Bool
    ) -> Bool {
        sparkleShouldShowScheduledUpdate(isCritical: update.isCriticalUpdate)
    }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool,
        forUpdate update: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        // This also covers an already-downloaded update that Sparkle surfaces without a fresh
        // didFindValidUpdate callback.
        handleWillShowUpdate(PassStoreAvailableUpdate(update), appShowsUpdate: !handleShowingUpdate)
    }

    func standardUserDriverDidReceiveUserAttention(forUpdate update: SUAppcastItem) {
        removeNotification(forVersion: update.versionString)
    }

    func standardUserDriverWillFinishUpdateSession() {
        handleUpdateSessionFinished()
    }

    // MARK: Notification bridge

    private func postNotificationIfAllowed(for update: PassStoreAvailableUpdate) async {
        guard let notifier,
              defaults.string(forKey: notifiedVersionKey) != update.version
        else { return }

        // Never prompt from a background check: only post if the user already said yes.
        let permission = await notifier.permission()
        notificationPermission = permission
        // The session may have ended while macOS answered; then there is nothing to announce.
        guard permission == .allowed, availableUpdate?.version == update.version else { return }

        let body = update.isInformationOnly
            ? "PassStore \(update.displayVersion) is available. Open PassStore to learn more."
            : "PassStore \(update.displayVersion) is available. Click to download and install it."
        // Re-check after the await so two overlapping callbacks cannot both post.
        guard defaults.string(forKey: notifiedVersionKey) != update.version else { return }
        defaults.set(update.version, forKey: notifiedVersionKey)
        if await !notifier.post(identifier: notificationIdentifier(forVersion: update.version), body: body) {
            defaults.removeObject(forKey: notifiedVersionKey)
        }
    }

    private func notificationIdentifier(forVersion version: String) -> String {
        "PassStore.update.\(version)"
    }

    private func removeNotification(forVersion version: String) {
        notifier?.removeNotifications(withIdentifier: notificationIdentifier(forVersion: version))
    }
}

private extension PassStoreAvailableUpdate {
    init(_ item: SUAppcastItem) {
        self.init(
            version: item.versionString,
            displayVersion: item.displayVersionString,
            isInformationOnly: item.isInformationOnlyUpdate
        )
    }
}

// MARK: - Live implementations

private final class LiveSparkleUpdater: PassStoreUpdaterControlling {
    private let controller: SPUStandardUpdaterController

    init(startingUpdater: Bool, delegate: PassStoreSparkleCoordinator) {
        controller = SPUStandardUpdaterController(
            startingUpdater: startingUpdater,
            updaterDelegate: delegate,
            userDriverDelegate: delegate
        )
    }

    var automaticallyChecksForUpdates: Bool {
        get { controller.updater.automaticallyChecksForUpdates }
        set { controller.updater.automaticallyChecksForUpdates = newValue }
    }

    func checkForUpdates() {
        controller.checkForUpdates(nil)
    }
}

/// Wraps `UNUserNotificationCenter` with its async APIs, so no completion handler hops queues.
private final class LiveUpdateNotifier: NSObject, PassStoreUpdateNotifying, UNUserNotificationCenterDelegate {
    var onActivate: (() -> Void)?
    private let center = UNUserNotificationCenter.current()

    override init() {
        super.init()
        center.delegate = self
    }

    func permission() async -> PassStoreUpdateNotificationPermission {
        switch await center.notificationSettings().authorizationStatus {
        case .notDetermined: .notRequested
        case .denied: .denied
        case .authorized, .provisional, .ephemeral: .allowed
        @unknown default: .denied
        }
    }

    func requestPermission() async -> Bool {
        (try? await center.requestAuthorization(options: [.alert, .sound])) ?? false
    }

    func post(identifier: String, body: String) async -> Bool {
        let content = UNMutableNotificationContent()
        content.title = "PassStore"
        content.body = body
        content.sound = .default
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        do {
            try await center.add(request)
            return true
        } catch {
            return false
        }
    }

    func removeNotifications(withIdentifier identifier: String) {
        center.removeDeliveredNotifications(withIdentifiers: [identifier])
        center.removePendingNotificationRequests(withIdentifiers: [identifier])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse
    ) async {
        // PassStore only posts update notifications, and whatever the payload says, a click
        // only ever opens Sparkle's own check.
        await MainActor.run { onActivate?() }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .sound]
    }
}
#endif
