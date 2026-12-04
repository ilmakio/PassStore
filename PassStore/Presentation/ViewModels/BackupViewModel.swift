import Foundation
import Observation

/// When the last encrypted backup was made, whether another one is due, and the one gentle
/// reminder per launch that says so.
///
/// The vault is local-only and has no recovery: a lost Mac or a forgotten master password with no
/// `.pstore` file somewhere else is the end of it. PassStore used to make a backup only when asked
/// and never mentioned it again, so nothing ever told anybody that their last one was a year old.
///
/// The date lives in `AppSettingsStore`, not in the vault. It describes this install's habit
/// rather than what the vault holds, and a backup restored onto another Mac must not arrive
/// vouching for a copy that Mac never made. Only a `.pstore` file that was actually written
/// counts: a cancelled save panel, a failed write, and importing or restoring a backup do not.
@MainActor
@Observable
final class BackupViewModel {
    private unowned let vault: VaultViewModel

    /// The clock everything here is measured with. Replaced in tests, so nothing has to wait for
    /// thirty days to pass — or sleep at all.
    @ObservationIgnored var now: () -> Date = { Date() }

    /// Set once the reminder has appeared in this launch. It never appears twice in one: a nudge
    /// that keeps coming back after "Not Now" is a nag.
    @ObservationIgnored private(set) var hasPresentedReminderThisLaunch = false
    /// Set once the reminder has been considered for the current unlock, so it is offered when the
    /// vault is opened rather than in the middle of an edit.
    @ObservationIgnored private var hasEvaluatedThisUnlock = false

    private(set) var isReminderPresented = false

    init(vault: VaultViewModel) {
        self.vault = vault
    }

    private var settings: AppSettingsStore { vault.container.settings }
    private var isUnlocked: Bool { vault.container.sessionManager.lockState == .unlocked }

    // MARK: - The last backup

    var lastBackupDate: Date? { settings.lastBackupExportedAt }

    /// "Last backup: 21 days ago", or "No backup yet".
    var lastBackupDescription: String {
        Self.lastBackupDescription(lastBackup: lastBackupDate, now: now())
    }

    /// Called when the save panel reports the `.pstore` file written — and only then.
    func recordSuccessfulExport() {
        settings.lastBackupExportedAt = now()
        isReminderPresented = false
    }

    // MARK: - Is one due?

    /// When the vault's contents last changed, as far as the unlocked vault can tell: the newest
    /// creation, edit or deletion of an item or workspace. Nil for an empty vault. Using an item
    /// does not count — copying a password changes nothing a backup would hold.
    var latestContentChange: Date? {
        var latest: Date?
        func consider(_ date: Date?) {
            guard let date else { return }
            if latest.map({ date > $0 }) ?? true { latest = date }
        }
        for item in vault.items + vault.deletedItems {
            consider(item.createdAt)
            consider(item.updatedAt)
            consider(item.deletedAt)
        }
        for workspace in vault.workspaces {
            consider(workspace.createdAt)
            consider(workspace.updatedAt)
        }
        return latest
    }

    /// True when there is no backup of a vault that holds something, or the last one is older
    /// than the chosen threshold and the vault has changed since it was made.
    var isBackupOverdue: Bool {
        guard isUnlocked else { return false }
        return Self.isOverdue(
            lastBackup: lastBackupDate,
            latestContentChange: latestContentChange,
            thresholdDays: settings.backupReminderThresholdDays,
            now: now()
        )
    }

    /// Vault Health's finding for an overdue backup, or nil when none is due.
    func healthFinding() -> VaultHealthFinding? {
        guard isBackupOverdue else { return nil }
        let detail: String
        if let lastBackupDate {
            let days = Self.daysBetween(lastBackupDate, and: now())
            detail = "Last encrypted backup \(days) days ago, and the vault has changed since. There is no other way to recover it."
        } else {
            detail = "No encrypted backup has been saved from this Mac. Without one, a lost Mac or a forgotten master password cannot be recovered from."
        }
        return VaultHealthFinding(
            id: "backup-overdue",
            kind: .backupOverdue,
            itemID: nil,
            itemTitle: lastBackupDate == nil ? "No backup yet" : "Backup out of date",
            detail: detail
        )
    }

    // MARK: - The reminder

    /// What the main window shows. Turning reminders off hides it at once, and locking does too.
    var showsReminder: Bool {
        isReminderPresented && settings.backupRemindersEnabled && isUnlocked
    }

    /// The notice's one line. Says what is at stake without naming anything in the vault.
    var reminderMessage: String {
        guard let lastBackupDate else {
            return "This vault has never been backed up, and this Mac holds the only copy."
        }
        let days = Self.daysBetween(lastBackupDate, and: now())
        return "Your last backup was \(days) days ago, and the vault has changed since."
    }

    /// Offers the reminder if it is due. Runs whenever the vault is reloaded, but only does
    /// anything the first time in each unlock, and only ever shows the notice once per launch.
    func evaluateReminder() {
        guard isUnlocked, !hasEvaluatedThisUnlock, !hasPresentedReminderThisLaunch else { return }
        hasEvaluatedThisUnlock = true
        // Off is off: not shown, and not counted as shown either.
        guard settings.backupRemindersEnabled, isBackupOverdue else { return }
        isReminderPresented = true
        hasPresentedReminderThisLaunch = true
    }

    /// "Export Backup…": the same sheet as File › Export Backup….
    func exportFromReminder() {
        isReminderPresented = false
        guard isUnlocked else { return }
        vault.activeSheet = .export
    }

    /// "Not Now": gone until the next launch.
    func dismissReminder() {
        isReminderPresented = false
    }

    /// From the session's lock callback. The notice never outlives the unlocked vault, and is not
    /// brought back by the next unlock.
    func handleLock() {
        isReminderPresented = false
        hasEvaluatedThisUnlock = false
    }

    // MARK: - Rules

    /// Whole calendar days from `earlier` to `later`, never negative — a clock set back must not
    /// produce "-3 days ago".
    nonisolated static func daysBetween(_ earlier: Date, and later: Date, calendar: Calendar = .current) -> Int {
        let start = calendar.startOfDay(for: earlier)
        let end = calendar.startOfDay(for: later)
        return max(0, calendar.dateComponents([.day], from: start, to: end).day ?? 0)
    }

    nonisolated static func lastBackupDescription(lastBackup: Date?, now: Date, calendar: Calendar = .current) -> String {
        guard let lastBackup else { return "No backup yet" }
        switch daysBetween(lastBackup, and: now, calendar: calendar) {
        case 0: return "Last backup: today"
        case 1: return "Last backup: yesterday"
        case let days: return "Last backup: \(days) days ago"
        }
    }

    nonisolated static func isOverdue(
        lastBackup: Date?,
        latestContentChange: Date?,
        thresholdDays: Int,
        now: Date
    ) -> Bool {
        // An empty vault has nothing to lose.
        guard let latestContentChange else { return false }
        guard let lastBackup else { return true }
        let threshold = TimeInterval(thresholdDays) * 24 * 3_600
        return now.timeIntervalSince(lastBackup) >= threshold && latestContentChange > lastBackup
    }
}
