import Foundation
import Testing
@testable import PassStore

/// When the last encrypted backup was made, when another is due, and the one reminder per launch.
/// Every date comes from an injected clock: nothing here waits for time to pass.
@MainActor
struct BackupReminderTests {

    // MARK: - Harness

    private static let day: TimeInterval = 24 * 3_600
    /// A fixed "now", far enough from any date the vault stamps itself that the two never mix.
    private static let fixedNow = Date(timeIntervalSince1970: 1_900_000_000)

    private static var utc: Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return calendar
    }

    private func makeContainer(label: String = #function) -> AppContainer {
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "BackupReminder-\(label)-\(UUID().uuidString)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore(),
            pasteboard: PrivatePasteboard()
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        return container
    }

    private func draft(_ title: String, secret: String = "Correct-Horse-Battery-Staple-42") -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.title = title
        draft.fieldDrafts = [
            FieldDraft(key: "password", label: "Password", value: secret, kind: .secret, isSensitive: true, isMasked: true, sortOrder: 0)
        ]
        return draft
    }

    /// A container whose vault holds one item, edited at `editedAt`.
    private func makeVaultWithContent(editedAt: Date = fixedNow.addingTimeInterval(-day), label: String = #function) throws -> AppContainer {
        let container = makeContainer(label: label)
        let item = try container.itemRepository.saveItem(draft("Something"))
        item.createdAt = editedAt
        item.updatedAt = editedAt
        // Written now, so the dates survive the lock and unlock of a launch.
        container.memoryStore.persistSoon()
        container.memoryStore.flushPendingPersist()
        return container
    }

    /// A "launch": the app starts locked, a fresh view model on the clock above, then an unlock.
    private func launch(_ container: AppContainer) -> VaultViewModel {
        if container.sessionManager.lockState == .unlocked {
            container.sessionManager.lock()
        }
        let viewModel = VaultViewModel(container: container)
        viewModel.backup.now = { Self.fixedNow }
        #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()
        return viewModel
    }

    // MARK: - Recording

    @Test func onlyASuccessfulSaveRecordsABackup() {
        let container = makeContainer()
        let viewModel = launch(container)

        let cancelled = NSError(domain: NSCocoaErrorDomain, code: NSUserCancelledError)
        viewModel.handleExportFileCompletion(.failure(cancelled))
        #expect(container.settings.lastBackupExportedAt == nil)

        let failed = NSError(domain: NSCocoaErrorDomain, code: NSFileWriteNoPermissionError)
        viewModel.handleExportFileCompletion(.failure(failed))
        #expect(container.settings.lastBackupExportedAt == nil)
        viewModel.alertMessage = nil

        viewModel.handleExportFileCompletion(.success(URL(fileURLWithPath: "/tmp/example.pstore")))
        #expect(container.settings.lastBackupExportedAt == Self.fixedNow)
    }

    /// Encrypting the backup is not making one: the file may never be saved.
    @Test func preparingTheFileDoesNotCountUntilItIsSaved() async {
        let container = makeContainer()
        let viewModel = launch(container)

        #expect(await viewModel.exportSelectedItems(password: "backup-password", confirmation: "backup-password"))
        viewModel.completeExportAfterSheetDismissed()
        #expect(viewModel.isPresentingExportFileExporter)
        #expect(container.settings.lastBackupExportedAt == nil)
    }

    /// Restoring a backup proves one existed once, not that this vault has a copy now — and the
    /// date never travels inside a backup file either.
    @Test func restoringABackupDoesNotCountAsMakingOne() async throws {
        let source = makeContainer(label: "source")
        _ = try source.itemRepository.saveItem(draft("From Backup"))
        source.settings.lastBackupExportedAt = Self.fixedNow
        let payload = ExportedBackupPayload(
            vault: source.memoryStore.makeSnapshot(),
            settings: source.settings.makeSettingsSnapshot()
        )
        let data = try source.exportService.exportFullBackupSynchronously(backup: payload, password: "backup-password")

        let target = makeContainer(label: "target")
        let viewModel = launch(target)
        viewModel.stageImport(data: data, fileName: "backup.pstore")
        #expect(await viewModel.prepareImport(password: "backup-password"))
        _ = try #require(viewModel.applyStagedImport(mode: .replace))

        #expect(viewModel.items.contains { $0.title == "From Backup" })
        #expect(target.settings.lastBackupExportedAt == nil)
    }

    @Test func theDateSurvivesARelaunch() {
        let suite = "BackupReminder-persist-\(UUID().uuidString)"
        let first = AppSettingsStore(defaults: UserDefaults(suiteName: suite)!)
        first.lastBackupExportedAt = Self.fixedNow
        first.backupReminderThresholdDays = 90

        let second = AppSettingsStore(defaults: UserDefaults(suiteName: suite)!)
        #expect(second.lastBackupExportedAt == Self.fixedNow)
        #expect(second.backupReminderThresholdDays == 90)
    }

    @Test func anUnsupportedThresholdFallsBackToThirtyDays() {
        let suite = "BackupReminder-threshold-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.set(7, forKey: "settings.backup.reminderThresholdDays")

        let settings = AppSettingsStore(defaults: defaults)
        #expect(settings.backupReminderThresholdDays == 30)
    }

    // MARK: - Relative text

    @Test func theLastBackupIsDescribedInDays() {
        let calendar = Self.utc
        let now = Self.fixedNow
        func text(_ date: Date?) -> String {
            BackupViewModel.lastBackupDescription(lastBackup: date, now: now, calendar: calendar)
        }

        #expect(text(nil) == "No backup yet")
        #expect(text(now.addingTimeInterval(-60)) == "Last backup: today")
        #expect(text(calendar.date(byAdding: .day, value: -1, to: now)) == "Last backup: yesterday")
        #expect(text(calendar.date(byAdding: .day, value: -21, to: now)) == "Last backup: 21 days ago")
        // A clock set back never produces a negative age.
        #expect(text(now.addingTimeInterval(3 * Self.day)) == "Last backup: today")
    }

    @Test func settingsShowsTheRecordedDate() {
        let container = makeContainer()
        let viewModel = launch(container)
        #expect(viewModel.backup.lastBackupDescription == "No backup yet")

        container.settings.lastBackupExportedAt = Self.fixedNow.addingTimeInterval(-21 * Self.day)
        #expect(viewModel.backup.lastBackupDescription == "Last backup: 21 days ago")
    }

    // MARK: - When a backup is due

    @Test func overdueRules() {
        let now = Self.fixedNow
        func overdue(backupDaysAgo: Double?, changedDaysAgo: Double?, threshold: Int = 30) -> Bool {
            BackupViewModel.isOverdue(
                lastBackup: backupDaysAgo.map { now.addingTimeInterval(-$0 * Self.day) },
                latestContentChange: changedDaysAgo.map { now.addingTimeInterval(-$0 * Self.day) },
                thresholdDays: threshold,
                now: now
            )
        }

        // An empty vault has nothing to lose.
        #expect(!overdue(backupDaysAgo: nil, changedDaysAgo: nil))
        // Something in it and no backup at all.
        #expect(overdue(backupDaysAgo: nil, changedDaysAgo: 1))
        // Recent enough.
        #expect(!overdue(backupDaysAgo: 29, changedDaysAgo: 1))
        // Old, and changed since.
        #expect(overdue(backupDaysAgo: 30, changedDaysAgo: 1))
        #expect(overdue(backupDaysAgo: 45, changedDaysAgo: 1))
        // Old, but nothing has changed since: that backup still has everything.
        #expect(!overdue(backupDaysAgo: 45, changedDaysAgo: 50))
        // The owner's threshold is the one used.
        #expect(!overdue(backupDaysAgo: 45, changedDaysAgo: 1, threshold: 60))
        #expect(overdue(backupDaysAgo: 95, changedDaysAgo: 1, threshold: 90))
    }

    /// Using an item is not changing the vault: a backup made before a copy still holds everything.
    @Test func usingAnItemIsNotAChange() throws {
        let container = try makeVaultWithContent(editedAt: Self.fixedNow.addingTimeInterval(-60 * Self.day))
        container.settings.lastBackupExportedAt = Self.fixedNow.addingTimeInterval(-45 * Self.day)
        let viewModel = launch(container)

        let item = try #require(viewModel.items.first)
        item.lastAccessedAt = Self.fixedNow
        #expect(!viewModel.backup.isBackupOverdue)

        item.updatedAt = Self.fixedNow.addingTimeInterval(-Self.day)
        #expect(viewModel.backup.isBackupOverdue)
    }

    // MARK: - Vault Health

    @Test func vaultHealthReportsAMissingBackupBelowExpiredAndAboveEverythingElse() throws {
        let container = makeContainer()
        var expired = draft("Dead Key")
        // Expiry is measured against the real clock, not the backup one.
        expired.expiresAt = Date().addingTimeInterval(-Self.day)
        _ = try container.itemRepository.saveItem(expired)
        _ = try container.itemRepository.saveItem(draft("Weak One", secret: "abc"))
        _ = try container.itemRepository.saveItem(draft("Reused A", secret: "Shared-Value-For-Both-1"))
        _ = try container.itemRepository.saveItem(draft("Reused B", secret: "Shared-Value-For-Both-1"))
        let viewModel = launch(container)

        let findings = viewModel.vaultHealthReport().findings
        let backupIndex = try #require(findings.firstIndex { $0.kind == .backupOverdue })
        let expiredIndex = try #require(findings.firstIndex { $0.kind == .expired })
        let reusedIndex = try #require(findings.firstIndex { $0.kind == .reused })
        let weakIndex = try #require(findings.firstIndex { $0.kind == .weak })
        #expect(expiredIndex < backupIndex)
        #expect(backupIndex < reusedIndex)
        #expect(backupIndex < weakIndex)

        let finding = findings[backupIndex]
        #expect(finding.itemID == nil)
        #expect(finding.kind.isVaultWide)
        #expect(findings.filter { $0.kind == .backupOverdue }.count == 1)
    }

    @Test func vaultHealthFollowsTheThreshold() throws {
        let container = try makeVaultWithContent(editedAt: Self.fixedNow.addingTimeInterval(-Self.day))
        container.settings.lastBackupExportedAt = Self.fixedNow.addingTimeInterval(-45 * Self.day)
        let viewModel = launch(container)

        #expect(viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })

        container.settings.backupReminderThresholdDays = 60
        #expect(!viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })

        container.settings.backupReminderThresholdDays = 30
        container.settings.lastBackupExportedAt = Self.fixedNow.addingTimeInterval(-2 * Self.day)
        #expect(!viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })
    }

    @Test func anEmptyVaultHasNoBackupFinding() {
        let container = makeContainer()
        let viewModel = launch(container)
        #expect(!viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })
    }

    /// The finding names no item and no value — only that the backup is missing or old.
    @Test func theBackupFindingNamesNothingInTheVault() throws {
        let container = try makeVaultWithContent()
        let viewModel = launch(container)

        let finding = try #require(viewModel.vaultHealthReport().findings.first { $0.kind == .backupOverdue })
        #expect(!finding.itemTitle.contains("Something"))
        #expect(!finding.detail.contains("Something"))
        #expect(!finding.detail.contains("Correct-Horse"))
    }

    // MARK: - The reminder

    @Test func theReminderAppearsAtMostOncePerLaunch() throws {
        let container = try makeVaultWithContent()
        let viewModel = launch(container)
        #expect(viewModel.backup.showsReminder)

        viewModel.backup.dismissReminder()
        #expect(!viewModel.backup.showsReminder)

        // Further reloads, and locking and unlocking again, do not bring it back.
        viewModel.reload()
        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()
        #expect(!viewModel.backup.showsReminder)

        // The next launch may show it again.
        let relaunched = launch(container)
        #expect(relaunched.backup.showsReminder)
    }

    @Test func theReminderIsNeverShownWhileLocked() throws {
        let container = try makeVaultWithContent()
        container.sessionManager.lock()
        let viewModel = VaultViewModel(container: container)
        viewModel.backup.now = { Self.fixedNow }
        viewModel.reload()
        #expect(!viewModel.backup.showsReminder)

        #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()
        #expect(viewModel.backup.showsReminder)

        // Locking takes it away, and the next unlock does not bring it back.
        container.sessionManager.lock()
        #expect(!viewModel.backup.showsReminder)
        #expect(container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        viewModel.reload()
        #expect(!viewModel.backup.showsReminder)
    }

    @Test func turnedOffMeansNeverShown() throws {
        let container = try makeVaultWithContent()
        container.settings.backupRemindersEnabled = false
        let viewModel = launch(container)
        #expect(!viewModel.backup.showsReminder)
        #expect(!viewModel.backup.isReminderPresented)

        // Vault Health still lists it: that report is asked for.
        #expect(viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })
    }

    @Test func turningRemindersOffHidesOneAlreadyShowing() throws {
        let container = try makeVaultWithContent()
        let viewModel = launch(container)
        #expect(viewModel.backup.showsReminder)

        container.settings.backupRemindersEnabled = false
        #expect(!viewModel.backup.showsReminder)
    }

    @Test func noReminderWhenTheBackupIsRecent() throws {
        let container = try makeVaultWithContent()
        container.settings.lastBackupExportedAt = Self.fixedNow.addingTimeInterval(-3 * Self.day)
        let viewModel = launch(container)
        #expect(!viewModel.backup.showsReminder)
    }

    @Test func exportFromTheReminderOpensTheExportSheet() throws {
        let container = try makeVaultWithContent()
        let viewModel = launch(container)
        #expect(viewModel.backup.showsReminder)

        viewModel.backup.exportFromReminder()

        guard case .export = viewModel.activeSheet else {
            Issue.record("Expected the export sheet, got \(String(describing: viewModel.activeSheet))")
            return
        }
        #expect(!viewModel.backup.showsReminder)
    }

    @Test func aSuccessfulExportClearsTheReminderAndTheFinding() throws {
        let container = try makeVaultWithContent()
        let viewModel = launch(container)
        #expect(viewModel.backup.showsReminder)

        viewModel.handleExportFileCompletion(.success(URL(fileURLWithPath: "/tmp/example.pstore")))

        #expect(!viewModel.backup.showsReminder)
        #expect(!viewModel.vaultHealthReport().findings.contains { $0.kind == .backupOverdue })
    }

    // MARK: - Resetting

    @Test func resetToDefaultsForgetsTheBackupAndRestoresTheReminderSettings() {
        let settings = AppSettingsStore(defaults: UserDefaults(suiteName: "BackupReminder-reset-\(UUID().uuidString)")!)
        settings.lastBackupExportedAt = Self.fixedNow
        settings.backupRemindersEnabled = false
        settings.backupReminderThresholdDays = 90

        settings.resetToDefaults()

        #expect(settings.lastBackupExportedAt == nil)
        #expect(settings.backupRemindersEnabled)
        #expect(settings.backupReminderThresholdDays == 30)
    }

    @Test func erasingTheVaultForgetsTheBackup() throws {
        let container = makeContainer()
        container.settings.lastBackupExportedAt = Self.fixedNow

        try container.sessionManager.resetVaultDestroyingAllData()

        #expect(container.settings.lastBackupExportedAt == nil)
    }

    /// A different vault has a different backup history; the vault carries no stable identifier
    /// that is not secret, so the date is cleared rather than kept per vault.
    @Test func openingAnotherVaultForgetsTheBackup() throws {
        let fresh = Self.temporaryDirectory()
        let shared = Self.temporaryDirectory()

        let otherMac = Self.makeFolderContainer(directory: shared, suite: "other-mac")
        otherMac.sessionManager.createVaultSynchronously(password: "shared-password")
        otherMac.sessionManager.lock()

        let container = Self.makeFolderContainer(directory: fresh)
        container.sessionManager.createVaultSynchronously(password: "test-password")
        container.settings.lastBackupExportedAt = Self.fixedNow
        let viewModel = VaultViewModel(container: container)

        #expect(viewModel.openVault(inChosenFolder: shared))
        #expect(container.settings.lastBackupExportedAt == nil)
    }

    @Test func aFolderWithNoVaultKeepsTheBackupDate() throws {
        let fresh = Self.temporaryDirectory()
        let empty = Self.temporaryDirectory()
        try FileManager.default.createDirectory(at: empty, withIntermediateDirectories: true)

        let container = Self.makeFolderContainer(directory: fresh)
        container.sessionManager.createVaultSynchronously(password: "test-password")
        container.settings.lastBackupExportedAt = Self.fixedNow
        let viewModel = VaultViewModel(container: container)

        #expect(!viewModel.openVault(inChosenFolder: empty))
        #expect(container.settings.lastBackupExportedAt == Self.fixedNow)
    }

    // MARK: - Folder-backed harness

    private static func makeFolderContainer(directory: URL, suite: String = UUID().uuidString) -> AppContainer {
        AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: "BackupReminderFolder-\(suite)")!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: FileEncryptedVaultStore(baseDirectory: directory),
            locationStore: VaultLocationStore(
                defaults: UserDefaults(suiteName: "BackupReminderFolder-loc-\(suite)")!,
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            ),
            pasteboard: PrivatePasteboard()
        )
    }

    private static func temporaryDirectory() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-backup-reminder-\(UUID().uuidString)", isDirectory: true)
    }
}
