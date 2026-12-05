import AppKit
import Darwin
import Foundation
import LocalAuthentication
import Observation
import Security

private struct BiometricPreferencePersistenceError: LocalizedError {
    let persistenceError: Error
    let recoveryFailures: [String]

    var errorDescription: String? {
        let base = "The Touch ID preference could not be saved: \(persistenceError.localizedDescription)"
        guard !recoveryFailures.isEmpty else { return base }
        return "\(base) PassStore also could not fully restore the prior state: \(recoveryFailures.joined(separator: "; "))"
    }
}

private struct VaultStateRecoveryError: LocalizedError {
    let operation: String
    let operationError: Error
    let recoveryFailures: [String]

    var errorDescription: String? {
        let recovery = recoveryFailures.joined(separator: "; ")
        return "\(operation) failed: \(operationError.localizedDescription) PassStore also could not fully restore the prior state: \(recovery) Lock and reopen the vault before making more changes."
    }
}

@Observable
final class AppSettingsStore {
    var autoLockInterval: TimeInterval {
        didSet { defaults.set(autoLockInterval, forKey: Keys.autoLockInterval) }
    }

    var clipboardClearInterval: TimeInterval {
        didSet { defaults.set(clipboardClearInterval, forKey: Keys.clipboardClearInterval) }
    }

    var biometricsEnabled: Bool {
        didSet { defaults.set(biometricsEnabled, forKey: Keys.biometricsEnabled) }
    }

    /// Raise the Touch ID prompt by itself when the app launches or comes back to the front.
    var unlocksWithBiometricsAutomatically: Bool {
        didSet { defaults.set(unlocksWithBiometricsAutomatically, forKey: Keys.unlocksWithBiometricsAutomatically) }
    }

    /// Lock when the Mac sleeps, the screen locks or the screensaver starts.
    var locksOnSystemLock: Bool {
        didSet { defaults.set(locksOnSystemLock, forKey: Keys.locksOnSystemLock) }
    }

    /// Keep previous values of secret fields so a rotated password can be looked up or restored.
    var keepsSecretValueHistory: Bool {
        didSet { defaults.set(keepsSecretValueHistory, forKey: Keys.keepsSecretValueHistory) }
    }

    /// Check linked `.env` files for on-disk changes when the window comes back to the front.
    var checksLinkedFilesOnFocus: Bool {
        didSet { defaults.set(checksLinkedFilesOnFocus, forKey: Keys.checksLinkedFilesOnFocus) }
    }

    /// Persisted item-list sort order (see `ItemSortOrder`).
    var itemSortOrderRawValue: String {
        didSet { defaults.set(itemSortOrderRawValue, forKey: Keys.itemSortOrder) }
    }

    /// When false, no global shortcut is registered at all.
    var globalCommandPaletteHotkeyEnabled: Bool {
        didSet {
            defaults.set(globalCommandPaletteHotkeyEnabled, forKey: Keys.globalCommandPaletteHotkeyEnabled)
            NotificationCenter.default.post(name: .passStoreGlobalHotkeySettingsChanged, object: nil)
        }
    }

    /// Virtual key code of the global shortcut. ⌘⌥P was hard-wired until 1.4, which meant an app
    /// that already owned that chord left PassStore with no shortcut and no way to move it.
    var globalHotkeyKeyCode: Int {
        didSet {
            defaults.set(globalHotkeyKeyCode, forKey: Keys.globalHotkeyKeyCode)
            NotificationCenter.default.post(name: .passStoreGlobalHotkeySettingsChanged, object: nil)
        }
    }

    /// Carbon modifier mask (`cmdKey`, `optionKey`, `controlKey`, `shiftKey`).
    var globalHotkeyModifiers: Int {
        didSet {
            defaults.set(globalHotkeyModifiers, forKey: Keys.globalHotkeyModifiers)
            NotificationCenter.default.post(name: .passStoreGlobalHotkeySettingsChanged, object: nil)
        }
    }

    /// How the chord is written on screen, captured when it was recorded.
    ///
    /// Stored rather than derived: turning a virtual key code back into the character printed on
    /// the key means consulting the active keyboard layout, and the layout that recorded it is the
    /// one that got it right.
    var globalHotkeyDisplay: String {
        didSet { defaults.set(globalHotkeyDisplay, forKey: Keys.globalHotkeyDisplay) }
    }

    /// Start PassStore when you log in. Managed by the system, not by a login item we install.
    var launchesAtLogin: Bool {
        didSet { defaults.set(launchesAtLogin, forKey: Keys.launchesAtLogin) }
    }

    /// Live in the menu bar with no Dock icon.
    var showsInMenuBarOnly: Bool {
        didSet {
            defaults.set(showsInMenuBarOnly, forKey: Keys.showsInMenuBarOnly)
            NotificationCenter.default.post(name: .passStoreActivationPolicyChanged, object: nil)
        }
    }

    /// Labs: serve the `passstore` command-line tool (through PassStore Agent). Off by default;
    /// with it off nothing listens. Not part of a backup: it opens a door on this Mac only.
    var terminalAccessEnabled: Bool {
        didSet { defaults.set(terminalAccessEnabled, forKey: Keys.terminalAccessEnabled) }
    }

    /// Labs: the SSH agent (`~/.passstore/agent.sock`, served by PassStore Agent and answered
    /// here). Off by default; with it off the socket does not exist. Which keys it offers is a
    /// separate, per-key choice (`SSHAgentKeySettings`). Not part of a backup.
    var sshAgentEnabled: Bool {
        didSet { defaults.set(sshAgentEnabled, forKey: Keys.sshAgentEnabled) }
    }

    /// Create new vaults in format 2, save format 2 vaults and upgrade format 1 vaults (design
    /// §7.1). On unless the key `vaultFormatV2Key` names is set to false, which is left as a
    /// support switch with no place in Settings: with it off, new vaults are format 1, format 1
    /// vaults are not upgraded and a format 2 vault opens read-only. Read whenever a vault is
    /// created or unlocked, and kept out of `resetToDefaults`, so erasing the vault does not
    /// change it.
    var writesVaultFormatV2: Bool { defaults.object(forKey: Self.vaultFormatV2Key) as? Bool ?? true }
    nonisolated static let vaultFormatV2Key = "labs.vaultFormatV2"

    /// Runs at the end of `resetToDefaults` (Erase Vault): what the owner confirmed for
    /// terminal access and the SSH agent lives in the keychain, not here, and goes too.
    @ObservationIgnored var onResetToDefaults: (() -> Void)?

    /// Terminal settings earlier builds kept in defaults, read once and removed: the password
    /// fallback (now `TerminalAccessConsent.allowsPasswordFallback`) and the per-key SSH
    /// choices (`sshAgent.keys`, now in the consent too, and never carried over: any program
    /// could have written them). Returns the old password fallback, if one was set.
    @discardableResult
    func takeLegacyTerminalSettings() -> Bool? {
        let fallback = defaults.object(forKey: LegacyKeys.terminalAccessAllowsPasswordFallback) as? Bool
        defaults.removeObject(forKey: LegacyKeys.terminalAccessAllowsPasswordFallback)
        defaults.removeObject(forKey: LegacyKeys.sshAgentKeys)
        return fallback
    }

    /// The chord PassStore ships with.
    nonisolated static let defaultHotkeyKeyCode = 35 // kVK_ANSI_P
    nonisolated static let defaultHotkeyModifiers = 0x0100 | 0x0800 // cmdKey | optionKey
    nonisolated static let defaultHotkeyDisplay = "⌘⌥P"

    private let defaults: UserDefaults

    var sidebarLibraryExpanded: Bool {
        didSet { defaults.set(sidebarLibraryExpanded, forKey: Keys.sidebarLibraryExpanded) }
    }

    var sidebarWorkspacesExpanded: Bool {
        didSet { defaults.set(sidebarWorkspacesExpanded, forKey: Keys.sidebarWorkspacesExpanded) }
    }

    var sidebarTypesExpanded: Bool {
        didSet { defaults.set(sidebarTypesExpanded, forKey: Keys.sidebarTypesExpanded) }
    }

    var sidebarTagsExpanded: Bool {
        didSet { defaults.set(sidebarTagsExpanded, forKey: Keys.sidebarTagsExpanded) }
    }

    var sidebarEnvironmentsExpanded: Bool {
        didSet { defaults.set(sidebarEnvironmentsExpanded, forKey: Keys.sidebarEnvironmentsExpanded) }
    }

    var sidebarTypesOrder: [String] {
        didSet { defaults.set(sidebarTypesOrder, forKey: Keys.sidebarTypesOrder) }
    }

    /// Workspaces whose environments are showing in the sidebar.
    ///
    /// Unlike tag and environment *names*, an id names nothing: it is safe in plain
    /// `UserDefaults` alongside the rest of the sidebar's layout state. It is deliberately not
    /// part of a backup either — it points at ids that a restored vault may not even contain.
    var expandedWorkspaceIDs: Set<UUID> {
        didSet {
            defaults.set(expandedWorkspaceIDs.map(\.uuidString), forKey: Keys.expandedWorkspaceIDs)
        }
    }

    /// Where the item list was when the vault last locked or the app quit: a library section or
    /// a workspace (`library:<section>` / `workspace:<uuid>`), and the selected item.
    ///
    /// Ids only, like `expandedWorkspaceIDs`: a tag or an environment is a name, so standing in
    /// one is remembered as "All Items". Not part of a backup either.
    var lastListDestinationToken: String? {
        didSet { defaults.set(lastListDestinationToken, forKey: Keys.lastListDestination) }
    }

    var lastSelectedItemID: UUID? {
        didSet { defaults.set(lastSelectedItemID?.uuidString, forKey: Keys.lastSelectedItemID) }
    }

    /// These two arrays may contain client, project or infrastructure names. They are kept in
    /// memory only while unlocked and injected into the encrypted VaultSnapshot on each save.
    var sidebarTagsOrder: [String]
    var sidebarEnvironmentsOrder: [String]

    var hasShownSensitiveCopyWarning: Bool {
        didSet { defaults.set(hasShownSensitiveCopyWarning, forKey: Keys.hasShownSensitiveCopyWarning) }
    }

    /// When an encrypted backup (`.pstore`) was last saved from this install. Nil until one is.
    ///
    /// Kept here rather than in the vault: it describes this install's habit, not what the vault
    /// holds, and a restored vault must not arrive claiming a backup this Mac never made. Not part
    /// of a backup either, for the same reason.
    var lastBackupExportedAt: Date? {
        didSet { defaults.set(lastBackupExportedAt, forKey: Keys.lastBackupExportedAt) }
    }

    /// Offer the "Export Backup…" notice in the main window when a backup is overdue.
    var backupRemindersEnabled: Bool {
        didSet { defaults.set(backupRemindersEnabled, forKey: Keys.backupRemindersEnabled) }
    }

    /// How old a backup may get before it is overdue. One of `allowedBackupReminderDays`.
    var backupReminderThresholdDays: Int {
        didSet { defaults.set(backupReminderThresholdDays, forKey: Keys.backupReminderThresholdDays) }
    }

    nonisolated enum LegacyKeys {
        static let terminalAccessAllowsPasswordFallback = "settings.terminalAccess.allowsPasswordFallback"
        static let sshAgentKeys = "sshAgent.keys"
    }

    private enum Keys {
        static let autoLockInterval = "settings.autoLockInterval"
        static let clipboardClearInterval = "settings.clipboardClearInterval"
        static let biometricsEnabled = "settings.biometricsEnabled"
        static let globalCommandPaletteHotkeyEnabled = "settings.globalCommandPaletteHotkeyEnabled"
        static let sidebarLibraryExpanded = "settings.sidebar.libraryExpanded"
        static let sidebarWorkspacesExpanded = "settings.sidebar.workspacesExpanded"
        static let sidebarTypesExpanded = "settings.sidebar.typesExpanded"
        static let sidebarTagsExpanded = "settings.sidebar.tagsExpanded"
        static let sidebarEnvironmentsExpanded = "settings.sidebar.environmentsExpanded"
        static let sidebarTypesOrder = "settings.sidebar.typesOrder"
        static let expandedWorkspaceIDs = "settings.sidebar.expandedWorkspaceIDs"
        static let sidebarTagsOrder = "settings.sidebar.tagsOrder"
        static let sidebarEnvironmentsOrder = "settings.sidebar.environmentsOrder"
        static let hasShownSensitiveCopyWarning = "settings.hasShownSensitiveCopyWarning"
        static let unlocksWithBiometricsAutomatically = "settings.unlocksWithBiometricsAutomatically"
        static let locksOnSystemLock = "settings.locksOnSystemLock"
        static let keepsSecretValueHistory = "settings.keepsSecretValueHistory"
        static let checksLinkedFilesOnFocus = "settings.checksLinkedFilesOnFocus"
        static let itemSortOrder = "settings.itemSortOrder"
        static let globalHotkeyKeyCode = "settings.globalHotkeyKeyCode"
        static let globalHotkeyModifiers = "settings.globalHotkeyModifiers"
        static let globalHotkeyDisplay = "settings.globalHotkeyDisplay"
        static let launchesAtLogin = "settings.launchesAtLogin"
        static let showsInMenuBarOnly = "settings.showsInMenuBarOnly"
        static let lastListDestination = "settings.list.lastDestination"
        static let lastSelectedItemID = "settings.list.lastSelectedItemID"
        static let terminalAccessEnabled = "labs.terminalAccess"
        static let sshAgentEnabled = "labs.sshAgent"
        static let lastBackupExportedAt = "settings.backup.lastExportedAt"
        static let backupRemindersEnabled = "settings.backup.remindersEnabled"
        static let backupReminderThresholdDays = "settings.backup.reminderThresholdDays"

        static let all: [String] = [
            autoLockInterval,
            clipboardClearInterval,
            biometricsEnabled,
            globalCommandPaletteHotkeyEnabled,
            sidebarLibraryExpanded,
            sidebarWorkspacesExpanded,
            sidebarTypesExpanded,
            sidebarTagsExpanded,
            sidebarEnvironmentsExpanded,
            sidebarTypesOrder,
            expandedWorkspaceIDs,
            sidebarTagsOrder,
            sidebarEnvironmentsOrder,
            hasShownSensitiveCopyWarning,
            unlocksWithBiometricsAutomatically,
            locksOnSystemLock,
            keepsSecretValueHistory,
            checksLinkedFilesOnFocus,
            itemSortOrder,
            globalHotkeyKeyCode,
            globalHotkeyModifiers,
            globalHotkeyDisplay,
            launchesAtLogin,
            showsInMenuBarOnly,
            lastListDestination,
            lastSelectedItemID,
            terminalAccessEnabled,
            sshAgentEnabled,
            lastBackupExportedAt,
            backupRemindersEnabled,
            backupReminderThresholdDays
        ]
    }

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.autoLockInterval = Self.nearestAllowedInterval(
            defaults.object(forKey: Keys.autoLockInterval) as? Double ?? 300,
            allowed: Self.allowedAutoLockIntervals
        )
        self.clipboardClearInterval = Self.nearestAllowedInterval(
            defaults.object(forKey: Keys.clipboardClearInterval) as? Double ?? 10,
            allowed: Self.allowedClipboardIntervals
        )
        self.biometricsEnabled = defaults.object(forKey: Keys.biometricsEnabled) as? Bool ?? true
        self.globalCommandPaletteHotkeyEnabled = defaults.object(forKey: Keys.globalCommandPaletteHotkeyEnabled) as? Bool ?? true
        self.sidebarLibraryExpanded = defaults.object(forKey: Keys.sidebarLibraryExpanded) as? Bool ?? true
        self.sidebarWorkspacesExpanded = defaults.object(forKey: Keys.sidebarWorkspacesExpanded) as? Bool ?? true
        self.sidebarTypesExpanded = defaults.object(forKey: Keys.sidebarTypesExpanded) as? Bool ?? true
        self.sidebarTagsExpanded = defaults.object(forKey: Keys.sidebarTagsExpanded) as? Bool ?? true
        self.sidebarEnvironmentsExpanded = defaults.object(forKey: Keys.sidebarEnvironmentsExpanded) as? Bool ?? true
        let validTypes = Set(SecretItemType.allCases.map(\.rawValue))
        self.sidebarTypesOrder = Self.sanitizedOrder(
            defaults.stringArray(forKey: Keys.sidebarTypesOrder) ?? []
        ).filter { validTypes.contains($0) }
        self.expandedWorkspaceIDs = Set(
            (defaults.stringArray(forKey: Keys.expandedWorkspaceIDs) ?? [])
                .prefix(500)
                .compactMap(UUID.init(uuidString:))
        )
        // Early 1.2 builds persisted these potentially identifying labels in plaintext.
        // Do not materialize them while the vault is locked; `activate` reads them only after
        // successful authentication and immediately migrates them into the encrypted snapshot.
        self.sidebarTagsOrder = []
        self.sidebarEnvironmentsOrder = []
        self.hasShownSensitiveCopyWarning = defaults.bool(forKey: Keys.hasShownSensitiveCopyWarning)
        self.unlocksWithBiometricsAutomatically = defaults.object(forKey: Keys.unlocksWithBiometricsAutomatically) as? Bool ?? true
        self.locksOnSystemLock = defaults.object(forKey: Keys.locksOnSystemLock) as? Bool ?? true
        self.keepsSecretValueHistory = defaults.object(forKey: Keys.keepsSecretValueHistory) as? Bool ?? true
        self.checksLinkedFilesOnFocus = defaults.object(forKey: Keys.checksLinkedFilesOnFocus) as? Bool ?? true
        self.itemSortOrderRawValue = ItemSortOrder(
            rawValue: defaults.string(forKey: Keys.itemSortOrder) ?? ""
        )?.rawValue ?? ItemSortOrder.title.rawValue
        self.globalHotkeyKeyCode = defaults.object(forKey: Keys.globalHotkeyKeyCode) as? Int
            ?? Self.defaultHotkeyKeyCode
        self.globalHotkeyModifiers = Self.sanitizedHotkeyModifiers(
            defaults.object(forKey: Keys.globalHotkeyModifiers) as? Int ?? Self.defaultHotkeyModifiers
        )
        self.globalHotkeyDisplay = defaults.string(forKey: Keys.globalHotkeyDisplay)?.nilIfEmptyValue
            ?? Self.defaultHotkeyDisplay
        self.launchesAtLogin = defaults.bool(forKey: Keys.launchesAtLogin)
        self.showsInMenuBarOnly = defaults.bool(forKey: Keys.showsInMenuBarOnly)
        self.lastListDestinationToken = defaults.string(forKey: Keys.lastListDestination)
            .flatMap { $0.count <= 64 ? $0 : nil }
        self.lastSelectedItemID = defaults.string(forKey: Keys.lastSelectedItemID)
            .flatMap(UUID.init(uuidString:))
        self.terminalAccessEnabled = defaults.bool(forKey: Keys.terminalAccessEnabled)
        self.sshAgentEnabled = defaults.bool(forKey: Keys.sshAgentEnabled)
        self.lastBackupExportedAt = defaults.object(forKey: Keys.lastBackupExportedAt) as? Date
        self.backupRemindersEnabled = defaults.object(forKey: Keys.backupRemindersEnabled) as? Bool ?? true
        self.backupReminderThresholdDays = Self.sanitizedBackupReminderDays(
            defaults.object(forKey: Keys.backupReminderThresholdDays) as? Int ?? Self.defaultBackupReminderDays
        )
    }

    /// The choices offered for `backupReminderThresholdDays`.
    nonisolated static let allowedBackupReminderDays = [30, 60, 90]
    nonisolated static let defaultBackupReminderDays = 30

    nonisolated static func sanitizedBackupReminderDays(_ value: Int) -> Int {
        allowedBackupReminderDays.contains(value) ? value : defaultBackupReminderDays
    }

    /// Forgets when the last backup was made. A different vault has a different backup history,
    /// and the old date would vouch for files that hold none of its contents.
    func clearBackupHistory() {
        lastBackupExportedAt = nil
        defaults.removeObject(forKey: Keys.lastBackupExportedAt)
    }

    var itemSortOrder: ItemSortOrder {
        get { ItemSortOrder(rawValue: itemSortOrderRawValue) ?? .title }
        set { itemSortOrderRawValue = newValue.rawValue }
    }

    func makeSettingsSnapshot() -> ExportedSettingsPayload {
        ExportedSettingsPayload(
            autoLockInterval: autoLockInterval,
            clipboardClearInterval: clipboardClearInterval,
            biometricsEnabled: biometricsEnabled,
            globalCommandPaletteHotkeyEnabled: globalCommandPaletteHotkeyEnabled,
            sidebarLibraryExpanded: sidebarLibraryExpanded,
            sidebarWorkspacesExpanded: sidebarWorkspacesExpanded,
            sidebarTypesExpanded: sidebarTypesExpanded,
            sidebarTagsExpanded: sidebarTagsExpanded,
            sidebarEnvironmentsExpanded: sidebarEnvironmentsExpanded,
            sidebarTypesOrder: sidebarTypesOrder,
            sidebarTagsOrder: sidebarTagsOrder,
            sidebarEnvironmentsOrder: sidebarEnvironmentsOrder,
            unlocksWithBiometricsAutomatically: unlocksWithBiometricsAutomatically,
            locksOnSystemLock: locksOnSystemLock,
            keepsSecretValueHistory: keepsSecretValueHistory,
            checksLinkedFilesOnFocus: checksLinkedFilesOnFocus,
            itemSortOrderRawValue: itemSortOrderRawValue
        )
    }

    func applySettings(from payload: ExportedSettingsPayload) {
        // Backup files are untrusted input even after their password is correct. Keep timer
        // values finite/supported and bound arbitrary order arrays before persisting them.
        autoLockInterval = Self.nearestAllowedInterval(
            payload.autoLockInterval,
            allowed: Self.allowedAutoLockIntervals
        )
        clipboardClearInterval = Self.nearestAllowedInterval(
            payload.clipboardClearInterval,
            allowed: Self.allowedClipboardIntervals
        )
        biometricsEnabled = payload.biometricsEnabled
        globalCommandPaletteHotkeyEnabled = payload.globalCommandPaletteHotkeyEnabled
        sidebarLibraryExpanded = payload.sidebarLibraryExpanded
        sidebarWorkspacesExpanded = payload.sidebarWorkspacesExpanded
        sidebarTypesExpanded = payload.sidebarTypesExpanded
        sidebarTagsExpanded = payload.sidebarTagsExpanded
        sidebarEnvironmentsExpanded = payload.sidebarEnvironmentsExpanded
        let validTypes = Set(SecretItemType.allCases.map(\.rawValue))
        sidebarTypesOrder = Self.sanitizedOrder(payload.sidebarTypesOrder)
            .filter { validTypes.contains($0) }
        sidebarTagsOrder = Self.sanitizedOrder(payload.sidebarTagsOrder)
        sidebarEnvironmentsOrder = Self.sanitizedOrder(payload.sidebarEnvironmentsOrder)
        unlocksWithBiometricsAutomatically = payload.unlocksWithBiometricsAutomatically
        locksOnSystemLock = payload.locksOnSystemLock
        keepsSecretValueHistory = payload.keepsSecretValueHistory
        checksLinkedFilesOnFocus = payload.checksLinkedFilesOnFocus
        itemSortOrderRawValue = ItemSortOrder(rawValue: payload.itemSortOrderRawValue)?.rawValue
            ?? ItemSortOrder.title.rawValue
    }

    func applyPrivateSidebarOrders(tags: [String], environments: [String]) {
        sidebarTagsOrder = Self.sanitizedOrder(tags)
        sidebarEnvironmentsOrder = Self.sanitizedOrder(environments)
    }

    /// Reads the plaintext keys written by early 1.2 builds exactly long enough to migrate
    /// them into the encrypted vault. New assignments never write these keys.
    func persistedLegacyPrivateSidebarOrders() -> (tags: [String], environments: [String]) {
        (
            Self.sanitizedOrder(defaults.stringArray(forKey: Keys.sidebarTagsOrder) ?? []),
            Self.sanitizedOrder(defaults.stringArray(forKey: Keys.sidebarEnvironmentsOrder) ?? [])
        )
    }

    func removePersistedPrivateSidebarOrders() {
        defaults.removeObject(forKey: Keys.sidebarTagsOrder)
        defaults.removeObject(forKey: Keys.sidebarEnvironmentsOrder)
    }

    /// Locking releases even this metadata; custom tag and environment names can be as
    /// revealing as item titles. Overwriting Swift strings remains best-effort due to COW.
    func securelyClearPrivateSidebarOrders() {
        for index in sidebarTagsOrder.indices {
            Self.clearString(&sidebarTagsOrder[index])
        }
        for index in sidebarEnvironmentsOrder.indices {
            Self.clearString(&sidebarEnvironmentsOrder[index])
        }
        sidebarTagsOrder.removeAll(keepingCapacity: false)
        sidebarEnvironmentsOrder.removeAll(keepingCapacity: false)
    }

    private static let allowedAutoLockIntervals: [TimeInterval] = [60, 120, 300, 900, 1_800, 3_600]
    private static let allowedClipboardIntervals: [TimeInterval] = [10, 30, 60, 120, 300]

    private static func nearestAllowedInterval(
        _ value: TimeInterval,
        allowed: [TimeInterval]
    ) -> TimeInterval {
        guard value.isFinite else { return allowed[0] }
        return allowed.min { abs($0 - value) < abs($1 - value) } ?? allowed[0]
    }

    /// Keeps a recorded chord to something that can be a global shortcut.
    ///
    /// At least one of Command, Option or Control has to be in it. A bare letter — or one with only
    /// Shift — registered system-wide would intercept that key in every application, which for a
    /// password manager is indistinguishable from a keylogger by anybody watching.
    nonisolated static func sanitizedHotkeyModifiers(_ raw: Int) -> Int {
        let allowed = raw & (cmdKeyMask | optionKeyMask | controlKeyMask | shiftKeyMask)
        guard allowed & (cmdKeyMask | optionKeyMask | controlKeyMask) != 0 else {
            return defaultHotkeyModifiers
        }
        return allowed
    }

    /// Carbon modifier bits, spelled out so this file does not have to import Carbon.
    nonisolated static let cmdKeyMask = 0x0100
    nonisolated static let shiftKeyMask = 0x0200
    nonisolated static let optionKeyMask = 0x0800
    nonisolated static let controlKeyMask = 0x1000

    var isUsingDefaultHotkey: Bool {
        globalHotkeyKeyCode == Self.defaultHotkeyKeyCode
            && globalHotkeyModifiers == Self.defaultHotkeyModifiers
    }

    func resetHotkeyToDefault() {
        globalHotkeyKeyCode = Self.defaultHotkeyKeyCode
        globalHotkeyModifiers = Self.defaultHotkeyModifiers
        globalHotkeyDisplay = Self.defaultHotkeyDisplay
    }

    /// Records a chord, rejecting one with no usable modifier.
    @discardableResult
    func setHotkey(keyCode: Int, modifiers: Int, display: String) -> Bool {
        let sanitized = Self.sanitizedHotkeyModifiers(modifiers)
        guard sanitized == modifiers & (Self.cmdKeyMask | Self.optionKeyMask | Self.controlKeyMask | Self.shiftKeyMask),
              !display.isEmpty else {
            return false
        }
        globalHotkeyKeyCode = keyCode
        globalHotkeyModifiers = sanitized
        globalHotkeyDisplay = display
        return true
    }

    private static func sanitizedOrder(_ values: [String]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for rawValue in values.prefix(500) {
            let value = String(rawValue.prefix(256)).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !value.isEmpty, seen.insert(value).inserted else { continue }
            result.append(value)
        }
        return result
    }

    private static func clearString(_ value: inout String) {
        guard !value.isEmpty else { return }
        value = String(repeating: "\0", count: value.utf8.count)
        value.removeAll(keepingCapacity: false)
    }

    /// Restores the in-memory defaults and removes every persisted preference.
    ///
    /// Assigning first keeps live views and services in sync. Removing the keys afterwards
    /// means a subsequent launch starts from defaults rather than from a second persisted copy.
    func resetToDefaults() {
        autoLockInterval = 300
        clipboardClearInterval = 10
        biometricsEnabled = true
        globalCommandPaletteHotkeyEnabled = true
        sidebarLibraryExpanded = true
        sidebarWorkspacesExpanded = true
        sidebarTypesExpanded = true
        sidebarTagsExpanded = true
        sidebarEnvironmentsExpanded = true
        sidebarTypesOrder = []
        expandedWorkspaceIDs = []
        sidebarTagsOrder = []
        sidebarEnvironmentsOrder = []
        hasShownSensitiveCopyWarning = false
        unlocksWithBiometricsAutomatically = true
        locksOnSystemLock = true
        keepsSecretValueHistory = true
        checksLinkedFilesOnFocus = true
        itemSortOrderRawValue = ItemSortOrder.title.rawValue
        globalHotkeyKeyCode = Self.defaultHotkeyKeyCode
        globalHotkeyModifiers = Self.defaultHotkeyModifiers
        globalHotkeyDisplay = Self.defaultHotkeyDisplay
        launchesAtLogin = false
        showsInMenuBarOnly = false
        lastListDestinationToken = nil
        lastSelectedItemID = nil
        terminalAccessEnabled = false
        sshAgentEnabled = false
        lastBackupExportedAt = nil
        backupRemindersEnabled = true
        backupReminderThresholdDays = Self.defaultBackupReminderDays

        for key in Keys.all {
            defaults.removeObject(forKey: key)
        }
        takeLegacyTerminalSettings()
        onResetToDefaults?()
    }
}

enum VaultLockState: Equatable {
    case setupRequired
    case locked
    case unlocked
}

private struct VaultResetCleanupError: LocalizedError {
    let failures: [String]

    var errorDescription: String? {
        let detail = failures.joined(separator: " ")
        return "PassStore could not remove every vault artefact. \(detail) Try Erase Vault again before creating a new vault."
    }
}

@MainActor
@Observable
final class VaultSessionManager {
    private enum LegacyKeys {
        static let salt = "vault.password.salt"
        static let verifier = "vault.password.verifier"
    }

    var lockState: VaultLockState
    var lastErrorMessage: String?
    var isBiometricAvailable = false
    var isBusy = false
    /// Runs at the start of `lock()`, while the vault is still readable, for anything that has
    /// to be noted from it before it is cleared. `onLock` runs once it has been.
    var onWillLock: (() -> Void)?
    var onLock: (() -> Void)?

    private let defaults: UserDefaults
    private let settings: AppSettingsStore
    private let cryptoService: VaultCryptoService
    private let vaultStore: EncryptedVaultStore
    private let keyStore: VaultKeyStore
    private let memoryStore: VaultMemoryStore
    private var activeVaultKey: Data?
    private var metadata: VaultMetadata?
    /// Opens format 2 vault files.
    private let formatV2Reader: VaultFormatV2Reader
    /// The per-vault Touch ID items of format 2 vaults. Nil: no Touch ID for format 2.
    private let formatV2Keys: VaultFormatV2KeyStore?
    /// This Mac's record of the format 2 versions it accepted, and its Touch ID flags.
    private let formatV2LocalState: VaultFormatV2LocalState
    /// An open format 2 vault. `activeVaultKey` stays nil meanwhile, so no format 1 write can
    /// happen with its key. It writes only when `writesVaultFormatV2` was on at unlock; otherwise
    /// it is read-only.
    private var formatV2Session: FormatV2Session?
    private var activeFormatV2Key: VaultFormatV2.VaultKey? { formatV2Session?.key }
    /// Builds every format 2 write this install makes.
    private let formatV2Writer: VaultFormatV2Writer
    /// A version of a format 2 vault that is older than, or parallel to, the one this Mac last
    /// accepted, waiting for the owner (design §5.2). Its key and contents are held here, not in
    /// the session, until they choose.
    private(set) var pendingVersionDecision: VaultVersionDecision?
    private var pendingFormatV2Version: PendingFormatV2Version?
    /// P5: the folder's `vault.package` is the format 2 stub and `vault.v2` is not there.
    private(set) var isFormatV2DataFileMissing = false
    /// An upgrade of the open format 1 vault waiting for the owner (design §7.1: P6, or the
    /// password after a Touch ID unlock).
    private(set) var formatUpgradeOffer: VaultFormatUpgradeOffer?
    /// The open format 2 vault's folder still holds `vault.package.pre-v2` (decision 7).
    private(set) var hasPreUpgradeCopy = false
    /// Identifies this install in the metadata it writes. See `VaultMetadata.lastWriterID`.
    private let installIdentifier: String
    /// The write counter this session last read or wrote. Anything else on disk means another
    /// copy of PassStore wrote the vault while this one had it open.
    private var loadedWriteCounter = 0
    /// Set when a save was refused because of what is on disk, so the UI can offer the ways out
    /// instead of only reporting a failure. Format 1 only ever reports `.changedElsewhere`.
    private(set) var foreignChange: VaultForeignChange?
    var hasForeignChange: Bool { foreignChange != nil }
    /// What the open vault allows. Read-only when it uses a feature this build may show but not
    /// write (format v2, §6): every write path refuses, including the ones that bypass the memory
    /// store (metadata, password change, rollback copy). Back to read-write when the vault locks.
    private(set) var access: VaultSessionAccess = .readWrite
    /// Which format 2 features the open vault allows (design decision 6).
    var capabilities: VaultCapabilities {
        guard lockState == .unlocked else { return VaultCapabilities(format: nil, access: access) }
        return VaultCapabilities(
            format: formatV2Session == nil ? .format1 : .format2,
            access: access,
            canUpgradeFormat: canUpgradeVaultFormat
        )
    }
    private var lastInteractionAt = ContinuousClock.now
    /// The idle check. Readable so a test can check the run-loop modes it fires in.
    private(set) var timer: Timer?
    private var eventMonitor: Any?
    /// Sleep / screen-lock observers, kept so they can be torn down together.
    private var systemLockObservers: [(center: NotificationCenter, token: NSObjectProtocol)] = []
    /// Invalidates work that crossed an `await` whenever a lock, reset or newer unlock occurs.
    private var securityGeneration: UInt64 = 0

    // Brute-force protection: progressive delay after failed password attempts.
    private var failedPasswordAttempts = 0
    private var lastFailedAttemptAt: Date?

    private static let lockoutDelays: [(threshold: Int, delay: TimeInterval)] = [
        (5, 30), (4, 10), (3, 5), (2, 2), (1, 1)
    ]

    init(
        defaults: UserDefaults = .standard,
        settings: AppSettingsStore,
        cryptoService: VaultCryptoService,
        vaultStore: EncryptedVaultStore,
        keyStore: VaultKeyStore,
        memoryStore: VaultMemoryStore,
        installIdentifier: String = UUID().uuidString,
        formatV2Policy: VaultFormatV2.KDFPolicy = .production,
        formatV2KeyStore: VaultFormatV2KeyStore? = nil
    ) {
        self.installIdentifier = installIdentifier
        self.formatV2Writer = VaultFormatV2Writer(installIdentifier: installIdentifier)
        self.formatV2Reader = VaultFormatV2Reader(policy: formatV2Policy)
        self.formatV2Keys = formatV2KeyStore ?? (keyStore as? VaultFormatV2KeyStore)
        self.formatV2LocalState = VaultFormatV2LocalState(defaults: defaults)
        self.defaults = defaults
        self.settings = settings
        self.cryptoService = cryptoService
        self.vaultStore = vaultStore
        self.keyStore = keyStore
        self.memoryStore = memoryStore
        self.lockState = vaultStore.hasVault() ? .locked : .setupRequired
        restoreLockoutState()
        refreshBiometricAvailability()
        lastErrorMessage = interruptedKeyChangeNotice()
        startMonitoring()
    }

    isolated deinit {
        timer?.invalidate()
        if let eventMonitor {
            NSEvent.removeMonitor(eventMonitor)
        }
        for observer in systemLockObservers {
            observer.center.removeObserver(observer.token)
        }
    }

    // MARK: - Vault creation

    /// Creates a vault, deriving the wrapping key off the main actor so the window stays live.
    func createVault(password: String) async {
        guard !isBusy, lockState == .setupRequired, validateNewVaultPassword(password) else { return }
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        do {
            try performResetCleanup()
            if createsFormatV2 {
                let policy = formatV2Reader.policy
                let vault = try await Task.detached(priority: .userInitiated) {
                    try VaultFormatV2Writer.createVault(password: password, policy: policy)
                }.value
                do {
                    try requireCurrentSecurityOperation(operation, expectedState: .setupRequired)
                } catch {
                    vault.key.wipe()
                    throw error
                }
                try finishFormatV2Creation(vault)
                return
            }
            var vaultKey = cryptoService.generateVaultKey()
            defer { Self.overwrite(&vaultKey) }
            let wrappedKey = try await cryptoService.wrapVaultKeyOffMain(vaultKey, password: password)
            try requireCurrentSecurityOperation(operation, expectedState: .setupRequired)
            try finishVaultCreation(vaultKey: vaultKey, wrappedKey: wrappedKey)
        } catch is CancellationError {
            // A system lock or a newer operation superseded this creation attempt.
        } catch {
            guard isSecurityGenerationCurrent(operation, requiring: .setupRequired) else { return }
            lastErrorMessage = error.localizedDescription
        }
    }

    /// Blocking variant. Only for previews, UI-test fixtures and unit tests, which configure a
    /// deliberately cheap KDF; production paths use the `async` version.
    func createVaultSynchronously(password: String) {
        guard !isBusy, lockState == .setupRequired, validateNewVaultPassword(password) else { return }
        _ = beginExclusiveSecurityOperation()
        do {
            try performResetCleanup()
            if createsFormatV2 {
                try finishFormatV2Creation(try VaultFormatV2Writer.createVault(password: password, policy: formatV2Reader.policy))
                return
            }
            var vaultKey = cryptoService.generateVaultKey()
            defer { Self.overwrite(&vaultKey) }
            let wrappedKey = try cryptoService.wrapVaultKey(vaultKey, password: password)
            try finishVaultCreation(vaultKey: vaultKey, wrappedKey: wrappedKey)
        } catch {
            lastErrorMessage = error.localizedDescription
        }
    }

    private func validateNewVaultPassword(_ password: String) -> Bool {
        guard password.count >= Self.minimumPasswordLength else {
            lastErrorMessage = password.isEmpty
                ? "Password cannot be empty."
                : "Password must be at least \(Self.minimumPasswordLength) characters."
            return false
        }
        return true
    }

    private func finishVaultCreation(vaultKey: Data, wrappedKey: WrappedVaultKey) throws {
        var metadata = VaultMetadata(
            version: 1,
            wrappedVaultKey: wrappedKey,
            biometricUnlockEnabled: false,
            updatedAt: .now
        )
        // The vault starts with one audit entry so "last changed" has an answer from day one.
        let initialSnapshot = VaultSnapshot(
            workspaces: [],
            items: [],
            customTemplates: [],
            masterPasswordHistory: [MasterPasswordChangeEntry(kind: .vaultCreated)]
        )
        let envelope = try cryptoService.encryptVault(initialSnapshot, using: vaultKey)
        _ = syncBiometricState(using: vaultKey, metadata: &metadata)
        do {
            metadata = try writeVault(metadata: metadata, envelope: envelope)
        } catch {
            let operationError = error
            var recoveryFailures: [String] = []
            do { try keyStore.deleteVaultKey() } catch {
                recoveryFailures.append("Keychain: \(error.localizedDescription)")
            }
            do { try vaultStore.resetSecureVault() } catch {
                recoveryFailures.append("encrypted vault: \(error.localizedDescription)")
            }
            guard recoveryFailures.isEmpty else {
                throw VaultStateRecoveryError(
                    operation: "Vault creation",
                    operationError: operationError,
                    recoveryFailures: recoveryFailures
                )
            }
            throw operationError
        }
        let activationWarning = activate(snapshot: initialSnapshot, key: vaultKey, metadata: metadata, access: .readWrite)
        clearLockout()
        lastErrorMessage = activationWarning
    }

    // MARK: - Unlock

    /// Unlocks with the master password. Argon2id runs off the main actor, so `isBusy` is
    /// actually observable for the duration and the window keeps drawing.
    @discardableResult
    func unlockWithPassword(_ password: String) async -> Bool {
        if let message = lockoutMessage() {
            lastErrorMessage = message
            return false
        }
        guard !isBusy, lockState == .locked else { return false }
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        do {
            // The inspection reads all of `vault.v2`: off the main actor.
            if case let .formatV2(container, package) = try await storedFormatOffMain() {
                let opened = try await formatV2Reader.openOffMain(container, password: password)
                do {
                    try requireCurrentSecurityOperation(operation, expectedState: .locked)
                } catch {
                    opened.key.wipe()
                    throw error
                }
                applyFormatV2Unlock(
                    opened, headerBytes: container.headerBytes, package: package, withPassword: true,
                    olderKey: olderKeyRotationInputs(for: opened)
                )
                if lockState == .unlocked {
                    await rewrapFormatV2SlotIfBelowFloor(password: password, operation: operation)
                }
                return lockState == .unlocked
            }
            // Read the file rather than the cache. A vault in a synced folder can have been
            // rewritten since this process last looked, and unlocking a stale copy would show the
            // wrong contents and then refuse to save them.
            let metadata = try vaultStore.loadMetadataFromStorage()
            guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            let envelope = try vaultStore.loadEnvelope()
            var opened = try await cryptoService.openVaultOffMain(
                metadata: metadata,
                envelope: envelope,
                password: password
            )
            defer { Self.overwrite(&opened.vaultKey) }
            var rewrapped: WrappedVaultKey?
            if Self.isLegacyKDF(metadata) {
                rewrapped = try await cryptoService.wrapVaultKeyOffMain(opened.vaultKey, password: password)
            }
            try requireCurrentSecurityOperation(operation, expectedState: .locked)
            // Format 1 has no feature list, so it is read-write, unless it is an older copy of a
            // vault this Mac has opened in format 2 (§5.2).
            try applyUnlock(
                metadata: metadata,
                envelope: envelope,
                vaultKey: opened.vaultKey,
                snapshot: opened.snapshot,
                rewrappedKey: rewrapped,
                access: formatOneAccess(forKey: opened.vaultKey, requested: .readWrite)
            )
            await upgradeAfterPasswordUnlock(password: password, operation: operation)
            return lockState == .unlocked
        } catch is CancellationError {
            return false
        } catch {
            guard isSecurityGenerationCurrent(operation, requiring: .locked) else { return false }
            handlePasswordUnlockFailure(error)
            return false
        }
    }

    /// Blocking variant, for tests and previews. See `createVaultSynchronously`.
    ///
    /// A format 2 vault's access comes from its header (`VaultFormatV2Reader`). `access` applies
    /// to a format 1 vault only, which has no feature list and opens read-write in production:
    /// tests use it to stand in for a feature level on a format 1 fixture.
    @discardableResult
    func unlockWithPasswordSynchronously(_ password: String, access: VaultSessionAccess = .readWrite) -> Bool {
        if let message = lockoutMessage() {
            lastErrorMessage = message
            return false
        }
        guard !isBusy, lockState == .locked else { return false }
        _ = beginExclusiveSecurityOperation()
        do {
            if case let .formatV2(container, package) = try storedFormat() {
                let opened = try formatV2Reader.open(container, password: password)
                applyFormatV2Unlock(
                    opened, headerBytes: container.headerBytes, package: package, withPassword: true,
                    olderKey: olderKeyRotationInputs(for: opened)
                )
                if lockState == .unlocked, let vault = formatV2SlotBelowFloor() {
                    commitFormatV2Rewrap(try? VaultFormatV2.rewrap(vault, password: password, policy: formatV2Reader.policy), of: vault)
                }
                return lockState == .unlocked
            }
            let metadata = try vaultStore.loadMetadataFromStorage()
            guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            let envelope = try vaultStore.loadEnvelope()
            var vaultKey = try cryptoService.unwrapVaultKey(metadata.wrappedVaultKey, password: password)
            defer { Self.overwrite(&vaultKey) }
            let snapshot = try cryptoService.decryptVault(envelope, using: vaultKey)
            let rewrapped = Self.isLegacyKDF(metadata)
                ? try cryptoService.wrapVaultKey(vaultKey, password: password)
                : nil
            try applyUnlock(
                metadata: metadata,
                envelope: envelope,
                vaultKey: vaultKey,
                snapshot: snapshot,
                rewrappedKey: rewrapped,
                access: formatOneAccess(forKey: vaultKey, requested: access)
            )
            upgradeAfterPasswordUnlockSynchronously(password: password)
            return lockState == .unlocked
        } catch {
            handlePasswordUnlockFailure(error)
            return false
        }
    }

    /// Legacy PBKDF2 vaults are re-wrapped with Argon2id on the first successful unlock.
    private static func isLegacyKDF(_ metadata: VaultMetadata) -> Bool {
        metadata.wrappedVaultKey.kdfAlgorithm == nil || metadata.wrappedVaultKey.kdfAlgorithm == "pbkdf2-sha256"
    }

    private func applyUnlock(
        metadata: VaultMetadata,
        envelope: VaultEnvelope,
        vaultKey: Data,
        snapshot: VaultSnapshot,
        rewrappedKey: WrappedVaultKey?,
        access: VaultSessionAccess
    ) throws {
        // A read-only session writes nothing, not even the KDF re-wrap or the Touch ID flag: both
        // rewrite the metadata, and the vault must stay exactly as the newer PassStore left it.
        // They happen at the first read-write unlock instead.
        if access != .readWrite {
            loadedWriteCounter = metadata.writeCounter
            let activationWarning = activate(snapshot: snapshot, key: vaultKey, metadata: metadata, access: access)
            clearLockout()
            lastErrorMessage = activationWarning
            return
        }
        // Adopt the version that was just read before anything is written from it. The migration
        // write below is based on this metadata, and comparing it against a counter left over from
        // before the last lock would report a conflict with nobody.
        loadedWriteCounter = metadata.writeCounter
        var updatedMetadata = metadata
        if let rewrappedKey {
            updatedMetadata.wrappedVaultKey = rewrappedKey
        }
        _ = syncBiometricState(using: vaultKey, metadata: &updatedMetadata)
        if updatedMetadata.biometricUnlockEnabled != metadata.biometricUnlockEnabled
            || rewrappedKey != nil {
            // Persist metadata before exposing plaintext. If this write fails the caller stays
            // fully locked instead of returning `false` with an activated memory store.
            updatedMetadata.updatedAt = .now
            do {
                updatedMetadata = try writeVault(metadata: updatedMetadata, envelope: envelope)
            } catch {
                let operationError = error
                var recoveryFailures: [String] = []
                do {
                    if metadata.biometricUnlockEnabled {
                        try keyStore.saveVaultKey(vaultKey, requireBiometrics: true)
                        settings.biometricsEnabled = true
                    } else {
                        try keyStore.deleteVaultKey()
                        settings.biometricsEnabled = false
                    }
                } catch {
                    recoveryFailures.append("Keychain: \(error.localizedDescription)")
                    settings.biometricsEnabled = false
                    try? keyStore.deleteVaultKey()
                }
                guard recoveryFailures.isEmpty else {
                    throw VaultStateRecoveryError(
                        operation: "Unlock migration",
                        operationError: operationError,
                        recoveryFailures: recoveryFailures
                    )
                }
                throw operationError
            }
        }
        let activationWarning = activate(snapshot: snapshot, key: vaultKey, metadata: updatedMetadata, access: access)
        clearLockout()
        lastErrorMessage = activationWarning
    }

    /// True when a Touch ID prompt would succeed right now. Governs the manual "Use Touch ID"
    /// button, which must stay available even when the automatic prompt is suppressed.
    var canAttemptBiometricUnlock: Bool {
        lockState == .locked
            && settings.biometricsEnabled
            && isBiometricAvailable
            && !isBusy
            && !isPresentingBiometricPrompt
    }

    /// True when PassStore should raise the prompt by itself.
    var shouldOfferAutomaticUnlock: Bool {
        canAttemptBiometricUnlock && !suppressesAutomaticUnlock
    }

    /// Set whenever the vault locks, and cleared when the app next goes to the background.
    ///
    /// Locking is a deliberate act. Prompting for Touch ID a moment later — while the owner
    /// is still sitting in front of the window they just locked — undoes it and makes the
    /// lock command look broken. Leaving the app and coming back is a different intent, and
    /// that does prompt again.
    private(set) var suppressesAutomaticUnlock = false

    /// Called when PassStore resigns active, so returning to it prompts normally again.
    func allowAutomaticUnlockOnNextActivation() {
        suppressesAutomaticUnlock = false
    }

    /// Guards against stacking prompts when several triggers fire at once (launch + focus,
    /// or focus bouncing as the Touch ID sheet takes and returns key window status).
    private(set) var isPresentingBiometricPrompt = false

    @discardableResult
    func unlockWithBiometrics() async -> Bool {
        guard settings.biometricsEnabled else {
            lastErrorMessage = "Biometric unlock is disabled."
            return false
        }
        guard !isBusy, !isPresentingBiometricPrompt else { return false }

        guard lockState == .locked else { return false }
        let operation = beginExclusiveSecurityOperation()
        isPresentingBiometricPrompt = true
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation, clearsBiometricPrompt: true) }

        do {
            if case let .formatV2(container, package) = try await storedFormatOffMain() {
                try requireCurrentSecurityOperation(operation, expectedState: .locked)
                return try await unlockFormatV2WithBiometrics(container, package: package, operation: operation)
            }
            let metadata = try vaultStore.loadMetadataFromStorage()
            guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            guard metadata.biometricUnlockEnabled else {
                lastErrorMessage = "Biometric unlock is not configured."
                return false
            }
            let envelope = try vaultStore.loadEnvelope()
            // `SecItemCopyMatching` blocks its thread for as long as the Touch ID sheet is up,
            // so it cannot run on the main actor without freezing the window behind the sheet,
            // nor on Swift's cooperative pool, where a few such waits leave nothing to run the
            // rest of the app (`BlockingWork`).
            let keyStore = self.keyStore
            let cryptoService = self.cryptoService
            var opened = try await BlockingWork.run { () -> (Data, VaultSnapshot) in
                var vaultKey = try keyStore.readVaultKey(prompt: "Unlock PassStore")
                do {
                    return (vaultKey, try cryptoService.decryptVault(envelope, using: vaultKey))
                } catch {
                    VaultCryptoService.overwrite(&vaultKey)
                    throw error
                }
            }
            defer { Self.overwrite(&opened.0) }
            try requireCurrentSecurityOperation(operation, expectedState: .locked)
            // Format 1 has no feature list, so it is read-write, unless it is an older copy of a
            // vault this Mac has opened in format 2 (§5.2).
            let access = formatOneAccess(forKey: opened.0, requested: .readWrite)
            let activationWarning = activate(snapshot: opened.1, key: opened.0, metadata: metadata, access: access)
            clearLockout()
            lastErrorMessage = activationWarning
            offerUpgradeAfterTouchIDUnlock()
            return true
        } catch is CancellationError {
            return false
        } catch {
            guard isSecurityGenerationCurrent(operation, requiring: .locked) else { return false }
            // A cancelled prompt is a normal outcome, not an error worth shouting about.
            lastErrorMessage = Self.isUserCancelledBiometrics(error) ? nil : error.localizedDescription
            return false
        }
    }

    /// `errSecUserCanceled` / `LAError.userCancel` mean "I'll type it instead", so the lock
    /// screen should stay quiet rather than showing a scary red line.
    private static func isUserCancelledBiometrics(_ error: Error) -> Bool {
        if case let VaultKeyStoreError.unexpectedStatus(status) = error {
            return status == errSecUserCanceled || status == errSecAuthFailed
        }
        let nsError = error as NSError
        return nsError.domain == LAErrorDomain
            && [LAError.userCancel.rawValue, LAError.appCancel.rawValue, LAError.systemCancel.rawValue].contains(nsError.code)
    }

    // MARK: - Rollback copy

    /// Copies the encrypted vault aside before a destructive operation.
    func writeRollbackCopy() throws {
        // Nothing that follows a rollback copy (import, accepting a share) may run read-only.
        try requireWritableSession()
        if formatV2Session != nil {
            try writeFormatV2RollbackCopy()
            return
        }
        guard let activeVaultKey else { throw VaultCryptoError.vaultLocked }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        var settingsData = try encoder.encode(settings.makeSettingsSnapshot())
        defer { Self.overwrite(&settingsData) }
        let settingsEnvelope = try cryptoService.encryptEnvelopePayload(
            settingsData,
            using: activeVaultKey
        )
        try vaultStore.writeRollbackCopy(settingsEnvelope: settingsEnvelope)
    }

    func rollbackCopyDate() -> Date? {
        if formatV2Session != nil { return formatV2Source?.formatV2RollbackDate() }
        return vaultStore.rollbackCopyDate()
    }

    /// Restores the pre-operation vault and locks, so the next unlock reads the restored
    /// files rather than whatever is still in memory.
    ///
    /// The copy is read and decrypted before anything is written. A copy that is damaged, or
    /// belongs to another vault, throws `rollbackCopyUnusable` and leaves the vault on disk — and
    /// this session — exactly as they are.
    func restoreRollbackCopy() throws {
        try requireWritableSession()
        if formatV2Session != nil {
            try restoreFormatV2RollbackCopy()
            return
        }
        guard let activeVaultKey else { throw VaultCryptoError.vaultLocked }
        let copy = try vaultStore.loadRollbackCopy()
        guard copy.metadata.version == 1, copy.envelope.version == 1 else {
            throw VaultCryptoError.unsupportedVaultVersion
        }
        var restoredSnapshot: VaultSnapshot
        let restoredSettings: ExportedSettingsPayload?
        do {
            restoredSnapshot = try cryptoService.decryptVault(copy.envelope, using: activeVaultKey)
            switch copy.settings {
            case let .encrypted(envelope):
                var data = try cryptoService.decryptEnvelopePayload(envelope, using: activeVaultKey)
                defer { Self.overwrite(&data) }
                restoredSettings = try JSONDecoder().decode(ExportedSettingsPayload.self, from: data)
            case let .legacyPlaintext(legacyPayload):
                restoredSettings = legacyPayload
            case nil:
                restoredSettings = nil
            }
        } catch {
            throw VaultCryptoError.rollbackCopyUnusable
        }

        defer {
            // The live graph still represents the imported vault. It must never be flushed
            // over the restored package while the deferred lock tears plaintext down.
            memoryStore.discardPendingPersist()
            lock()
        }
        // Import can change the biometric preference and therefore the Keychain. Reconcile
        // it against the restored metadata without persisting the still-imported memory store.
        if let restoredSettings {
            settings.applySettings(from: restoredSettings)
        }
        // The copy is undone content, not an undone password. A copy taken before a master
        // password change (by a build that did not rewrap it) still carries the key wrapped under
        // the old password; the session's wrapper opens the same vault key, which has just
        // decrypted the copy above.
        var restoredMetadata = copy.metadata
        if let currentWrappedKey = metadata?.wrappedVaultKey {
            restoredMetadata.wrappedVaultKey = currentWrappedKey
        }
        let biometricWarning = syncBiometricState(using: activeVaultKey, metadata: &restoredMetadata)
        restoredSnapshot.privateSidebarTagsOrder = settings.sidebarTagsOrder
        restoredSnapshot.privateSidebarEnvironmentsOrder = settings.sidebarEnvironmentsOrder
        let securedEnvelope = try cryptoService.encryptVault(restoredSnapshot, using: activeVaultKey)
        // Deliberately replaces whatever is on disk — that is the whole point of a rollback — so
        // the foreign-write check is skipped rather than blocking the way out of a bad import.
        try writeVault(metadata: restoredMetadata, envelope: securedEnvelope, checkingForForeignWrite: false)
        try vaultStore.discardRollbackCopy()
        lastErrorMessage = biometricWarning
    }

    func discardRollbackCopy() throws {
        if formatV2Session != nil {
            // A session that does not write format 2 leaves the folder exactly as it found it.
            try requireWritableSession()
            try formatV2Source?.removeFormatV2Rollback(pending: false)
            return
        }
        try vaultStore.discardRollbackCopy()
    }

    // MARK: - Reset

    /// Destroys the vault and every derived artefact so the owner can start over.
    ///
    /// There is deliberately no recovery path for a forgotten master password — the whole
    /// design depends on that — but "start over" is not the same as "recover", and without
    /// it a forgotten password left the app permanently stuck at the lock screen with the
    /// only fix being to delete files in `~/Library` by hand.
    /// Whether erasing has to be authorised first.
    ///
    /// Wiping a vault is destructive and, from the lock screen, reachable by anyone sitting at
    /// an unattended Mac. Where Touch ID is configured there is no reason to allow it
    /// unauthenticated: someone who can pass Touch ID can simply unlock instead, so gating it
    /// costs the owner nothing and removes the "walk up and destroy" case entirely.
    ///
    /// Without Touch ID the gate cannot exist — the whole point of this escape hatch is that
    /// the master password is gone — so the typed confirmation stands on its own. That is no
    /// weaker than the alternative already available to anyone at the machine: deleting the
    /// vault files in Finder.
    var requiresBiometricAuthorisationToErase: Bool {
        settings.biometricsEnabled && isBiometricAvailable && keyStore.isBiometricHardwareAvailable
    }

    /// Confirms the owner's identity before an erase, when that is possible.
    func authoriseErase() async -> Bool {
        guard requiresBiometricAuthorisationToErase else { return true }
        let context = LAContext()
        context.localizedReason = "Erase the PassStore vault"
        do {
            return try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: "Erase the PassStore vault"
            )
        } catch {
            lastErrorMessage = Self.isUserCancelledBiometrics(error)
                ? nil
                : "Erase was not authorised: \(error.localizedDescription)"
            return false
        }
    }

    func resetVaultDestroyingAllData() throws {
        invalidateSecurityOperations()
        isBusy = false
        isPresentingBiometricPrompt = false
        if let window = NSApp?.keyWindow,
           let textView = window.firstResponder as? NSTextView {
            textView.undoManager?.removeAllActions()
            window.makeFirstResponder(nil)
        }
        memoryStore.clear()
        if activeVaultKey != nil {
            activeVaultKey!.withUnsafeMutableBytes { buffer in
                guard let base = buffer.baseAddress else { return }
                memset(base, 0, buffer.count)
            }
        }
        activeVaultKey = nil
        let erasedFormatV2VaultID = activeFormatV2Key?.vaultID
        clearFormatV2State()
        metadata = nil
        loadedWriteCounter = 0
        foreignChange = nil
        access = .readWrite
        let cleanupError: Error?
        do {
            try performResetCleanup(requiringCompleteKeychainCleanup: true, formatV2VaultID: erasedFormatV2VaultID)
            cleanupError = nil
        } catch {
            cleanupError = error
        }
        settings.resetToDefaults()
        clearLockout()
        lockState = vaultStore.hasVault() ? .locked : .setupRequired
        refreshBiometricAvailability()
        lastErrorMessage = cleanupError?.localizedDescription
        onLock?()
        if let cleanupError { throw cleanupError }
    }

    // MARK: - Brute-force lockout
    //
    // Persisted rather than held in memory: an in-memory counter is reset by quitting the
    // app, which makes the delay trivial to skip. The real defence against an attacker with
    // the file is Argon2id, but the on-screen delay should still mean something.

    private enum LockoutKeys {
        static let attempts = "security.failedPasswordAttempts"
        static let lastAttempt = "security.lastFailedAttemptAt"
    }

    /// Nil when a password attempt is allowed, otherwise the message to show.
    private func lockoutMessage() -> String? {
        lockoutRemainingSeconds().map { VaultCryptoError.tooManyFailedAttempts(retryAfterSeconds: $0).localizedDescription }
    }

    private func lockoutRemainingSeconds() -> Int? {
        guard failedPasswordAttempts > 0, let lastFailed = lastFailedAttemptAt else { return nil }
        let required = Self.lockoutDelays.first { failedPasswordAttempts >= $0.threshold }?.delay ?? 0
        let elapsed = Date().timeIntervalSince(lastFailed)
        // A clock moved backwards would otherwise lock the owner out indefinitely.
        guard elapsed >= 0, elapsed < required else { return nil }
        return Int((required - elapsed).rounded(.up))
    }

    private func registerFailedAttempt() {
        recordFailedAttempt()
        lastErrorMessage = "Incorrect password or corrupted vault."
    }

    private func recordFailedAttempt() {
        failedPasswordAttempts = min(failedPasswordAttempts + 1, 5)
        lastFailedAttemptAt = Date()
        defaults.set(failedPasswordAttempts, forKey: LockoutKeys.attempts)
        defaults.set(lastFailedAttemptAt, forKey: LockoutKeys.lastAttempt)
    }

    /// A master password typed into an unlocked window (P2's "Enter New Password…", "Rotate Vault
    /// Key…", a password change) is a guess like one on the lock screen: it waits out the same
    /// delay, and a wrong one counts towards it (part 7 review, F4).
    private func requireNoPasswordLockout() throws {
        if let seconds = lockoutRemainingSeconds() { throw VaultCryptoError.tooManyFailedAttempts(retryAfterSeconds: seconds) }
    }

    /// Counts `error` towards the delay when it says the password was wrong; anything else (a disk
    /// error, another vault) is not a guess.
    private func countPasswordGuess(_ error: Error) {
        switch error as? VaultCryptoError {
        case .incorrectPassword, .incorrectCurrentPassword: recordFailedAttempt()
        default: break
        }
    }

#if DEBUG
    /// Reads the delay state back from the preferences, so a test can set it without waiting.
    func reloadLockoutStateForTests() { restoreLockoutState() }
#endif

    /// Disk/permission failures are operational errors, not guesses at the password. Counting
    /// them towards the brute-force delay can lock the owner out while the correct password is
    /// being used (for example when metadata cannot be rewritten during KDF migration).
    private func handlePasswordUnlockFailure(_ error: Error) {
        // The crypto service maps only wrapped-key authentication failure to this case. A
        // later AES-GCM failure belongs to the vault payload and indicates corruption, not a
        // password guess; retrying the correct password must not create an artificial lockout.
        if error as? VaultCryptoError == .incorrectPassword {
            registerFailedAttempt()
            return
        }
        lastErrorMessage = error.localizedDescription
    }

    private func clearLockout() {
        failedPasswordAttempts = 0
        lastFailedAttemptAt = nil
        defaults.removeObject(forKey: LockoutKeys.attempts)
        defaults.removeObject(forKey: LockoutKeys.lastAttempt)
    }

    private func restoreLockoutState() {
        failedPasswordAttempts = min(max(defaults.integer(forKey: LockoutKeys.attempts), 0), 5)
        lastFailedAttemptAt = defaults.object(forKey: LockoutKeys.lastAttempt) as? Date
    }

    // MARK: - Master password

    /// Re-wraps the existing vault key under a new password. The vault key itself is unchanged, so
    /// stored data needs no re-encryption and the biometric Keychain entry stays valid.
    /// Requires the current password: an unlocked window should not be enough to lock the owner out.
    ///
    /// Every on-disk copy of the wrapper changes in the same operation: the package, the 1.1.1
    /// mirror (rewritten or removed by the store) and the rollback copy kept from the last import
    /// (rewrapped, or discarded when it cannot be). Otherwise the old password plus a copy of the
    /// folder would still unwrap the current vault key, and restoring the rollback copy would
    /// quietly bring the old password back. If any of that fails, the previous password is put
    /// back everywhere instead.
    ///
    /// Both derivations run off the main actor — this is the slowest operation in the app
    /// (two full Argon2id passes) and it used to freeze the settings sheet solid.
    func changeMasterPassword(current: String, to newPassword: String) async throws {
        // A password change rewrites the key slot and the vault; rotation is refused read-only.
        try requireWritableSession()
        guard !newPassword.isEmpty else { throw VaultCryptoError.emptyPassword }
        guard newPassword.count >= Self.minimumPasswordLength else {
            throw VaultCryptoError.passwordTooShort(Self.minimumPasswordLength)
        }
        // Format 2: every password change rotates the vault key (design §4, decision 2).
        if formatV2Session != nil {
            guard newPassword != current else { throw VaultCryptoError.newPasswordMustDiffer }
            try await rotateFormatV2Key(currentPassword: current, newPassword: newPassword, changesPassword: true)
            return
        }
        guard !isBusy, lockState == .unlocked, var metadata, let activeVaultKey else {
            throw VaultCryptoError.vaultLocked
        }

        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }

        // The AES-GCM auth tag makes a successful unwrap proof that `current` is right. Keep
        // malformed metadata distinguishable from a wrong password, and verify the unwrapped
        // key still matches the live session before persisting a new wrapper around it.
        var currentKey: Data
        do {
            currentKey = try await cryptoService.unwrapVaultKeyOffMain(
                metadata.wrappedVaultKey,
                password: current
            )
        } catch VaultCryptoError.incorrectPassword {
            throw VaultCryptoError.incorrectCurrentPassword
        }
        defer { Self.overwrite(&currentKey) }
        try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
        guard currentKey == activeVaultKey else { throw VaultCryptoError.invalidWrappedKey }
        guard newPassword != current else { throw VaultCryptoError.newPasswordMustDiffer }

        metadata.wrappedVaultKey = try await cryptoService.wrapVaultKeyOffMain(currentKey, password: newPassword)
        try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
        metadata.updatedAt = .now
        let previousMetadata = self.metadata
        let previousHistory = memoryStore.masterPasswordHistory
        // Recorded before the save so the new entry rides along in the same encrypted write.
        memoryStore.recordMasterPasswordChange(.changed)
        do {
            try saveCurrentVault(metadataOverride: metadata)
            try moveRollbackCopyToNewPassword(metadata.wrappedVaultKey)
        } catch {
            memoryStore.masterPasswordHistory = previousHistory
            self.metadata = previousMetadata
            // A failure before anything was written — another writer got there first, the disk is
            // full, the undo copy cannot follow — leaves the vault on disk as it was. There is
            // nothing to repair, and a repair write would overwrite the other writer's version
            // (or, on a full disk, fail and lock the vault for nothing). The conflict notice, if
            // that was the cause, stays up.
            if let notStarted = error as? VaultWriteNotStarted {
                if (notStarted.reason as? VaultCryptoError) == .vaultChangedElsewhere { foreignChange = .changedElsewhere }
                throw notStarted.reason
            }
            if (error as? VaultCryptoError) == .vaultChangedElsewhere { throw error }
            let operationError = error
            // Otherwise the store may have thrown after touching a file: put the prior state back,
            // still refusing to write over a version somebody else saved meanwhile.
            var recoveryFailures: [String] = []
            if let previousMetadata {
                do {
                    let previousEnvelope = try cryptoService.encryptVault(
                        currentSnapshotIncludingPrivateSettings(),
                        using: currentKey
                    )
                    adoptOwnUnconfirmedWrite()
                    // A repair write putting back the state that was already there.
                    try writeVault(metadata: previousMetadata, envelope: previousEnvelope)
                } catch {
                    recoveryFailures.append("encrypted vault: \(error.localizedDescription)")
                }
            }
            if !recoveryFailures.isEmpty {
                lock()
                throw VaultStateRecoveryError(
                    operation: "Master password change",
                    operationError: operationError,
                    recoveryFailures: recoveryFailures
                )
            }
            throw operationError
        }
    }

    /// Brings the rollback copy over to the new password, or removes it when its format cannot
    /// be rewritten: losing the undo of an import is the lesser harm than a copy that keeps
    /// opening with the password the owner just retired. Any other failure — a read error, a
    /// sync client replacing the file — leaves the copy alone: the file store has carried it over
    /// inside the save already, and realigns it at the next unlock. Throws only when a copy that
    /// cannot be rewritten could not be removed either; it is then still whole.
    private func moveRollbackCopyToNewPassword(_ wrappedVaultKey: WrappedVaultKey) throws {
        do {
            try vaultStore.rewrapRollbackCopy(with: wrappedVaultKey)
        } catch VaultCryptoError.rollbackCopyCannotBeRewritten {
            try vaultStore.discardRollbackCopy()
        } catch {
            // Left as it is; see above.
        }
    }

    /// When a save threw after it may have written — this session's own stamp now on disk —
    /// adopts that write as the version this session holds, so the repair that follows is not
    /// mistaken for a conflict. Anything else on disk is left for the conflict check to catch.
    private func adoptOwnUnconfirmedWrite() {
        guard let onDisk = try? vaultStore.loadMetadataFromStorage(),
              onDisk.lastWriterID == installIdentifier,
              onDisk.writeCounter == loadedWriteCounter + 1 else { return }
        loadedWriteCounter = onDisk.writeCounter
    }

    /// Newest-first record of master password events, or empty while locked.
    var masterPasswordHistory: [MasterPasswordChangeEntry] {
        guard lockState == .unlocked else { return [] }
        return memoryStore.masterPasswordHistory
    }

    /// When the master password was last rotated. Nil if it has never been changed since
    /// the vault was created, or if the vault predates 1.1.1.
    var masterPasswordLastChangedAt: Date? {
        masterPasswordHistory
            .filter { $0.kind == .changed }
            .map(\.changedAt)
            .max()
    }

    nonisolated static let minimumPasswordLength = 8

    func syncBiometricPreferenceIfUnlocked() throws {
        // Format 2 keeps Touch ID per Mac, outside the vault. Turning it off removes this vault's
        // item now. Turning it on stores the key at once in a session that proved its slot with
        // the password; one that did not (read-only) stores it at the next password unlock.
        if lockState == .unlocked, let session = formatV2Session {
            if !settings.biometricsEnabled {
                _ = removeFormatV2TouchID(vaultID: session.key.vaultID)
            } else if let vault = session.vault, let warning = syncFormatV2TouchID(vault) {
                lastErrorMessage = warning
            }
            refreshBiometricAvailability()
            return
        }
        guard lockState == .unlocked, let activeVaultKey, var metadata else {
            refreshBiometricAvailability()
            return
        }
        // The setting's didSet fires before this method. If a master-password operation owns
        // the metadata, revert the toggle to its committed value instead of racing and later
        // having one operation silently overwrite the other.
        if isBusy {
            guard settings.biometricsEnabled == metadata.biometricUnlockEnabled else {
                settings.biometricsEnabled = metadata.biometricUnlockEnabled
                throw VaultCryptoError.securityOperationInProgress
            }
            refreshBiometricAvailability()
            return
        }
        // The flag lives in the metadata, which a read-only session must not rewrite. Put the
        // toggle back before the Keychain is touched.
        if access != .readWrite {
            settings.biometricsEnabled = metadata.biometricUnlockEnabled
            try requireWritableSession()
        }
        let previousMetadata = metadata
        let biometricWarning = syncBiometricState(using: activeVaultKey, metadata: &metadata)
        do {
            try saveCurrentVault(metadataOverride: metadata)
            lastErrorMessage = biometricWarning
        } catch {
            let persistenceError = error
            self.metadata = previousMetadata

            // The Keychain was changed before the encrypted metadata write. If that write
            // fails, put both the preference and the key back exactly as they were so the
            // running session, on-disk metadata and next lock screen cannot disagree.
            var recoveryFailures: [String] = []
            do {
                if previousMetadata.biometricUnlockEnabled {
                    try keyStore.saveVaultKey(activeVaultKey, requireBiometrics: true)
                    settings.biometricsEnabled = true
                } else {
                    try keyStore.deleteVaultKey()
                    settings.biometricsEnabled = false
                }
            } catch {
                recoveryFailures.append("Keychain: \(error.localizedDescription)")
                // Fail closed: even if an old Keychain item could not be removed, the app
                // must not offer or attempt biometric unlock with inconsistent metadata.
                settings.biometricsEnabled = false
                try? keyStore.deleteVaultKey()
            }

            // A file-backed store may throw after replacing one of its two files. Repair the
            // complete old pair as well; otherwise the next launch could observe the failed
            // preference even though this session reverted it.
            do {
                let previousEnvelope = try cryptoService.encryptVault(
                    currentSnapshotIncludingPrivateSettings(),
                    using: activeVaultKey
                )
                // A repair write putting back the state that was already there.
                try writeVault(metadata: previousMetadata, envelope: previousEnvelope, checkingForForeignWrite: false)
            } catch {
                recoveryFailures.append("encrypted vault: \(error.localizedDescription)")
                settings.biometricsEnabled = false
            }
            refreshBiometricAvailability()
            let surfaced = BiometricPreferencePersistenceError(
                persistenceError: persistenceError,
                recoveryFailures: recoveryFailures
            )
            lastErrorMessage = surfaced.localizedDescription
            throw surfaced
        }
    }

    func lock() {
        onWillLock?()
        invalidateSecurityOperations()
        isBusy = false
        isPresentingBiometricPrompt = false
        // AppKit's field editor can retain typed values in its undo stack after SwiftUI has
        // removed the editor. Locking is a hard plaintext boundary, so drop that history and
        // end editing before the bound view state is cleared.
        if let window = NSApp?.keyWindow,
           let textView = window.firstResponder as? NSTextView {
            textView.undoManager?.removeAllActions()
            window.makeFirstResponder(nil)
        }
        // Coalesced last-access timestamps are still owed a write. Encrypt it while the key is
        // here (clearing first made every immediate lock silently lose it), but write it only once
        // the key and the plaintext are gone: on a slow volume the write can take a long time, and
        // a lock — on sleep or screen lock as well — must not keep the key in memory meanwhile.
        let owesWrite = memoryStore.takePendingPersist()
        let pendingWrite = owesWrite && formatV2Session == nil ? try? prepareSave() : nil
        // Format 2 the same way: sealed now, written (after the S1 check) once the key is gone.
        let pendingFormatV2Write = owesWrite ? try? prepareFormatV2Save() : nil
        // Overwrite key bytes before releasing the reference so the material
        // doesn't linger in freed memory pages.
        if activeVaultKey != nil {
            activeVaultKey!.withUnsafeMutableBytes { buffer in
                guard let base = buffer.baseAddress else { return }
                memset(base, 0, buffer.count)
            }
        }
        activeVaultKey = nil
        clearFormatV2State()
        metadata = nil
        memoryStore.clear()
        settings.securelyClearPrivateSidebarOrders()
        // Only ciphertext and the wrapped key are left for this write.
        if let pendingWrite, (try? writeVault(metadata: pendingWrite.metadata, envelope: pendingWrite.envelope)) != nil {
            settings.removePersistedPrivateSidebarOrders()
        }
        if let pendingFormatV2Write, (try? commitFormatV2Write(pendingFormatV2Write)) != nil {
            settings.removePersistedPrivateSidebarOrders()
        }
        // Forget which version was held. The next unlock adopts whatever is on disk then — without
        // this, unlocking a vault a sync client had rolled back would look like a conflict.
        loadedWriteCounter = 0
        foreignChange = nil
        formatUpgradeOffer = nil
        hasPreUpgradeCopy = false
        access = .readWrite
        // The failed-attempt penalty is deliberately left alone: a successful unlock clears
        // it, and locking must not become a way to shrug one off.
        // Do not immediately offer to undo what was just asked for.
        suppressesAutomaticUnlock = true
        lockState = vaultStore.hasVault() ? .locked : .setupRequired
        refreshBiometricAvailability()
        onLock?()
    }

    func touchInteraction() {
        // Avoid mutating observable state on every keypress while locked (password field); not needed for auto-lock anyway.
        guard lockState == .unlocked else { return }
        lastInteractionAt = ContinuousClock.now
    }

    /// Writes out anything this session still owes before the vault file is copied or moved.
    func flushPendingWrites() {
        memoryStore.flushPendingPersist()
    }

    /// Re-reads the situation after the store has been pointed at a different vault file.
    ///
    /// The biometric Keychain entry is dropped on purpose: it holds the key to the vault being
    /// left behind, and offering Touch ID for a vault it cannot open produces a decryption failure
    /// that looks like corruption. One password unlock re-establishes it.
    func refreshAfterVaultFileChange() {
        discardPendingVersion()
        try? keyStore.deleteVaultKey()
        loadedWriteCounter = 0
        foreignChange = nil
        lastErrorMessage = nil
        clearLockout()
        lockState = vaultStore.hasVault() ? .locked : .setupRequired
        refreshBiometricAvailability()
    }

    // MARK: - Writing, and who wrote last
    //
    // A vault in a synced folder can be open on two Macs at once. Neither of them can see the
    // other, so the only thing that stops the second save from throwing away the first is a
    // marker in the file itself. Every write this session performs goes through `writeVault`, so
    // the counter can never be skipped — a skipped bump makes the *next* save look like somebody
    // else's work and reports a conflict that never happened.

    /// Stamps this install's marker on the metadata and writes it.
    ///
    /// The counter only ever goes up, including when adopting a file that came back from a sync
    /// conflict with a lower one: a counter that can go backwards cannot be compared.
    @discardableResult
    private func writeVault(
        metadata: VaultMetadata,
        envelope: VaultEnvelope,
        checkingForForeignWrite: Bool = true
    ) throws -> VaultMetadata {
        // Every write to the vault files funnels through here, repair writes included.
        try requireWritableSession()
        if checkingForForeignWrite {
            try requireNoForeignWrite()
        }
        var stamped = metadata
        stamped.writeCounter = max(loadedWriteCounter, onDiskWriteCounter ?? 0) + 1
        stamped.lastWriterID = installIdentifier
        try vaultStore.save(metadata: stamped, envelope: envelope)
        loadedWriteCounter = stamped.writeCounter
        foreignChange = nil
        return stamped
    }

    /// Throws `vaultIsReadOnly` when the open vault may be viewed but not written.
    func requireWritableSession() throws {
        if case let .readOnly(featureName, minimumAppVersion) = access {
            throw VaultCryptoError.vaultIsReadOnly(featureName: featureName, minimumAppVersion: minimumAppVersion)
        }
    }

    /// Puts the notice away without choosing. The conflict itself is unresolved, so the next save
    /// raises it again — which is better than pretending it went away.
    func dismissForeignChangeNotice() {
        foreignChange = nil
    }

    private var onDiskWriteCounter: Int? {
        (try? vaultStore.loadMetadataFromStorage())?.writeCounter
    }

    /// Throws when the vault on disk is not the one this session read.
    private func requireNoForeignWrite() throws {
        // No file yet means this is the creating write, which cannot conflict with anything. A
        // file that cannot be read is not "no file": writing over it unchecked could discard a
        // newer version — or a newer format — that another Mac saved.
        guard vaultStore.hasVault() else { return }
        let onDisk: VaultMetadata
        do {
            onDisk = try vaultStore.loadMetadataFromStorage()
        } catch {
            throw VaultWriteNotStarted(reason: error)
        }
        guard onDisk.writeCounter != loadedWriteCounter else { return }
        foreignChange = .changedElsewhere
        throw VaultCryptoError.vaultChangedElsewhere
    }

    /// Confirms the vault sitting on disk right now opens with the key this session holds.
    ///
    /// Used after copying a vault to a new folder, so nothing is deleted from the old one until
    /// the copy has been proven to work.
    func verifyOnDiskVaultReadable() throws {
        if let vault = formatV2Session?.vault {
            try verifyFormatV2OnDisk(vault)
            return
        }
        guard let activeVaultKey else { throw VaultCryptoError.vaultLocked }
        let metadata = try vaultStore.loadMetadataFromStorage()
        guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
        let envelope = try vaultStore.loadEnvelope()
        _ = try cryptoService.decryptVault(envelope, using: activeVaultKey)
    }

    /// Takes what is on disk and discards what this session holds in memory.
    ///
    /// The way out of a conflict for somebody who would rather keep the other Mac's work. It does
    /// not need the master password again, because the vault key is unchanged unless the password
    /// itself was rotated elsewhere — and that case locks instead of guessing.
    func reloadFromDisk() throws {
        if formatV2Session?.vault != nil {
            try reloadFormatV2FromDisk()
            return
        }
        guard let activeVaultKey else { throw VaultCryptoError.vaultLocked }
        let metadata = try vaultStore.loadMetadataFromStorage()
        guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
        let envelope = try vaultStore.loadEnvelope()

        let snapshot: VaultSnapshot
        do {
            snapshot = try cryptoService.decryptVault(envelope, using: activeVaultKey)
        } catch {
            // Whatever is on disk was wrapped under a different password. Nothing this session
            // holds can open it, so the honest outcome is to lock and let them unlock it.
            memoryStore.discardPendingPersist()
            lock()
            throw VaultCryptoError.vaultChangedElsewhereAndRelocked
        }

        // The in-memory graph is about to be replaced; a queued write from it must not land.
        memoryStore.discardPendingPersist()
        foreignChange = nil
        loadedWriteCounter = metadata.writeCounter
        // The same vault, so the same access. The v2 reader will re-derive it from the header.
        let warning = activate(snapshot: snapshot, key: activeVaultKey, metadata: metadata, access: access)
        lastErrorMessage = warning
    }

    /// "Use the Other Version" for the UI: a format 2 vault is read and decrypted off the main
    /// actor (up to 256 MiB). The blocking `reloadFromDisk` stays for tests.
    func reloadFromDiskInBackground() async throws {
        guard formatV2Session?.vault != nil else { return try reloadFromDisk() }
        try await reloadFormatV2FromDiskOffMain()
    }

    /// "Keep My Version" and "Save It Again" for the UI: a format 2 vault's other version is read
    /// and authenticated off the main actor. The blocking `overwriteForeignChange` stays for tests.
    func overwriteForeignChangeInBackground() async throws {
        guard formatV2Session?.vault != nil else { return try overwriteForeignChange() }
        try requireWritableSession()
        try await keepFormatV2VersionOffMain()
    }

    /// Keeps this session's version and writes over the other one.
    func overwriteForeignChange() throws {
        if formatV2Session?.vault != nil {
            try requireWritableSession()
            try keepFormatV2Version()
            return
        }
        guard activeVaultKey != nil else { throw VaultCryptoError.vaultLocked }
        try requireWritableSession()
        // Adopt whatever is on disk as the floor, so the write lands above it and the other Mac
        // sees a conflict in turn rather than silently losing this one too.
        loadedWriteCounter = max(loadedWriteCounter, onDiskWriteCounter ?? 0)
        foreignChange = nil
        try saveCurrentVault()
    }

    func saveCurrentVault(metadataOverride: VaultMetadata? = nil) throws {
        if formatV2Session?.vault != nil {
            try commitFormatV2Write(try prepareFormatV2Save())
            settings.removePersistedPrivateSidebarOrders()
            return
        }
        let prepared = try prepareSave(metadataOverride: metadataOverride)
        self.metadata = try writeVault(metadata: prepared.metadata, envelope: prepared.envelope)
        // Early 1.2 builds wrote user-defined tag/environment labels to UserDefaults. Once
        // any encrypted save succeeds, the migrated values are durable and the plaintext
        // compatibility copy should not remain until a later lock/unlock cycle.
        settings.removePersistedPrivateSidebarOrders()
    }

    /// The metadata and ciphertext a save would write: everything that needs the key.
    private func prepareSave(metadataOverride: VaultMetadata? = nil) throws -> (metadata: VaultMetadata, envelope: VaultEnvelope) {
        guard let activeVaultKey else { throw VaultCryptoError.vaultLocked }
        // Sidebar orders, the private-metadata migration and every other direct save land here
        // without going through a memory-store transaction.
        try memoryStore.requireWritable()
        guard var metadata = metadataOverride ?? self.metadata else { throw VaultCryptoError.metadataMissing }
        metadata.updatedAt = .now
        let envelope = try cryptoService.encryptVault(currentSnapshotIncludingPrivateSettings(), using: activeVaultKey)
        return (metadata, envelope)
    }

    private func currentSnapshotIncludingPrivateSettings() -> VaultSnapshot {
        var snapshot = memoryStore.makeSnapshot()
        snapshot.privateSidebarTagsOrder = settings.sidebarTagsOrder
        snapshot.privateSidebarEnvironmentsOrder = settings.sidebarEnvironmentsOrder
        return snapshot
    }

    @discardableResult
    private func activate(
        snapshot: VaultSnapshot,
        key: Data,
        metadata: VaultMetadata,
        access: VaultSessionAccess
    ) -> String? {
        let legacyOrders = settings.persistedLegacyPrivateSidebarOrders()
        let needsPrivateMetadataMigration = snapshot.privateSidebarTagsOrder == nil
            || snapshot.privateSidebarEnvironmentsOrder == nil
        settings.applyPrivateSidebarOrders(
            tags: snapshot.privateSidebarTagsOrder ?? legacyOrders.tags,
            environments: snapshot.privateSidebarEnvironmentsOrder ?? legacyOrders.environments
        )
        activeVaultKey = key
        self.metadata = metadata
        // `max` rather than assignment: a creating or migrating write has already stamped a higher
        // counter than the metadata this was called with, and the copy that came back from a sync
        // conflict may carry a lower one. Either way the counter must not go backwards.
        loadedWriteCounter = max(loadedWriteCounter, metadata.writeCounter)
        self.access = access
        memoryStore.activate(snapshot: snapshot, access: access) { [weak self] in
            try self?.saveCurrentVault()
        }
        lockState = .unlocked
        touchInteraction()
        refreshBiometricAvailability()
        vaultStore.tidyAfterOpening()
        guard needsPrivateMetadataMigration else {
            settings.removePersistedPrivateSidebarOrders()
            return nil
        }
        // The move into the encrypted vault is a write; the legacy copy stays until a read-write
        // session can make it.
        guard access == .readWrite else { return nil }
        do {
            try saveCurrentVault()
            settings.removePersistedPrivateSidebarOrders()
            return nil
        } catch {
            return "The vault unlocked, but PassStore could not move private sidebar metadata into the encrypted vault (\(error.localizedDescription)). It will retry on the next unlock."
        }
    }

    private func syncBiometricState(using vaultKey: Data, metadata: inout VaultMetadata) -> String? {
        if settings.biometricsEnabled && keyStore.isBiometricHardwareAvailable {
            do {
                try keyStore.saveVaultKey(vaultKey, requireBiometrics: true)
                metadata.biometricUnlockEnabled = true
                return nil
            } catch {
                try? keyStore.deleteVaultKey()
                metadata.biometricUnlockEnabled = false
                settings.biometricsEnabled = false
                return error.localizedDescription
            }
        } else {
            do {
                try keyStore.deleteVaultKey()
            } catch {
                metadata.biometricUnlockEnabled = false
                return "Touch ID is disabled, but its old Keychain item could not be removed: \(error.localizedDescription)"
            }
            metadata.biometricUnlockEnabled = false
            return nil
        }
    }

    private func refreshBiometricAvailability() {
        isFormatV2DataFileMissing = lockState == .locked && (formatV2Source?.formatV2DataFileIsMissing() ?? false)
        // Format 2: per Mac. Offered only while the Keychain item holds the key the file names,
        // so a key changed on another Mac hides the button instead of failing a prompt.
        if let preamble = formatV2Source?.formatV2Preamble() {
            isBiometricAvailable = settings.biometricsEnabled
                && (formatV2Keys?.isBiometricHardwareAvailable ?? false)
                && formatV2LocalState.offersTouchID(vaultID: preamble.vaultID, keyID: preamble.keyID)
            return
        }
        let metadata = try? vaultStore.loadMetadata()
        isBiometricAvailable = settings.biometricsEnabled
            && keyStore.isBiometricHardwareAvailable
            && (metadata?.biometricUnlockEnabled ?? false)
    }

    private func performResetCleanup(requiringCompleteKeychainCleanup: Bool = false, formatV2VaultID: Data? = nil) throws {
        var failures: [String] = []
        do { try keyStore.deleteVaultKey() } catch {
            if requiringCompleteKeychainCleanup {
                failures.append("Keychain key: \(error.localizedDescription)")
            }
        }
        // A format 2 vault's Touch ID item and this Mac's record of it go with the vault. With an
        // open session its ID is authenticated, and both go. From the lock screen the only ID
        // is the one the file about to be deleted claims, which anyone who can write to the
        // folder can set to another vault's. Then only the Touch ID item and flag go (the worst
        // a forged ID does is make that other vault ask for its password once), never the
        // record of what this Mac has seen, which is what notices a rolled-back copy.
        if let vaultID = formatV2VaultID ?? formatV2Source?.formatV2Preamble()?.vaultID {
            do { try formatV2Keys?.deleteFormatV2Key(vaultID: vaultID) } catch {
                if requiringCompleteKeychainCleanup {
                    failures.append("Keychain key: \(error.localizedDescription)")
                }
            }
            if formatV2VaultID != nil {
                formatV2LocalState.forget(vaultID: vaultID)
            } else {
                formatV2LocalState.removeTouchIDFlag(for: vaultID)
            }
        }
        // Never a hard failure: this clears secrets belonging to a former app identity that a
        // sandboxed build may not be able to address at all. Erasing the current vault is what
        // the owner asked for, and that is covered by the checks around it.
        try? keyStore.clearLegacySecrets()
        do { try vaultStore.resetSecureVault() } catch {
            failures.append("Encrypted vault files: \(error.localizedDescription)")
        }
        do { try vaultStore.resetLegacyArtifacts() } catch {
            failures.append("Legacy vault files: \(error.localizedDescription)")
        }
        defaults.removeObject(forKey: LegacyKeys.salt)
        defaults.removeObject(forKey: LegacyKeys.verifier)
        guard failures.isEmpty else { throw VaultResetCleanupError(failures: failures) }
    }

    /// Token used by view-model operations that must not install results after a lock.
    func captureSecurityGeneration() -> UInt64 {
        securityGeneration
    }

    func isSecurityGenerationCurrent(_ generation: UInt64, requiring state: VaultLockState = .unlocked) -> Bool {
        securityGeneration == generation && lockState == state
    }

    private func beginExclusiveSecurityOperation() -> UInt64 {
        securityGeneration &+= 1
        return securityGeneration
    }

    private func invalidateSecurityOperations() {
        securityGeneration &+= 1
    }

    /// An invalidated operation may finish after a newer unlock has already started. Only the
    /// operation that still owns the generation may clear shared progress/prompt state;
    /// otherwise the older task makes the UI accept a third expensive KDF concurrently.
    private func finishExclusiveSecurityOperation(
        _ generation: UInt64,
        clearsBiometricPrompt: Bool = false
    ) {
        guard securityGeneration == generation else { return }
        isBusy = false
        if clearsBiometricPrompt {
            isPresentingBiometricPrompt = false
        }
    }

    private func requireCurrentSecurityOperation(_ generation: UInt64, expectedState: VaultLockState) throws {
        guard isSecurityGenerationCurrent(generation, requiring: expectedState), !Task.isCancelled else {
            throw CancellationError()
        }
    }

    private static func overwrite(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset(base, 0, buffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    /// Locks if nothing has happened for the auto-lock interval.
    ///
    /// Internal, and `now` injectable, so a test can step past the deadline instead of waiting
    /// for it. Measured on the continuous clock: it keeps counting while the Mac sleeps, like the
    /// wall clock did, but setting the clock back can no longer stretch an unlocked session.
    func lockIfIdle(now: ContinuousClock.Instant = .now) {
        guard lockState == .unlocked else {
            // A version held for the owner's decision at unlock holds the key and the contents
            // while the vault looks locked. Left alone, it goes when a session would have.
            if let offeredAt = pendingFormatV2Version?.offeredAt,
               offeredAt.duration(to: now) >= .seconds(settings.autoLockInterval) {
                discardPendingVersion()
            }
            return
        }
        if lastInteractionAt.duration(to: now) >= .seconds(settings.autoLockInterval) {
            lock()
        }
    }

    private func startMonitoring() {
        // Common modes, so an open menu (the menu bar extra) or a modal panel cannot hold the
        // vault open past its auto-lock time. The check compares timestamps rather than counting
        // ticks, so a late tick still locks at once.
        timer = CommonModesTimer.schedule(interval: 5, repeats: true) { [weak self] in
            self?.lockIfIdle()
        }
        eventMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel]) { [weak self] event in
            self?.touchInteraction()
            return event
        }
        installSystemLockTriggers()
    }

    /// Locks when the Mac itself becomes unattended.
    ///
    /// The inactivity timer alone was not enough: closing the lid or hitting the screensaver
    /// hotkey left the vault unlocked in memory for as long as the auto-lock interval, which
    /// is exactly the moment it should have been sealed.
    private func installSystemLockTriggers() {
        let workspaceCenter = NSWorkspace.shared.notificationCenter
        let distributedCenter = DistributedNotificationCenter.default()

        let workspaceTriggers: [Notification.Name] = [
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification,
            NSWorkspace.sessionDidResignActiveNotification
        ]
        for name in workspaceTriggers {
            let token = workspaceCenter.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in self?.lockForSystemEvent() }
            }
            systemLockObservers.append((center: workspaceCenter, token: token))
        }

        // Screen lock / screensaver start are only published on the distributed centre.
        for name in ["com.apple.screenIsLocked", "com.apple.screensaver.didstart"] {
            let token = distributedCenter.addObserver(
                forName: Notification.Name(name),
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in self?.lockForSystemEvent() }
            }
            systemLockObservers.append((center: distributedCenter, token: token))
        }
    }

    /// Internal so the race between a system lock and an in-flight unlock can be covered by
    /// a deterministic regression test without synthesising global macOS notifications.
    func lockForSystemEvent() {
        guard settings.locksOnSystemLock else {
            // Not locking the session is the owner's choice; a version held for a decision, with
            // its key, still goes, whether or not the vault is unlocked.
            discardPendingVersion()
            return
        }
        // Calling `lock()` while an unlock/create task is in flight invalidates its token even
        // though the visible state is already `.locked`/`.setupRequired`.
        lock()
    }
}

// MARK: - Format 2
//
// Reading (design §7.3) is always on. Writing (§3, §5) only when `writesVaultFormatV2` was on at
// creation or unlock; otherwise every format 2 session is read-only, as before the writer
// existed. The access always comes from the authenticated header, so a feature that forbids
// writing is the reason given when there is one.

/// The open format 2 vault.
private struct FormatV2Session {
    let key: VaultFormatV2.VaultKey
    /// The key with a slot list proven in this session. Present only when the session writes
    /// format 2.
    let vault: VaultFormatV2.UnlockedVault?
    /// The authenticated header of the version this session last read or wrote.
    var header: VaultFormatV2.Header
    /// That version's header bytes, exactly as on disk. A save goes ahead only while `vault.v2`
    /// still starts with them (S1).
    var headerBytes: Data
    /// The highest generation of this epoch this Mac has seen. After the owner chose an older
    /// version, the next write still lands above every generation already seen, so no two
    /// versions of the vault share one.
    var generationFloor: UInt64 = 0
}

/// An authenticated version held back for `VaultVersionDecision`.
private struct PendingFormatV2Version {
    let opened: VaultFormatV2Reader.Opened
    let headerBytes: Data
    let package: VaultFolderPackageState?
    let withPassword: Bool
    /// When it was offered. One the owner leaves alone is discarded, with its key and contents,
    /// after the auto-lock interval, like an unlocked session would be locked.
    let offeredAt: ContinuousClock.Instant
    /// A copy from before a key change, found at a password unlock: what the rotation that makes
    /// it the current vault needs besides the new password the owner then chooses (design §5.2).
    let olderKey: OlderKeyRotationInputs?
}

/// A copy from before a key change, opened by a password unlock that writes: its proven key and
/// slot, the epoch of the new key that would make it current, and its folder.
private struct OlderKeyRotationInputs: Sendable {
    let vault: VaultFormatV2.UnlockedVault
    let newEpoch: UInt32
    let classifier: VaultFolderClassifier
}

/// A sealed write waiting for its S1 check (S0 done).
private struct PreparedFormatV2Write {
    let sealed: VaultFormatV2.SealedFile
    /// What `vault.v2` must start with for this write to replace it; nil: it must be missing.
    let expected: Data?

    /// The new file's header bytes, `[0, 16 + H)`.
    var headerBytes: Data { Self.headerBytes(of: sealed) }

    static func headerBytes(of sealed: VaultFormatV2.SealedFile) -> Data {
        let prefix = [UInt8](sealed.bytes.prefix(VaultFormatV2.prefixLength))
        let length = Int(prefix[12]) << 24 | Int(prefix[13]) << 16 | Int(prefix[14]) << 8 | Int(prefix[15])
        return Data(sealed.bytes.prefix(VaultFormatV2.prefixLength + length))
    }
}

extension VaultSessionManager {
    private enum StoredFormat {
        case formatV1
        case formatV2(VaultFormatV2.Container, VaultFolderPackageState)
    }

    private var formatV2Source: FormatV2VaultSource? { vaultStore as? FormatV2VaultSource }

    /// New vaults are format 2 while the flag is on and the store has a folder to put one in.
    private var createsFormatV2: Bool { settings.writesVaultFormatV2 && formatV2Source != nil }

    /// What the folder holds, for an unlock. A store without a folder holds format 1. A folder
    /// whose `vault.v2` does not parse is an error, never a fall-back to its format 1 package.
    private func storedFormat() throws -> StoredFormat {
        guard let source = formatV2Source else { return .formatV1 }
        return try Self.storedFormat(source.inspectFolder())
    }

    /// The same, with the inspection, which reads all of `vault.v2`, off the main actor.
    private func storedFormatOffMain() async throws -> StoredFormat {
        guard let classifier = formatV2Source?.folderClassifier() else { return .formatV1 }
        let inspection = await Task.detached(priority: .userInitiated) { classifier.inspect() }.value
        return try Self.storedFormat(inspection)
    }

    private static func storedFormat(_ inspection: VaultFolderInspection) throws -> StoredFormat {
        switch inspection.classification {
        case .empty, .formatV1:
            return .formatV1
        case let .formatV2(state):
            guard let container = inspection.container else { throw VaultCryptoError.vaultFileDamaged }
            return .formatV2(container, state.package)
        case .formatV2DataMissing:
            throw VaultCryptoError.vaultDataFileMissing
        case let .formatV2Unreadable(error):
            throw VaultFormatV2Reader.sessionError(error)
        }
    }

    /// The access of a format 2 session that does not write format 2: the header's, made
    /// read-only when the header allows writing.
    nonisolated static func formatV2SessionAccess(_ derived: VaultSessionAccess) -> VaultSessionAccess {
        switch derived {
        case .readOnly:
            derived
        case .readWrite:
            .formatV2WritingOff
        }
    }

    private func clearFormatV2State() {
        discardPendingVersion()
        formatV2Session?.key.wipe()
        formatV2Session = nil
    }

    /// P5 "Try Again": looks at the folder again.
    func recheckVaultFolder() {
        guard lockState != .unlocked else { return }
        lockState = vaultStore.hasVault() ? .locked : .setupRequired
        refreshBiometricAvailability()
        lastErrorMessage = interruptedKeyChangeNotice()
    }

    // MARK: Unlocking

    private func applyFormatV2Unlock(
        _ opened: VaultFormatV2Reader.Opened,
        headerBytes: Data,
        package: VaultFolderPackageState,
        withPassword: Bool,
        olderKey: OlderKeyRotationInputs? = nil
    ) {
        discardPendingVersion()
        guard settings.writesVaultFormatV2 else {
            applyReadOnlyFormatV2Unlock(opened, headerBytes: headerBytes, withPassword: withPassword)
            return
        }
        // §5.2: a version that is not newer than the one this Mac accepted last is the owner's
        // call. The vault stays locked, and nothing moves, until they make it.
        let record = formatV2LocalState.seenRecord(for: opened.header.vaultID)
        let freshness = record.freshness(of: opened.header)
        clearLockout()
        guard freshness == .accept else {
            offer(opened, headerBytes: headerBytes, freshness: freshness, record: record,
                  package: package, withPassword: withPassword, isAtUnlock: true, olderKey: olderKey)
            return
        }
        activateFormatV2(opened, headerBytes: headerBytes, package: package, withPassword: withPassword)
    }

    /// Without the flag: every format 2 session is read-only. Only a version this Mac accepts
    /// moves its record and its Touch ID item. An older or parallel version still opens, with a
    /// warning, and the record keeps pointing at the version seen before.
    private func applyReadOnlyFormatV2Unlock(_ opened: VaultFormatV2Reader.Opened, headerBytes: Data, withPassword: Bool) {
        let header = opened.header
        let freshness = formatV2LocalState.seenRecord(for: header.vaultID).freshness(of: header)
        var warning: String?
        if freshness == .accept {
            formatV2LocalState.recordAccepted(header)
            if withPassword { warning = syncFormatV2TouchID(opened) }
        } else {
            warning = Self.freshnessWarning(freshness)
        }

        formatV2Session = FormatV2Session(key: opened.key, vault: nil, header: header, headerBytes: headerBytes)
        metadata = nil
        loadedWriteCounter = 0
        installFormatV2Contents(opened.snapshot, access: Self.formatV2SessionAccess(opened.access))
        lockState = .unlocked
        touchInteraction()
        refreshBiometricAvailability()
        clearLockout()
        lastErrorMessage = warning
    }

    /// Opens a version this Mac accepts, or one the owner chose (§5.2), and records it.
    private func activateFormatV2(
        _ opened: VaultFormatV2Reader.Opened,
        headerBytes: Data,
        package: VaultFolderPackageState?,
        withPassword: Bool,
        parentEpoch: UInt32? = nil,
        recordsVersion: Bool = true
    ) {
        let header = opened.header
        // Taken before the record moves to this version, which may be older than one seen here.
        let floor = generationFloor(for: header)
        // `recordsVersion` false: an upgrade whose `vault.v2` may not be durable yet. A record
        // ahead of the folder would make the format 1 vault a power cut leaves look like an older
        // copy put back; without one, the next open is trust on first use.
        if recordsVersion { formatV2LocalState.recordAccepted(header, parentEpoch: parentEpoch) }
        // An unlock is the end of whatever rotation this Mac left unfinished (§4 R2).
        formatV2LocalState.endKeyChange(for: header.vaultID)
        let warning = withPassword ? syncFormatV2TouchID(opened) : nil
        // A slot list this session has not proven cannot be written back. Touch ID refuses that
        // case before getting here, so this is only a backstop: such a session reads.
        let vault: VaultFormatV2.UnlockedVault? = if case let .proven(vault) = opened.slotState { vault } else { nil }
        let access = vault == nil ? Self.formatV2SessionAccess(opened.access) : opened.access
        formatV2Session = FormatV2Session(
            key: opened.key,
            vault: vault,
            header: header,
            headerBytes: headerBytes,
            generationFloor: floor
        )
        metadata = nil
        loadedWriteCounter = 0
        foreignChange = nil
        installFormatV2Contents(opened.snapshot, access: access)
        lockState = .unlocked
        touchInteraction()
        refreshBiometricAvailability()
        clearLockout()
        var notices = warning.map { [$0] } ?? []
        // A session that only reads leaves the folder as it is.
        if access == .readWrite {
            // §7.3 and §7.2 M4: `vault.package` becomes this vault's stub, so PassStore 1.x reports
            // a newer vault instead of opening or creating one there. Best effort; the next unlock
            // tries again. Read again just before the write: it may have changed since the
            // inspection, which ran before Argon2id, or minutes before when the owner was asked.
            var setAside: [VaultSetAsidePackage] = []
            if let package, let settled = settleFormatV2Package(for: header, seen: package) {
                setAside.append(settled)
            }
            // What an interrupted rotation, write or upgrade left behind (§4 recovery, R7, M5).
            // Needs no key. The staged rollback copy is put in place before the format 1 one goes.
            // Format 1 files that hold something not kept elsewhere are set aside, not removed (P4).
            formatV2Source?.tidyFormatV2Folder(openedWith: header)
            setAside += formatV2Source?.settleFormatV1Leftovers(openedWith: header, alsoKept: setAside, at: .now) ?? []
            notices += setAside.map(\.notice)
            // M6 for every Mac: the format 1 Touch ID item holds K₁, which opens the pre-v2 copy
            // and whatever 1.x set aside. The Mac that upgraded removed its own; any other Mac
            // that used Touch ID with format 1, or one that crashed before M6, removes it here.
            if header.migratedFrom != nil, let failure = removeFormatV1TouchIDItem() { notices.append(failure) }
        }
        hasPreUpgradeCopy = formatV2Source?.hasPreV2Copy() ?? false
        lastErrorMessage = notices.isEmpty ? nil : notices.joined(separator: " ")
    }

    private func installFormatV2Contents(_ snapshot: VaultSnapshot, access: VaultSessionAccess) {
        self.access = access
        let legacyOrders = settings.persistedLegacyPrivateSidebarOrders()
        settings.applyPrivateSidebarOrders(
            tags: snapshot.privateSidebarTagsOrder ?? legacyOrders.tags,
            environments: snapshot.privateSidebarEnvironmentsOrder ?? legacyOrders.environments
        )
        // A read-only access gets a handler that throws from the memory store itself.
        memoryStore.activate(snapshot: snapshot, access: access) { [weak self] in
            try self?.saveCurrentVault()
        }
    }

    private static func freshnessWarning(_ freshness: VaultFormatV2Freshness) -> String? {
        let why = "A sync service or a restored backup can put an older copy back — so can someone with access to the folder."
        switch freshness {
        case .accept:
            return nil
        case .differentVersion:
            return "This copy of the vault is not the version this Mac opened last, although both were saved at the same point. Another Mac may have saved changes at the same time."
        case .olderVersion(seenHere: true):
            return "This is an older version of the vault, one this Mac has opened before. \(why)"
        case .olderVersion(seenHere: false), .olderKey:
            return "This vault is older than the one this Mac last opened. \(why)"
        }
    }

    /// After a password unlock of an accepted version: stores the vault key for Touch ID when the
    /// owner wants it, or removes it. Per Mac (decision 10), so nothing is written to the vault.
    /// The flag is set only after the item is stored, and removed before the item is deleted, so
    /// it never offers a key that is not there.
    private func syncFormatV2TouchID(_ opened: VaultFormatV2Reader.Opened) -> String? {
        guard case let .proven(vault) = opened.slotState else { return removeFormatV2TouchID(vaultID: opened.header.vaultID) }
        return syncFormatV2TouchID(vault)
    }

    /// The same for a key and slot list this session proved: after a rotation (R6), a re-wrap, a
    /// new password entered after a change elsewhere, or Touch ID switched on while unlocked.
    private func syncFormatV2TouchID(_ vault: VaultFormatV2.UnlockedVault) -> String? {
        guard let keys = formatV2Keys else { return nil }
        let vaultID = vault.key.vaultID
        guard settings.biometricsEnabled, keys.isBiometricHardwareAvailable else {
            return removeFormatV2TouchID(vaultID: vaultID)
        }
        do {
            var material = try vault.key.withUnsafeKeyMaterial { Data($0) }
            defer { Self.overwrite(&material) }
            try keys.saveFormatV2Key(material, vaultID: vaultID)
            let dropped = formatV2LocalState.setTouchIDFlag(vaultID: vaultID, keyID: vault.key.keyID, slotProof: vault.slotProof)
            for droppedID in dropped { try? keys.deleteFormatV2Key(vaultID: droppedID) }
            return nil
        } catch {
            formatV2LocalState.removeTouchIDFlag(for: vaultID)
            settings.biometricsEnabled = false
            // This build cannot use the Keychain at all: it could not have stored a key, and it
            // cannot remove one either. Say that once, plainly, instead of a removal failure.
            if error.isMissingKeychainEntitlement {
                return Self.touchIDUnavailableInThisBuildMessage
            }
            // The item is replaced by deleting it, then adding the new one: when the delete is what
            // failed, the item may still hold an earlier key (after a rotation, the retired one).
            // Touch ID is off now, so every password unlock tries to remove it again.
            do {
                try keys.deleteFormatV2Key(vaultID: vaultID)
            } catch let removal {
                return "Touch ID is turned off for this vault: \(error.localizedDescription) Its Keychain item could not be removed and may still hold the vault's previous key (\(removal.localizedDescription)). PassStore tries again at every unlock; you can also delete the PassStore item in Keychain Access."
            }
            return error.localizedDescription
        }
    }

    static let touchIDUnavailableInThisBuildMessage =
        "Touch ID is not available in this build of PassStore, because it cannot use the Keychain. Touch ID is now off for this vault; unlock with your master password."

    /// Flag first, then the item, so the flag never offers a key that is not there.
    private func removeFormatV2TouchID(vaultID: Data) -> String? {
        formatV2LocalState.removeTouchIDFlag(for: vaultID)
        do {
            try formatV2Keys?.deleteFormatV2Key(vaultID: vaultID)
            return nil
        } catch where error.isMissingKeychainEntitlement {
            // A build without Keychain access can neither see nor remove the item; a build that
            // has access removes it at its next unlock, since Touch ID stays off until then.
            return nil
        } catch {
            return "Touch ID is disabled, but its old Keychain item could not be removed: \(error.localizedDescription)"
        }
    }

    /// Touch ID for a format 2 vault (design §2.5). The button is offered only when this Mac's
    /// flag names the file's keyID; the key read from the Keychain is checked against the file
    /// before anything is decrypted, and a stale item is deleted.
    private func unlockFormatV2WithBiometrics(
        _ container: VaultFormatV2.Container,
        package: VaultFolderPackageState,
        operation: UInt64
    ) async throws -> Bool {
        let preamble = container.preamble
        guard let keys = formatV2Keys, let flag = formatV2LocalState.touchIDFlag(for: preamble.vaultID) else {
            lastErrorMessage = "Biometric unlock is not configured."
            return false
        }
        guard VaultFormatV2.constantTimeEquals(flag.keyID, preamble.keyID) else {
            refreshBiometricAvailability()
            lastErrorMessage = VaultCryptoError.vaultKeyChangedElsewhere.localizedDescription
            return false
        }
        let reader = formatV2Reader
        let opened: VaultFormatV2Reader.Opened
        do {
            // `SecItemCopyMatching` blocks while the Touch ID sheet is up; see `unlockWithBiometrics`.
            opened = try await BlockingWork.run {
                var data = try keys.readFormatV2Key(vaultID: preamble.vaultID, prompt: "Unlock PassStore")
                let material = SensitiveBytes(consuming: &data)
                defer { material.wipe() }
                return try reader.open(container, restoringKey: material, slotProof: flag.slotProof)
            }
        } catch VaultCryptoError.vaultKeyChangedElsewhere {
            formatV2LocalState.removeTouchIDFlag(for: preamble.vaultID)
            try? keys.deleteFormatV2Key(vaultID: preamble.vaultID)
            refreshBiometricAvailability()
            throw VaultCryptoError.vaultKeyChangedElsewhere
        }
        do {
            try requireCurrentSecurityOperation(operation, expectedState: .locked)
        } catch {
            opened.key.wipe()
            throw error
        }
        // A session that writes needs a slot list proven on this Mac; one changed elsewhere
        // (same key, new password slot) needs the password once. The flag goes, so the button
        // does too, until that password unlock stores the key again.
        if settings.writesVaultFormatV2, case .unproven = opened.slotState {
            opened.key.wipe()
            formatV2LocalState.removeTouchIDFlag(for: preamble.vaultID)
            try? keys.deleteFormatV2Key(vaultID: preamble.vaultID)
            refreshBiometricAvailability()
            throw VaultCryptoError.vaultSlotsChangedElsewhere
        }
        applyFormatV2Unlock(opened, headerBytes: container.headerBytes, package: package, withPassword: false)
        return lockState == .unlocked
    }

    // MARK: Older and parallel versions (§5.2)

    private func offer(
        _ opened: VaultFormatV2Reader.Opened,
        headerBytes: Data,
        freshness: VaultFormatV2Freshness,
        record: VaultFormatV2SeenRecord?,
        package: VaultFolderPackageState?,
        withPassword: Bool,
        isAtUnlock: Bool,
        olderKey: OlderKeyRotationInputs? = nil
    ) {
        let olderKey = freshness == .olderKey && isAtUnlock ? olderKey : nil
        pendingFormatV2Version = PendingFormatV2Version(
            opened: opened,
            headerBytes: headerBytes,
            package: package,
            withPassword: withPassword,
            offeredAt: .now,
            olderKey: olderKey
        )
        pendingVersionDecision = VaultVersionDecision(
            freshness: freshness,
            header: opened.header,
            record: record,
            writerID: formatV2Writer.writerIDBytes,
            isAtUnlock: isAtUnlock,
            rotates: olderKey != nil
        )
        lastErrorMessage = nil
    }

    /// Uses the version `pendingVersionDecision` describes: unlocks with it, or, after "Use the
    /// Other Version", replaces this session's contents with it. Either way this Mac's record
    /// then points at it.
    ///
    /// A copy from before a key change (`decision.rotates`) needs a new password:
    /// `useOfferedVaultVersion(newPassword:)`. This then does nothing.
    ///
    /// - Returns: false after "Use the Other Version" when the folder holds yet another version
    ///   by now (a "Keep My Version" in between): adopting the offered one would base the next
    ///   save on a file that is no longer there (PR 6 review, F3). The caller then reads the folder
    ///   again, off the main actor and reporting what it finds (`reloadFromDiskInBackground`,
    ///   part 7 review, N5); nothing here reads all of `vault.v2`.
    @discardableResult
    func useOfferedVaultVersion() -> Bool {
        guard let pending = pendingFormatV2Version, let decision = pendingVersionDecision, decision.canUseIt,
              !decision.rotates else { return true }
        pendingFormatV2Version = nil
        pendingVersionDecision = nil
        if decision.isAtUnlock {
            guard lockState == .locked else {
                pending.opened.key.wipe()
                return true
            }
            activateFormatV2(pending.opened, headerBytes: pending.headerBytes, package: pending.package, withPassword: pending.withPassword)
            return true
        }
        guard lockState == .unlocked, formatV2Session != nil else { return true }
        var onDisk: Data?
        if let source = formatV2Source, let header = try? source.readFormatV2Header() { onDisk = header.headerBytes }
        guard onDisk == pending.headerBytes else { return false }
        adoptFormatV2Version(pending.opened, headerBytes: pending.headerBytes)
        return true
    }

    /// True while the version waiting at unlock is a copy from before a key change that the owner
    /// chose to use, and the new password it needs is being asked for (part 7 review, N1).
    var offeredVersionNeedsNewPassword: Bool {
        pendingFormatV2Version?.olderKey != nil && pendingVersionDecision?.rotates == true
    }

    /// "Use This Version" for a copy from before a key change (§5.2): it becomes the first write
    /// under a new key kept under `newPassword`, and the vault unlocks with that.
    ///
    /// The password that opened the copy is not reused: it was current when the copy was saved,
    /// may have been replaced since, and whoever put the copy back may know it. A `newPassword`
    /// that opens the copy throws `retiredPasswordReused`. That, and anything else thrown before
    /// the copy is used, leaves it waiting, so the owner can try another password or decline.
    /// Afterwards the copy is used or, on a failure, the vault stays locked with the folder
    /// unchanged, and the error is thrown.
    func useOfferedVaultVersion(newPassword: String) async throws {
        guard !isBusy, lockState == .locked, let pending = pendingFormatV2Version, let inputs = pending.olderKey,
              pendingVersionDecision?.rotates == true else {
            throw VaultCryptoError.vaultLocked
        }
        guard !newPassword.isEmpty else { throw VaultCryptoError.emptyPassword }
        guard newPassword.count >= Self.minimumPasswordLength else {
            throw VaultCryptoError.passwordTooShort(Self.minimumPasswordLength)
        }
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        let policy = formatV2Reader.policy
        // Two Argon2id runs off the main actor: the check against the copy's password, the new slot.
        let prepared = try await Task.detached(priority: .userInitiated) {
            try VaultFormatV2PreparedRotation.prepare(
                replacing: inputs.vault, newPassword: newPassword, newEpoch: inputs.newEpoch, policy: policy,
                rollback: Result { try inputs.classifier.readRollbackContainer(pending: false) }
            )
        }.value
        do {
            try requireCurrentSecurityOperation(operation, expectedState: .locked)
            guard pendingFormatV2Version?.opened.key === pending.opened.key else { throw CancellationError() }
        } catch {
            prepared.wipe()
            throw error
        }
        pendingFormatV2Version = nil
        pendingVersionDecision = nil
        try useFormatV2VersionFromBeforeAKeyChange(pending, rotation: prepared)
    }

    /// Declines it. At unlock the vault stays locked; after "Use the Other Version" the session
    /// keeps its own version, and the conflict, which its next save raises again. Nothing is
    /// written and this Mac's record does not move.
    func declineOfferedVaultVersion() {
        discardPendingVersion()
    }

#if DEBUG
    /// The key of the version waiting for a decision, so a test can check it is wiped.
    var heldVersionKeyForTests: VaultFormatV2.VaultKey? { pendingFormatV2Version?.opened.key }
#endif

    private func discardPendingVersion() {
        // After "Use the Other Version" the offered version was opened with the session's own key.
        if let pending = pendingFormatV2Version, pending.opened.key !== formatV2Session?.key {
            pending.opened.key.wipe()
        }
        pendingFormatV2Version = nil
        pendingVersionDecision = nil
    }

    // MARK: Creating

    private func finishFormatV2Creation(_ vault: VaultFormatV2.UnlockedVault) throws {
        guard let source = formatV2Source else {
            vault.key.wipe()
            throw VaultCryptoError.vaultLocked
        }
        // The vault starts with one audit entry so "last changed" has an answer from day one.
        let snapshot = VaultSnapshot(
            workspaces: [],
            items: [],
            customTemplates: [],
            masterPasswordHistory: [MasterPasswordChangeEntry(kind: .vaultCreated)]
        )
        let sealed: VaultFormatV2.SealedFile
        do {
            sealed = try formatV2Writer.seal(snapshot, write: formatV2Writer.firstWrite(savedAt: .now), using: vault)
            // The commit. The stub only follows it, so a crash in between leaves a vault that
            // opens (and gets its stub at the next unlock), never a stub without its data.
            // Exclusive: Argon2id ran for seconds since the folder was cleared, and a vault that
            // appeared there meanwhile (another Mac, PassStore 1.x) is not written over.
            try source.writeFormatV2Vault(sealed.bytes, creating: true)
        } catch VaultFileSystemError.destinationExists {
            // Not ours to clean up: removing the folder's files now would delete that vault.
            vault.key.wipe()
            throw VaultCryptoError.vaultCreatedElsewhere
        } catch {
            vault.key.wipe()
            let operationError = error
            do { try vaultStore.resetSecureVault() } catch {
                throw VaultStateRecoveryError(
                    operation: "Vault creation",
                    operationError: operationError,
                    recoveryFailures: ["encrypted vault: \(error.localizedDescription)"]
                )
            }
            throw operationError
        }
        try? writeFormatV2Stub(vaultID: sealed.header.vaultID, replacing: .absent)
        let opened = VaultFormatV2Reader.Opened(
            snapshot: snapshot,
            header: sealed.header,
            key: vault.key,
            slotState: .proven(vault),
            access: .readWrite
        )
        activateFormatV2(opened, headerBytes: PreparedFormatV2Write.headerBytes(of: sealed), package: nil, withPassword: true)
    }

    /// Writes this vault's stub over `package`, only if `vault.package` still holds exactly that.
    private func writeFormatV2Stub(vaultID: Data, replacing package: VaultFolderPackageState) throws {
        guard let source = formatV2Source else { return }
        let stub = VaultFormatV2.Stub(vaultID: vaultID, writerID: formatV2Writer.writerID, savedAt: .now)
        try source.writeFormatV2Stub(try stub.encoded(), replacing: package)
    }

    /// The highest generation of `header`'s epoch this Mac's record knows, `header`'s own included.
    private func generationFloor(for header: VaultFormatV2.Header) -> UInt64 {
        let seen = formatV2LocalState.seenRecord(for: header.vaultID)?.highestGeneration(inEpoch: header.keyEpoch) ?? 0
        return max(seen, header.generation)
    }

    // MARK: Saving (§3, §5.3)

    /// S0: the next version of the open vault, sealed while the key is here.
    private func prepareFormatV2Save() throws -> PreparedFormatV2Write {
        guard let session = formatV2Session, let vault = session.vault else { throw VaultCryptoError.vaultLocked }
        try memoryStore.requireWritable()
        let write = try formatV2Writer.nextWrite(after: session.header, generationFloor: session.generationFloor, savedAt: .now)
        let sealed = try formatV2Writer.seal(currentSnapshotIncludingPrivateSettings(), write: write, using: vault)
        return PreparedFormatV2Write(sealed: sealed, expected: session.headerBytes)
    }

    /// S1–S3: checks that `vault.v2` is still the version the write is based on, replaces it,
    /// then moves the session to the new version and only then this Mac's record. A record that
    /// is behind the file is the safe direction: the next unlock sees a newer generation and
    /// accepts it. One ahead of the file would raise a false "older version" alarm.
    ///
    /// `switchingTo`: a new slot list for the same key (a KDF re-wrap), which the session writes
    /// from then on.
    private func commitFormatV2Write(_ prepared: PreparedFormatV2Write, switchingTo newVault: VaultFormatV2.UnlockedVault? = nil) throws {
        try writeFormatV2File(prepared)
        if let session = formatV2Session {
            formatV2Session = FormatV2Session(
                key: session.key,
                vault: newVault ?? session.vault,
                header: prepared.sealed.header,
                headerBytes: prepared.headerBytes,
                generationFloor: max(session.generationFloor, prepared.sealed.header.generation)
            )
        }
        formatV2LocalState.recordAccepted(prepared.sealed.header)
        foreignChange = nil
    }

    /// S1 and S2 only: refuses (and reports) a folder that no longer holds the version the write
    /// is based on, otherwise replaces `vault.v2`.
    private func writeFormatV2File(_ prepared: PreparedFormatV2Write) throws {
        try requireWritableSession()
        guard let source = formatV2Source else { throw VaultCryptoError.vaultLocked }
        let onDisk: VaultFormatV2.Container?
        do {
            onDisk = try source.readFormatV2Header()
        } catch {
            // Not "missing": writing over a file that cannot be read could destroy a newer one.
            throw VaultFormatV2Reader.sessionError(error)
        }
        if let change = VaultFormatV2Writer.conflict(onDisk: onDisk, expected: prepared.expected, writing: prepared.sealed.header) {
            foreignChange = change
            throw change.error
        }
        do {
            // No file to replace: the rename is exclusive, so one that appeared after the check
            // above is not written over.
            try source.writeFormatV2Vault(prepared.sealed.bytes, creating: prepared.expected == nil)
        } catch VaultFileSystemError.destinationExists {
            foreignChange = .changedElsewhere
            throw VaultCryptoError.vaultChangedElsewhere
        }
    }

    /// `vault.v2` in full. Nil when there is none; a file that cannot be read is an error.
    private func readFormatV2ContainerForSession() throws -> VaultFormatV2.Container? {
        guard let source = formatV2Source else { throw VaultCryptoError.vaultLocked }
        return try Self.readFormatV2Container(source.folderClassifier())
    }

    nonisolated private static func readFormatV2Container(_ classifier: VaultFolderClassifier) throws -> VaultFormatV2.Container? {
        do {
            let url = classifier.directory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
            // Only a confirmed "no such file" is missing; an `lstat` that fails is thrown.
            guard try classifier.fileSystem.entryStatus(at: url) != nil else { return nil }
            return try classifier.readVaultContainer()
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
    }

    /// What "Keep My Version" (and a rollback restore) writes above: the version on disk, when it
    /// opens with this session's key, sets the floor and the parent, so the Mac that wrote it sees
    /// a conflict in turn. Never a file under another key or vault (the writer invariant), nor
    /// one with a slot list this session did not prove: another Mac re-wrapped the key (a
    /// stronger KDF, a new password slot), and writing the session's own slots back would undo
    /// that. A file under this key that does not authenticate is damaged; it is replaced.
    ///
    /// Decrypts the other version (up to 256 MiB): call it off the main actor where possible.
    nonisolated private static func versionToWriteAbove(
        _ onDisk: VaultFormatV2.Container?,
        session header: VaultFormatV2.Header,
        vault: VaultFormatV2.UnlockedVault
    ) throws -> (parent: VaultFormatV2.WriteIdentity, generation: UInt64)? {
        guard let onDisk else { return nil }
        if VaultFormatV2Writer.refusesToReplace(onDisk.preamble, writing: header) {
            throw VaultCryptoError.vaultKeyChangedElsewhere
        }
        guard let other = try? VaultFormatV2.open(onDisk, with: vault) else { return nil }
        other.plaintext.wipe()
        guard case .proven = other.slotState else { throw VaultCryptoError.vaultSlotsChangedElsewhere }
        return (other.header.writeIdentity, other.header.generation)
    }

    /// "Keep My Version" (P1) and "Save It Again" (file missing), with the version on disk
    /// already examined (`versionToWriteAbove`).
    private func keepFormatV2Version(
        over onDisk: VaultFormatV2.Container?,
        above other: Result<(parent: VaultFormatV2.WriteIdentity, generation: UInt64)?, Error>,
        snapshot: VaultSnapshot? = nil
    ) throws {
        guard let session = formatV2Session, let vault = session.vault else { throw VaultCryptoError.vaultLocked }
        try memoryStore.requireWritable()
        let found: (parent: VaultFormatV2.WriteIdentity, generation: UInt64)?
        do {
            found = try other.get()
        } catch let error as VaultCryptoError where error == .vaultKeyChangedElsewhere || error == .vaultSlotsChangedElsewhere {
            foreignChange = .keyChangedElsewhere
            throw error
        }
        let write = try formatV2Writer.nextWrite(
            after: session.header,
            parent: found?.parent ?? session.header.writeIdentity,
            generationFloor: max(session.generationFloor, found?.generation ?? 0),
            savedAt: .now
        )
        let sealed = try formatV2Writer.seal(snapshot ?? currentSnapshotIncludingPrivateSettings(), write: write, using: vault)
        // Based on exactly what was just read: a third version written meanwhile is a new conflict.
        try commitFormatV2Write(PreparedFormatV2Write(sealed: sealed, expected: onDisk?.headerBytes))
        settings.removePersistedPrivateSidebarOrders()
    }

    /// Blocking: for tests, and the rollback restore. The UI uses `keepFormatV2VersionOffMain`.
    private func keepFormatV2Version() throws {
        guard let session = formatV2Session, let vault = session.vault else { throw VaultCryptoError.vaultLocked }
        try memoryStore.requireWritable()
        let onDisk = try readFormatV2ContainerForSession()
        let other = Result { try Self.versionToWriteAbove(onDisk, session: session.header, vault: vault) }
        try keepFormatV2Version(over: onDisk, above: other)
    }

    /// The same, reading and authenticating the other version off the main actor (PR 6 review,
    /// F2). Sealing and writing stay on the main actor, as for every save.
    private func keepFormatV2VersionOffMain() async throws {
        guard let session = formatV2Session, let vault = session.vault, let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        try memoryStore.requireWritable()
        let generation = captureSecurityGeneration()
        let classifier = source.folderClassifier()
        let (onDisk, other) = try await Task.detached(priority: .userInitiated) {
            let onDisk = try Self.readFormatV2Container(classifier)
            return (onDisk, Result { try Self.versionToWriteAbove(onDisk, session: session.header, vault: vault) })
        }.value
        try requireSameFormatV2Session(session, since: generation)
        try keepFormatV2Version(over: onDisk, above: other)
    }

    /// Throws `CancellationError` when the vault locked, or the session changed key or version,
    /// while work for `session` ran elsewhere.
    private func requireSameFormatV2Session(_ session: FormatV2Session, since generation: UInt64) throws {
        guard isSecurityGenerationCurrent(generation), let current = formatV2Session,
              current.key === session.key, current.headerBytes == session.headerBytes else {
            throw CancellationError()
        }
    }

    /// "Use the Other Version": opens what is on disk with this session's key and classifies it
    /// first (§5.2). An older or parallel version is offered for confirmation instead of adopted.
    private func reloadFormatV2FromDisk() throws {
        guard let vault = formatV2Session?.vault else { throw VaultCryptoError.vaultLocked }
        let container = try readFormatV2ContainerForSession()
        let opened = Result { try container.map { try formatV2Reader.open($0, with: vault) } }
        try finishReloadingFormatV2(container, opened: opened)
    }

    /// The same, reading and decrypting the other version off the main actor (F2).
    private func reloadFormatV2FromDiskOffMain() async throws {
        guard let session = formatV2Session, let vault = session.vault, let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        let generation = captureSecurityGeneration()
        let classifier = source.folderClassifier()
        let reader = formatV2Reader
        let (container, opened) = try await Task.detached(priority: .userInitiated) {
            let container = try Self.readFormatV2Container(classifier)
            return (container, Result { try container.map { try reader.open($0, with: vault) } })
        }.value
        guard isSecurityGenerationCurrent(generation), formatV2Session?.key === session.key else {
            // The key the other version was opened with is the session's; it is not wiped here.
            throw CancellationError()
        }
        try finishReloadingFormatV2(container, opened: opened)
    }

    private func finishReloadingFormatV2(
        _ container: VaultFormatV2.Container?,
        opened result: Result<VaultFormatV2Reader.Opened?, Error>
    ) throws {
        guard let container else {
            foreignChange = .fileMissing
            throw VaultCryptoError.vaultFileMissing
        }
        let opened: VaultFormatV2Reader.Opened
        do {
            guard let found = try result.get() else { throw VaultCryptoError.vaultFileMissing }
            guard case .proven = found.slotState else { throw VaultCryptoError.vaultSlotsChangedElsewhere }
            opened = found
        } catch VaultCryptoError.vaultKeyChangedElsewhere, VaultCryptoError.vaultSlotsChangedElsewhere {
            // Under another key, or another slot list: nothing this session holds can write it.
            // Lock, as format 1 does, so the owner unlocks the current version with its password.
            memoryStore.discardPendingPersist()
            lock()
            throw VaultCryptoError.vaultChangedElsewhereAndRelocked
        }
        foreignChange = nil
        let record = formatV2LocalState.seenRecord(for: opened.header.vaultID)
        let freshness = record.freshness(of: opened.header)
        // §5.2 P1: the owner just chose the other version, so only an older one is confirmed
        // first. A parallel version (same point, another write) is what they chose.
        switch freshness {
        case .accept, .differentVersion:
            adoptFormatV2Version(opened, headerBytes: container.headerBytes)
        case .olderVersion, .olderKey:
            offer(opened, headerBytes: container.headerBytes, freshness: freshness, record: record,
                  package: nil, withPassword: false, isAtUnlock: false)
        }
    }

    /// Replaces this session's contents with another version of the same vault, under its key.
    private func adoptFormatV2Version(_ opened: VaultFormatV2Reader.Opened, headerBytes: Data) {
        guard let session = formatV2Session else { return }
        // Taken before the record moves: everything seen so far, this session's own writes included.
        let floor = max(generationFloor(for: opened.header), session.generationFloor)
        formatV2LocalState.recordAccepted(opened.header)
        formatV2Session = FormatV2Session(
            key: session.key,
            vault: session.vault,
            header: opened.header,
            headerBytes: headerBytes,
            generationFloor: floor
        )
        // The in-memory graph is about to be replaced; a queued write from it must not land.
        memoryStore.discardPendingPersist()
        foreignChange = nil
        installFormatV2Contents(opened.snapshot, access: opened.access)
        lastErrorMessage = nil
    }

    /// After a move: the copy in the new folder opens with this session's key.
    private func verifyFormatV2OnDisk(_ vault: VaultFormatV2.UnlockedVault) throws {
        guard let container = try readFormatV2ContainerForSession() else { throw VaultCryptoError.metadataMissing }
        _ = try formatV2Reader.open(container, with: vault)
    }

    /// S1 without a write: throws, and reports the conflict, unless `vault.v2` is still exactly
    /// the version `session` holds.
    private func requireFormatV2VersionUnchanged(_ session: FormatV2Session) throws {
        guard let source = formatV2Source else { throw VaultCryptoError.vaultLocked }
        let onDisk: VaultFormatV2.Container?
        do {
            onDisk = try source.readFormatV2Header()
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        if let change = VaultFormatV2Writer.conflict(onDisk: onDisk, expected: session.headerBytes, writing: session.header) {
            foreignChange = change
            throw change.error
        }
    }
}

// MARK: - Format 2: rollback copy, key rotation, recovery (design §4, §5.1)

extension VaultSessionManager {
    // MARK: Rollback copy

    /// `vault.v2.rollback`: this session's contents and settings, sealed under the vault key.
    /// Never under a key the folder's vault no longer uses: whoever holds the retired key would
    /// open the current contents with it.
    ///
    /// Refused while a security operation runs (part 7 review, N4): a rotation re-seals the copy
    /// it read before its Argon2id runs and puts that one in place at its commit, so a copy written
    /// meanwhile would be replaced, and the import that follows it would lose its undo.
    private func writeFormatV2RollbackCopy() throws {
        guard let session = formatV2Session, let vault = session.vault, let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        guard !isBusy else { throw VaultCryptoError.securityOperationInProgress }
        try memoryStore.requireWritable()
        let onDisk: VaultFormatV2.Container?
        do {
            onDisk = try source.readFormatV2Header()
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        if let onDisk, VaultFormatV2Writer.refusesToReplace(onDisk.preamble, writing: session.header) {
            foreignChange = .keyChangedElsewhere
            throw VaultCryptoError.vaultKeyChangedElsewhere
        }
        let payload = VaultFormatV2RollbackPayload(
            vault: currentSnapshotIncludingPrivateSettings(),
            settings: settings.makeSettingsSnapshot()
        )
        let sealed = try VaultFormatV2RollbackCopy.seal(
            payload,
            generation: session.header.generation,
            features: session.header.features,
            savedAt: .now,
            using: vault.key
        )
        try source.writeFormatV2Rollback(sealed.bytes, pending: false)
    }

    /// A forward write (§5.1): the copy is decrypted first, then written above whatever is on disk
    /// like "Keep My Version", never over another key. Then the copy goes and the vault locks, so
    /// the next unlock reads the restored file. A copy that does not open with this session's key
    /// throws `rollbackCopyUnusable` and changes nothing.
    private func restoreFormatV2RollbackCopy() throws {
        guard let session = formatV2Session, let vault = session.vault, let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        try memoryStore.requireWritable()
        let container: VaultFormatV2.Container
        do {
            guard let found = try source.folderClassifier().readRollbackContainer(pending: false) else {
                throw VaultCryptoError.metadataMissing
            }
            container = found
        } catch let error as VaultCryptoError {
            throw error
        } catch {
            throw VaultCryptoError.rollbackCopyUnusable
        }
        var payload = try VaultFormatV2RollbackCopy.open(container, with: vault.key)
        let onDisk = try readFormatV2ContainerForSession()
        let other = Result { try Self.versionToWriteAbove(onDisk, session: session.header, vault: vault) }

        defer {
            // The live graph is the imported vault; it must never be flushed over the restored one.
            memoryStore.discardPendingPersist()
            lock()
        }
        settings.applySettings(from: payload.settings)
        payload.vault.privateSidebarTagsOrder = settings.sidebarTagsOrder
        payload.vault.privateSidebarEnvironmentsOrder = settings.sidebarEnvironmentsOrder
        try keepFormatV2Version(over: onDisk, above: other, snapshot: payload.vault)
        // Only once the restored version is durable: removed first, a power cut could leave the
        // import in place and its undo gone. Otherwise the copy stays, and restoring it again
        // writes the same contents.
        if source.synchronizeFormatV2Folder() {
            try source.removeFormatV2Rollback(pending: false)
        }
        // The copy's settings may switch Touch ID on or off.
        lastErrorMessage = syncFormatV2TouchID(vault)
    }

    // MARK: Rotation

    /// True when "Rotate Vault Key…" applies: a format 2 session that writes.
    var canRotateVaultKey: Bool { formatV2Session?.vault != nil && access == .readWrite }

    /// "Rotate Vault Key…" (design §4, decision 2): a new vault key under the same password, with
    /// a new salt. Copies of the folder from before stop opening the current vault with any key
    /// or password they hold.
    func rotateVaultKey(password: String) async throws {
        try requireWritableSession()
        guard formatV2Session?.vault != nil else { throw VaultCryptoError.vaultLocked }
        try await rotateFormatV2Key(currentPassword: password, newPassword: password, changesPassword: false)
    }

    /// The epoch of a new key: above the session's and this Mac's record (R1).
    private static func nextEpoch(after epochs: UInt32...) throws -> UInt32 {
        let (epoch, overflow) = (epochs.max() ?? 0).addingReportingOverflow(1)
        guard !overflow else { throw VaultCryptoError.vaultFileDamaged }
        return epoch
    }

    private func rotateFormatV2Key(currentPassword: String, newPassword: String, changesPassword: Bool) async throws {
        guard !isBusy, lockState == .unlocked, let session = formatV2Session, let vault = session.vault,
              let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        try memoryStore.requireWritable()
        try requireNoPasswordLockout()
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        // R0: another version in the folder is the owner's call first (§5.3).
        try requireFormatV2VersionUnchanged(session)
        let record = formatV2LocalState.seenRecord(for: session.header.vaultID)
        let newEpoch = try Self.nextEpoch(after: vault.key.epoch, record?.epoch ?? 0)
        let policy = formatV2Reader.policy
        let classifier = source.folderClassifier()
        // R0–R1 off the main actor: two Argon2id runs, and the rollback copy re-sealed.
        let prepared: VaultFormatV2PreparedRotation
        do {
            prepared = try await Task.detached(priority: .userInitiated) {
                try VaultFormatV2PreparedRotation.prepare(
                    vault,
                    currentPassword: currentPassword,
                    newPassword: newPassword,
                    newEpoch: newEpoch,
                    policy: policy,
                    rollback: Result { try classifier.readRollbackContainer(pending: false) }
                )
            }.value
        } catch {
            countPasswordGuess(error)
            throw error
        }
        clearLockout()
        let current: FormatV2Session
        do {
            try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
            guard let now = formatV2Session, now.key === vault.key else { throw CancellationError() }
            current = now
        } catch {
            prepared.wipe()
            throw error
        }
        // The history entry rides along in the first write under the new key.
        let previousHistory = memoryStore.masterPasswordHistory
        if changesPassword { memoryStore.recordMasterPasswordChange(.changed) }
        let sealed: VaultFormatV2.SealedFile
        do {
            sealed = try commitFormatV2Rotation(
                prepared,
                snapshot: currentSnapshotIncludingPrivateSettings(),
                replacing: current.header,
                expected: current.headerBytes,
                generationFloor: current.generationFloor,
                changesPassword: changesPassword
            )
        } catch {
            memoryStore.masterPasswordHistory = previousHistory
            throw error
        }
        // R8: the session, then the record, then the journal; the retired key goes.
        discardPendingVersion()
        formatV2Session = FormatV2Session(
            key: prepared.rotation.vault.key,
            vault: prepared.rotation.vault,
            header: sealed.header,
            headerBytes: PreparedFormatV2Write.headerBytes(of: sealed),
            generationFloor: sealed.header.generation
        )
        formatV2LocalState.recordAccepted(sealed.header, parentEpoch: current.header.keyEpoch)
        formatV2LocalState.endKeyChange(for: sealed.header.vaultID)
        foreignChange = nil
        current.key.wipe()
        // R7 removed the pre-upgrade copy when it opens with the password just retired.
        hasPreUpgradeCopy = source.hasPreV2Copy()
        settings.removePersistedPrivateSidebarOrders()
        refreshBiometricAvailability()
    }

    /// R2–R7 of a rotation whose new key and rollback copy are `prepared` (R1): the first write
    /// under the new key holds `snapshot` and replaces the version `base`, whose header bytes
    /// `vault.v2` must still start with. Returns that write; the caller moves its session or
    /// unlock onto it (R8).
    ///
    /// A failure before the commit (R4) removes what was staged, clears the journal, wipes the
    /// new key and changes nothing else. After it, the rotation only goes forwards: what R5 and
    /// R7 could not finish, the recovery at the next unlock does (`tidyFormatV2Folder`).
    private func commitFormatV2Rotation(
        _ prepared: VaultFormatV2PreparedRotation,
        snapshot: VaultSnapshot,
        replacing base: VaultFormatV2.Header,
        expected: Data,
        generationFloor: UInt64,
        changesPassword: Bool
    ) throws -> VaultFormatV2.SealedFile {
        let newVault = prepared.rotation.vault
        guard let source = formatV2Source else {
            prepared.wipe()
            throw VaultCryptoError.vaultLocked
        }
        let sealed: VaultFormatV2.SealedFile
        do {
            var write = try formatV2Writer.nextWrite(after: base, generationFloor: generationFloor, savedAt: .now)
            write.previousKeyID = prepared.rotation.previousKeyID
            write.slotsRemoved = prepared.rotation.slotsRemoved
            sealed = try formatV2Writer.seal(snapshot, write: write, using: newVault)
        } catch {
            prepared.wipe()
            throw error
        }
        // R2
        formatV2LocalState.beginKeyChange(VaultFormatV2KeyChangeJournal(
            vaultID: base.vaultID,
            fromKeyID: base.keyID,
            toKeyID: newVault.key.keyID,
            changesPassword: changesPassword,
            startedAt: .now
        ))
        do {
            // R3, then R4: the commit, after the S1 check against `base`.
            if let rollback = prepared.rollback {
                try source.writeFormatV2Rollback(rollback.bytes, pending: true)
            }
            try writeFormatV2File(PreparedFormatV2Write(sealed: sealed, expected: expected))
        } catch {
            if prepared.rollback != nil { try? source.removeFormatV2Rollback(pending: true) }
            formatV2LocalState.endKeyChange(for: base.vaultID)
            prepared.wipe()
            throw error
        }
        // R5 and R7 only once the commit is durable (R4's folder flush): before that, a power cut
        // could keep them and lose the commit, leaving the vault under the old key without the
        // copy that opens with it. Otherwise the recovery at the next unlock does them.
        if source.synchronizeFormatV2Folder() {
            // R5: the copy under the new key replaces the old one; without one, the old one goes,
            // as it opens only with the retired key.
            if prepared.rollback != nil {
                try? source.promotePendingFormatV2Rollback()
            } else {
                try? source.removeFormatV2Rollback(pending: false)
            }
            // R7: the pre-upgrade copy once it opens with a retired password, and leftovers.
            source.tidyFormatV2Folder(openedWith: sealed.header)
        }
        // R6: Touch ID on this Mac follows the new key, or is switched off.
        var notices: [String] = []
        if let warning = syncFormatV2TouchID(newVault) { notices.append(warning) }
        if prepared.dropsRollback {
            notices.append("The copy saved before your last import could not be moved to the new key, so it was removed. Undoing that import is no longer possible.")
        }
        lastErrorMessage = notices.isEmpty ? nil : notices.joined(separator: " ")
        return sealed
    }

    // MARK: A copy from before a key change (§5.2)

    /// What a rotation needs when a password unlock finds a copy from before a key change, or
    /// nil when it finds anything else. Nothing expensive: the rotation itself waits for the new
    /// password the owner chooses if they use the copy.
    private func olderKeyRotationInputs(for opened: VaultFormatV2Reader.Opened) -> OlderKeyRotationInputs? {
        guard settings.writesVaultFormatV2, opened.access == .readWrite,
              case let .proven(vault) = opened.slotState, let source = formatV2Source,
              let record = formatV2LocalState.seenRecord(for: opened.header.vaultID),
              record.freshness(of: opened.header) == .olderKey,
              let newEpoch = try? Self.nextEpoch(after: record.epoch, opened.header.keyEpoch) else { return nil }
        return OlderKeyRotationInputs(vault: vault, newEpoch: newEpoch, classifier: source.folderClassifier())
    }

    /// The copy from before a key change becomes the first write under a new key (accepting
    /// forces a rotation, §5.2), and the vault unlocks with that. The older key is never written
    /// with. A failure leaves the vault locked and the folder unchanged, and is thrown.
    private func useFormatV2VersionFromBeforeAKeyChange(
        _ pending: PendingFormatV2Version,
        rotation prepared: VaultFormatV2PreparedRotation
    ) throws {
        let old = pending.opened
        defer { old.key.wipe() }
        // The history entry rides along in the first write under the new key, as for any change.
        var snapshot = old.snapshot
        snapshot.masterPasswordHistory.insert(MasterPasswordChangeEntry(kind: .changed), at: 0)
        snapshot.masterPasswordHistory = Array(snapshot.masterPasswordHistory.prefix(VaultMemoryStore.masterPasswordHistoryLimit))
        let sealed: VaultFormatV2.SealedFile
        do {
            sealed = try commitFormatV2Rotation(
                prepared,
                snapshot: snapshot,
                replacing: old.header,
                expected: pending.headerBytes,
                generationFloor: generationFloor(for: old.header),
                // The password changes: the copy's own is not kept (part 7 review, N1).
                changesPassword: true
            )
        } catch {
            // Not unlocked, so nothing to keep for the conflict alert: the error says why, on the
            // lock screen too.
            foreignChange = nil
            lastErrorMessage = error.localizedDescription
            throw error
        }
        let notice = lastErrorMessage
        let newVault = prepared.rotation.vault
        let opened = VaultFormatV2Reader.Opened(
            snapshot: snapshot,
            header: sealed.header,
            key: newVault.key,
            slotState: .proven(newVault),
            access: old.access
        )
        activateFormatV2(
            opened,
            headerBytes: PreparedFormatV2Write.headerBytes(of: sealed),
            package: pending.package,
            withPassword: false,
            parentEpoch: old.header.keyEpoch
        )
        if lastErrorMessage == nil { lastErrorMessage = notice }
    }

    // MARK: P2, the key changed on another Mac (§4)

    /// "Enter New Password…": opens the vault now in the folder with its current master password.
    /// This session keeps its contents and moves to that key, and the folder's version then is a
    /// conflict like any other (P1): "Keep My Version" writes this session's contents under the
    /// new key above it, "Use the Other Version" takes it.
    func adoptFormatV2KeyChangedElsewhere(password: String) async throws {
        guard !isBusy, lockState == .unlocked, let session = formatV2Session, session.vault != nil,
              let source = formatV2Source else {
            throw VaultCryptoError.vaultLocked
        }
        try requireWritableSession()
        try requireNoPasswordLockout()
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        let classifier = source.folderClassifier()
        let reader = formatV2Reader
        let opened: VaultFormatV2Reader.Opened
        do {
            opened = try await Task.detached(priority: .userInitiated) {
                guard let container = try Self.readFormatV2Container(classifier) else { throw VaultCryptoError.vaultFileMissing }
                return try reader.open(container, password: password)
            }.value
        } catch {
            countPasswordGuess(error)
            throw error
        }
        clearLockout()
        let vault: VaultFormatV2.UnlockedVault
        do {
            try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
            guard formatV2Session?.key === session.key else { throw CancellationError() }
            // Another vault in its place, or a copy older than this Mac has seen, is not a way
            // forward for this session's changes.
            guard opened.header.vaultID == session.header.vaultID,
                  formatV2LocalState.seenRecord(for: opened.header.vaultID).freshness(of: opened.header) != .olderKey,
                  opened.header.keyEpoch >= session.header.keyEpoch else {
                throw VaultCryptoError.vaultReplacedInFolder
            }
            guard case let .proven(proven) = opened.slotState, opened.access == .readWrite else {
                throw VaultCryptoError.vaultFileDamaged
            }
            vault = proven
        } catch {
            opened.key.wipe()
            throw error
        }
        discardPendingVersion()
        // The header is the folder's version; the header bytes stay those of the version this
        // session's contents are based on, so no save can replace the folder's version without
        // the owner choosing to.
        formatV2Session = FormatV2Session(
            key: opened.key,
            vault: vault,
            header: opened.header,
            headerBytes: session.headerBytes,
            generationFloor: generationFloor(for: opened.header)
        )
        if session.key !== opened.key { session.key.wipe() }
        lastErrorMessage = syncFormatV2TouchID(vault)
        refreshBiometricAvailability()
        foreignChange = .changedElsewhere
    }

    // MARK: KDF floor (§8)

    /// The session's proven slot when it costs less than this release writes (policy item 4).
    private func formatV2SlotBelowFloor() -> VaultFormatV2.UnlockedVault? {
        guard lockState == .unlocked, access == .readWrite, let vault = formatV2Session?.vault,
              vault.needsRewrap(under: formatV2Reader.policy) else { return nil }
        return vault
    }

    /// After a password unlock: re-wraps a slot below the floor off the main actor, then writes it.
    private func rewrapFormatV2SlotIfBelowFloor(password: String, operation: UInt64) async {
        guard let vault = formatV2SlotBelowFloor() else { return }
        let policy = formatV2Reader.policy
        let rewrapped = try? await Task.detached(priority: .utility) {
            try VaultFormatV2.rewrap(vault, password: password, policy: policy)
        }.value
        guard isSecurityGenerationCurrent(operation) else { return }
        commitFormatV2Rewrap(rewrapped, of: vault)
    }

    /// A full write at generation + 1 with the same key and the new slot (no rotation). Best
    /// effort: on any failure the session keeps writing its current slots, and the next password
    /// unlock tries again. A conflict is reported like that of any save.
    private func commitFormatV2Rewrap(_ rewrapped: VaultFormatV2.UnlockedVault?, of vault: VaultFormatV2.UnlockedVault) {
        guard let rewrapped, let session = formatV2Session, session.vault?.key === vault.key else { return }
        do {
            let write = try formatV2Writer.nextWrite(after: session.header, generationFloor: session.generationFloor, savedAt: .now)
            let sealed = try formatV2Writer.seal(currentSnapshotIncludingPrivateSettings(), write: write, using: rewrapped)
            try commitFormatV2Write(PreparedFormatV2Write(sealed: sealed, expected: session.headerBytes), switchingTo: rewrapped)
        } catch {
            return
        }
        // The slot proof for Touch ID describes the new list.
        if let warning = syncFormatV2TouchID(rewrapped) { lastErrorMessage = warning }
    }

    // MARK: Lock screen

    /// R2: a rotation this Mac started and did not commit, while `vault.v2` still has the key it
    /// started from.
    private func interruptedKeyChangeNotice() -> String? {
        guard lockState == .locked, let journal = formatV2LocalState.keyChangeJournal,
              let preamble = formatV2Source?.formatV2Preamble(), preamble.vaultID == journal.vaultID,
              VaultFormatV2.constantTimeEquals(preamble.keyID, journal.fromKeyID) else { return nil }
        return journal.notice
    }
}

// MARK: - Format 2: upgrading a format 1 vault (design §7, `VaultMigration.swift`)

extension VaultSessionManager {
    /// True when the open vault can be upgraded: format 1, read-write, in a folder, with writing
    /// format 2 on.
    var canUpgradeVaultFormat: Bool {
        lockState == .unlocked && formatV2Session == nil && activeVaultKey != nil && access == .readWrite
            && settings.writesVaultFormatV2 && formatV2Source != nil
    }

    /// "Upgrade…" in Settings › Data, P6's "Upgrade…", and the password asked after a Touch ID
    /// unlock. The password is checked against the vault's own key first: the upgrade keeps it,
    /// under a new vault key (decision 3). A failure before the commit leaves the vault in format
    /// 1, open, and throws.
    func upgradeVaultFormat(password: String) async throws {
        guard !isBusy, canUpgradeVaultFormat, let metadata else { throw VaultCryptoError.vaultLocked }
        try memoryStore.requireWritable()
        try requireNoPasswordLockout()
        let operation = beginExclusiveSecurityOperation()
        isBusy = true
        defer { finishExclusiveSecurityOperation(operation) }
        var source = try formatV2UpgradeSource()
        defer { Self.overwrite(&source.key) }
        let crypto = cryptoService
        let writer = formatV2Writer
        let policy = formatV2Reader.policy
        let wrapped = metadata.wrappedVaultKey
        let input = source
        let prepared: VaultFormatV2PreparedMigration
        do {
            prepared = try await Task.detached(priority: .userInitiated) {
                var checked = try crypto.unwrapVaultKey(wrapped, password: password)
                defer { VaultCryptoService.overwrite(&checked) }
                guard VaultFormatV2.constantTimeEquals(checked, input.key) else { throw VaultCryptoError.incorrectPassword }
                return try VaultFormatV2PreparedMigration.prepare(
                    input, password: password, writer: writer, crypto: crypto, policy: policy, savedAt: .now
                )
            }.value
        } catch {
            countPasswordGuess(error)
            throw error
        }
        clearLockout()
        do {
            try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
        } catch {
            prepared.wipe()
            throw error
        }
        try commitFormatV2Migration(prepared)
    }

    /// "Not Now". P6 is asked once per vault on this Mac; the upgrade stays in Settings › Data.
    func declineFormatUpgrade() {
        guard formatUpgradeOffer != .olderCopy else { return }
        if formatUpgradeOffer == .askOnce, let key = activeVaultKey, let vaultID = try? VaultFormatV2.vaultID(fromV1Key: key) {
            formatV2LocalState.declineUpgrade(vaultID: vaultID)
        }
        formatUpgradeOffer = nil
    }

    /// Settings › Data: removes `vault.package.pre-v2`, the copy of the vault from before the
    /// upgrade, which opens with the format 1 key and the password of that time, and the last way
    /// back to PassStore 1.x short of a backup export. Files PassStore 1.x wrote after the upgrade
    /// and that were set aside (`*.1x-<stamp>`) are not touched: they are not this vault's copy.
    func removePreUpgradeCopy() throws {
        guard formatV2Session?.vault != nil, let source = formatV2Source else { throw VaultCryptoError.vaultLocked }
        try requireWritableSession()
        try source.removePreV2Copy()
        hasPreUpgradeCopy = source.hasPreV2Copy()
    }

    // MARK: At unlock (§7.1)

    private func upgradePolicyAfterUnlock() -> VaultFormatUpgradePolicy {
        // §5.2: this Mac has opened this vault in format 2, and finds it in format 1 now. It opened
        // read-only; the owner decides (`useOlderFormatCopy`, or lock).
        if access == .olderFormatCopy {
            formatUpgradeOffer = .olderCopy
            return .none
        }
        guard canUpgradeVaultFormat, let key = activeVaultKey, let metadata, let source = formatV2Source,
              let vaultID = try? VaultFormatV2.vaultID(fromV1Key: key) else { return .none }
        let seenBefore = formatV2LocalState.seenRecord(for: vaultID) != nil
        return VaultFormatUpgradePolicy.decide(
            writesFormatV2: true,
            canWrite: true,
            isInManagedFolder: source.isInManagedFolder,
            lastWriterID: metadata.lastWriterID,
            installIdentifier: installIdentifier,
            declined: formatV2LocalState.isUpgradeDeclined(vaultID: vaultID),
            seenBefore: seenBefore
        )
    }

    /// After a password unlock of a format 1 vault: upgrades it when nobody else can be using it,
    /// otherwise asks (P6). A failed upgrade leaves the vault open in format 1 and says why.
    private func upgradeAfterPasswordUnlock(password: String, operation: UInt64) async {
        switch upgradePolicyAfterUnlock() {
        case .none:
            return
        case .ask:
            formatUpgradeOffer = .askOnce
            return
        case .automatic:
            break
        }
        do {
            var source = try formatV2UpgradeSource()
            defer { Self.overwrite(&source.key) }
            let input = source
            let crypto = cryptoService
            let writer = formatV2Writer
            let policy = formatV2Reader.policy
            let prepared = try await Task.detached(priority: .userInitiated) {
                try VaultFormatV2PreparedMigration.prepare(input, password: password, writer: writer, crypto: crypto, policy: policy, savedAt: .now)
            }.value
            do {
                try requireCurrentSecurityOperation(operation, expectedState: .unlocked)
            } catch {
                prepared.wipe()
                throw error
            }
            try commitFormatV2Migration(prepared)
        } catch is CancellationError {
        } catch {
            reportFailedAutomaticUpgrade(error)
        }
    }

    /// The same, blocking. For tests and previews; see `createVaultSynchronously`.
    private func upgradeAfterPasswordUnlockSynchronously(password: String) {
        switch upgradePolicyAfterUnlock() {
        case .none:
            return
        case .ask:
            formatUpgradeOffer = .askOnce
            return
        case .automatic:
            break
        }
        do {
            var source = try formatV2UpgradeSource()
            defer { Self.overwrite(&source.key) }
            try commitFormatV2Migration(try VaultFormatV2PreparedMigration.prepare(
                source, password: password, writer: formatV2Writer, crypto: cryptoService, policy: formatV2Reader.policy, savedAt: .now
            ))
        } catch {
            reportFailedAutomaticUpgrade(error)
        }
    }

    private func reportFailedAutomaticUpgrade(_ error: Error) {
        // Locked: another Mac upgraded it first, and the lock screen says so.
        guard lockState == .unlocked else { return }
        let reason = "The vault could not be upgraded to the PassStore 2 format (\(error.localizedDescription)). It stays in the older format; PassStore tries again at the next unlock."
        lastErrorMessage = [lastErrorMessage, reason].compactMap { $0 }.joined(separator: " ")
    }

    /// After a Touch ID unlock of a format 1 vault: the upgrade needs the master password.
    private func offerUpgradeAfterTouchIDUnlock() {
        switch upgradePolicyAfterUnlock() {
        case .none: break
        case .ask: formatUpgradeOffer = .askOnce
        case .automatic: formatUpgradeOffer = .needsPassword
        }
    }

    // MARK: The sequence (§7.2)

    /// M0's inputs: the vault as the session holds it, and B₁ as the folder holds it. The session
    /// writes out what it still owes first. B₁ must be the version this session read: otherwise
    /// another copy of PassStore wrote since, which is a conflict to resolve first (P1).
    private func formatV2UpgradeSource() throws -> VaultFormatV2PreparedMigration.Source {
        guard let source = formatV2Source, let key = activeVaultKey, let metadata else { throw VaultCryptoError.vaultLocked }
        flushPendingWrites()
        if foreignChange != nil { throw VaultCryptoError.vaultChangedElsewhere }
        let package: Data
        let onDisk: Bool
        let writeCounter: Int
        if let bytes = try source.readFormatV1PackageBytes() {
            let decoded: VaultMetadata
            do {
                decoded = try JSONDecoder.vaultDecoder.decode(FormatV1PackageMetadata.self, from: bytes).metadata
            } catch {
                throw VaultCryptoError.vaultFileDamaged
            }
            guard decoded.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            guard decoded.writeCounter == loadedWriteCounter else {
                foreignChange = .changedElsewhere
                throw VaultCryptoError.vaultChangedElsewhere
            }
            (package, onDisk, writeCounter) = (bytes, true, decoded.writeCounter)
        } else {
            // A 1.1.1 vault, only the mirror: B₁ is the package 1.4.x would read from it.
            let mirror = FormatV1PackageForMirror(metadata: metadata, envelope: try vaultStore.loadEnvelope())
            (package, onDisk, writeCounter) = (try JSONEncoder.vaultEncoder.encode(mirror), false, metadata.writeCounter)
        }
        // The undo copy of the last import. One that cannot be read right now (an I/O error)
        // stops the upgrade before anything is written, rather than costing the owner that undo;
        // one that does not decode, or that no read will ever return (too large, a directory or
        // a symbolic link in its place), cannot be carried, and the owner is told it is gone.
        // Stopping for those would stop every upgrade for good.
        var rollback: RollbackCopy?
        var rollbackIsDamaged = false
        do {
            rollback = try vaultStore.loadRollbackCopy()
        } catch VaultCryptoError.metadataMissing {
        } catch is DecodingError {
            rollbackIsDamaged = true
        } catch VaultCryptoError.vaultContentsTooLarge {
            rollbackIsDamaged = true
        } catch let error as NSError where error.domain == NSPOSIXErrorDomain
            && FileEncryptedVaultStore.persistentReadErrors.contains(Int32(error.code)) {
            rollbackIsDamaged = true
        }
        return VaultFormatV2PreparedMigration.Source(
            package: package,
            packageIsOnDisk: onDisk,
            writeCounter: writeCounter,
            key: key,
            snapshot: currentSnapshotIncludingPrivateSettings(),
            rollback: rollback,
            rollbackTakenAt: rollback == nil ? nil : vaultStore.rollbackCopyDate(),
            rollbackIsDamaged: rollbackIsDamaged
        )
    }

    /// M1–M7. Throws, with the vault still format 1 and open, when anything before the commit
    /// (M3) fails. Afterwards the upgrade only goes forwards: what M4–M5 could not finish, the
    /// next unlock does (`activateFormatV2`).
    private func commitFormatV2Migration(_ prepared: VaultFormatV2PreparedMigration) throws {
        guard let source = formatV2Source, activeVaultKey != nil else {
            prepared.wipe()
            throw VaultCryptoError.vaultLocked
        }
        let header = prepared.sealed.header
        var wrotePreV2 = false
        do {
            // A save this session made while Argon2id ran is newer than F₂, which holds the vault
            // as it was at M0: out with what is still owed, then compare.
            flushPendingWrites()
            // Still B₁, read again just before the first write: Argon2id ran for a while.
            let package = try source.readFormatV1PackageBytes()
            guard prepared.basePackage == .absent ? package == nil : package == prepared.v1Package else {
                // This session's own save: not a change elsewhere. F₂ is behind it, so the upgrade
                // stops; the next unlock (or "Upgrade…") starts again from the saved vault.
                if let base = header.migratedFrom?.v1WriteCounter, UInt64(max(0, loadedWriteCounter)) != base,
                   let package, Self.formatOneWriteCounter(of: package) == loadedWriteCounter {
                    throw VaultCryptoError.vaultChangedDuringUpgrade
                }
                foreignChange = .changedElsewhere
                throw VaultCryptoError.vaultChangedElsewhere
            }
            try source.writePreV2Copy(prepared.v1Package)                                   // M1
            wrotePreV2 = true
            if let rollback = prepared.rollback {
                try source.writeFormatV2Rollback(rollback.bytes, pending: true)             // M2
            }
            try source.writeFormatV2Vault(prepared.sealed.bytes, creating: true)            // M3
        } catch VaultFileSystemError.replacedDuringRename(let name) {
            // The rename happened, but what is at `vault.v2` now could not be confirmed as this
            // upgrade's file. The format 1 session must not go on writing beside it: lock, and let
            // the next unlock read the folder (it finishes the upgrade, or reports what is there).
            // The staged copy stays for that unlock to judge.
            prepared.wipe()
            lock()
            lastErrorMessage = VaultFileSystemError.replacedDuringRename(name).localizedDescription
            throw VaultFileSystemError.replacedDuringRename(name)
        } catch {
            // The staged name is shared by every Mac: only this upgrade's own copy is removed.
            // One under another key is another Mac's upgrade, perhaps the one that landed first.
            if prepared.rollback != nil, source.pendingFormatV2RollbackIsUnder(header) {
                try? source.removeFormatV2Rollback(pending: true)
            }
            if case VaultFileSystemError.destinationExists = error {
                // Another Mac upgraded first. Its `vault.v2` is the vault now, and opens with the
                // password it was upgraded under; its pre-v2 copy is the same B₁, and stays.
                prepared.wipe()
                memoryStore.discardPendingPersist()
                lock()
                lastErrorMessage = VaultCryptoError.vaultUpgradedElsewhere.localizedDescription
                throw VaultCryptoError.vaultUpgradedElsewhere
            }
            // Nothing committed: the vault stays format 1, and a pre-v2 copy would only be one
            // more file that opens with the password of today, kept after it is changed. Removed
            // while the folder is still exactly what this attempt was based on.
            if wrotePreV2, Self.isStillBase(of: prepared, in: source) { try? source.removePreV2Copy() }
            prepared.wipe()
            throw error
        }
        // Committed. Nothing below can undo it; what does not happen now, the next unlock does.
        // The folder is flushed once: the staged copy is put in place, and this Mac's record
        // written, only once `vault.v2` is durable (as a rotation's R5).
        let durable = source.synchronizeFormatV2Folder()
        if let rollback = prepared.rollback, durable {
            if source.pendingFormatV2RollbackIsUnder(header) {
                try? source.promotePendingFormatV2Rollback()
            } else {
                // Another Mac's upgrade staged its copy under the same name since M2. This one
                // still has R₂ in memory, under the key just committed.
                try? source.writeFormatV2Rollback(rollback.bytes, pending: false)
            }
        }
        // The format 1 key goes, and with it the Touch ID item that holds it (M6; retried and
        // reported by `activateFormatV2`).
        try? keyStore.deleteVaultKey()
        if activeVaultKey != nil { Self.overwrite(&activeVaultKey!) }
        activeVaultKey = nil
        metadata = nil
        loadedWriteCounter = 0
        formatUpgradeOffer = nil
        let opened = VaultFormatV2Reader.Opened(
            snapshot: prepared.snapshot,
            header: header,
            key: prepared.vault.key,
            slotState: .proven(prepared.vault),
            access: .readWrite
        )
        // M4–M7: the stub, the rollback copy put in place, the format 1 leftovers removed, Touch
        // ID for the new key, and this Mac's record.
        activateFormatV2(
            opened,
            headerBytes: PreparedFormatV2Write.headerBytes(of: prepared.sealed),
            package: prepared.basePackage,
            withPassword: true,
            recordsVersion: durable
        )
        if prepared.dropsRollback {
            let notice = "The copy saved before your last import could not be carried over to the new format, so it was removed. Undoing that import is no longer possible."
            lastErrorMessage = [lastErrorMessage, notice].compactMap { $0 }.joined(separator: " ")
        }
    }

    /// The write counter of a format 1 package, or nil when it does not decode.
    private static func formatOneWriteCounter(of package: Data) -> Int? {
        (try? JSONDecoder.vaultDecoder.decode(FormatV1PackageMetadata.self, from: package))?.metadata.writeCounter
    }

    /// The folder still holds exactly what `prepared` was based on, and no `vault.v2`.
    private static func isStillBase(of prepared: VaultFormatV2PreparedMigration, in source: FormatV2VaultSource) -> Bool {
        do {
            guard try source.readFormatV2Header() == nil else { return false }
            let package = try source.readFormatV1PackageBytes()
            return prepared.basePackage == .absent ? package == nil : package == prepared.v1Package
        } catch {
            return false
        }
    }

    /// §7.3 for `vault.package` beside the open `vault.v2` (and M4): this vault's stub, written
    /// over nothing but the package the upgrade was based on or a stub; anything else PassStore
    /// 1.x left there is set aside first (P4). Only while `vault.package` still holds what the
    /// unlock or the upgrade saw (`seen`), read again just before: anything that appeared since
    /// waits for the next unlock.
    private func settleFormatV2Package(
        for header: VaultFormatV2.Header,
        seen: VaultFolderPackageState
    ) -> VaultSetAsidePackage? {
        guard let source = formatV2Source, let current = try? source.folderClassifier().readPackageState(),
              current == seen else { return nil }
        switch current.resolve(against: header) {
        case .none:
            return nil
        case .rewriteStub:
            try? writeFormatV2Stub(vaultID: header.vaultID, replacing: current)
            return nil
        case .finishMigration:
            // B₁ is replaced only once `vault.v2` is durable: a power cut must not leave the stub
            // and lose the file it points to. A volume that cannot flush a folder goes ahead (as
            // `writeDurably` does there); a flush that failed waits for the next unlock.
            guard source.synchronizeFormatV2Folder() else { return nil }
            try? writeFormatV2Stub(vaultID: header.vaultID, replacing: current)
            return nil
        case .setAsideForeignPackage:
            guard let setAside = try? source.setAsideFormatV1Package(expected: current, at: .now) else { return nil }
            try? writeFormatV2Stub(vaultID: header.vaultID, replacing: .absent)
            return setAside
        }
    }

    /// The access of a format 1 session: `requested`, unless this Mac has already opened this
    /// vault in format 2 (its record, by the vaultID the upgrade derives from K₁). The format 1
    /// file is then an older copy put back (§5.2), and opens read-only until the owner chooses it.
    /// Only while writing format 2 is on: without it, format 1 behaves exactly as before.
    private func formatOneAccess(forKey key: Data, requested: VaultSessionAccess) -> VaultSessionAccess {
        guard requested == .readWrite, settings.writesVaultFormatV2, formatV2Source != nil,
              let vaultID = try? VaultFormatV2.vaultID(fromV1Key: key),
              formatV2LocalState.seenRecord(for: vaultID) != nil else { return requested }
        return .olderFormatCopy
    }

    /// P3 for a format 1 copy, "Use This Version": the copy becomes the vault this Mac uses. The
    /// record of the format 2 vault, and its Touch ID item, are forgotten, so the next unlock
    /// treats the copy as any format 1 vault (and may upgrade it).
    func useOlderFormatCopy() {
        guard formatUpgradeOffer == .olderCopy, access == .olderFormatCopy, let key = activeVaultKey else { return }
        if let vaultID = try? VaultFormatV2.vaultID(fromV1Key: key) {
            formatV2LocalState.forget(vaultID: vaultID)
            try? formatV2Keys?.deleteFormatV2Key(vaultID: vaultID)
        }
        access = .readWrite
        memoryStore.allowWriting { [weak self] in
            try self?.saveCurrentVault()
        }
        formatUpgradeOffer = nil
    }

    /// Removes the format 1 Touch ID item, trying twice. A message when it stays.
    private func removeFormatV1TouchIDItem() -> String? {
        do {
            try keyStore.deleteVaultKey()
            return nil
        } catch {
            do {
                try keyStore.deleteVaultKey()
                return nil
            } catch {
                return "The Touch ID item of this vault's older format could not be removed (\(error.localizedDescription)). It holds the key that opens the copy from before the upgrade. PassStore tries again at every unlock; you can also delete the PassStore item in Keychain Access."
            }
        }
    }
}

/// The members of a format 1 package the upgrade reads: its metadata.
private struct FormatV1PackageMetadata: Decodable {
    let metadata: VaultMetadata
}

/// A format 1 package built from the 1.1.1 mirror, in the encoding 1.4.x writes.
private struct FormatV1PackageForMirror: Encodable {
    let metadata: VaultMetadata
    let envelope: VaultEnvelope
}

/// The pasteboard calls the clipboard service makes.
///
/// A seam for tests: a pasteboard does not report back the options a copy asked for, and tests
/// must not write to the system clipboard of whoever runs them.
protocol SecretPasteboard: AnyObject {
    var changeCount: Int { get }
    @discardableResult func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int
    @discardableResult func clearContents() -> Int
    @discardableResult func setData(_ data: Data?, forType dataType: NSPasteboard.PasteboardType) -> Bool
    @discardableResult func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool
}

extension NSPasteboard: SecretPasteboard {}

@Observable
final class ClipboardService {
    var lastCopiedDescription = ""

    private let settings: AppSettingsStore
    private let pasteboard: SecretPasteboard
    /// Readable so a test can check the run-loop modes the auto-clear fires in.
    private(set) var timer: Timer?
    private var ownedChangeCount: Int?

    /// The nspasteboard.org markers that tell clipboard managers and history tools to leave an
    /// item alone: concealed (do not show or keep it) and transient (it is about to go away).
    nonisolated static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")
    nonisolated static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    init(settings: AppSettingsStore, pasteboard: SecretPasteboard = NSPasteboard.general) {
        self.settings = settings
        self.pasteboard = pasteboard
    }

    isolated deinit {
        timer?.invalidate()
    }

    var shouldWarnAboutSensitiveCopy: Bool {
        !settings.hasShownSensitiveCopyWarning
    }

    func markSensitiveCopyWarningShown() {
        settings.hasShownSensitiveCopyWarning = true
    }

    func copy(_ string: String, label: String) {
        // `.currentHostOnly` is what keeps the value off Universal Clipboard. The nspasteboard.org
        // markers below do not: Handoff ignores them, and a copy that reached an iPhone or another
        // Mac would sit there long after the auto-clear below had emptied this Mac's clipboard.
        pasteboard.prepareForNewContents(with: .currentHostOnly)
        // Clipboard managers and history tools honour these markers by convention (1Password and
        // Safari set them too): concealed means do not show or record it, transient means it is
        // about to go away.
        pasteboard.setData(Data(), forType: Self.concealedType)
        pasteboard.setData(Data(), forType: Self.transientType)
        pasteboard.setString(string, forType: .string)
        ownedChangeCount = pasteboard.changeCount
        lastCopiedDescription = label
        timer?.invalidate()
        timer = CommonModesTimer.schedule(interval: settings.clipboardClearInterval, repeats: false) { [weak self] in
            self?.clearIfOwned()
        }
    }

    func clearIfOwned() {
        guard pasteboard.changeCount == ownedChangeCount else {
            // Another app now owns the clipboard. Leave its data alone but retire our stale
            // status so the UI no longer claims a PassStore value is pending. The pasteboard
            // change counter already identifies ownership, so retaining a dictionary-attackable
            // hash of the copied secret (and reading the plaintext back) is unnecessary.
            ownedChangeCount = nil
            lastCopiedDescription = ""
            return
        }
        pasteboard.clearContents()
        ownedChangeCount = nil
        lastCopiedDescription = ""
    }

    func resetSessionState() {
        clearIfOwned()
        timer?.invalidate()
        ownedChangeCount = nil
        lastCopiedDescription = ""
    }
}

/// Main-thread timers that keep firing while a menu is open or a modal panel is running.
///
/// `Timer.scheduledTimer` registers in the default run-loop mode only. Menu tracking (the menu
/// bar extra) and `runModal` (open and save panels, alerts) run the loop in other modes, so those
/// timers simply did not fire while either was up: the vault stayed unlocked past its auto-lock
/// time and a copied secret stayed on the clipboard past its clear time.
enum CommonModesTimer {
    static func schedule(
        interval: TimeInterval,
        repeats: Bool,
        action: @escaping @MainActor () -> Void
    ) -> Timer {
        let timer = Timer(timeInterval: interval, repeats: repeats) { _ in
            // Added to the main run loop below, so it always fires on the main thread.
            MainActor.assumeIsolated { action() }
        }
        RunLoop.main.add(timer, forMode: .common)
        return timer
    }
}


private nonisolated extension String {
    /// Nil for an empty string, so a blank recorded shortcut falls back to the default rather than
    /// showing nothing.
    var nilIfEmptyValue: String? { isEmpty ? nil : self }
}
