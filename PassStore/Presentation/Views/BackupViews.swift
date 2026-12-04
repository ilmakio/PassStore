import SwiftUI

// MARK: - Settings section

/// "Backups" in Settings → Data: when the last encrypted backup was made, and the reminder.
struct BackupSettingsSection: View {
    @Bindable var settings: AppSettingsStore
    let backup: BackupViewModel

    var body: some View {
        VaultSection("Backups", systemImage: "externaldrive") {
            LabeledContent("Encrypted backup") {
                Text(backup.lastBackupDescription)
                    .font(.vaultFootnote)
                    .foregroundStyle(backup.lastBackupDate == nil ? Color.orange : Color.secondary)
                    .accessibilityIdentifier("settings-last-backup")
            }

            VaultNote(text: "There is no recovery without a backup. Export one with File › Export Backup… and keep it somewhere other than this Mac. Restoring a backup does not count as making one.")

            Toggle("Remind me when a backup is due", isOn: $settings.backupRemindersEnabled)
                .toggleStyle(.checkbox)
                .accessibilityIdentifier("settings-backup-reminders")

            VaultField("Due after") {
                Picker("", selection: $settings.backupReminderThresholdDays) {
                    ForEach(AppSettingsStore.allowedBackupReminderDays, id: \.self) { days in
                        Text("\(days) days").tag(days)
                    }
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .frame(maxWidth: 220)
                .accessibilityIdentifier("settings-backup-threshold")
            }

            VaultNote(text: "A quiet notice under the item list, at most once each time PassStore opens, and only once the vault has changed since the last backup. Vault Health lists an overdue backup either way.")
        }
    }
}

// MARK: - Reminder

/// The once-per-launch backup notice, in the same place as the list's status messages.
///
/// Not a notification and not a sheet: nothing interrupts, and it goes away with "Not Now".
struct BackupReminderFooter: View {
    let backup: BackupViewModel

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            HStack(spacing: VaultSpacing.s) {
                Image(systemName: VaultHealthFinding.Kind.backupOverdue.systemImage)
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .accessibilityHidden(true)

                Text(backup.reminderMessage)
                    .font(.vaultRowSubtitle)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)

                Spacer(minLength: VaultSpacing.s)

                Button("Not Now") { backup.dismissReminder() }
                    .buttonStyle(.vaultLink)
                    .font(.vaultRowSubtitle)
                    .accessibilityIdentifier("backup-reminder-dismiss")

                Button("Export Backup…") { backup.exportFromReminder() }
                    .buttonStyle(.vaultLink)
                    .font(.vaultRowSubtitle)
                    .accessibilityIdentifier("backup-reminder-export")
            }
            .padding(.horizontal, VaultSpacing.m)
            .padding(.vertical, VaultSpacing.s)
            .background(.bar)
        }
        .transition(.move(edge: .bottom).combined(with: .opacity))
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("backup-reminder")
    }
}
