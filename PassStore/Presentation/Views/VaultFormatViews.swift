import SwiftUI

/// The master password the upgrade to the PassStore 2 format needs (design §7.1): the new
/// password slot is made from it, and it stays the vault's password. From P6, from the prompt
/// after a Touch ID unlock, and from Settings › Data.
struct UpgradeVaultFormatSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var sessionManager: VaultSessionManager

    @State private var password = ""
    @State private var errorMessage: String?
    @State private var isWorking = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VaultSheetScaffold(
            title: "Upgrade the Vault",
            subtitle: "To the PassStore 2 format, with your master password.",
            systemImage: "arrow.up.doc"
        ) {
            Button("Cancel") { dismiss() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)
                .disabled(isWorking)
            Spacer(minLength: 0)
            if isWorking {
                ProgressView().controlSize(.small)
            }
            Button("Upgrade", action: submit)
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || isWorking)
                .accessibilityIdentifier("upgrade-vault-format-submit")
        } content: {
            VaultSection("Master password", systemImage: "lock") {
                VaultField("Password") {
                    SecureField("", text: $password, prompt: Text("Your current master password"))
                        .textFieldStyle(.roundedBorder)
                        .focused($isFocused)
                        .onSubmit { if !password.isEmpty, !isWorking { submit() } }
                        .accessibilityIdentifier("upgrade-vault-format-password")
                }
                if let errorMessage {
                    VaultNote(text: errorMessage, tone: .danger)
                }
                VaultNote(text: VaultFormatUpgradeOffer.askOnce.message)
                VaultNote(text: "Your master password stays the same. A copy of the vault from before the upgrade is kept in its folder until you next change the master password.")
            }
        }
        .frame(width: 460, height: 420)
        .onAppear { isFocused = true }
        .onDisappear { password = "" }
    }

    private func submit() {
        errorMessage = nil
        isWorking = true
        Task {
            do {
                try await sessionManager.upgradeVaultFormat(password: password)
                password = ""
                isWorking = false
                dismiss()
            } catch {
                isWorking = false
                // Another Mac upgraded first: the vault locked, and the lock screen says why.
                if sessionManager.lockState != .unlocked {
                    dismiss()
                } else {
                    errorMessage = error.localizedDescription
                }
            }
        }
    }
}

/// P6, and the password prompt after a Touch ID unlock (design §7.1), over the main window.
/// "Not Now" keeps the vault in format 1; P6 is then not asked again on this Mac. Also P3 for a
/// format 1 copy of a vault this Mac already opened in format 2 (§5.2): "Lock" or "Use This Version".
struct VaultFormatUpgradePrompts: ViewModifier {
    @Bindable var sessionManager: VaultSessionManager
    @State private var isEnteringPassword = false

    func body(content: Content) -> some View {
        content
            .alert(
                sessionManager.formatUpgradeOffer?.title ?? "",
                isPresented: isOffering,
                presenting: sessionManager.formatUpgradeOffer
            ) { offer in
                if offer == .olderCopy {
                    Button("Use This Version") { sessionManager.useOlderFormatCopy() }
                    Button("Lock", role: .cancel) { sessionManager.lock() }
                } else {
                    Button("Upgrade…") { isEnteringPassword = true }
                    Button("Not Now", role: .cancel) { sessionManager.declineFormatUpgrade() }
                }
            } message: { offer in
                Text(offer.message)
            }
            .sheet(isPresented: $isEnteringPassword, onDismiss: notNowIfStillOffered) {
                UpgradeVaultFormatSheet(sessionManager: sessionManager)
            }
    }

    private var isOffering: Binding<Bool> {
        Binding(
            get: { sessionManager.formatUpgradeOffer != nil && !isEnteringPassword },
            set: { _ in }
        )
    }

    /// The sheet was cancelled: the same as "Not Now".
    private func notNowIfStillOffered() {
        if let offer = sessionManager.formatUpgradeOffer, offer != .olderCopy { sessionManager.declineFormatUpgrade() }
    }
}

/// Settings › Data: which format the vault is in, "Upgrade…" for a format 1 vault, and the copy
/// kept from before the upgrade (decision 7).
struct VaultFormatSettingsSection: View {
    @Bindable var sessionManager: VaultSessionManager

    @State private var isUpgrading = false
    @State private var isConfirmingRemoval = false
    @State private var removalError: String?

    var body: some View {
        if isShown {
            VaultSection("Vault format", systemImage: "doc.badge.gearshape") {
                if sessionManager.capabilities.format == .format2 {
                    formatTwo
                } else {
                    formatOne
                }
            }
            .sheet(isPresented: $isUpgrading) {
                UpgradeVaultFormatSheet(sessionManager: sessionManager)
            }
            .confirmationDialog("Delete the copy from before the upgrade?", isPresented: $isConfirmingRemoval, titleVisibility: .visible) {
                Button("Delete Copy", role: .destructive, action: removePreUpgradeCopy)
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("It is the last copy of this vault from before the upgrade that PassStore 1.x opens. To use the vault with PassStore 1.x afterwards, you need a backup. Files PassStore 1.x saved after the upgrade, kept as *.1x-<date>, stay in the folder.")
            }
        }
    }

    private var isShown: Bool {
        sessionManager.capabilities.format == .format2 || sessionManager.canUpgradeVaultFormat
    }

    private var formatOne: some View {
        VStack(alignment: .leading, spacing: VaultSpacing.s) {
            VaultNote(text: "Vault format 1, which PassStore 1.x also opens. Sharing and Key Pairs need the PassStore 2 format.")
            VaultNote(text: VaultFormatUpgradeOffer.askOnce.message, tone: .warning)
            Button("Upgrade…") { isUpgrading = true }
                .buttonStyle(VaultButtonStyle(.secondary))
                .controlSize(.small)
                .disabled(sessionManager.isBusy)
                .accessibilityIdentifier("settings-upgrade-vault-format")
        }
    }

    private var formatTwo: some View {
        VStack(alignment: .leading, spacing: VaultSpacing.s) {
            VaultNote(text: "Vault format 2. PassStore 1.x does not open this vault.")
            if sessionManager.hasPreUpgradeCopy {
                VaultNote(text: "A copy from before the upgrade is kept in the vault's folder (vault.package.pre-v2). It opens with the master password you had then, and goes when you next change it. Files PassStore 1.x saved after the upgrade are kept apart, as *.1x-<date>, and are not removed.")
                Button("Delete Copy from Before the Upgrade…") { isConfirmingRemoval = true }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .controlSize(.small)
                    .accessibilityIdentifier("settings-remove-pre-upgrade-copy")
            }
            if let removalError {
                VaultNote(text: removalError, tone: .danger)
            }
        }
    }

    private func removePreUpgradeCopy() {
        do {
            try sessionManager.removePreUpgradeCopy()
            removalError = nil
        } catch {
            removalError = error.localizedDescription
        }
    }
}
