import SwiftUI

/// P2 "Enter New Password…" (design §4): the master password of the vault now in the folder,
/// whose key another Mac changed. The session moves to that key and keeps its unsaved changes;
/// the "changed somewhere else" choice follows.
struct ChangedVaultPasswordSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var password = ""
    @State private var errorMessage: String?
    @State private var isWorking = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VaultSheetScaffold(
            title: "Enter the Vault's New Password",
            subtitle: "Its master password was changed on another Mac.",
            systemImage: "key.horizontal"
        ) {
            Button("Cancel") { dismiss() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)
                .disabled(isWorking)
            Spacer(minLength: 0)
            if isWorking {
                ProgressView().controlSize(.small)
            }
            Button("Continue", action: submit)
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || isWorking)
                .accessibilityIdentifier("changed-vault-password-continue")
        } content: {
            VaultSection("Current master password", systemImage: "lock") {
                VaultField("Password") {
                    SecureField("", text: $password, prompt: Text("The password used on the other Mac"))
                        .textFieldStyle(.roundedBorder)
                        .focused($isFocused)
                        .onSubmit { if !password.isEmpty, !isWorking { submit() } }
                        .accessibilityIdentifier("changed-vault-password")
                }
                if let errorMessage {
                    VaultNote(text: errorMessage, tone: .danger)
                }
                VaultNote(text: "Your unsaved changes stay. Next, choose whether to keep your version of the vault or the one from the other Mac.")
            }
        }
        .frame(width: 440, height: 340)
        .onAppear { isFocused = true }
        .onDisappear { password = "" }
    }

    private func submit() {
        errorMessage = nil
        isWorking = true
        Task {
            let failure = await viewModel.submitChangedVaultPassword(password)
            isWorking = false
            if let failure {
                errorMessage = failure
            } else {
                password = ""
                dismiss()
            }
        }
    }
}

/// "Rotate Vault Key…" (design §4, decision 2), under the master password in Settings: a new
/// vault key kept under the same password. Shown only for a vault in the PassStore 2 format.
struct RotateVaultKeyControls: View {
    @Bindable var sessionManager: VaultSessionManager

    @State private var isExpanded = false
    @State private var password = ""
    @State private var errorMessage: String?
    @State private var didSucceed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if didSucceed {
                Label("Vault key changed", systemImage: "checkmark.circle.fill")
                    .font(.callout.weight(.medium))
                    .foregroundStyle(.green)
            }
            if isExpanded {
                form
            } else {
                Button("Rotate Vault Key…") {
                    didSucceed = false
                    isExpanded = true
                }
                .accessibilityIdentifier("settings-rotate-vault-key")
            }
        }
    }

    private var form: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("A new key encrypts the vault from now on, kept under your current master password. Copies of the vault folder from before, and anyone who learnt an earlier key, cannot open what you save after this.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .multilineTextAlignment(.leading)
            VaultField("Master password") {
                SecureField("", text: $password, prompt: Text("Your current master password"))
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { if canSubmit { submit() } }
                    .accessibilityIdentifier("rotate-vault-key-password")
            }
            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .multilineTextAlignment(.leading)
            }
            HStack(spacing: 10) {
                Button("Cancel", action: reset)
                    .disabled(sessionManager.isBusy)
                Spacer(minLength: 0)
                Button("Rotate Key", action: submit)
                    .buttonStyle(VaultButtonStyle(.primary))
                    .disabled(!canSubmit)
                    .accessibilityIdentifier("rotate-vault-key-submit")
            }
        }
    }

    private var canSubmit: Bool { !password.isEmpty && !sessionManager.isBusy }

    private func submit() {
        errorMessage = nil
        Task {
            do {
                try await sessionManager.rotateVaultKey(password: password)
                reset()
                didSucceed = true
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func reset() {
        password = ""
        errorMessage = nil
        isExpanded = false
    }
}

/// The vault-key steps that follow the vault alerts: P2's "Enter New Password…" and the
/// confirmation of its "Lock…" (design §4), and the new master password a copy from before a key
/// change needs (§5.2). Apart from `VaultFileAlerts`, so each chain type-checks in time.
struct VaultKeySheets: ViewModifier {
    @Bindable var viewModel: VaultViewModel
    let perform: (VaultAlertAction.Kind) -> Void

    func body(content: Content) -> some View {
        content
            .alert(VaultLockWithoutSavingConfirmation.title, isPresented: $viewModel.isConfirmingLockWithoutSaving) {
                ForEach(VaultLockWithoutSavingConfirmation.actions, id: \.kind) { action in
                    AppView.alertButton(action) { perform(action.kind) }
                }
            } message: {
                Text(VaultLockWithoutSavingConfirmation.message)
            }
            .sheet(isPresented: $viewModel.isEnteringChangedVaultPassword) {
                ChangedVaultPasswordSheet(viewModel: viewModel)
            }
            .sheet(isPresented: $viewModel.isChoosingPasswordForOfferedVersion, onDismiss: declineIfStillWaiting) {
                OlderVersionNewPasswordSheet(viewModel: viewModel)
            }
            .modifier(VaultFormatUpgradePrompts(sessionManager: viewModel.container.sessionManager))
    }

    /// A sheet that went away without using the copy leaves the vault locked, as "Lock" does.
    private func declineIfStillWaiting() {
        if viewModel.offeredVersionNeedsNewPassword { viewModel.declineOfferedVaultVersion() }
    }
}

/// "Use This Version…" for a copy from before a key change (design §5.2): the vault gets a new
/// key under a new master password. The password that opened the copy is refused: it may be one
/// the owner replaced, and whoever put the copy back may know it.
struct OlderVersionNewPasswordSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var password = ""
    @State private var confirmation = ""
    @State private var errorMessage: String?
    @State private var isWorking = false
    @FocusState private var isFocused: Bool

    var body: some View {
        VaultSheetScaffold(
            title: "Choose a New Master Password",
            subtitle: "This copy of the vault is from before its key was changed.",
            systemImage: "key.horizontal"
        ) {
            Button("Cancel") { viewModel.declineOfferedVaultVersion() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)
                .disabled(isWorking)
            Spacer(minLength: 0)
            if isWorking {
                ProgressView().controlSize(.small)
            }
            Button("Use This Version", action: submit)
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
                .disabled(!canSubmit)
                .accessibilityIdentifier("older-version-new-password-continue")
        } content: {
            VaultSection("New master password", systemImage: "lock") {
                VaultField("Password") {
                    SecureField("", text: $password, prompt: Text("A password you have not used for this vault"))
                        .textFieldStyle(.roundedBorder)
                        .focused($isFocused)
                        .accessibilityIdentifier("older-version-new-password")
                }
                VaultField("Confirm") {
                    SecureField("", text: $confirmation, prompt: Text("The same password again"))
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { if canSubmit { submit() } }
                        .accessibilityIdentifier("older-version-new-password-confirmation")
                }
                if let errorMessage {
                    VaultNote(text: errorMessage, tone: .danger)
                }
                VaultNote(text: "The password you just entered is not kept: it was the vault's when this copy was saved, and it may have been replaced since. The vault opens with the new password from now on.")
            }
        }
        .frame(width: 460, height: 400)
        .onAppear { isFocused = true }
        .onDisappear {
            password = ""
            confirmation = ""
        }
    }

    private var canSubmit: Bool { !password.isEmpty && !confirmation.isEmpty && !isWorking }

    private func submit() {
        errorMessage = nil
        isWorking = true
        Task {
            let failure = await viewModel.submitNewPasswordForOfferedVersion(password, confirmation: confirmation)
            isWorking = false
            if let failure {
                errorMessage = failure
            } else {
                password = ""
                confirmation = ""
                dismiss()
            }
        }
    }
}
