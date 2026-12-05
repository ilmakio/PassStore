#if !PASSSTORE_APP_STORE
import SwiftUI

/// Settings › Terminal: the `passstore` command, the SSH agent, and PassStore Agent's
/// background item. The logic lives in `TerminalAccessSettingsViewModel`, which the Settings
/// window makes once and hands in.
struct TerminalAccessSettingsPane: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultSpacing.xl) {
                TerminalAccessFeatureSection(model: model)
                SSHAgentFeatureSection(model: model)
                PassStoreAgentStatusSection(model: model)
                ApprovalSettingsSection(model: model)
            }
            .padding(VaultSpacing.xl)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear { model.reload() }
        .confirmationDialog(
            confirmationTitle,
            isPresented: confirmationBinding,
            titleVisibility: .visible,
            presenting: model.pendingConfirmation
        ) { _ in
            Button("Turn On") { model.confirm() }
                .accessibilityIdentifier("settings-terminal-confirm")
            Button("Cancel", role: .cancel) { model.cancelConfirmation() }
        } message: { feature in
            Text(Self.confirmationMessage(feature))
        }
    }

    private var confirmationBinding: Binding<Bool> {
        Binding(
            get: { model.pendingConfirmation != nil },
            set: { if !$0 { model.cancelConfirmation() } }
        )
    }

    private var confirmationTitle: String {
        model.pendingConfirmation == .sshAgent ? "Turn on the SSH agent?" : "Turn on terminal access?"
    }

    private static func confirmationMessage(_ feature: TerminalAccessFeature) -> String {
        switch feature {
        case .terminalAccess:
            "PassStore adds PassStore Agent as a background item, and macOS tells you it was added. The passstore command can then ask PassStore for secrets. Every request still waits for your approval."
        case .sshAgent:
            "PassStore adds PassStore Agent as a background item that starts when you log in, and macOS tells you it was added. It serves \(SSHClientSnippet.socketPath). Only the keys you choose are offered, and signing waits for your approval."
        }
    }
}

/// A feature's switch, and the note when its flag was set outside Settings.
private struct FeatureToggle: View {
    let title: String
    let feature: TerminalAccessFeature
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        Toggle(title, isOn: Binding(
            get: { model.isOn(feature) },
            set: { model.setOn($0, feature) }
        ))
        .toggleStyle(.checkbox)
        .accessibilityIdentifier("settings-terminal-toggle-\(feature.rawValue)")

        if model.needsConfirmation(feature) {
            VaultNote(
                text: "This was turned on outside PassStore's Settings. Another program may have set this, so it stays off until you confirm it here.",
                tone: .warning
            )
            HStack(spacing: VaultSpacing.s) {
                Button("Turn Off") { model.turnOffUnconfirmed(feature) }
                    .buttonStyle(VaultButtonStyle(.primary))
                    .controlSize(.small)
                    .accessibilityIdentifier("settings-terminal-turn-off-\(feature.rawValue)")
                Button("Turn On…") { model.setOn(true, feature) }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .controlSize(.small)
                Spacer(minLength: 0)
            }
        }
    }
}

private struct TerminalAccessFeatureSection: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        VaultSection("Terminal access", systemImage: "terminal") {
            FeatureToggle(title: "Let the passstore command ask for secrets", feature: .terminalAccess, model: model)

            VaultNote(text: "Scripts and tools in your terminal can ask for a secret by reference. PassStore shows who is asking and waits for Touch ID; nothing is handed out silently.")

            Divider()

            switch model.installation {
            case let .command(command):
                Text("Put passstore on your PATH:")
                    .font(.vaultFootnote)
                CopyableSnippet(text: command, isCopied: model.copied == .installCommand) {
                    model.copy(.installCommand)
                }
                VaultNote(text: "It links ~/.local/bin/passstore (or /usr/local/bin) to the tool inside PassStore, so updates carry over. If neither folder can be written, it prints the sudo command instead of running it. passstore uninstall removes the link.")
            case .moveToApplications:
                VaultNote(
                    text: "Move PassStore to the Applications folder and open it from there to install the passstore command. From anywhere else the link would break.",
                    tone: .warning
                )
            }
        }
    }
}

private struct SSHAgentFeatureSection: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        VaultSection("SSH agent", systemImage: "key") {
            FeatureToggle(title: "Offer keys to ssh and git", feature: .sshAgent, model: model)

            VaultNote(text: "ssh, git and ssh-keygen sign with keys kept in your vault. The private key never leaves PassStore.")

            if let warning = model.sshSocketWarning {
                VaultNote(text: warning, tone: .warning)
                    .accessibilityIdentifier("settings-ssh-socket-replaced")
            }

            Divider()

            SSHKeyList(model: model)

            Divider()

            Text("In ~/.ssh/config:")
                .font(.vaultFootnote)
            CopyableSnippet(text: SSHClientSnippet.sshConfig, isCopied: model.copied == .sshConfig) {
                model.copy(.sshConfig)
            }
            Text("For git commit signing (ssh-keygen -Y sign), in your shell profile:")
                .font(.vaultFootnote)
            CopyableSnippet(text: SSHClientSnippet.shellExport, isCopied: model.copied == .shellExport) {
                model.copy(.shellExport)
            }
            VaultNote(text: "Replace * with the hosts that should use PassStore's keys. PassStore never edits ~/.ssh/config itself.")
        }
    }
}

private struct SSHKeyList: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        if !model.isVaultUnlocked {
            VaultNote(text: "Unlock PassStore to choose keys.")
        } else if model.keys.isEmpty {
            VaultNote(text: "No Key Pair or Server / SSH item holds an OpenSSH private key without a passphrase. Keys appear here once one does.")
        } else {
            ForEach(model.keys) { key in
                SSHKeyRow(key: key, model: model)
            }
        }
        VaultNote(text: "Offering a key, or allowing 10 minutes without asking again, needs Touch ID or your login password. A 10-minute approval holds for one terminal, one key and one host, for at most 50 signatures, and ends when the Mac locks or sleeps. Keys with a passphrase, and archived or deleted items, are never offered. Host keys cannot be named yet.")
    }
}

private struct SSHKeyRow: View {
    let key: TerminalAccessSettingsViewModel.KeyRow
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: VaultSpacing.m) {
            VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                Text(key.title)
                    .font(.vaultRowTitle)
                Text("\(key.keyType) · \(key.fingerprint)")
                    .font(.vaultValueSmall)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer(minLength: VaultSpacing.s)
            picker
        }
    }

    private var picker: some View {
        Picker("Offer “\(key.title)”", selection: Binding(
            get: { key.approval },
            set: { approval in Task { await model.setApproval(approval, for: key) } }
        )) {
            Text("Not offered").tag(SSHKeyApproval?.none)
            Text("Ask for every signature").tag(SSHKeyApproval?.some(.everySignature))
            Text("Allow 10 minutes per terminal").tag(SSHKeyApproval?.some(.tenMinuteWindow))
        }
        .labelsHidden()
        .pickerStyle(.menu)
        .fixedSize()
        .disabled(model.authenticatingKey != nil)
        .accessibilityIdentifier("settings-ssh-key-\(key.fingerprint)")
    }
}

private struct PassStoreAgentStatusSection: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        let status = model.agentStatus
        VaultSection("PassStore Agent", systemImage: "gearshape.2") {
            LabeledContent("Background item") {
                Text(status.title)
                    .foregroundStyle(status.tone.isAlert ? AnyShapeStyle(status.tone.tint) : AnyShapeStyle(.secondary))
                    .accessibilityIdentifier("settings-agent-status")
            }
            VaultNote(text: status.detail, tone: status.tone)

            if let message = model.message {
                VaultNote(text: message, tone: .warning)
            }

            if model.isAgentWanted {
                HStack(spacing: VaultSpacing.s) {
                    if status.offersLoginItems {
                        Button("Open Login Items…") { model.openLoginItems() }
                            .buttonStyle(VaultButtonStyle(.secondary))
                            .controlSize(.small)
                    }
                    Button("Check Again") { model.recheckAgent() }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .controlSize(.small)
                    Spacer(minLength: 0)
                }
            }
        }
    }
}

private struct ApprovalSettingsSection: View {
    let model: TerminalAccessSettingsViewModel

    var body: some View {
        VaultSection("Approvals", systemImage: "touchid") {
            Toggle("Allow the login password when Touch ID or an Apple Watch is not available", isOn: Binding(
                get: { model.allowsPasswordFallback },
                set: { allows in Task { await model.setPasswordFallback(allows) } }
            ))
            .toggleStyle(.checkbox)
            .disabled(model.isAuthenticatingFallback)
            .accessibilityIdentifier("settings-terminal-password-fallback")
            VaultNote(text: "Applies to requests from the passstore command and from SSH clients, for example on a Mac without a Touch ID keyboard or with the lid closed. Turning it on needs Touch ID or your login password.")
        }
    }
}

/// A command or configuration to paste elsewhere: selectable, with a Copy button.
private struct CopyableSnippet: View {
    let text: String
    let isCopied: Bool
    let copy: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: VaultSpacing.s) {
            Text(text)
                .font(.vaultValueSmall)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .padding(VaultSpacing.s)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: VaultRadius.control, style: .continuous))
            Button(isCopied ? "Copied" : "Copy", action: copy)
                .buttonStyle(VaultButtonStyle(.secondary))
                .controlSize(.small)
        }
    }
}
#endif
