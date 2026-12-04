import SwiftUI
import UniformTypeIdentifiers

// MARK: - Open

/// "Open Shared Secrets…": a `.pshare` file (chosen or dropped) or pasted text.
struct OpenSharedSecretsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var pastedText = ""
    @State private var isPickingFile = false
    @State private var isDropTargeted = false

    private var sharing: SharingViewModel { viewModel.sharing }

    private var canOpen: Bool {
        sharing.stagedShareName != nil || !pastedText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VaultSheetScaffold(
            title: "Open Shared Secrets",
            subtitle: "Open a share someone encrypted for you. You see what it contains before anything is added.",
            systemImage: "tray.and.arrow.down"
        ) {
            Button("Cancel") { dismiss() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)

            Spacer(minLength: 0)

            Button("Open") { sharing.openStagedShare(pastedText: pastedText) }
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
                .disabled(!canOpen)
                .accessibilityIdentifier("open-share-open")
        } content: {
            VaultSection("A .pshare file", systemImage: "doc.badge.arrow.up") {
                dropZone
            }

            VaultSection("Or paste the text", systemImage: "doc.on.clipboard") {
                VaultTextEditor(
                    text: $pastedText,
                    placeholder: "-----BEGIN PASSSTORE SHARE-----",
                    minHeight: 110,
                    isMonospaced: true
                )
                .disabled(sharing.stagedShareName != nil)
                .accessibilityIdentifier("open-share-text")
            }

            if let message = sharing.openErrorMessage {
                VaultNote(text: message, tone: .danger)
                    .accessibilityIdentifier("open-share-error")
            }

            VaultNote(text: "Nothing is written yet. Opening only decrypts the share with your sharing key and shows you what it holds.", tone: .success)
        }
        .frame(width: 520, height: 600)
        .fileImporter(
            isPresented: $isPickingFile,
            allowedContentTypes: [.passStoreShare, .data],
            allowsMultipleSelection: false
        ) { result in
            guard case let .success(urls) = result, let url = urls.first else { return }
            Task { await sharing.stageShareFile(at: url) }
        }
        .onChange(of: pastedText) { _, _ in sharing.openErrorMessage = nil }
        // Only the staged file is dropped here: on success the preview sheet replaces this one
        // and owns the opened share from then on.
        .onDisappear { sharing.unstageShareFile() }
    }

    private var dropZone: some View {
        VStack(alignment: .leading, spacing: VaultSpacing.m) {
            RoundedRectangle(cornerRadius: VaultRadius.card, style: .continuous)
                .fill(isDropTargeted ? Color.vaultAccent.opacity(0.12) : Color(nsColor: .controlBackgroundColor))
                .frame(height: 96)
                .overlay(
                    VStack(spacing: VaultSpacing.xs) {
                        Image(systemName: sharing.stagedShareName == nil ? "square.and.arrow.down.on.square" : "doc.fill")
                            .font(.system(size: 22, weight: .light))
                            .foregroundStyle(isDropTargeted ? Color.vaultAccentStrong : .secondary)
                        Text(sharing.stagedShareName ?? "Drop a .pshare file here")
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .padding(.horizontal, VaultSpacing.m)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: VaultRadius.card, style: .continuous)
                        .strokeBorder(
                            isDropTargeted ? Color.vaultAccentStrong : VaultChrome.hairline,
                            lineWidth: isDropTargeted ? 2 : 0.5
                        )
                )
                .onDrop(of: [UTType.fileURL], isTargeted: $isDropTargeted, perform: handleDrop)
                .accessibilityIdentifier("open-share-drop")

            HStack(spacing: VaultSpacing.s) {
                Button("Choose File…") { isPickingFile = true }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .controlSize(.small)
                if sharing.stagedShareName != nil {
                    Button("Remove") { sharing.unstageShareFile() }
                        .buttonStyle(.vaultLink)
                        .font(.vaultFootnote)
                }
                Spacer(minLength: 0)
            }
        }
    }

    private func handleDrop(_ providers: [NSItemProvider]) -> Bool {
        guard let provider = providers.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.fileURL.identifier) }) else {
            return false
        }
        provider.loadDataRepresentation(forTypeIdentifier: UTType.fileURL.identifier) { data, _ in
            guard let data, let url = URL(dataRepresentation: data, relativeTo: nil) else { return }
            Task { @MainActor in
                await sharing.stageShareFile(at: url)
            }
        }
        return true
    }
}

// MARK: - Preview

/// What an opened share holds, who it is from, and what adding it will do — merge only.
///
/// Built like the backup preview, with two differences: there is no Replace (a share is never
/// a whole vault, and carries no settings), and an item the vault already has is updated in
/// place rather than copied, because a second share of the same item is an update.
struct SharedSecretsPreviewSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var newContactName = ""
    @State private var isAddingSender = false

    private var sharing: SharingViewModel { viewModel.sharing }

    var body: some View {
        VaultSheetScaffold(
            title: "Open Shared Secrets",
            subtitle: sharing.preview?.summary.fileName,
            systemImage: "tray.and.arrow.down"
        ) {
            Button("Cancel") { dismiss() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)

            Spacer(minLength: 0)

            Button(applyTitle) {
                if sharing.importOpenedShare() { dismiss() }
            }
            .buttonStyle(VaultButtonStyle(.primary))
            .keyboardShortcut(.defaultAction)
            .disabled(sharing.preview == nil)
            .accessibilityIdentifier("open-share-apply")
        } content: {
            if let preview = sharing.preview {
                senderSection(preview.sender)
                contents(preview)
                breakdown(preview)
                VaultNote(
                    text: "Before writing anything, PassStore copies your current vault aside. You can undo this with ⌘Z, or restore the copy later from Settings → Data.",
                    tone: .neutral,
                    systemImage: "arrow.uturn.backward"
                )
            } else {
                VaultNote(text: "This share could not be read.", tone: .danger)
            }
        }
        .frame(width: 540, height: 620)
        // Dismissing in any way must not leave decrypted secrets in memory.
        .onDisappear { sharing.cancelOpenedShare() }
    }

    private var applyTitle: String {
        guard let plan = sharing.preview?.plan, plan.hasChanges else { return "Done" }
        return "Add to Vault"
    }

    @ViewBuilder
    private func senderSection(_ sender: SharingSenderStatus) -> some View {
        VaultSection("From", systemImage: "person") {
            switch sender {
            case let .verifiedContact(name):
                senderLine(name, detail: "A verified contact. The signature checks out.", systemImage: "checkmark.seal.fill", tint: .green)
            case let .unverifiedContact(name):
                senderLine(name, detail: "A saved contact, signed with their key.", systemImage: "person.crop.circle", tint: .orange)
                VaultNote(text: "You have not verified \(name)’s fingerprint, so you cannot be sure this key is really theirs.", tone: .warning)
            case let .unknown(fingerprint):
                senderLine("Someone not in your contacts", detail: "Signed by this key:", systemImage: "person.fill.questionmark", tint: .orange)
                SharingFingerprintView(
                    groups: fingerprint.split(separator: " ").map(String.init),
                    font: .system(.callout, design: .monospaced).weight(.medium)
                )
                addSenderControls
            case .anonymous:
                senderLine("Anonymous", detail: "Anyone with your public key could have made this.", systemImage: "questionmark.circle", tint: .orange)
            case .ownKey:
                senderLine("You", detail: "Signed with this vault’s own sharing key.", systemImage: "person.crop.circle.badge.checkmark", tint: .green)
            }
        }
    }

    private func senderLine(_ title: String, detail: String, systemImage: String, tint: Color) -> some View {
        HStack(spacing: VaultSpacing.m) {
            Image(systemName: systemImage)
                .font(.title2)
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.vaultRowTitle)
                Text(detail)
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("open-share-sender")
    }

    @ViewBuilder
    private var addSenderControls: some View {
        if isAddingSender {
            HStack(spacing: VaultSpacing.s) {
                TextField("", text: $newContactName, prompt: Text("Their name"))
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(addSender)
                Button("Add") { addSender() }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .disabled(SharingViewModel.cleanedName(newContactName).isEmpty || nameConflict != nil)
            }
            if let conflict = nameConflict {
                VaultNote(text: "This is a different key from the one saved for \(conflict.name).", tone: .danger)
            }
            VaultNote(text: "Saved as not verified. Compare the fingerprint with them before you mark it verified.")
        } else {
            Button("Add to Contacts…") { isAddingSender = true }
                .buttonStyle(VaultButtonStyle(.secondary))
                .controlSize(.small)
                .accessibilityIdentifier("open-share-add-sender")
        }
    }

    private var nameConflict: SharingContact? {
        sharing.senderNameConflict(newContactName)
    }

    private func addSender() {
        guard nameConflict == nil, sharing.addSenderToContacts(name: newContactName) else { return }
        isAddingSender = false
        newContactName = ""
    }

    private func contents(_ preview: SharedSecretsPreview) -> some View {
        VaultSection("This share contains", systemImage: "shippingbox") {
            HStack(spacing: VaultSpacing.m) {
                countTile(preview.summary.itemCount, label: preview.summary.itemCount == 1 ? "item" : "items", systemImage: "key.horizontal")
                countTile(preview.summary.workspaceCount, label: preview.summary.workspaceCount == 1 ? "workspace" : "workspaces", systemImage: "folder")
                countTile(preview.summary.templateCount, label: preview.summary.templateCount == 1 ? "template" : "templates", systemImage: "square.on.square")
            }
            Text("Made \(preview.createdAt.formatted(date: .abbreviated, time: .shortened)).")
                .font(.vaultFootnote)
                .foregroundStyle(.secondary)
        }
    }

    private func countTile(_ count: Int, label: String, systemImage: String) -> some View {
        VStack(spacing: VaultSpacing.xs) {
            Image(systemName: systemImage)
                .font(.callout)
                .foregroundStyle(.secondary)
            Text("\(count)")
                .font(.title2.weight(.semibold).monospacedDigit())
            Text(label)
                .font(.vaultFootnote)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, VaultSpacing.m)
        .background { VaultCardBackground(cornerRadius: VaultRadius.value) }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(count) \(label)")
    }

    private func breakdown(_ preview: SharedSecretsPreview) -> some View {
        let plan = preview.plan
        return VaultSection("How it will be applied", systemImage: "arrow.triangle.merge") {
            VaultNote(
                text: "Merged into your vault, never replacing it. Only a verified contact can change an item you already have, and only one that came from them; anything else arrives as a separate copy and your item is left exactly as it is.",
                tone: .success
            )
            Divider()
            VStack(alignment: .leading, spacing: VaultSpacing.xs) {
                breakdownRow("\(plan.newCount) new", detail: "added to your vault", systemImage: "plus.circle")
                if plan.updatedCount > 0 {
                    breakdownRow("\(plan.updatedCount) updated", detail: "changed in place; the values they replace stay in history", systemImage: "arrow.triangle.2.circlepath")
                }
                if plan.copiedCount > 0 {
                    breakdownRow("\(plan.copiedCount) added as \(plan.copiedCount == 1 ? "a copy" : "copies")", detail: "titled “(shared)”; your existing items are not touched", systemImage: "doc.on.doc")
                }
                if plan.unchangedCount > 0 {
                    breakdownRow("\(plan.unchangedCount) unchanged", detail: "already here, nothing added", systemImage: "equal.circle")
                }
            }
            Divider()
            ForEach(plan.entries) { entry in
                entryRow(entry, sender: preview.sender)
            }
        }
    }

    private func breakdownRow(_ title: String, detail: String, systemImage: String) -> some View {
        HStack(spacing: VaultSpacing.s) {
            Image(systemName: systemImage)
                .font(.vaultFootnote)
                .foregroundStyle(.secondary)
                .frame(width: 14)
            Text(title)
                .font(.vaultFootnote)
                .fontWeight(.medium)
            Text(detail)
                .font(.vaultFootnote)
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
        }
        .accessibilityElement(children: .combine)
    }

    private func entryRow(_ entry: SharingImportPlan.Entry, sender: SharingSenderStatus) -> some View {
        let type = SecretItemType(rawValue: entry.typeRawValue) ?? .generic
        return VStack(alignment: .leading, spacing: VaultSpacing.xs) {
            HStack(spacing: VaultSpacing.s) {
                Image(systemName: type.systemImage)
                    .foregroundStyle(.secondary)
                    .frame(width: 16)
                Text(entry.title)
                    .font(.callout)
                    .lineLimit(1)
                Spacer(minLength: 0)
                switch entry.change {
                case .new:
                    VaultChip(title: "New", color: .green)
                case .updated:
                    VaultChip(title: entry.wasInTrash ? "Updated, back from Deleted" : "Updated", color: .orange)
                case .copied:
                    VaultChip(title: "Added as a copy", color: .blue)
                case .unchanged:
                    VaultChip(title: "Unchanged")
                }
            }
            if case let .copied(reason) = entry.change {
                Text(copyExplanation(reason, sender: sender))
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.leading, 24)
                if reason == .needsConfirmation {
                    confirmationToggle(entry.id)
                }
            } else if entry.change == .updated, sharing.confirmedUpdateIDs.contains(entry.id) {
                confirmationToggle(entry.id)
            }
        }
        .accessibilityElement(children: .combine)
    }

    private func confirmationToggle(_ id: UUID) -> some View {
        Toggle("Update my item instead of adding a copy", isOn: Binding(
            get: { sharing.confirmedUpdateIDs.contains(id) },
            set: { sharing.setUpdateConfirmed($0, forItem: id) }
        ))
        .toggleStyle(.checkbox)
        .font(.vaultFootnote)
        .padding(.leading, 24)
    }

    private func copyExplanation(_ reason: SharingImportPlan.CopyReason, sender: SharingSenderStatus) -> String {
        switch reason {
        case .senderNotVerified:
            "Added as a copy: the sender is not a verified contact, so your existing item is left unchanged."
        case .differentOrigin:
            "Added as a copy: your existing item came from someone else, so this sender cannot change it."
        case .needsConfirmation:
            if case let .verifiedContact(name) = sender {
                "Added as a copy: your existing item did not come from \(name). Tick below only if you want them to change it."
            } else {
                "Added as a copy: your existing item did not come from this sender."
            }
        }
    }
}
