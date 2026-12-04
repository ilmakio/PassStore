import SwiftUI
import UniformTypeIdentifiers

/// "Share with…": pick a contact, see exactly what goes, then save or copy the encrypted result.
struct ShareItemsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var isAddingContact = false
    @State private var exportDocument: SharingFileDocument?
    @State private var isExporting = false

    private var sharing: SharingViewModel { viewModel.sharing }

    private var itemCountLabel: String {
        let count = sharing.shareItemIDs.count
        return "\(count) \(count == 1 ? "item" : "items")"
    }

    var body: some View {
        VaultSheetScaffold(
            title: "Share with…",
            subtitle: sharing.sealedShare == nil
                ? "Encrypted so only the person you choose can open it."
                : "Ready to send to \(sharing.shareRecipient?.name ?? "your contact").",
            systemImage: "paperplane"
        ) {
            footer
        } content: {
            if sharing.sealedShare == nil {
                recipientSection
                if let recipient = sharing.shareRecipient {
                    if !recipient.isVerified {
                        VaultNote(
                            text: "You have not verified \(recipient.name)’s fingerprint. If the key was swapped on its way to you, someone else could open this share.",
                            tone: .warning
                        )
                    }
                    contentsSection
                    signatureSection(recipient)
                }
            } else {
                resultSection
            }
        }
        .frame(width: 560, height: 640)
        .sheet(isPresented: $isAddingContact) {
            AddSharingContactSheet(viewModel: viewModel) { contact in
                sharing.shareRecipientID = contact.id
            }
        }
        .fileExporter(
            isPresented: $isExporting,
            document: exportDocument,
            contentType: .passStoreShare,
            defaultFilename: sharing.suggestedShareFileName
        ) { result in
            exportDocument = nil
            switch result {
            case .success:
                viewModel.lastActionMessage = "Saved the encrypted share. Only \(sharing.shareRecipient?.name ?? "the recipient") can open it."
            case let .failure(error):
                let nsError = error as NSError
                guard !(nsError.domain == NSCocoaErrorDomain && nsError.code == NSUserCancelledError) else { return }
                viewModel.presentFailure("Couldn’t Save Share", message: error.localizedDescription)
            }
        }
        // Closing the sheet any way at all drops the chosen items and the sealed result.
        .onDisappear { sharing.cancelShare() }
    }

    @ViewBuilder
    private var footer: some View {
        if sharing.sealedShare == nil {
            Button("Cancel") { dismiss() }
                .buttonStyle(VaultButtonStyle(.secondary))
                .keyboardShortcut(.cancelAction)

            Spacer(minLength: 0)

            Button(sharing.shareRecipient.map { "Encrypt for \($0.name)" } ?? "Encrypt") {
                sharing.sealShare()
            }
            .buttonStyle(VaultButtonStyle(.primary))
            .keyboardShortcut(.defaultAction)
            .disabled(sharing.shareRecipient == nil || sharing.shareItemIDs.isEmpty)
            .accessibilityIdentifier("share-encrypt")
        } else {
            Button("Back") { sharing.returnToShareSetup() }
                .buttonStyle(VaultButtonStyle(.secondary))

            Spacer(minLength: 0)

            Button("Done") { dismiss() }
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
        }
    }

    private var recipientSection: some View {
        VaultSection("To", systemImage: "person") {
            if sharing.contacts.isEmpty {
                VaultNote(text: "You have no contacts yet. Add the person with the public sharing key they sent you.")
            } else {
                ForEach(sharing.contacts) { contact in
                    recipientRow(contact)
                }
            }
            Button("Add Contact…") { isAddingContact = true }
                .buttonStyle(VaultButtonStyle(.secondary))
                .controlSize(.small)
                .accessibilityIdentifier("share-add-contact")
        }
    }

    private func recipientRow(_ contact: SharingContact) -> some View {
        let isSelected = sharing.shareRecipientID == contact.id
        return Button {
            sharing.shareRecipientID = contact.id
        } label: {
            HStack(spacing: VaultSpacing.m) {
                Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(isSelected ? Color.vaultAccentStrong : .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(contact.name)
                        .font(.vaultRowTitle)
                    Text(contact.fingerprint)
                        .font(.vaultValueSmall)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                Spacer(minLength: 0)
                SharingVerificationBadge(isVerified: contact.isVerified)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
        .accessibilityIdentifier("share-recipient-\(contact.name)")
    }

    private var contentsSection: some View {
        VaultSection("What will be shared · \(itemCountLabel)", systemImage: "shippingbox") {
            ForEach(sharing.shareSummaries) { summary in
                itemSummary(summary)
                if summary.id != sharing.shareSummaries.last?.id { Divider() }
            }
            Divider()
            VaultNote(
                text: "Never included: previous values, item history, linked file paths, workspace notes and folders, your favourites, and your settings.",
                systemImage: "minus.circle"
            )
        }
    }

    private func itemSummary(_ summary: SharedItemSummary) -> some View {
        VStack(alignment: .leading, spacing: VaultSpacing.s) {
            HStack(spacing: VaultSpacing.s) {
                Image(systemName: summary.systemImage)
                    .foregroundStyle(.secondary)
                Text(summary.title)
                    .font(.vaultRowTitle)
                Spacer(minLength: 0)
                Text(summary.typeTitle)
                    .font(.vaultFootnote)
                    .foregroundStyle(.secondary)
            }
            VaultFlowLayout(spacing: VaultSpacing.xs) {
                ForEach(summary.fields) { field in
                    VaultChip(title: field.label, systemImage: field.isSensitive ? "lock.fill" : nil)
                }
                if summary.hasNotes {
                    VaultChip(title: "Notes", systemImage: "note.text")
                }
            }
            Text(detailLine(summary))
                .font(.vaultFootnote)
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    private func detailLine(_ summary: SharedItemSummary) -> String {
        var parts = [summary.environmentTitle]
        if let workspace = summary.workspaceName { parts.append("filed under \(workspace)") }
        if !summary.tags.isEmpty { parts.append("tags \(summary.tags.joined(separator: ", "))") }
        if let expiry = summary.expiresAt { parts.append("expires \(expiry.formatted(date: .abbreviated, time: .omitted))") }
        return parts.joined(separator: " · ")
    }

    private func signatureSection(_ recipient: SharingContact) -> some View {
        VaultSection("Sender", systemImage: "signature") {
            Toggle("Send anonymously", isOn: Binding(
                get: { sharing.sharesAnonymously },
                set: { sharing.sharesAnonymously = $0 }
            ))
                .toggleStyle(.checkbox)
                .accessibilityIdentifier("share-anonymous")
            VaultNote(
                text: sharing.sharesAnonymously
                    ? "\(recipient.name) will not be able to tell who sent it: anyone with their public key could have made it."
                    : "Signed with your sharing key, so \(recipient.name) sees it comes from you — and that nobody changed it on the way.",
                tone: sharing.sharesAnonymously ? .warning : .neutral
            )
        }
    }

    private var resultSection: some View {
        VaultSection("Send it", systemImage: "paperplane") {
            VaultNote(
                text: "Encrypted for \(sharing.shareRecipient?.name ?? "your contact") alone, \(sharing.sharesAnonymously ? "without a signature" : "signed by you"). Send it any way you like: chat, mail, a file. Only their vault can open it.",
                tone: .success
            )
            HStack(spacing: VaultSpacing.s) {
                Button("Save .pshare File…") {
                    guard let data = sharing.sealedShare?.binaryRepresentation else { return }
                    exportDocument = SharingFileDocument(data: data)
                    isExporting = true
                }
                .buttonStyle(VaultButtonStyle(.primary))
                .accessibilityIdentifier("share-save-file")

                Button("Copy as Text") { sharing.copyShareAsText() }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .accessibilityIdentifier("share-copy-text")

                Spacer(minLength: 0)
            }
            if sharing.isShareTextLarge {
                VaultNote(
                    text: "As text this share is over \(SharingViewModel.comfortableTextLength / 1_024) KB. Many chat and mail apps cut or refuse messages that long — a .pshare file is safer.",
                    tone: .warning
                )
            }
        }
    }
}
