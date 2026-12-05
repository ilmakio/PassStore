import SwiftUI
import UniformTypeIdentifiers

/// The owner's older-version caveat, said the same way wherever the sharing key is shown.
enum SharingCopy {
    static let olderVersionWarning = "Opening this vault with an older PassStore removes this key; contacts would need your new one."
    static let compareFingerprint = "Compare this fingerprint with the person out loud — in person or on a call — before you mark them verified. If it matches, the key really is theirs."
}

// MARK: - Settings section

/// Why sharing is off in this vault, where the owner looks for it. Shows nothing when it is on.
struct SharingUnavailableNote: View {
    let sharing: SharingViewModel

    var body: some View {
        if let text = sharing.unavailableNoteText {
            VaultNote(text: text, tone: .warning)
                .accessibilityIdentifier("sharing-unavailable-note")
        }
    }
}

/// "Sharing" in Settings → Data: the way to the sharing key and the contacts.
struct SharingSettingsSection: View {
    @Bindable var viewModel: VaultViewModel

    @State private var isShowingKey = false
    @State private var isShowingContacts = false

    private var sharing: SharingViewModel { viewModel.sharing }

    var body: some View {
        VaultSection("Sharing", systemImage: "paperplane") {
            VaultNote(text: "Send items to another PassStore user, encrypted with post-quantum encryption so only they can open them. Your sharing key and your contacts are kept inside this vault.")

            SharingUnavailableNote(sharing: sharing)

            if let fingerprint = sharing.myFingerprint {
                LabeledContent("Your fingerprint") {
                    Text(fingerprint)
                        .font(.vaultValueSmall)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }

            HStack(spacing: VaultSpacing.s) {
                Button("My Sharing Key…") { isShowingKey = true }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .controlSize(.small)
                    // Off with sharing, unless there is a key to look at.
                    .disabled(!sharing.isAvailable && !sharing.hasIdentity)
                    .accessibilityIdentifier("settings-sharing-key")

                Button(sharing.contacts.isEmpty ? "Contacts…" : "Contacts (\(sharing.contacts.count))…") {
                    isShowingContacts = true
                }
                .buttonStyle(VaultButtonStyle(.secondary))
                .controlSize(.small)
                .disabled(!sharing.isAvailable && sharing.contacts.isEmpty)
                .accessibilityIdentifier("settings-sharing-contacts")

                Spacer(minLength: 0)
            }

            if sharing.hasIdentity {
                VaultNote(text: SharingCopy.olderVersionWarning, tone: .warning)
            }
        }
        .sheet(isPresented: $isShowingKey) {
            MySharingKeySheet(viewModel: viewModel)
        }
        .sheet(isPresented: $isShowingContacts) {
            SharingContactsSheet(viewModel: viewModel)
        }
    }
}

// MARK: - My sharing key

struct MySharingKeySheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var isConfirmingReset = false
    @State private var exportDocument: SharingFileDocument?
    @State private var isExporting = false

    private var sharing: SharingViewModel { viewModel.sharing }

    var body: some View {
        VaultSheetScaffold(
            title: "My Sharing Key",
            subtitle: "Give your public key to people who want to share with you.",
            systemImage: "key.horizontal"
        ) {
            Button("Reset Sharing Key…") { isConfirmingReset = true }
                .buttonStyle(VaultButtonStyle(.destructive))
                .disabled(!sharing.hasIdentity || !sharing.isAvailable)
                .accessibilityIdentifier("sharing-key-reset")

            Spacer(minLength: 0)

            Button("Done") { dismiss() }
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
        } content: {
            VaultSection("Your fingerprint", systemImage: "touchid") {
                if sharing.myFingerprintGroups.isEmpty {
                    VaultNote(text: "Your sharing key could not be created.", tone: .danger)
                } else {
                    SharingFingerprintView(groups: sharing.myFingerprintGroups)
                        .accessibilityIdentifier("sharing-key-fingerprint")
                }
                VaultNote(text: "When someone adds you as a contact, read this to each other. It is short on purpose: the public key itself is several thousand characters.")
            }

            VaultSection("Public key", systemImage: "square.and.arrow.up") {
                VaultNote(text: "Safe to send over any channel: it only lets people encrypt to you. What protects you is comparing the fingerprint.")
                SharingUnavailableNote(sharing: sharing)
                HStack(spacing: VaultSpacing.s) {
                    Button("Copy Public Key") { sharing.copyMyPublicKey() }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .accessibilityIdentifier("sharing-key-copy")
                    Button("Save Public Key…") { saveKey() }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .accessibilityIdentifier("sharing-key-save")
                    Spacer(minLength: 0)
                }
                .disabled(!sharing.isAvailable)
            }

            VaultSection("Where it is kept", systemImage: "lock") {
                VaultNote(text: "Inside this vault, encrypted with everything else, and in its backups. It is never in the Keychain or in PassStore’s preferences.")
                VaultNote(text: SharingCopy.olderVersionWarning, tone: .warning)
            }
        }
        .frame(width: 500, height: 560)
        .onAppear { sharing.ensureIdentity() }
        .fileExporter(
            isPresented: $isExporting,
            document: exportDocument,
            contentType: .passStoreSharingKey,
            defaultFilename: "My PassStore Sharing Key"
        ) { result in
            exportDocument = nil
            if case let .failure(error) = result {
                viewModel.presentFailure("Couldn’t Save Public Key", message: error.localizedDescription)
            }
        }
        .confirmationDialog("Reset your sharing key?", isPresented: $isConfirmingReset, titleVisibility: .visible) {
            Button("Reset Sharing Key", role: .destructive) { sharing.resetIdentity() }
                .accessibilityIdentifier("sharing-key-confirm-reset")
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("PassStore makes a new key and forgets this one. Shares already sent to your current key can no longer be opened, and everyone who shares with you needs your new public key. Your contacts are kept.")
        }
    }

    private func saveKey() {
        guard let data = sharing.myPublicKeyFileData() else { return }
        exportDocument = SharingFileDocument(data: data)
        isExporting = true
    }
}

// MARK: - Contacts

struct SharingContactsSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel

    @State private var isAddingContact = false
    @State private var contactPendingRemoval: SharingContact?

    private var sharing: SharingViewModel { viewModel.sharing }

    var body: some View {
        VaultSheetScaffold(
            title: "Contacts",
            subtitle: "People you can share with. Kept inside this vault.",
            systemImage: "person.2"
        ) {
            Button("Add Contact…") { isAddingContact = true }
                .buttonStyle(VaultButtonStyle(.secondary))
                .disabled(!sharing.isAvailable)
                .accessibilityIdentifier("sharing-contacts-add")

            Spacer(minLength: 0)

            Button("Done") { dismiss() }
                .buttonStyle(VaultButtonStyle(.primary))
                .keyboardShortcut(.defaultAction)
        } content: {
            if sharing.contacts.isEmpty {
                VaultEmptyState(
                    title: "No contacts yet",
                    message: "Ask the person for their public sharing key, then add it here.",
                    systemImage: "person.2"
                )
                .frame(maxWidth: .infinity)
            } else {
                SharingUnavailableNote(sharing: sharing)
                VaultSection("Saved", systemImage: "person.2") {
                    ForEach(sharing.contacts) { contact in
                        contactRow(contact)
                        if contact.id != sharing.contacts.last?.id { Divider() }
                    }
                }
            }
        }
        .frame(width: 520, height: 520)
        .sheet(isPresented: $isAddingContact) {
            AddSharingContactSheet(viewModel: viewModel)
        }
        .confirmationDialog(
            contactPendingRemoval.map { "Remove “\($0.name)”?" } ?? "Remove contact?",
            isPresented: Binding(
                get: { contactPendingRemoval != nil },
                set: { if !$0 { contactPendingRemoval = nil } }
            ),
            titleVisibility: .visible
        ) {
            Button("Remove Contact", role: .destructive) {
                if let contact = contactPendingRemoval { sharing.removeContact(contact.id) }
                contactPendingRemoval = nil
            }
            Button("Cancel", role: .cancel) { contactPendingRemoval = nil }
        } message: {
            Text("Shares they already sent you still open. Shares from them will show as from an unknown sender until you add their key again.")
        }
    }

    private func contactRow(_ contact: SharingContact) -> some View {
        HStack(alignment: .top, spacing: VaultSpacing.m) {
            VStack(alignment: .leading, spacing: VaultSpacing.xs) {
                HStack(spacing: VaultSpacing.s) {
                    Text(contact.name)
                        .font(.vaultRowTitle)
                    SharingVerificationBadge(isVerified: contact.isVerified)
                }
                Text(contact.fingerprint)
                    .font(.vaultValueSmall)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                Text("Added \(contact.addedAt.formatted(date: .abbreviated, time: .omitted))")
                    .font(.vaultFootnote)
                    .foregroundStyle(.tertiary)
            }
            Spacer(minLength: 0)
            Menu {
                if contact.isVerified {
                    Button("Mark as Not Verified") { sharing.setVerified(false, contactID: contact.id) }
                } else {
                    // Trusting a key is using sharing; taking trust away or removing is not.
                    Button("Mark as Verified") { sharing.setVerified(true, contactID: contact.id) }
                        .disabled(!sharing.isAvailable)
                }
                Divider()
                Button("Remove…", role: .destructive) { contactPendingRemoval = contact }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .fixedSize()
            .disabled(!sharing.canRemoveSharingData)
            .accessibilityLabel("Actions for \(contact.name)")
        }
        .accessibilityElement(children: .contain)
    }
}

// MARK: - Add contact

/// Pasting or opening someone's public key, naming them, and comparing the fingerprint.
struct AddSharingContactSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Bindable var viewModel: VaultViewModel
    var initialName = ""
    var onAdded: ((SharingContact) -> Void)?

    @State private var name = ""
    @State private var keyText = ""
    @State private var isVerified = false
    @State private var candidate = SharingContactCandidate()
    @State private var isPickingFile = false
    @State private var isConfirmingDiscard = false
    @State private var isConfirmingReplace = false
    @FocusState private var isNameFocused: Bool

    private var sharing: SharingViewModel { viewModel.sharing }

    private var hasChanges: Bool {
        !SharingViewModel.cleanedName(name).isEmpty || !keyText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var canSave: Bool {
        !SharingViewModel.cleanedName(name).isEmpty && candidate.isValidKey
    }

    var body: some View {
        VaultSheetScaffold(
            title: "Add Contact",
            subtitle: "Paste the public key they sent you, or open their .pspub file.",
            systemImage: "person.badge.plus"
        ) {
            Button("Cancel") {
                if hasChanges { isConfirmingDiscard = true } else { dismiss() }
            }
            .buttonStyle(VaultButtonStyle(.secondary))
            .keyboardShortcut(.cancelAction)

            Spacer(minLength: 0)

            if let conflict = candidate.differentKeyContact {
                Button("Replace Key for \(conflict.name)…") { isConfirmingReplace = true }
                    .buttonStyle(VaultButtonStyle(.destructive))
                    .disabled(!canSave)
                    .accessibilityIdentifier("sharing-contact-replace")
            } else {
                Button("Add Contact") { save() }
                    .buttonStyle(VaultButtonStyle(.primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
                    .accessibilityIdentifier("sharing-contact-save")
            }
        } content: {
            VaultSection("Who", systemImage: "person") {
                VaultField("Name") {
                    TextField("", text: $name, prompt: Text("e.g. Alex from the platform team"))
                        .textFieldStyle(.roundedBorder)
                        .focused($isNameFocused)
                        .accessibilityIdentifier("sharing-contact-name")
                }
            }

            VaultSection("Their public key", systemImage: "key.horizontal") {
                VaultTextEditor(text: $keyText, placeholder: "passstore-pk1:…", minHeight: 96, isMonospaced: true)
                    .accessibilityIdentifier("sharing-contact-key")
                Button("Open .pspub File…") { isPickingFile = true }
                    .buttonStyle(VaultButtonStyle(.secondary))
                    .controlSize(.small)
                problemNote
            }

            if let fingerprint = candidate.fingerprint, candidate.problem == nil {
                VaultSection("Fingerprint", systemImage: "touchid") {
                    SharingFingerprintView(groups: fingerprint.split(separator: " ").map(String.init))
                    VaultNote(text: SharingCopy.compareFingerprint)
                    Toggle("I compared it with them and it matches", isOn: $isVerified)
                        .toggleStyle(.checkbox)
                        .accessibilityIdentifier("sharing-contact-verified")
                    if !isVerified {
                        VaultNote(text: "You can still share with an unverified contact. PassStore will remind you each time.")
                    }
                }
            }
        }
        .frame(width: 520, height: 600)
        .onAppear {
            if name.isEmpty { name = initialName }
            isNameFocused = true
        }
        .onChange(of: keyText) { _, _ in reevaluate() }
        .onChange(of: name) { _, _ in reevaluate() }
        .fileImporter(
            isPresented: $isPickingFile,
            allowedContentTypes: [.passStoreSharingKey, .plainText],
            allowsMultipleSelection: false
        ) { result in
            guard case let .success(urls) = result, let url = urls.first,
                  let text = sharing.readPublicKeyFile(at: url) else { return }
            keyText = text
            if SharingViewModel.cleanedName(name).isEmpty {
                name = url.deletingPathExtension().lastPathComponent
            }
        }
        .discardChangesPrompt(hasChanges: hasChanges, isPresented: $isConfirmingDiscard) { dismiss() }
        .confirmationDialog(
            "Replace the key saved for \(candidate.differentKeyContact?.name ?? "this contact")?",
            isPresented: $isConfirmingReplace,
            titleVisibility: .visible
        ) {
            Button("Replace Key", role: .destructive) { replace() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Only do this if they told you they have a new key and you compared the new fingerprint. The contact will show as not verified until you mark it again.")
        }
    }

    @ViewBuilder
    private var problemNote: some View {
        switch candidate.problem {
        case let .invalidKey(message):
            VaultNote(text: message, tone: .danger)
        case .ownKey:
            VaultNote(text: "This is your own sharing key.", tone: .warning)
        case let .alreadySaved(savedName):
            VaultNote(text: "This key is already saved as “\(savedName)”.", tone: .warning)
        case nil:
            if let conflict = candidate.differentKeyContact {
                VaultNote(
                    text: "This is a different key from the one saved for \(conflict.name). If they did not tell you they changed it, someone else may be pretending to be them. Use another name to keep both, or replace the saved key after comparing fingerprints.",
                    tone: .danger
                )
            }
        }
    }

    private func reevaluate() {
        candidate = sharing.evaluateContact(name: name, keyText: keyText)
    }

    private func save() {
        guard let contact = sharing.addContact(name: name, keyText: keyText, verified: isVerified) else { return }
        onAdded?(contact)
        dismiss()
    }

    private func replace() {
        guard let conflict = candidate.differentKeyContact,
              sharing.replaceKey(ofContact: conflict.id, with: keyText) else { return }
        if isVerified { sharing.setVerified(true, contactID: conflict.id) }
        if let updated = sharing.contact(withID: conflict.id) { onAdded?(updated) }
        dismiss()
    }
}
