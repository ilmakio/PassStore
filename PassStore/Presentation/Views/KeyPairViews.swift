import AppKit
import SwiftUI

// MARK: - Editor section

/// The part of the new / edit sheet that makes or takes in the key of a Key Pair item.
///
/// It fills the item's fields rather than holding a key of its own: once a generation finishes, the
/// draft is the only place the private key exists, and Cancel drops it with the rest of the
/// sheet.
struct KeyPairEditorSection: View {
    @Binding var draft: SecretItemDraft
    let accent: Color
    @State private var model: KeyPairEditorModel

    init(draft: Binding<SecretItemDraft>, accent: Color) {
        _draft = draft
        self.accent = accent
        _model = State(initialValue: KeyPairEditorModel(draft: draft.wrappedValue))
    }

    private var holdsKey: Bool {
        KeyPairItemContent.holdsPrivateKey(draft)
    }

    var body: some View {
        VaultSection("Key Pair", systemImage: "key.2.on.ring", tint: accent) {
            VaultField("Algorithm") {
                VStack(alignment: .leading, spacing: VaultSpacing.xs) {
                    ForEach(KeyPairAlgorithm.allCases) { algorithm in
                        algorithmRow(algorithm)
                    }
                }
            }

            // The honest version of "where can I use this?", for the one selected.
            VaultNote(text: model.algorithm.interoperabilityNote)
                .accessibilityIdentifier("keypair-interoperability-note")

            if model.algorithm.acceptsComment {
                VaultField("Comment", hint: "Written into the key and shown after the public key, usually you@machine. Optional.") {
                    TextField("", text: $model.comment, prompt: Text("e.g. you@laptop"))
                        .textFieldStyle(.roundedBorder)
                        .multilineTextAlignment(.leading)
                        .accessibilityIdentifier("keypair-comment-field")
                }
            }

            HStack(spacing: VaultSpacing.s) {
                Button(holdsKey ? "Regenerate…" : "Generate Key Pair") {
                    model.requestGeneration(into: $draft)
                }
                .buttonStyle(VaultButtonStyle(.secondary))
                .disabled(model.isGenerating)
                .accessibilityIdentifier("keypair-generate")

                Button("Paste Private Key") {
                    model.requestImport(NSPasteboard.general.string(forType: .string) ?? "", into: &draft)
                }
                .buttonStyle(VaultButtonStyle(.secondary))
                .disabled(model.isGenerating)
                .help("Reads an unencrypted OpenSSH Ed25519 key in full; anything else is stored as pasted")
                .accessibilityIdentifier("keypair-paste-private-key")

                if model.isGenerating {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel("Generating key pair")
                        .accessibilityIdentifier("keypair-generating")
                }

                Spacer(minLength: 0)
            }

            if let summary = model.lastGeneration {
                generationSummary(summary)
            }

            if let note = model.importNote {
                VaultNote(text: note)
                    .accessibilityIdentifier("keypair-import-note")
            }

            if let error = model.errorMessage {
                VaultNote(text: error, tone: .danger)
            }
        }
        .confirmationDialog(
            KeyPairEditorModel.replaceConfirmationTitle,
            isPresented: Binding(
                get: { model.isConfirmingReplacement },
                set: { if !$0 { model.cancelReplacement() } }
            ),
            titleVisibility: .visible
        ) {
            Button("Replace Private Key", role: .destructive) {
                model.confirmReplacement(into: $draft)
            }
            Button("Cancel", role: .cancel) {
                model.cancelReplacement()
            }
        } message: {
            Text(KeyPairEditorModel.replaceConfirmationMessage)
        }
        .onDisappear { model.cancelGeneration() }
    }

    private func algorithmRow(_ algorithm: KeyPairAlgorithm) -> some View {
        let isSelected = model.algorithm == algorithm
        return Button {
            model.algorithm = algorithm
        } label: {
            HStack(alignment: .firstTextBaseline, spacing: VaultSpacing.s) {
                Image(systemName: isSelected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(isSelected ? AnyShapeStyle(accent.vaultInk) : AnyShapeStyle(.secondary))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                    Text(algorithm.title)
                        .font(.vaultRowTitle)
                        .foregroundStyle(.primary)
                    Text(algorithm.explanation)
                        .font(.vaultRowSubtitle)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(isSelected ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier("keypair-algorithm-\(algorithm.rawValue)")
    }

    private func generationSummary(_ summary: KeyPairGenerationSummary) -> some View {
        VStack(alignment: .leading, spacing: VaultSpacing.xs) {
            Label("New \(summary.algorithm.title) key pair in the fields below. Save to keep it.", systemImage: "checkmark.circle")
                .font(.vaultFootnote)
                .foregroundStyle(.primary)
            VaultNote(text: "Private Key: \(summary.privateKeyLabel).")
            VaultNote(text: "Public Key: \(summary.publicKeyLabel).")
            VaultNote(text: "Fingerprint: \(summary.fingerprintLabel).")
            ForEach(summary.formatNotes, id: \.self) { note in
                VaultNote(text: note)
            }
        }
        .accessibilityIdentifier("keypair-generation-summary")
    }
}

// MARK: - Derived field in the editor

/// Algorithm, fingerprint and comment in the editor: shown, not typed into. Each describes the
/// key the item holds, so a hand edit could only make it disagree with that key.
struct KeyPairDerivedFieldValue: View {
    let field: FieldDraft

    var body: some View {
        if field.value.isEmpty {
            Text("Filled in when a key is generated or pasted")
                .font(.vaultFootnote)
                .foregroundStyle(.tertiary)
                .frame(maxWidth: .infinity, alignment: .leading)
        } else if field.isSensitive || field.isMasked {
            // Someone changed this field's handling; respect it rather than print it.
            Text(SecretMasking.mask)
                .font(.vaultValueSmall)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            Text(field.value)
                .font(.vaultValueSmall)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityIdentifier("editor-keypair-derived-\(field.key)")
        }
    }
}

// MARK: - Detail section

/// What the item's key is, where it can be used, and how to get it out of the vault.
struct KeyPairDetailSection: View {
    @Bindable var viewModel: VaultViewModel
    let item: SecretItemEntity

    var body: some View {
        let algorithm = viewModel.keyPairAlgorithm(of: item)
        let hasPublicKey = viewModel.canCopyKey(.publicKey, of: item)
        let hasPrivateKey = viewModel.canCopyKey(.privateKey, of: item)

        VaultSection("Key Pair", systemImage: "key.2.on.ring") {
            if let algorithm {
                VStack(alignment: .leading, spacing: VaultSpacing.hair) {
                    Text(algorithm.title)
                        .font(.vaultRowTitle)
                    Text(algorithm.explanation)
                        .font(.vaultFootnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Text(KeyPairItemContent.facts(for: algorithm))
                        .font(.vaultFootnote)
                        .foregroundStyle(.tertiary)
                }
                .accessibilityElement(children: .combine)

                VaultNote(text: algorithm.interoperabilityNote)
                    .accessibilityIdentifier("detail-keypair-note")
            } else if hasPrivateKey {
                VaultNote(text: "\(KeyPairItemFields.unparsedAlgorithmTitle). This private key is stored exactly as it was pasted; PassStore did not read its format, so it shows no public key or fingerprint for it.")
                    .accessibilityIdentifier("detail-keypair-note")
            } else {
                VaultNote(text: "No key yet. Edit this item to generate one or paste a private key.")
            }

            if hasPublicKey || hasPrivateKey {
                VaultFlowLayout {
                    if hasPublicKey {
                        Button("Copy Public Key", systemImage: "doc.on.doc") {
                            viewModel.copyPublicKey(of: item)
                        }
                        .buttonStyle(VaultButtonStyle(.primary))
                        .accessibilityIdentifier("detail-keypair-copy-public")
                    }
                    if hasPrivateKey {
                        Button("Copy Private Key", systemImage: "lock.doc") {
                            viewModel.copyPrivateKey(of: item)
                        }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .help("Copied concealed, to this Mac only, and cleared from the clipboard on its own")
                        .accessibilityIdentifier("detail-keypair-copy-private")
                    }
                    if hasPublicKey {
                        Button("Save Public Key to File…") {
                            viewModel.saveKeyToFile(.publicKey, of: item)
                        }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .accessibilityIdentifier("detail-keypair-save-public")
                    }
                    if hasPrivateKey {
                        Button("Save Private Key to File…") {
                            viewModel.saveKeyToFile(.privateKey, of: item)
                        }
                        .buttonStyle(VaultButtonStyle(.secondary))
                        .help(VaultViewModel.privateKeyFileWarning)
                        .accessibilityIdentifier("detail-keypair-save-private")
                    }
                }
                .controlSize(.small)
            }
        }
        .accessibilityIdentifier("detail-keypair")
    }
}

// MARK: - Copy menu entries

/// The key pair entries at the top of the detail toolbar's Copy menu.
struct KeyPairCopyMenuItems: View {
    @Bindable var viewModel: VaultViewModel
    let item: SecretItemEntity

    var body: some View {
        Button("Copy Public Key", systemImage: "key.horizontal") {
            viewModel.copyPublicKey(of: item)
        }
        .disabled(!viewModel.canCopyKey(.publicKey, of: item))
        .accessibilityIdentifier("detail-action-copy-public-key")

        Button("Copy Private Key", systemImage: "lock.doc") {
            viewModel.copyPrivateKey(of: item)
        }
        .disabled(!viewModel.canCopyKey(.privateKey, of: item))
        .accessibilityIdentifier("detail-action-copy-private-key")

        Divider()
    }
}
