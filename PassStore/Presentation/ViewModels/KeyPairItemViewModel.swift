import AppKit
import Foundation

// MARK: - Editor

/// The Key Pair section of the new / edit sheet: which algorithm, what comment, and the
/// generate, regenerate and paste actions that fill the draft.
///
/// Owned by the sheet. A generated key pair never outlives the call that made it: its fields go
/// straight into the draft and the key pair is wiped, so the only copy left is the one the
/// draft carries to the vault on Save — or drops on Cancel.
@Observable
final class KeyPairEditorModel {
    /// Something waiting on the owner's go-ahead because it would replace a private key.
    enum PendingReplacement: Equatable {
        case generate
        case paste(String)
    }

    var algorithm: KeyPairAlgorithm
    var comment: String
    /// Set while the replace-the-key confirmation is up.
    private(set) var pendingReplacement: PendingReplacement?
    /// The labels and notes of the last key generated in this sheet. Nothing secret.
    private(set) var lastGeneration: KeyPairGenerationSummary?
    /// What the last paste turned out to be.
    private(set) var importNote: String?
    private(set) var errorMessage: String?

    static let replaceConfirmationTitle = "Replace the private key?"
    static let replaceConfirmationMessage =
        "This replaces the private key; anything that trusted the old public key stops working."

    init(draft: SecretItemDraft) {
        let storedAlgorithm = KeyPairItemContent.value(of: KeyPairItemFields.algorithm, in: draft)
            .flatMap { KeyPairItemContent.algorithm(named: $0) }
        algorithm = storedAlgorithm ?? .ed25519
        comment = KeyPairItemContent.value(of: KeyPairItemFields.comment, in: draft) ?? ""
    }

    var isConfirmingReplacement: Bool { pendingReplacement != nil }

    // MARK: Generate

    /// Generates straight away into an empty item, and asks first when the item already holds a
    /// private key.
    func requestGeneration(into draft: inout SecretItemDraft) {
        if KeyPairItemContent.holdsPrivateKey(draft) {
            pendingReplacement = .generate
        } else {
            generate(into: &draft)
        }
    }

    // MARK: Paste

    /// Reads `text` as a private key and fills the draft from it, asking first when that would
    /// replace a key the item already holds.
    func requestImport(_ text: String, into draft: inout SecretItemDraft) {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            errorMessage = "The clipboard holds no text to read as a private key."
            importNote = nil
            return
        }
        if KeyPairItemContent.holdsPrivateKey(draft) {
            pendingReplacement = .paste(text)
        } else {
            importKey(text, into: &draft)
        }
    }

    // MARK: Confirmation

    func confirmReplacement(into draft: inout SecretItemDraft) {
        guard let pending = pendingReplacement else { return }
        pendingReplacement = nil
        switch pending {
        case .generate: generate(into: &draft)
        case .paste(let text): importKey(text, into: &draft)
        }
    }

    func cancelReplacement() {
        pendingReplacement = nil
    }

    // MARK: Work

    private func generate(into draft: inout SecretItemDraft) {
        do {
            let pair = try KeyPairGenerator.generate(algorithm, comment: algorithm.acceptsComment ? comment : "")
            let summary = KeyPairItemContent.summary(of: pair)
            // Wipes the key pair: from here on the draft holds the only copy.
            let values = KeyPairItemContent.values(consuming: pair)
            KeyPairItemContent.apply(values, to: &draft)
            if let stored = values.comment { comment = stored }
            lastGeneration = summary
            importNote = nil
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func importKey(_ text: String, into draft: inout SecretItemDraft) {
        switch KeyPairItemContent.importPrivateKey(text) {
        case .parsed(let values):
            KeyPairItemContent.apply(values, to: &draft)
            algorithm = .ed25519
            comment = values.comment ?? ""
            lastGeneration = nil
            errorMessage = nil
            importNote = "Read as an unencrypted OpenSSH Ed25519 key. The public key and fingerprint were derived from it."
        case .unparsed(let values):
            KeyPairItemContent.apply(values, to: &draft)
            lastGeneration = nil
            errorMessage = nil
            importNote = "Stored exactly as pasted. PassStore reads only unencrypted OpenSSH Ed25519 keys, so nothing was derived from this one: no public key, no fingerprint."
        case .empty:
            errorMessage = "The clipboard holds no text to read as a private key."
            importNote = nil
        }
    }
}

// MARK: - Item actions

extension VaultViewModel {
    /// Generating needs an open vault; the result goes into a new item.
    var canGenerateKeyPair: Bool {
        container.sessionManager.lockState == .unlocked && !isOnboardingPresented
    }

    /// Vault › Generate Key Pair… and the palette: the new-item sheet, already set to Key Pair.
    /// Stays enabled on a format 1 vault, so choosing it explains why it cannot be used yet.
    func beginKeyPairGeneration() {
        guard canGenerateKeyPair, requireFeature(.keyPairs) else { return }
        activeSheet = .newKeyPair
    }

    func keyPairField(_ key: String, of item: SecretItemEntity) -> FieldResolvedValue? {
        guard item.type == .keyPair else { return nil }
        return resolvedFields(for: item).first {
            $0.key == key && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    /// The algorithm the item's key was made with, or nil for a pasted key that was not parsed.
    func keyPairAlgorithm(of item: SecretItemEntity) -> KeyPairAlgorithm? {
        keyPairField(KeyPairItemFields.algorithm, of: item).flatMap { KeyPairItemContent.algorithm(named: $0.value) }
    }

    func canCopyKey(_ part: KeyPairPart, of item: SecretItemEntity) -> Bool {
        container.sessionManager.lockState == .unlocked && keyField(part, of: item) != nil
    }

    /// The `ssh-ed25519 … comment` line for Ed25519, the labelled public form otherwise. Not a
    /// secret, but it goes through the same clipboard service as everything else.
    func copyPublicKey(of item: SecretItemEntity) {
        guard container.sessionManager.lockState == .unlocked,
              let field = keyField(.publicKey, of: item) else { return }
        copyField(field)
        lastActionMessage = "Copied the public key of “\(item.title)”."
    }

    /// Always the sensitive path — concealed, auto-cleared, this Mac only, with the first-copy
    /// warning — even if the field's own flags were edited to say otherwise.
    func copyPrivateKey(of item: SecretItemEntity) {
        guard container.sessionManager.lockState == .unlocked,
              let field = keyField(.privateKey, of: item) else { return }
        copyField(FieldResolvedValue(
            id: field.id,
            key: field.key,
            label: field.label,
            value: field.value,
            kind: field.kind,
            isSensitive: true,
            isCopyable: true,
            isMasked: true,
            sortOrder: field.sortOrder
        ))
        lastActionMessage = "Copied the private key of “\(item.title)”. It clears from the clipboard on its own."
    }

    /// Asks where to save one half of the key, then writes it.
    ///
    /// Never a default location: the app is sandboxed and is not given `~/.ssh`, and writing a
    /// private key somewhere the owner did not pick is the last thing it should do.
    func saveKeyToFile(_ part: KeyPairPart, of item: SecretItemEntity) {
        guard canCopyKey(part, of: item) else { return }
        let itemID = item.id
        let panel = NSSavePanel()
        panel.nameFieldStringValue = KeyPairItemContent.suggestedFileName(for: keyPairAlgorithm(of: item), part: part)
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        switch part {
        case .privateKey:
            panel.title = "Save Private Key"
            panel.prompt = "Save Private Key"
            panel.message = Self.privateKeyFileWarning
        case .publicKey:
            panel.title = "Save Public Key"
            panel.prompt = "Save Public Key"
            panel.message = "The public key is not secret. Give it to the servers and services that should trust this key."
        }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        // The vault can lock while the panel is up. Resolve the key again only now, so nothing
        // was held across the panel and nothing is written from a locked vault.
        guard let current = items.first(where: { $0.id == itemID }) else { return }
        do {
            try writeKey(part, of: current, to: url)
            lastActionMessage = part == .privateKey
                ? "Saved the private key to “\(url.lastPathComponent)”, readable only by you. Outside the vault it is not encrypted."
                : "Saved the public key to “\(url.lastPathComponent)”."
        } catch {
            presentFailure(
                part == .privateKey ? "The private key was not saved" : "The public key was not saved",
                message: error.localizedDescription
            )
        }
    }

    /// The write behind `saveKeyToFile`, without the panel: 0600 for the private key, 0644 for
    /// the public one.
    func writeKey(_ part: KeyPairPart, of item: SecretItemEntity, to url: URL) throws {
        guard container.sessionManager.lockState == .unlocked else { throw VaultCryptoError.vaultLocked }
        guard let field = keyField(part, of: item) else { throw KeyPairActionError.noKey }
        try KeyFileWriter.write(
            field.value,
            to: url,
            permissions: part == .privateKey ? KeyFileWriter.privateKeyPermissions : KeyFileWriter.publicKeyPermissions
        )
    }

    static let privateKeyFileWarning =
        "The saved file is outside the vault's protection: it is not encrypted, and only its permissions (readable by you alone) keep other people out. Anyone who gets a copy of it can use the key."

    private func keyField(_ part: KeyPairPart, of item: SecretItemEntity) -> FieldResolvedValue? {
        keyPairField(part == .privateKey ? KeyPairItemFields.privateKey : KeyPairItemFields.publicKey, of: item)
    }
}

enum KeyPairActionError: Error, LocalizedError {
    case noKey

    var errorDescription: String? {
        switch self {
        case .noKey: "This item holds no key to save."
        }
    }
}
