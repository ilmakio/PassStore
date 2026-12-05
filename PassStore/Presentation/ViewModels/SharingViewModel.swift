import AppKit
import Foundation
import Observation

/// Who an opened share says it is from.
enum SharingSenderStatus: Equatable {
    /// Signed by a contact the owner marked as verified.
    case verifiedContact(name: String)
    /// Signed by a saved contact whose fingerprint was never confirmed.
    case unverifiedContact(name: String)
    /// Signed, by a key that is not among the contacts.
    case unknown(fingerprint: String)
    /// Not signed: anyone with this vault's public key could have made it.
    case anonymous
    /// Signed by this vault's own key.
    case ownKey
}

/// What the "Open Shared Secrets" preview shows.
struct SharedSecretsPreview {
    /// The same summary type a backup preview uses: `conflictingItemCount` is what will be
    /// updated, `identicalItemCount` what is already up to date.
    let summary: ImportPreview
    let plan: SharingImportPlan
    let sender: SharingSenderStatus
    /// When the sender made the share.
    let createdAt: Date
}

/// The result of checking a pasted public key before it is saved as a contact.
struct SharingContactCandidate: Equatable {
    enum Problem: Equatable {
        case invalidKey(String)
        case ownKey
        case alreadySaved(name: String)
    }

    var fingerprint: String?
    var problem: Problem?
    /// A saved contact with the same name holds a different key. Never replaced silently.
    var differentKeyContact: SharingContact?

    var isValidKey: Bool { fingerprint != nil && problem == nil }
}

/// One item as the share confirmation lists it: names only, never values.
struct SharedItemSummary: Identifiable {
    struct Field: Identifiable {
        let id: UUID
        let label: String
        let isSensitive: Bool
    }

    let id: UUID
    let title: String
    let typeTitle: String
    let systemImage: String
    let workspaceName: String?
    let environmentTitle: String
    let fields: [Field]
    let hasNotes: Bool
    let tags: [String]
    let expiresAt: Date?
}

/// Sharing secrets with another PassStore user.
///
/// The vault's sharing identity and contacts live in `VaultMemoryStore.sharing`, inside the
/// encrypted vault; this view model only reads and writes them there. What it holds itself is
/// the state of the sheet on screen — a sealed share waiting to be saved, an opened share
/// waiting to be imported — and all of it is dropped when the vault locks.
@MainActor
@Observable
final class SharingViewModel {
    /// Above this, "Copy as Text" warns that a chat or mail client may truncate or refuse it.
    static let comfortableTextLength = 256 * 1_024

    static let wrongRecipientMessage = "This was encrypted for a different key. Ask the sender to share it again with your current sharing key."
    static let notAShareMessage = "This is not a PassStore share. Open a .pshare file, or paste the whole text from “-----BEGIN PASSSTORE SHARE-----” to the END line."

    private unowned let vault: VaultViewModel
    @ObservationIgnored let service = SecretSharingService()
    /// Writes text that is not secret — a public key, an encrypted share — to the clipboard.
    /// Replaced in tests so they never touch the clipboard of whoever runs them.
    @ObservationIgnored var writeToPasteboard: (String) -> Void = { text in
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    /// Moves on every change made here, so views reading vault-backed values redraw.
    private var revision = 0

    // MARK: Share state

    private(set) var shareItemIDs: [UUID] = []
    var shareRecipientID: UUID? {
        didSet { if oldValue != shareRecipientID { discardSealedShare() } }
    }
    /// Off by default: a signed share tells the recipient who it is from.
    var sharesAnonymously = false {
        didSet { if oldValue != sharesAnonymously { discardSealedShare() } }
    }
    private(set) var sealedShare: SealedShare?
    private(set) var sealedShareText: String?

    // MARK: Open state

    private(set) var stagedShareName: String?
    @ObservationIgnored private var stagedShareData: Data?
    /// Why the last attempt to open a share did not work, shown in the open sheet.
    var openErrorMessage: String?
    private(set) var preview: SharedSecretsPreview?
    /// Decrypted secrets waiting for the owner to import them.
    @ObservationIgnored private var openedShare: OpenedShare?
    /// Items without a recorded origin that the owner agreed to let a verified contact update.
    private(set) var confirmedUpdateIDs: Set<UUID> = []

    init(vault: VaultViewModel) {
        self.vault = vault
        let existingLockHandler = vault.container.sessionManager.onLock
        vault.container.sessionManager.onLock = { [weak self] in
            existingLockHandler?()
            self?.clearUnlockedState()
        }
    }

    // MARK: - Vault state

    private var store: VaultMemoryStore { vault.container.memoryStore }

    var isUnlocked: Bool {
        vault.container.sessionManager.lockState == .unlocked
    }

    private var state: VaultSharingState? {
        _ = revision
        // Undo and backup restores reload these lists, so reading one redraws after them too.
        _ = vault.items
        guard isUnlocked else { return nil }
        return store.sharing
    }

    var hasIdentity: Bool { state?.identity != nil }

    /// Whether this vault may use sharing: a format 1 vault may not, because PassStore 1.x would
    /// drop the sharing key and contacts on its next save. What it already holds stays visible.
    var isAvailable: Bool { vault.supports(.sharing) }

    /// Why sharing is off, for Settings to say where the owner looks for it; nil when it is on.
    var unavailableNotice: VaultFeatureUnavailableError? {
        guard isUnlocked else { return nil }
        return vault.capabilities.unavailableNotice(for: .sharing)
    }

    /// What Settings says when sharing is off. The warning that PassStore 1.x would delete the
    /// sharing key and contacts only appears when the vault holds either.
    var unavailableNoteText: String? {
        guard let notice = unavailableNotice else { return nil }
        let holdsSharingData = hasIdentity || !contacts.isEmpty
        return holdsSharingData ? (notice.errorDescription ?? notice.title) : notice.reason
    }

    /// Whether contacts may be removed or marked not verified. Taking something away is allowed
    /// even while sharing is off: PassStore 1.x would drop that data anyway, so a format 1 vault
    /// loses nothing. Only a session that may write at all can do it.
    var canRemoveSharingData: Bool {
        isUnlocked && vault.capabilities.access == .readWrite
    }

    var myFingerprint: String? {
        state?.identity?.publicIdentity.fingerprint.displayString
    }

    /// The fingerprint as its eight groups of four, for the large display.
    var myFingerprintGroups: [String] {
        myFingerprint?.split(separator: " ").map(String.init) ?? []
    }

    var contacts: [SharingContact] {
        (state?.contacts ?? []).sorted {
            let comparison = $0.name.localizedCaseInsensitiveCompare($1.name)
            if comparison != .orderedSame { return comparison == .orderedAscending }
            return $0.addedAt < $1.addedAt
        }
    }

    func contact(withID id: UUID?) -> SharingContact? {
        guard let id else { return nil }
        return contacts.first { $0.id == id }
    }

    // MARK: - My sharing key

    /// This vault's identity, made and saved the first time anything needs it.
    @discardableResult
    func ensureIdentity() -> SharingIdentity? {
        // Never even an existing identity while sharing is off: everything that uses one is off.
        guard isUnlocked, vault.supports(.sharing) else { return nil }
        if let identity = store.sharing?.identity { return identity }
        do {
            let identity = try service.makeIdentity()
            try updateSharing { $0.identity = identity }
            return identity
        } catch {
            vault.presentFailure("Couldn’t Create Your Sharing Key", message: error.localizedDescription)
            return nil
        }
    }

    func copyMyPublicKey() {
        guard vault.requireFeature(.sharing), let identity = ensureIdentity() else { return }
        writeToPasteboard(service.publicKeyText(for: identity.publicIdentity))
        vault.lastActionMessage = "Copied your public sharing key."
    }

    /// The `.pspub` file: the public key text and a newline.
    func myPublicKeyFileData() -> Data? {
        guard vault.requireFeature(.sharing), let identity = ensureIdentity() else { return nil }
        return Data((service.publicKeyText(for: identity.publicIdentity) + "\n").utf8)
    }

    /// Replaces the identity. Shares already sent to the old key can no longer be opened, and
    /// every contact needs the new public key. Contacts themselves are kept.
    @discardableResult
    func resetIdentity() -> Bool {
        // Checked before the keys are made: generating them is the slow part, and pointless when
        // the write would be refused.
        guard isUnlocked, vault.requireFeature(.sharing) else { return false }
        do {
            let identity = try service.makeIdentity()
            try updateSharing { $0.identity = identity }
            vault.lastActionMessage = "Made a new sharing key. Send your contacts the new public key."
            return true
        } catch {
            vault.presentFailure("Couldn’t Reset Your Sharing Key", message: error.localizedDescription)
            return false
        }
    }

    // MARK: - Contacts

    /// Checks a pasted key against this vault's own key and the saved contacts.
    func evaluateContact(name: String, keyText: String) -> SharingContactCandidate {
        let trimmedKey = keyText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedKey.isEmpty else { return SharingContactCandidate() }
        let key: SharingPublicIdentity
        do {
            key = try service.parsePublicKey(trimmedKey)
        } catch {
            return SharingContactCandidate(problem: .invalidKey(error.localizedDescription))
        }
        var candidate = SharingContactCandidate(fingerprint: service.fingerprint(of: key).displayString)
        if let own = store.sharing?.identity?.publicIdentity, own == key {
            candidate.problem = .ownKey
            return candidate
        }
        let canonicalText = service.publicKeyText(for: key)
        if let saved = contacts.first(where: { $0.publicKeyText == canonicalText }) {
            candidate.problem = .alreadySaved(name: saved.name)
            return candidate
        }
        let name = Self.cleanedName(name)
        if !name.isEmpty {
            candidate.differentKeyContact = contacts.first {
                $0.name.localizedCaseInsensitiveCompare(name) == .orderedSame && $0.publicKeyText != canonicalText
            }
        }
        return candidate
    }

    /// Saves a new contact. Refuses a name that already belongs to a different key: replacing a
    /// saved key is `replaceKey(ofContact:with:)`, an explicit, separate step.
    @discardableResult
    func addContact(name: String, keyText: String, verified: Bool = false) -> SharingContact? {
        guard isUnlocked else { return nil }
        let name = Self.cleanedName(name)
        let candidate = evaluateContact(name: name, keyText: keyText)
        guard !name.isEmpty, candidate.isValidKey, candidate.differentKeyContact == nil,
              let key = try? service.parsePublicKey(keyText) else { return nil }
        guard (store.sharing?.contacts.count ?? 0) < VaultSharingState.maximumContacts else {
            vault.presentFailure("Couldn’t Add Contact", message: "This vault already holds the most contacts it can.")
            return nil
        }
        let contact = SharingContact(name: name, publicKey: key, isVerified: verified)
        do {
            try updateSharing { $0.contacts.append(contact) }
            vault.lastActionMessage = "Added \(name) to your contacts."
            return contact
        } catch {
            vault.presentFailure("Couldn’t Add Contact", message: error.localizedDescription)
            return nil
        }
    }

    /// Puts a new key on an existing contact, after the owner confirmed it. The contact is
    /// unverified again: the new fingerprint has not been compared yet.
    @discardableResult
    func replaceKey(ofContact contactID: UUID, with keyText: String) -> Bool {
        guard isUnlocked,
              let existing = store.sharing?.contacts.first(where: { $0.id == contactID }),
              let key = try? service.parsePublicKey(keyText),
              key != store.sharing?.identity?.publicIdentity else { return false }
        let replacement = SharingContact(id: existing.id, name: existing.name, publicKey: key, isVerified: false)
        do {
            try updateSharing { state in
                state.contacts = state.contacts.map { $0.id == contactID ? replacement : $0 }
            }
            vault.lastActionMessage = "Saved the new key for \(existing.name). Compare its fingerprint before marking it verified."
            return true
        } catch {
            vault.presentFailure("Couldn’t Update Contact", message: error.localizedDescription)
            return false
        }
    }

    func setVerified(_ isVerified: Bool, contactID: UUID) {
        guard isUnlocked, store.sharing?.contacts.contains(where: { $0.id == contactID }) == true else { return }
        let mutate: (inout VaultSharingState) -> Void = { state in
            for index in state.contacts.indices where state.contacts[index].id == contactID {
                state.contacts[index].isVerified = isVerified
            }
        }
        do {
            // Marking a contact not verified takes trust away, which a format 1 vault may do.
            if isVerified { try updateSharing(mutate) } else { try removeSharingData(mutate) }
        } catch {
            vault.presentFailure("Couldn’t Update Contact", message: error.localizedDescription)
        }
    }

    func removeContact(_ contactID: UUID) {
        guard isUnlocked else { return }
        do {
            try removeSharingData { $0.contacts.removeAll { $0.id == contactID } }
            if shareRecipientID == contactID { shareRecipientID = nil }
        } catch {
            vault.presentFailure("Couldn’t Remove Contact", message: error.localizedDescription)
        }
    }

    /// Reads a `.pspub` file, bounded to the longest key text there can be.
    func readPublicKeyFile(at url: URL) -> String? {
        let gotAccess = url.startAccessingSecurityScopedResource()
        defer { if gotAccess { url.stopAccessingSecurityScopedResource() } }
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            vault.presentFailure("Couldn’t Open Key", message: "PassStore could not read that file.")
            return nil
        }
        defer { try? handle.close() }
        let data = (try? handle.read(upToCount: SharingPublicKeyText.maximumTextLength + 1)) ?? Data()
        guard data.count <= SharingPublicKeyText.maximumTextLength,
              let text = String(data: data, encoding: .utf8) else {
            vault.presentFailure("Couldn’t Open Key", message: SecretSharingError.invalidPublicKey.localizedDescription)
            return nil
        }
        return text.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func cleanedName(_ name: String) -> String {
        String(name.trimmingCharacters(in: .whitespacesAndNewlines).prefix(SharingContact.maximumNameLength))
    }

    // MARK: - Share

    /// Items the current selection would share: the multi-selection, or the selected row.
    var selectionToShare: [UUID] {
        vault.itemCommandTargets().filter { !$0.isDeleted }.map(\.id)
    }

    var canShareSelection: Bool {
        let targets = vault.itemCommandTargets()
        return !targets.isEmpty && !targets.contains(where: \.isDeleted)
    }

    func beginShareOfSelection() {
        beginShare(itemIDs: selectionToShare)
    }

    /// Opens the share sheet for these items. Items in the trash are never shared.
    func beginShare(itemIDs: [UUID]) {
        guard isUnlocked, vault.requireFeature(.sharing) else { return }
        let ids = itemIDs.filter { id in vault.items.contains { $0.id == id } }
        guard !ids.isEmpty else { return }
        resetShareState()
        guard ensureIdentity() != nil else { return }
        shareItemIDs = ids
        vault.activeSheet = .shareItems
    }

    var shareRecipient: SharingContact? { contact(withID: shareRecipientID) }

    /// The confirmation step's list: every item and every field that goes, by name.
    var shareSummaries: [SharedItemSummary] {
        shareItemIDs.compactMap { id in
            guard let item = vault.items.first(where: { $0.id == id }) else { return nil }
            return SharedItemSummary(
                id: item.id,
                title: item.title,
                typeTitle: item.type.title,
                systemImage: item.type.systemImage,
                workspaceName: item.workspace?.name,
                environmentTitle: item.environmentValue.title,
                fields: item.fields
                    .sorted { $0.sortOrder < $1.sortOrder }
                    .map { SharedItemSummary.Field(id: $0.id, label: $0.labelSnapshot.isEmpty ? $0.fieldKey : $0.labelSnapshot, isSensitive: $0.isSensitive) },
                hasNotes: !item.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                tags: item.tags,
                expiresAt: item.expiresAt
            )
        }
    }

    /// Exactly what goes into the share: the chosen items, the workspaces they are filed in and
    /// the custom templates they use, sanitised by `SharedSecretsPayload`.
    func makeSharePayload() -> SharedSecretsPayload? {
        guard isUnlocked else { return nil }
        let wanted = Set(shareItemIDs)
        let snapshot = store.makeSnapshot()
        let items = snapshot.items.filter { wanted.contains($0.id) && $0.deletedAt == nil }
        guard !items.isEmpty else { return nil }
        let workspaceIDs = Set(items.compactMap(\.workspaceID))
        let templateIDs = Set(items.compactMap(\.templateID))
        return SharedSecretsPayload(sharing: VaultSnapshot(
            workspaces: snapshot.workspaces.filter { workspaceIDs.contains($0.id) },
            items: items,
            customTemplates: snapshot.customTemplates.filter { templateIDs.contains($0.id) }
        ))
    }

    /// Encrypts the chosen items for the chosen contact.
    @discardableResult
    func sealShare() -> Bool {
        guard isUnlocked, let recipient = shareRecipient else { return false }
        guard let payload = makeSharePayload() else {
            vault.presentFailure("Couldn’t Share", message: "The items to share are no longer in the vault.")
            return false
        }
        let signer: SharingIdentity?
        if sharesAnonymously {
            signer = nil
        } else {
            guard let identity = ensureIdentity() else { return false }
            signer = identity
        }
        do {
            let key = try service.parsePublicKey(recipient.publicKeyText)
            let share = try service.seal(payload: payload, to: key, signedBy: signer)
            sealedShare = share
            sealedShareText = share.armoredText
            return true
        } catch {
            vault.presentFailure("Couldn’t Share", message: error.localizedDescription)
            return false
        }
    }

    var isShareTextLarge: Bool {
        (sealedShareText?.utf8.count ?? 0) > Self.comfortableTextLength
    }

    func copyShareAsText() {
        guard let sealedShareText else { return }
        writeToPasteboard(sealedShareText)
        vault.lastActionMessage = "Copied the encrypted share. Only \(shareRecipient?.name ?? "the recipient") can open it."
    }

    var suggestedShareFileName: String {
        let name = shareRecipient.map { "For \($0.name)" } ?? "Shared Secrets"
        return name.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: ":", with: "-")
    }

    func cancelShare() {
        resetShareState()
    }

    /// Back from the result to the recipient and options. The sealed share is dropped.
    func returnToShareSetup() {
        discardSealedShare()
    }

    private func discardSealedShare() {
        sealedShare = nil
        sealedShareText = nil
    }

    private func resetShareState() {
        shareItemIDs = []
        shareRecipientID = nil
        sharesAnonymously = false
        discardSealedShare()
    }

    // MARK: - Open a share

    func beginOpenSharedSecrets() {
        guard isUnlocked, vault.requireFeature(.sharing) else { return }
        resetOpenState()
        vault.activeSheet = .openSharedSecrets
    }

    /// Reads a chosen or dropped `.pshare` file off the main actor and keeps it for `openStagedShare`.
    func stageShareFile(at url: URL) async {
        openErrorMessage = nil
        let securityGeneration = vault.container.sessionManager.captureSecurityGeneration()
        do {
            let data = try await Task.detached(priority: .userInitiated) {
                try SecretSharingService.readShareFile(at: url)
            }.value
            guard vault.container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else { return }
            stageShare(data: data, name: url.lastPathComponent)
        } catch {
            guard vault.container.sessionManager.isSecurityGenerationCurrent(securityGeneration) else { return }
            stagedShareData = nil
            stagedShareName = nil
            openErrorMessage = "PassStore could not read that file."
        }
    }

    func stageShare(data: Data, name: String) {
        stagedShareData = data
        stagedShareName = name
        openErrorMessage = nil
    }

    func unstageShareFile() {
        stagedShareData = nil
        stagedShareName = nil
        openErrorMessage = nil
    }

    /// Opens the staged file, or the pasted text when no file is staged. On success the preview
    /// is ready and the preview sheet takes over.
    @discardableResult
    func openStagedShare(pastedText: String) -> Bool {
        if let stagedShareData {
            return openShare(data: stagedShareData, sourceName: stagedShareName ?? "Shared secrets")
        }
        return openShare(text: pastedText)
    }

    @discardableResult
    func openShare(text: String) -> Bool {
        guard let data = try? SealedShareFormat.dearmor(text) else {
            openErrorMessage = Self.notAShareMessage
            return false
        }
        return openShare(data: data, sourceName: "Pasted text")
    }

    @discardableResult
    func openShare(data: Data, sourceName: String) -> Bool {
        guard isUnlocked else { return false }
        openErrorMessage = nil
        guard SealedShareFormat.recipientKeyID(of: data) != nil else {
            openErrorMessage = Self.notAShareMessage
            return false
        }
        guard let identity = ensureIdentity() else { return false }
        // Read from the clear header first, so a share for someone else gets a specific answer
        // rather than the deliberately vague "cannot open".
        guard service.isAddressed(data, to: identity.publicIdentity) else {
            openErrorMessage = Self.wrongRecipientMessage
            return false
        }
        let opened: OpenedShare
        do {
            opened = try service.open(data, with: identity)
        } catch {
            openErrorMessage = SecretSharingError.cannotOpen.localizedDescription
            return false
        }
        openedShare = opened
        preview = makePreview(for: opened, sourceName: sourceName)
        stagedShareData = nil
        vault.activeSheet = .sharedSecretsPreview
        return true
    }

    /// How the preview names the sender.
    func senderStatus(of sender: SharingPublicIdentity?) -> SharingSenderStatus {
        guard let sender else { return .anonymous }
        if let own = store.sharing?.identity?.publicIdentity, own == sender { return .ownKey }
        let text = service.publicKeyText(for: sender)
        if let contact = contacts.first(where: { $0.publicKeyText == text }) {
            return contact.isVerified ? .verifiedContact(name: contact.name) : .unverifiedContact(name: contact.name)
        }
        return .unknown(fingerprint: service.fingerprint(of: sender).displayString)
    }

    /// Saves the sender of the open share as a new, unverified contact.
    @discardableResult
    func addSenderToContacts(name: String) -> Bool {
        guard let sender = openedShare?.sender else { return false }
        guard addContact(name: name, keyText: service.publicKeyText(for: sender)) != nil else { return false }
        refreshPreviewSender()
        return true
    }

    /// Whether `name` is already a contact with another key, for the "Add to contacts" field.
    func senderNameConflict(_ name: String) -> SharingContact? {
        guard let sender = openedShare?.sender else { return nil }
        return evaluateContact(name: name, keyText: service.publicKeyText(for: sender)).differentKeyContact
    }

    /// Lets a verified contact update one of the owner's items that has no recorded origin,
    /// instead of adding their version as a copy. Only offered for `.copied(.needsConfirmation)`.
    func setUpdateConfirmed(_ isConfirmed: Bool, forItem id: UUID) {
        if isConfirmed { confirmedUpdateIDs.insert(id) } else { confirmedUpdateIDs.remove(id) }
        refreshPreviewSender()
    }

    /// Adds and updates the opened share's items. Takes the same rollback copy and undo step as
    /// a backup merge, and never replaces the vault.
    @discardableResult
    func importOpenedShare() -> Bool {
        guard isUnlocked, let opened = openedShare else { return false }
        let sender = senderStatus(of: opened.sender)
        let plan = makePlan(for: opened, sender: sender)
        // Asked here, not left to the sharing key: this writes the snapshot directly, past the
        // item repository's check, and a share can carry Key Pair items and templates.
        guard vault.requireFeature(.sharing),
              !plan.needsKeyPairs || vault.requireFeature(.keyPairs) else { return false }
        // Remember who sent what, so a later in-place update can be held to the same sender.
        // Anonymous shares record nothing: there is nobody to hold them to.
        var sharingState = store.sharing ?? VaultSharingState()
        if let senderFingerprint = opened.sender.map({ service.fingerprint(of: $0).displayString }) {
            for item in plan.newItems { sharingState.itemOrigins[item.id] = senderFingerprint }
            for item in plan.updatedItems { sharingState.itemOrigins[item.id] = senderFingerprint }
        }
        guard plan.hasChanges else {
            vault.lastActionMessage = "Everything in this share is already in your vault."
            resetOpenState()
            return true
        }
        let summary = Self.importSummary(plan)
        let itemRepository = vault.container.itemRepository
        let store = self.store
        let applied = vault.applySharedSecretsImport(summary: summary) {
            let liveItemIDs = Set(store.items.map(\.id)).union(plan.newItems.map(\.id))
            sharingState.itemOrigins = sharingState.itemOrigins.filter { liveItemIDs.contains($0.key) }
            store.sharing = sharingState.isEmpty ? nil : sharingState
            if !plan.newItems.isEmpty || !plan.workspacesToAdd.isEmpty || !plan.templatesToAdd.isEmpty {
                var merged = store.makeSnapshot()
                merged.workspaces += plan.workspacesToAdd
                merged.customTemplates += plan.templatesToAdd
                merged.items += plan.newItems
                try store.replaceContents(with: merged)
            }
            // Through the repository, as an edit would: the item records what changed, and the
            // value it replaced is kept as a previous value when the vault keeps those.
            for incoming in plan.updatedItems {
                guard let local = store.items.first(where: { $0.id == incoming.id }) else { continue }
                _ = try itemRepository.saveItem(Self.updateDraft(applying: incoming, to: local))
                if local.isDeleted {
                    try itemRepository.restoreItemFromTrash(local)
                }
            }
            // An update-only import never rewrote the whole snapshot; make sure the recorded
            // origins are written with it.
            try store.persist()
        }
        if applied {
            revision &+= 1
            resetOpenState()
        }
        return applied
    }

    func cancelOpenedShare() {
        resetOpenState()
    }

    private func makePlan(for opened: OpenedShare, sender: SharingSenderStatus) -> SharingImportPlan {
        // Only a contact the owner verified may change an item already in the vault.
        var verifiedSender: String?
        if case .verifiedContact = sender, let key = opened.sender {
            verifiedSender = service.fingerprint(of: key).displayString
        }
        return SharingImportPlan.make(
            current: store.makeSnapshot(),
            incoming: store.normalizedSnapshotCopy(opened.payload.vault),
            builtInTemplateIDs: Set(store.allTemplates.filter(\.isBuiltIn).map(\.id)),
            verifiedSender: verifiedSender,
            itemOrigins: store.sharing?.itemOrigins ?? [:],
            confirmedUpdates: confirmedUpdateIDs,
            receivedDetail: Self.receivedDetail(sender)
        )
    }

    private func makePreview(for opened: OpenedShare, sourceName: String) -> SharedSecretsPreview {
        let sender = senderStatus(of: opened.sender)
        let plan = makePlan(for: opened, sender: sender)
        let incoming = opened.payload.vault
        return SharedSecretsPreview(
            summary: ImportPreview(
                itemCount: plan.entries.count,
                workspaceCount: incoming.workspaces.count,
                templateCount: incoming.customTemplates.count,
                createdAt: opened.payload.createdAt,
                fileName: sourceName,
                conflictingItemCount: plan.updatedCount,
                identicalItemCount: plan.unchangedCount,
                isLegacyFormat: false
            ),
            plan: plan,
            sender: sender,
            createdAt: opened.payload.createdAt
        )
    }

    private func refreshPreviewSender() {
        guard let opened = openedShare, let preview else { return }
        self.preview = makePreview(for: opened, sourceName: preview.summary.fileName)
    }

    static func updateDraft(applying incoming: SecretItemSnapshot, to local: SecretItemEntity) -> SecretItemDraft {
        let environment: EnvironmentValue = incoming.environmentRawValue == EnvironmentKind.custom.rawValue
            ? .custom(incoming.customEnvironmentName ?? "Custom")
            : .preset(EnvironmentKind(rawValue: incoming.environmentRawValue) ?? .dev)
        return SecretItemDraft(
            id: local.id,
            title: incoming.title,
            type: SecretItemType(rawValue: incoming.typeRawValue) ?? .generic,
            // Where the recipient filed it, and whether they starred or archived it, is theirs.
            workspaceID: local.workspace?.id,
            environment: environment,
            notes: incoming.notes,
            tags: incoming.tagsRawValue.split(separator: ",").map(String.init),
            isFavorite: local.isFavorite,
            isArchived: local.isArchived,
            expiresAt: incoming.expiresAt,
            fieldDrafts: incoming.fields.map {
                FieldDraft(
                    id: $0.id,
                    key: $0.fieldKey,
                    label: $0.labelSnapshot,
                    value: $0.plainValue,
                    kind: FieldKind(rawValue: $0.kindRawValue) ?? .text,
                    isSensitive: $0.isSensitive,
                    isCopyable: $0.isCopyable,
                    isMasked: $0.isMasked,
                    sortOrder: $0.sortOrder
                )
            },
            templateID: incoming.templateID,
            linkedFile: local.linkedFile,
            envLayout: incoming.envLayout
        )
    }

    static func importSummary(_ plan: SharingImportPlan) -> String {
        var parts: [String] = []
        if plan.newCount > 0 { parts.append("\(plan.newCount) \(plan.newCount == 1 ? "item" : "items") added") }
        if plan.updatedCount > 0 { parts.append("\(plan.updatedCount) updated") }
        if plan.copiedCount > 0 { parts.append("\(plan.copiedCount) added as \(plan.copiedCount == 1 ? "a copy" : "copies")") }
        if plan.unchangedCount > 0 { parts.append("\(plan.unchangedCount) already up to date") }
        return "Shared secrets: " + parts.joined(separator: ", ") + "."
    }

    private static func receivedDetail(_ sender: SharingSenderStatus) -> String {
        switch sender {
        case let .verifiedContact(name), let .unverifiedContact(name):
            "Received in a share from \(name)"
        case let .unknown(fingerprint):
            "Received in a share signed by \(fingerprint)"
        case .anonymous:
            "Received in an anonymous share"
        case .ownKey:
            "Received in a share from this vault’s own key"
        }
    }

    private func resetOpenState() {
        stagedShareData = nil
        stagedShareName = nil
        openErrorMessage = nil
        preview = nil
        openedShare = nil
        confirmedUpdateIDs = []
    }

    // MARK: - Lock

    /// Everything above that came from the vault goes when it locks. The identity and the
    /// contacts themselves are released by `VaultMemoryStore.clear()`.
    func clearUnlockedState() {
        resetShareState()
        resetOpenState()
        revision &+= 1
    }

    /// True when nothing sharing-related is held here.
    var holdsNothing: Bool {
        shareItemIDs.isEmpty && shareRecipientID == nil && sealedShare == nil && sealedShareText == nil
            && stagedShareData == nil && stagedShareName == nil && preview == nil && openedShare == nil
            && confirmedUpdateIDs.isEmpty
    }

    // MARK: - Writing

    /// Every change to the sharing key and the contacts that adds or trusts something comes
    /// through here, so it needs sharing.
    private func updateSharing(_ mutate: (inout VaultSharingState) throws -> Void) throws {
        try vault.capabilities.require(.sharing)
        try writeSharing(mutate)
    }

    /// Removing a contact or its verification: allowed while sharing is off, as long as the
    /// session may write (`canRemoveSharingData`).
    private func removeSharingData(_ mutate: (inout VaultSharingState) throws -> Void) throws {
        guard canRemoveSharingData else {
            try vault.capabilities.require(.sharing)
            return
        }
        try writeSharing(mutate)
    }

    private func writeSharing(_ mutate: (inout VaultSharingState) throws -> Void) throws {
        let store = self.store
        do {
            try store.performTransaction {
                var state = store.sharing ?? VaultSharingState()
                try mutate(&state)
                store.sharing = state
                try store.persist()
            }
            revision &+= 1
        } catch {
            // A failed transaction reloads the entity graph from its snapshot.
            vault.reload()
            revision &+= 1
            throw error
        }
    }
}
