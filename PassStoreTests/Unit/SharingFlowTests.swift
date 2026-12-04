import Foundation
import Testing
@testable import PassStore

/// Sharing end to end between two in-memory vaults, "Alice" and "Bob", through the view models
/// the sheets call. Every name, value and path here is invented.
@MainActor
struct SharingFlowTests {

    // MARK: - Fixture

    private final class Clipboard {
        var copied: [String] = []
    }

    @MainActor
    private struct Party {
        let container: AppContainer
        let vault: VaultViewModel
        let clipboard: Clipboard
        var sharing: SharingViewModel { vault.sharing }
    }

    private func makeParty(_ name: String) -> Party {
        let defaults = UserDefaults(suiteName: "SharingFlow-\(name)-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
        container.sessionManager.createVaultSynchronously(password: "test-password")
        let vault = VaultViewModel(container: container)
        let clipboard = Clipboard()
        vault.sharing.writeToPasteboard = { clipboard.copied.append($0) }
        return Party(container: container, vault: vault, clipboard: clipboard)
    }

    private func draft(
        _ title: String,
        id: UUID? = nil,
        secret: String,
        workspaceID: UUID? = nil,
        notes: String = "",
        linkedFile: LinkedFileReference? = nil
    ) -> SecretItemDraft {
        var draft = SecretItemDraft.empty
        draft.id = id
        draft.title = title
        draft.workspaceID = workspaceID
        draft.notes = notes
        draft.linkedFile = linkedFile
        draft.fieldDrafts = [
            FieldDraft(key: "username", label: "Username", value: "invented-user", kind: .text, isSensitive: false, sortOrder: 0),
            FieldDraft(key: "password", label: "Password", value: secret, kind: .secret, isSensitive: true, isMasked: true, sortOrder: 1),
        ]
        return draft
    }

    @discardableResult
    private func addItem(_ party: Party, _ draft: SecretItemDraft) throws -> SecretItemEntity {
        let item = try party.container.itemRepository.saveItem(draft)
        party.vault.reload()
        return item
    }

    private func publicKey(of party: Party) throws -> String {
        let identity = try #require(party.sharing.ensureIdentity())
        return identity.publicIdentity.text
    }

    /// Alice saves Bob as a contact and seals `itemIDs` for him.
    private func share(
        _ itemIDs: [UUID],
        from sender: Party,
        to recipient: Party,
        anonymously: Bool = false
    ) throws -> SealedShare {
        let recipientKey = try publicKey(of: recipient)
        var contact = sender.sharing.contacts.first { $0.publicKeyText == recipientKey }
        if contact == nil {
            // Named after the key, so one sender can hold several recipients.
            let fingerprint = try #require(recipient.sharing.myFingerprint)
            contact = sender.sharing.addContact(name: "Recipient \(fingerprint.prefix(4))", keyText: recipientKey)
        }
        let recipientContact = try #require(contact)
        sender.sharing.beginShare(itemIDs: itemIDs)
        #expect(sender.vault.activeSheet?.id == VaultSheet.shareItems.id)
        sender.sharing.shareRecipientID = recipientContact.id
        sender.sharing.sharesAnonymously = anonymously
        #expect(sender.sharing.sealShare())
        let share = try #require(sender.sharing.sealedShare)
        sender.sharing.cancelShare()
        sender.vault.activeSheet = nil
        return share
    }

    private func value(_ key: String, of item: SecretItemEntity) -> String? {
        item.fields.first { $0.fieldKey == key }?.plainValue
    }

    // MARK: - Identity

    @Test func identityIsCreatedLazilyAndSurvivesLockAndUnlock() throws {
        let alice = makeParty("Alice")
        #expect(alice.container.memoryStore.sharing == nil)
        #expect(!alice.sharing.hasIdentity)
        #expect(alice.sharing.myFingerprint == nil)

        // Nothing sharing-related is written for a vault that has not used it.
        let untouched = try JSONEncoder().encode(alice.container.memoryStore.makeSnapshot())
        #expect(!String(decoding: untouched, as: UTF8.self).contains("\"sharing\""))

        let identity = try #require(alice.sharing.ensureIdentity())
        let fingerprint = identity.publicIdentity.fingerprint.displayString
        #expect(alice.sharing.myFingerprint == fingerprint)
        #expect(alice.sharing.myFingerprintGroups.count == 8)
        // A second call reuses it.
        #expect(alice.sharing.ensureIdentity()?.publicIdentity == identity.publicIdentity)

        alice.container.sessionManager.lock()
        #expect(alice.container.memoryStore.sharing == nil)
        #expect(alice.sharing.myFingerprint == nil)

        #expect(alice.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        alice.vault.reload()
        #expect(alice.sharing.myFingerprint == fingerprint)
    }

    @Test func aSnapshotWithoutTheFieldStillDecodesAndADamagedOneStillOpens() throws {
        let legacy = Data("""
        {"workspaces":[],"items":[],"customTemplates":[],"masterPasswordHistory":[]}
        """.utf8)
        let decoded = try JSONDecoder().decode(VaultSnapshot.self, from: legacy)
        #expect(decoded.sharing == nil)

        let identity = try SharingIdentity.generate()
        let bobKey = try SharingIdentity.generate().publicIdentity
        var snapshot = VaultSnapshot.empty
        snapshot.sharing = VaultSharingState(
            identity: identity,
            contacts: [SharingContact(name: "Bob", publicKey: bobKey, isVerified: true)]
        )
        let encoded = try JSONEncoder().encode(snapshot)
        let roundTrip = try JSONDecoder().decode(VaultSnapshot.self, from: encoded)
        #expect(roundTrip.sharing?.identity?.publicIdentity == identity.publicIdentity)
        #expect(roundTrip.sharing?.contacts.first?.name == "Bob")
        #expect(roundTrip.sharing?.contacts.first?.isVerified == true)
        #expect(roundTrip.sharing?.contacts.first?.fingerprint == bobKey.fingerprint.displayString)

        // One broken contact and a damaged identity must not lock the owner out of the vault.
        let damaged = Data("""
        {"workspaces":[],"items":[],"customTemplates":[],"masterPasswordHistory":[],
         "sharing":{"identity":"AAAA","contacts":[{"name":"Broken"},
           {"id":"\(UUID().uuidString)","name":"Bob","publicKey":"\(bobKey.text)","fingerprint":"wrong","verified":false,"addedAt":0}]}}
        """.utf8)
        let opened = try JSONDecoder().decode(VaultSnapshot.self, from: damaged)
        #expect(opened.sharing?.identity == nil)
        #expect(opened.sharing?.contacts.map(\.name) == ["Bob"])
        // The fingerprint is recomputed from the key, not trusted from the file.
        #expect(opened.sharing?.contacts.first?.fingerprint == bobKey.fingerprint.displayString)
    }

    @Test func theIdentityAndContactsTravelWithAFullBackup() async throws {
        let alice = makeParty("AliceBackup")
        let bob = makeParty("BobBackup")
        let fingerprint = try #require(alice.sharing.ensureIdentity()).publicIdentity.fingerprint.displayString
        #expect(alice.sharing.addContact(name: "Bob", keyText: try publicKey(of: bob)) != nil)

        let backup = ExportedBackupPayload(
            vault: alice.container.memoryStore.makeSnapshot(),
            settings: alice.container.settings.makeSettingsSnapshot()
        )
        let data = try alice.container.exportService.exportFullBackupSynchronously(backup: backup, password: "backup-password")

        // Restored into a fresh vault, it is the same identity and the same contacts.
        let restored = makeParty("AliceRestored")
        restored.vault.stageImport(data: data, fileName: "alice.pstore")
        #expect(await restored.vault.prepareImport(password: "backup-password"))
        #expect(restored.vault.applyStagedImport(mode: .replace) != nil)
        #expect(restored.sharing.myFingerprint == fingerprint)
        #expect(restored.sharing.contacts.map(\.name) == ["Bob"])

        // Merging a backup never swaps this vault's own key for the backup's.
        let other = makeParty("OtherVault")
        let otherFingerprint = try #require(other.sharing.ensureIdentity()).publicIdentity.fingerprint.displayString
        other.vault.stageImport(data: data, fileName: "alice.pstore")
        #expect(await other.vault.prepareImport(password: "backup-password"))
        #expect(other.vault.applyStagedImport(mode: .merge) != nil)
        #expect(other.sharing.myFingerprint == otherFingerprint)

        // Replacing with a backup taken before sharing was used keeps the current key.
        let plain = makeParty("PlainVault")
        let plainBackup = ExportedBackupPayload(
            vault: plain.container.memoryStore.makeSnapshot(),
            settings: plain.container.settings.makeSettingsSnapshot()
        )
        let plainData = try plain.container.exportService.exportFullBackupSynchronously(backup: plainBackup, password: "backup-password")
        restored.vault.stageImport(data: plainData, fileName: "plain.pstore")
        #expect(await restored.vault.prepareImport(password: "backup-password"))
        #expect(restored.vault.applyStagedImport(mode: .replace) != nil)
        #expect(restored.sharing.myFingerprint == fingerprint)
    }

    @Test func resettingTheKeyReplacesItAndOldSharesStopOpening() throws {
        let alice = makeParty("AliceReset")
        let bob = makeParty("BobReset")
        let item = try addItem(alice, draft("Staging API", secret: "invented-secret-1"))
        let oldFingerprint = try #require(bob.sharing.ensureIdentity()).publicIdentity.fingerprint.displayString
        let share = try share([item.id], from: alice, to: bob)

        #expect(bob.sharing.resetIdentity())
        #expect(bob.sharing.myFingerprint != oldFingerprint)

        #expect(!bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "old.pshare"))
        #expect(bob.sharing.openErrorMessage == SharingViewModel.wrongRecipientMessage)
        #expect(bob.sharing.preview == nil)
    }

    // MARK: - Contacts

    @Test func contactsAreAddedVerifiedAndNeverSilentlyReplaced() throws {
        let alice = makeParty("AliceContacts")
        let bobKey = try publicKey(of: makeParty("BobContacts"))
        let malloryKey = try publicKey(of: makeParty("Mallory"))
        let ownKey = try publicKey(of: alice)

        let bob = try #require(alice.sharing.addContact(name: "  Bob  ", keyText: bobKey))
        #expect(bob.name == "Bob")
        #expect(!bob.isVerified)
        #expect(alice.sharing.contacts.count == 1)

        alice.sharing.setVerified(true, contactID: bob.id)
        #expect(alice.sharing.contact(withID: bob.id)?.isVerified == true)

        // Same name, different key: a warning, and adding is refused.
        let impostor = alice.sharing.evaluateContact(name: "bob", keyText: malloryKey)
        #expect(impostor.differentKeyContact?.id == bob.id)
        #expect(impostor.fingerprint != bob.fingerprint)
        #expect(alice.sharing.addContact(name: "bob", keyText: malloryKey) == nil)
        #expect(alice.sharing.contacts.count == 1)
        #expect(alice.sharing.contact(withID: bob.id)?.publicKeyText == bobKey)

        // The same key under another name, the owner's own key, and junk are all caught.
        #expect(alice.sharing.evaluateContact(name: "Robert", keyText: bobKey).problem == .alreadySaved(name: "Bob"))
        #expect(alice.sharing.evaluateContact(name: "Me", keyText: ownKey).problem == .ownKey)
        if case .invalidKey = alice.sharing.evaluateContact(name: "X", keyText: "passstore-pk1:not-a-key").problem {} else {
            Issue.record("A malformed key must be reported as invalid")
        }

        // Replacing a saved key is a separate, explicit step, and resets verification.
        #expect(alice.sharing.replaceKey(ofContact: bob.id, with: malloryKey))
        let replaced = try #require(alice.sharing.contact(withID: bob.id))
        #expect(replaced.publicKeyText == malloryKey)
        #expect(!replaced.isVerified)

        // Contacts are persisted inside the vault.
        alice.container.sessionManager.lock()
        #expect(alice.container.sessionManager.unlockWithPasswordSynchronously("test-password"))
        #expect(alice.sharing.contacts.map(\.name) == ["Bob"])

        alice.sharing.removeContact(bob.id)
        #expect(alice.sharing.contacts.isEmpty)
    }

    // MARK: - What a share carries

    @Test func aShareCarriesOnlyTheChosenItemsAndNothingPrivate() throws {
        let alice = makeParty("AlicePayload")
        let bob = makeParty("BobPayload")
        let workspace = try alice.container.workspaceRepository.saveWorkspace(
            WorkspaceDraft(id: nil, name: "Platform", icon: "shippingbox", colorHex: "#4A7AFF", notes: "invented private workspace note")
        )
        let rotated = try addItem(alice, draft(
            "Rotated",
            secret: "invented-old-secret",
            workspaceID: workspace.id,
            linkedFile: LinkedFileReference(displayPath: "/invented/project/.env")
        ))
        try addItem(alice, draft("Rotated", id: rotated.id, secret: "invented-new-secret", workspaceID: workspace.id, linkedFile: rotated.linkedFile))
        #expect(rotated.fields.contains { !$0.previousValues.isEmpty })
        let second = try addItem(alice, draft("Second", secret: "invented-second"))
        let notShared = try addItem(alice, draft("Not Shared", secret: "invented-not-shared"))

        alice.sharing.beginShare(itemIDs: [rotated.id, second.id])
        let payload = try #require(alice.sharing.makeSharePayload())
        #expect(Set(payload.vault.items.map(\.id)) == [rotated.id, second.id])
        #expect(!payload.vault.items.contains { $0.id == notShared.id })
        for item in payload.vault.items {
            #expect(item.changeHistory.isEmpty)
            #expect(item.linkedFile == nil)
            #expect(item.lastAccessedAt == nil)
            #expect(item.fields.allSatisfy { $0.previousValues.isEmpty })
        }
        #expect(payload.vault.workspaces.map(\.name) == ["Platform"])
        #expect(payload.vault.workspaces.first?.notes == "")
        #expect(payload.vault.workspaces.first?.linkedFolder == nil)
        #expect(payload.vault.sharing == nil)
        // The confirmation step lists exactly those items, by field name.
        #expect(alice.sharing.shareSummaries.map(\.title) == ["Rotated", "Second"])
        #expect(alice.sharing.shareSummaries.first?.fields.map(\.label) == ["Username", "Password"])
        #expect(alice.sharing.shareSummaries.first?.workspaceName == "Platform")
        alice.sharing.cancelShare()

        let share = try share([rotated.id, second.id], from: alice, to: bob)
        #expect(bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "alice.pshare"))
        #expect(bob.sharing.importOpenedShare())
        #expect(Set(bob.vault.items.map(\.title)) == ["Rotated", "Second"])
        let received = try #require(bob.vault.items.first { $0.id == rotated.id })
        #expect(value("password", of: received) == "invented-new-secret")
        #expect(received.fields.allSatisfy { $0.previousValues.isEmpty })
        #expect(received.linkedFile == nil)
        #expect(received.workspace?.name == "Platform")
        #expect(bob.vault.workspaces.first?.notes == "")
    }

    @Test func signedAndAnonymousSharesNameTheirSenderInAllFourWays() throws {
        let alice = makeParty("AliceSender")
        let bob = makeParty("BobSender")
        let item = try addItem(alice, draft("Signed", secret: "invented-signed"))
        let aliceKey = try publicKey(of: alice)
        let aliceFingerprint = try #require(alice.sharing.myFingerprint)

        // Signed, by someone Bob has not saved.
        let signed = try share([item.id], from: alice, to: bob)
        #expect(bob.sharing.openShare(data: signed.binaryRepresentation, sourceName: "signed.pshare"))
        #expect(bob.sharing.preview?.sender == .unknown(fingerprint: aliceFingerprint))

        // "Add to contacts" from the preview: saved unverified, and the preview follows.
        #expect(bob.sharing.addSenderToContacts(name: "Alice"))
        #expect(bob.sharing.preview?.sender == .unverifiedContact(name: "Alice"))
        let saved = try #require(bob.sharing.contacts.first { $0.publicKeyText == aliceKey })
        #expect(!saved.isVerified)
        bob.sharing.cancelOpenedShare()

        bob.sharing.setVerified(true, contactID: saved.id)
        #expect(bob.sharing.openShare(data: signed.binaryRepresentation, sourceName: "signed.pshare"))
        #expect(bob.sharing.preview?.sender == .verifiedContact(name: "Alice"))
        bob.sharing.cancelOpenedShare()

        // Anonymous: no sender at all, even though Alice is a saved, verified contact.
        let anonymous = try share([item.id], from: alice, to: bob, anonymously: true)
        #expect(anonymous.binaryRepresentation != signed.binaryRepresentation)
        #expect(bob.sharing.openShare(data: anonymous.binaryRepresentation, sourceName: "anonymous.pshare"))
        #expect(bob.sharing.preview?.sender == .anonymous)
    }

    // MARK: - Opening

    @Test func openingPreviewsMergesAndUndoes() throws {
        let alice = makeParty("AliceMerge")
        let bob = makeParty("BobMerge")
        let first = try addItem(alice, draft("First Shared", secret: "invented-first"))
        let second = try addItem(alice, draft("Second Shared", secret: "invented-second"))
        try addItem(bob, draft("Bob's Own", secret: "invented-bob"))

        let share = try share([first.id, second.id], from: alice, to: bob)
        // The text form opens just like the file.
        #expect(bob.sharing.openShare(text: "Here you go:\n\n" + share.armoredText + "\nthanks"))
        #expect(bob.vault.activeSheet?.id == VaultSheet.sharedSecretsPreview.id)
        let preview = try #require(bob.sharing.preview)
        #expect(preview.summary.itemCount == 2)
        #expect(preview.summary.newItemCount == 2)
        #expect(preview.summary.conflictingItemCount == 0)
        #expect(preview.plan.entries.map(\.change) == [.new, .new])

        #expect(bob.sharing.importOpenedShare())
        #expect(bob.sharing.preview == nil)
        #expect(Set(bob.vault.items.map(\.title)) == ["Bob's Own", "First Shared", "Second Shared"])
        // Same ids as the sender's, so a later share of the same item lands on it.
        #expect(bob.vault.items.contains { $0.id == first.id })
        // Same safety net as a backup merge.
        #expect(bob.container.sessionManager.rollbackCopyDate() != nil)
        #expect(bob.vault.undoActionLabel == "Shared Secrets Import")
        #expect(bob.vault.statusUndoLabel == "Shared Secrets Import")

        bob.vault.undoLastDestructiveAction()
        #expect(bob.vault.items.map(\.title) == ["Bob's Own"])
    }

    // MARK: - Who may change an existing item

    /// How the recipient knows the sender, for the cases that must never change an item.
    enum UntrustedSender: CaseIterable {
        case anonymous
        case unknownSigner
        case unverifiedContact
    }

    /// Bob saves Alice as a contact, verified or not.
    @discardableResult
    private func saveContact(_ sender: Party, as name: String, in recipient: Party, verified: Bool) throws -> SharingContact {
        let key = try publicKey(of: sender)
        if let existing = recipient.sharing.contacts.first(where: { $0.publicKeyText == key }) {
            recipient.sharing.setVerified(verified, contactID: existing.id)
            return try #require(recipient.sharing.contact(withID: existing.id))
        }
        return try #require(recipient.sharing.addContact(name: name, keyText: key, verified: verified))
    }

    /// The item exactly as stored, for byte-for-byte comparisons.
    private func storedBytes(of id: UUID, in party: Party) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let item = try #require(party.container.memoryStore.makeSnapshot().items.first { $0.id == id })
        return try encoder.encode(item)
    }

    /// Alice shares v1, Bob imports it; Alice rotates to v2 and shares again.
    private func receivedThenRotated(
        _ label: String,
        bobKnowsAlice: Bool,
        verified: Bool,
        anonymously: Bool = false
    ) throws -> (alice: Party, bob: Party, itemID: UUID, rotated: SealedShare) {
        let alice = makeParty("Alice\(label)")
        let bob = makeParty("Bob\(label)")
        if bobKnowsAlice { try saveContact(alice, as: "Alice", in: bob, verified: verified) }
        let item = try addItem(alice, draft("Database", secret: "invented-v1"))
        let first = try share([item.id], from: alice, to: bob, anonymously: anonymously)
        #expect(bob.sharing.openShare(data: first.binaryRepresentation, sourceName: "v1.pshare"))
        #expect(bob.sharing.preview?.plan.entries.first?.change == .new)
        #expect(bob.sharing.importOpenedShare())
        try addItem(alice, draft("Database", id: item.id, secret: "invented-v2"))
        let rotated = try share([item.id], from: alice, to: bob, anonymously: anonymously)
        return (alice, bob, item.id, rotated)
    }

    @Test(arguments: UntrustedSender.allCases)
    func anUntrustedSenderNeverChangesAnExistingItem(_ sender: UntrustedSender) throws {
        let (_, bob, itemID, rotated) = try receivedThenRotated(
            "Untrusted\(sender)",
            bobKnowsAlice: sender == .unverifiedContact,
            verified: false,
            anonymously: sender == .anonymous
        )
        let before = try storedBytes(of: itemID, in: bob)

        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        let preview = try #require(bob.sharing.preview)
        #expect(preview.plan.entries.map(\.change) == [.copied(.senderNotVerified)])
        #expect(preview.plan.updatedCount == 0)
        #expect(preview.plan.copiedCount == 1)
        #expect(bob.sharing.importOpenedShare())

        // The existing item is exactly as it was; the new version sits next to it.
        #expect(try storedBytes(of: itemID, in: bob) == before)
        #expect(value("password", of: try #require(bob.vault.items.first { $0.id == itemID })) == "invented-v1")
        let copy = try #require(bob.vault.items.first { $0.id != itemID })
        #expect(copy.title == SharingImportPlan.copyTitle(for: "Database"))
        #expect(copy.title == "Database (shared)")
        #expect(value("password", of: copy) == "invented-v2")
        #expect(bob.vault.items.count == 2)

        // Opening the same share again adds nothing.
        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        #expect(bob.sharing.preview?.plan.entries.map(\.change) == [.unchanged])
        #expect(bob.sharing.preview?.plan.hasChanges == false)
        #expect(bob.sharing.importOpenedShare())
        #expect(bob.vault.items.count == 2)

        // Undo takes the copy away and leaves the original alone.
        bob.vault.undoLastDestructiveAction()
        #expect(bob.vault.items.map(\.id) == [itemID])
        #expect(try storedBytes(of: itemID, in: bob) == before)
    }

    @Test func aVerifiedContactUpdatesTheItemTheySentInPlace() throws {
        let (alice, bob, itemID, rotated) = try receivedThenRotated("Verified", bobKnowsAlice: true, verified: true)
        let aliceFingerprint = try #require(alice.sharing.myFingerprint)
        // The first import recorded where the item came from.
        #expect(bob.container.memoryStore.sharing?.itemOrigins[itemID] == aliceFingerprint)
        let received = try #require(bob.vault.items.first { $0.id == itemID })
        bob.vault.toggleFavorite(for: received)

        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        let preview = try #require(bob.sharing.preview)
        #expect(preview.sender == .verifiedContact(name: "Alice"))
        #expect(preview.summary.newItemCount == 0)
        #expect(preview.summary.conflictingItemCount == 1)
        #expect(preview.plan.entries.first?.change == .updated)

        #expect(bob.sharing.importOpenedShare())
        #expect(bob.vault.items.count == 1)
        let updated = try #require(bob.vault.items.first { $0.id == itemID })
        #expect(value("password", of: updated) == "invented-v2")
        // The replaced value is kept, as on any edit, and Bob's own favourite is untouched.
        #expect(updated.fields.first { $0.fieldKey == "password" }?.previousValues.map(\.value) == ["invented-v1"])
        #expect(updated.isFavorite)
        #expect(updated.changeHistory.contains { $0.kind == .sensitiveValueChanged || $0.kind == .passwordRotated })

        // The same share again changes nothing.
        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        #expect(bob.sharing.preview?.summary.identicalItemCount == 1)
        #expect(bob.sharing.preview?.plan.hasChanges == false)
        bob.sharing.cancelOpenedShare()

        // Undo puts the first version back.
        bob.vault.undoLastDestructiveAction()
        #expect(value("password", of: try #require(bob.vault.items.first { $0.id == itemID })) == "invented-v1")
    }

    @Test func verifyingAContactLaterDoesNotTouchEarlierCopies() throws {
        let (alice, bob, itemID, rotated) = try receivedThenRotated("LateVerify", bobKnowsAlice: true, verified: false)
        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        #expect(bob.sharing.importOpenedShare())
        let original = try storedBytes(of: itemID, in: bob)
        let copyID = try #require(bob.vault.items.first { $0.id != itemID }?.id)
        let copy = try storedBytes(of: copyID, in: bob)

        try saveContact(alice, as: "Alice", in: bob, verified: true)

        #expect(try storedBytes(of: itemID, in: bob) == original)
        #expect(try storedBytes(of: copyID, in: bob) == copy)
        #expect(bob.vault.items.count == 2)
    }

    @Test func aVerifiedContactCannotChangeAnItemThatCameFromSomeoneElse() throws {
        let alice = makeParty("AliceOrigin")
        let bob = makeParty("BobOrigin")
        let carol = makeParty("CarolOrigin")
        try saveContact(alice, as: "Alice", in: bob, verified: true)
        try saveContact(carol, as: "Carol", in: bob, verified: true)
        let item = try addItem(alice, draft("Shared Token", secret: "invented-from-alice"))

        // Alice shares the item with Bob and with Carol, so both hold its id.
        let toBob = try share([item.id], from: alice, to: bob)
        #expect(bob.sharing.openShare(data: toBob.binaryRepresentation, sourceName: "alice.pshare"))
        #expect(bob.sharing.importOpenedShare())
        let toCarol = try share([item.id], from: alice, to: carol)
        #expect(carol.sharing.openShare(data: toCarol.binaryRepresentation, sourceName: "alice.pshare"))
        #expect(carol.sharing.importOpenedShare())

        // Carol, verified by Bob, edits her copy and sends it to Bob.
        try addItem(carol, draft("Shared Token", id: item.id, secret: "invented-from-carol"))
        let fromCarol = try share([item.id], from: carol, to: bob)
        let before = try storedBytes(of: item.id, in: bob)
        #expect(bob.sharing.openShare(data: fromCarol.binaryRepresentation, sourceName: "carol.pshare"))
        #expect(bob.sharing.preview?.sender == .verifiedContact(name: "Carol"))
        #expect(bob.sharing.preview?.plan.entries.map(\.change) == [.copied(.differentOrigin)])
        #expect(bob.sharing.importOpenedShare())
        #expect(try storedBytes(of: item.id, in: bob) == before)
        #expect(bob.vault.items.contains { $0.title == "Shared Token (shared)" })
    }

    @Test func updatingTheOwnersOwnItemNeedsItsSayItemByItem() throws {
        let alice = makeParty("AliceConfirm")
        let bob = makeParty("BobConfirm")
        try saveContact(alice, as: "Alice", in: bob, verified: true)
        // Bob's own item goes to Alice, who fixes it and sends it back.
        let mine = try addItem(bob, draft("Bob's Server", secret: "invented-bob-v1"))
        let toAlice = try share([mine.id], from: bob, to: alice)
        #expect(alice.sharing.openShare(data: toAlice.binaryRepresentation, sourceName: "bob.pshare"))
        #expect(alice.sharing.importOpenedShare())
        try addItem(alice, draft("Bob's Server", id: mine.id, secret: "invented-bob-v2"))
        let back = try share([mine.id], from: alice, to: bob)
        #expect(bob.container.memoryStore.sharing?.itemOrigins[mine.id] == nil)

        #expect(bob.sharing.openShare(data: back.binaryRepresentation, sourceName: "alice.pshare"))
        #expect(bob.sharing.preview?.plan.entries.map(\.change) == [.copied(.needsConfirmation)])

        bob.sharing.setUpdateConfirmed(true, forItem: mine.id)
        #expect(bob.sharing.preview?.plan.entries.map(\.change) == [.updated])
        #expect(bob.sharing.importOpenedShare())
        #expect(bob.vault.items.count == 1)
        #expect(value("password", of: try #require(bob.vault.items.first)) == "invented-bob-v2")
        // From now on the item is recorded as Alice's, and the confirmation is not kept around.
        #expect(bob.container.memoryStore.sharing?.itemOrigins[mine.id] == alice.sharing.myFingerprint)
        #expect(bob.sharing.confirmedUpdateIDs.isEmpty)

        bob.vault.undoLastDestructiveAction()
        #expect(value("password", of: try #require(bob.vault.items.first)) == "invented-bob-v1")
        #expect(bob.container.memoryStore.sharing?.itemOrigins[mine.id] == nil)
    }

    @Test func anAnonymousShareRecordsNoOrigin() throws {
        let alice = makeParty("AliceNoOrigin")
        let bob = makeParty("BobNoOrigin")
        let item = try addItem(alice, draft("Anonymous Gift", secret: "invented-anonymous"))
        let share = try share([item.id], from: alice, to: bob, anonymously: true)
        #expect(bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "anon.pshare"))
        #expect(bob.sharing.importOpenedShare())
        #expect(bob.container.memoryStore.sharing?.itemOrigins.isEmpty == true)
    }

    @Test func anUpdateToAnItemInRecentlyDeletedBringsItBack() throws {
        let (_, bob, itemID, rotated) = try receivedThenRotated("TrashUpdate", bobKnowsAlice: true, verified: true)
        try bob.container.itemRepository.trashItem(try #require(bob.vault.items.first { $0.id == itemID }))
        bob.vault.reload()
        #expect(bob.vault.items.isEmpty)

        #expect(bob.sharing.openShare(data: rotated.binaryRepresentation, sourceName: "v2.pshare"))
        #expect(bob.sharing.preview?.plan.entries.first?.wasInTrash == true)
        #expect(bob.sharing.importOpenedShare())
        let restored = try #require(bob.vault.items.first { $0.id == itemID })
        #expect(!restored.isDeleted)
        #expect(value("password", of: restored) == "invented-v2")
    }

    @Test func aShareForSomeoneElseSaysSo() throws {
        let alice = makeParty("AliceWrong")
        let bob = makeParty("BobWrong")
        let carol = makeParty("CarolWrong")
        let item = try addItem(alice, draft("For Bob", secret: "invented-for-bob"))
        let share = try share([item.id], from: alice, to: bob)

        #expect(!carol.sharing.openShare(data: share.binaryRepresentation, sourceName: "bob.pshare"))
        #expect(carol.sharing.openErrorMessage == SharingViewModel.wrongRecipientMessage)
        #expect(!carol.sharing.openShare(text: share.armoredText))
        #expect(carol.sharing.openErrorMessage == SharingViewModel.wrongRecipientMessage)
        #expect(carol.vault.items.isEmpty)

        #expect(!carol.sharing.openShare(text: "just some text"))
        #expect(carol.sharing.openErrorMessage == SharingViewModel.notAShareMessage)
        #expect(!carol.sharing.openShare(data: Data("PSSH but not really".utf8), sourceName: "junk.pshare"))
        #expect(carol.sharing.openErrorMessage == SharingViewModel.notAShareMessage)
    }

    @Test func aLargeShareWarnsBeforeItIsCopiedAsText() throws {
        let alice = makeParty("AliceSize")
        let bob = makeParty("BobSize")
        let small = try addItem(alice, draft("Small", secret: "invented-small"))
        let large = try addItem(alice, draft(
            "Large",
            secret: "invented-large",
            notes: String(repeating: "invented filler line for a long note\n", count: 8_000)
        ))
        let bobKey = try publicKey(of: bob)
        let contact = try #require(alice.sharing.addContact(name: "Bob", keyText: bobKey))

        alice.sharing.beginShare(itemIDs: [small.id])
        alice.sharing.shareRecipientID = contact.id
        #expect(alice.sharing.sealShare())
        #expect(!alice.sharing.isShareTextLarge)
        alice.sharing.copyShareAsText()
        #expect(alice.clipboard.copied.last?.hasPrefix(SealedShareFormat.armorBeginLine) == true)

        alice.sharing.beginShare(itemIDs: [large.id])
        alice.sharing.shareRecipientID = contact.id
        #expect(alice.sharing.sealShare())
        #expect((alice.sharing.sealedShareText?.utf8.count ?? 0) > SharingViewModel.comfortableTextLength)
        #expect(alice.sharing.isShareTextLarge)

        // Changing the recipient or the signature after sealing drops the stale result.
        alice.sharing.sharesAnonymously = true
        #expect(alice.sharing.sealedShare == nil)
    }

    @Test func trashedItemsAreNeverShared() throws {
        let alice = makeParty("AliceTrash")
        let kept = try addItem(alice, draft("Kept", secret: "invented-kept"))
        let trashed = try addItem(alice, draft("Trashed", secret: "invented-trashed"))
        try alice.container.itemRepository.trashItem(trashed)
        alice.vault.reload()

        alice.sharing.beginShare(itemIDs: [kept.id, trashed.id])
        #expect(alice.sharing.shareItemIDs == [kept.id])
        #expect(alice.sharing.makeSharePayload()?.vault.items.map(\.id) == [kept.id])
    }

    // MARK: - Lock

    @Test func lockingDropsEverySharingSecretFromMemory() throws {
        let alice = makeParty("AliceLock")
        let bob = makeParty("BobLock")
        let item = try addItem(alice, draft("Locked Away", secret: "invented-locked"))
        let share = try share([item.id], from: alice, to: bob)

        // Bob has an opened share waiting; Alice is half-way through another.
        #expect(bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "pending.pshare"))
        #expect(bob.sharing.preview != nil)
        alice.sharing.beginShare(itemIDs: [item.id])
        alice.sharing.shareRecipientID = alice.sharing.contacts.first?.id
        #expect(alice.sharing.sealShare())

        for party in [alice, bob] {
            party.container.sessionManager.lock()
            #expect(party.sharing.holdsNothing)
            #expect(party.container.memoryStore.sharing == nil)
            #expect(party.sharing.contacts.isEmpty)
            #expect(party.sharing.myFingerprint == nil)
            #expect(party.vault.activeSheet == nil)
            // Locked, none of it can be reached.
            party.sharing.beginOpenSharedSecrets()
            party.sharing.beginShare(itemIDs: [item.id])
            #expect(party.vault.activeSheet == nil)
            #expect(party.sharing.ensureIdentity() == nil)
        }
    }
}
