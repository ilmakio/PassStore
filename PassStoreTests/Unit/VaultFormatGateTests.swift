import Foundation
import Testing
@testable import PassStore

/// Vault format v2, PR 1 (design decision 6): while a vault is still format 1, which PassStore 1.x
/// also opens and rewrites, the features whose data 1.x would lose — sharing and Key Pair items —
/// are off, with the reason shown where the owner looks for them. What a vault already holds stays
/// visible. Every name, value and key here is invented.
@MainActor
struct VaultFormatGateTests {

    // MARK: - Fixtures

    @MainActor
    private struct Fixture {
        let container: AppContainer
        let vault: VaultViewModel
        var sharing: SharingViewModel { vault.sharing }
    }

    private final class Clipboard {
        var copied: [String] = []
    }

    private func fixture(_ container: AppContainer, clipboard: Clipboard? = nil) -> Fixture {
        let vault = VaultViewModel(container: container)
        vault.reload()
        if let clipboard {
            vault.sharing.writeToPasteboard = { clipboard.copied.append($0) }
        } else {
            vault.sharing.writeToPasteboard = { _ in Issue.record("Nothing should reach the clipboard") }
        }
        return Fixture(container: container, vault: vault)
    }

    private func formatV1(_ label: String = #function) -> Fixture {
        fixture(FormatTestContainers.formatV1("Gate-\(label)"))
    }

    private func formatV2(_ label: String = #function) -> Fixture {
        fixture(FormatTestContainers.formatV2("Gate-\(label)"))
    }

    private func keyPairDraft(_ vault: VaultViewModel, title: String = "Deploy key") -> SecretItemDraft {
        var draft = vault.newItemDraft(template: vault.defaultTemplate(for: .keyPair))
        draft.title = title
        if let index = draft.fieldDrafts.firstIndex(where: { $0.key == KeyPairItemFields.publicKey }) {
            draft.fieldDrafts[index].value = "ssh-ed25519 AAAAinvented"
        }
        return draft
    }

    /// A Key Pair item written the way a build before this gate wrote one into a format 1 vault:
    /// straight through a repository with no session, so no restriction.
    @discardableResult
    private func legacyKeyPairItem(in fixture: Fixture) throws -> SecretItemEntity {
        let unrestricted = SecretItemRepository(store: fixture.container.memoryStore) { .unrestricted }
        let item = try unrestricted.saveItem(keyPairDraft(fixture.vault, title: "Old deploy key"))
        fixture.vault.reload()
        return item
    }

    /// Sharing state as a build before this gate left it in a format 1 vault.
    private func legacySharingState(in fixture: Fixture) throws -> (identity: SharingIdentity, contact: SharingContact) {
        let service = SecretSharingService()
        let identity = try service.makeIdentity()
        let contact = SharingContact(name: "Invented Contact", publicKey: try service.makeIdentity().publicIdentity)
        fixture.container.memoryStore.sharing = VaultSharingState(identity: identity, contacts: [contact])
        try fixture.container.memoryStore.persist()
        fixture.vault.reload()
        return (identity, contact)
    }

    private func titles(_ fixture: Fixture) -> Set<String> {
        Set(fixture.container.memoryStore.items.map(\.title))
    }

    // MARK: - The rule

    @Test func onlyAWritableFormat2VaultAllowsTheFeatures() {
        let format1 = VaultCapabilities(format: .format1, access: .readWrite)
        let format2 = VaultCapabilities(format: .format2, access: .readWrite)
        let readOnly = VaultCapabilities(format: .format2, access: .readOnly(featureName: "a future feature", minimumAppVersion: "9.0"))
        let locked = VaultCapabilities(format: nil, access: .readWrite)

        for feature in VaultFormatFeature.allCases {
            #expect(format1.availability(of: feature) == .needsFormatUpgrade)
            #expect(format2.availability(of: feature) == .available)
            #expect(readOnly.availability(of: feature) == .readOnly(featureName: "a future feature", minimumAppVersion: "9.0"))
            #expect(locked.availability(of: feature) == .locked)
            #expect(format2.supports(feature))
            #expect(!format1.supports(feature) && !readOnly.supports(feature) && !locked.supports(feature))
            #expect(format2.unavailableNotice(for: feature) == nil)
            #expect(throws: VaultFeatureUnavailableError.self) { try format1.require(feature) }
        }
        // Types PassStore 1.x knows are never held back.
        for type in SecretItemType.allCases where type != .keyPair {
            #expect(format1.allowsCreating(type))
        }
        #expect(!format1.allowsCreating(.keyPair))
        #expect(format2.allowsCreating(.keyPair))
    }

    @Test func theExplanationNamesTheUpgradeAndWhatPassStore1WouldLose() throws {
        let format1 = VaultCapabilities(format: .format1, access: .readWrite)
        let sharing = try #require(format1.unavailableNotice(for: .sharing))
        // Describes the state: there is nothing to upgrade with yet.
        #expect(sharing.title == "Sharing Needs the New Vault Format")
        #expect(sharing.localizedDescription.hasPrefix("Sharing is available once this vault is upgraded to the PassStore 2 format."))
        #expect(sharing.localizedDescription.contains("delete your sharing key and contacts"))
        #expect(sharing.reason == "Sharing is available once this vault is upgraded to the PassStore 2 format.")
        let keyPairs = try #require(format1.unavailableNotice(for: .keyPairs))
        #expect(keyPairs.title == "Key Pairs Need the New Vault Format")
        #expect(keyPairs.localizedDescription.hasPrefix("Key Pairs are available once"))
        #expect(keyPairs.localizedDescription.contains("Generic Secrets"))
        for notice in [sharing, keyPairs] {
            #expect(!notice.title.contains("Upgrade") && !notice.localizedDescription.contains("Upgrade"))
        }
    }

    @Test func theSessionReportsTheFormatOfTheOpenVault() {
        let format1 = FormatTestContainers.formatV1("Gate-SessionFormat1")
        #expect(format1.sessionManager.capabilities == VaultCapabilities(format: .format1, access: .readWrite))
        let format2 = FormatTestContainers.formatV2("Gate-SessionFormat2")
        #expect(format2.sessionManager.capabilities == VaultCapabilities(format: .format2, access: .readWrite))

        format1.sessionManager.lock()
        #expect(format1.sessionManager.capabilities.format == nil)
        format2.sessionManager.lock()
        #expect(format2.sessionManager.capabilities.format == nil)
    }

    // MARK: - Key Pair items

    @Test func aFormat1VaultRefusesANewKeyPairItemWhicheverWayItIsCreated() throws {
        let fixture = formatV1()
        let draft = keyPairDraft(fixture.vault)

        let error = #expect(throws: VaultFeatureUnavailableError.self) {
            try fixture.container.itemRepository.saveItem(draft)
        }
        #expect(error?.feature == .keyPairs)
        #expect(error?.availability == .needsFormatUpgrade)
        // Through the view model the owner is told why, and nothing is written.
        #expect(fixture.vault.saveNewItem(draft, linkingTo: nil, parsedIntoFields: false) == nil)
        #expect(fixture.vault.alertMessage?.contains("upgraded to the PassStore 2 format") == true)
        #expect(titles(fixture).isEmpty)
    }

    @Test func aFormat1VaultRefusesTurningAnItemIntoAKeyPair() throws {
        let fixture = formatV1()
        var draft = fixture.vault.newItemDraft()
        draft.title = "Plain secret"
        let item = try fixture.container.itemRepository.saveItem(draft)
        fixture.vault.reload()

        var change = fixture.vault.draft(forItemID: item.id)
        fixture.vault.applyItemTypeChange(to: &change, newType: .keyPair)
        #expect(throws: VaultFeatureUnavailableError.self) {
            try fixture.container.itemRepository.saveItem(change)
        }
        #expect(fixture.container.memoryStore.items.first?.type == .generic)
    }

    @Test func aKeyPairItemAlreadyInAFormat1VaultStaysVisibleAndEditableButIsNotCopied() throws {
        let fixture = formatV1()
        let item = try legacyKeyPairItem(in: fixture)
        #expect(fixture.vault.items.contains { $0.id == item.id && $0.type == .keyPair })

        // Editing it creates nothing new, so it is allowed.
        var edit = fixture.vault.draft(forItemID: item.id)
        edit.title = "Old deploy key, renamed"
        _ = try fixture.container.itemRepository.saveItem(edit)
        #expect(titles(fixture) == ["Old deploy key, renamed"])
        #expect(fixture.container.memoryStore.items.first?.type == .keyPair)

        // A duplicate would be a new Key Pair item.
        #expect(throws: VaultFeatureUnavailableError.self) {
            try fixture.container.itemRepository.duplicateItem(item)
        }
        #expect(fixture.container.memoryStore.items.count == 1)

        // Turning it into a type PassStore 1.x knows is fine.
        var retype = fixture.vault.draft(forItemID: item.id)
        retype.type = .generic
        _ = try fixture.container.itemRepository.saveItem(retype)
        #expect(fixture.container.memoryStore.items.first?.type == .generic)
    }

    @Test func generateKeyPairExplainsInsteadOfOpeningOnAFormat1Vault() {
        let fixture = formatV1()
        // Left enabled, so choosing it can say why.
        #expect(fixture.vault.canGenerateKeyPair)
        fixture.vault.beginKeyPairGeneration()
        #expect(fixture.vault.activeSheet == nil)
        #expect(fixture.vault.alertTitle == "Key Pairs Need the New Vault Format")

        let format2 = formatV2()
        format2.vault.beginKeyPairGeneration()
        #expect(format2.vault.activeSheet?.id == VaultSheet.newKeyPair.id)
        #expect(format2.vault.alertTitle == nil)
    }

    @Test func aReadOnlySessionSaysItIsReadOnly() {
        let container = FormatTestContainers.formatV1("Gate-ReadOnly")
        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(
            FormatTestContainers.password,
            access: .readOnly(featureName: "a future feature", minimumAppVersion: "9.0")
        ))
        let fixture = fixture(container)
        fixture.vault.beginKeyPairGeneration()
        #expect(fixture.vault.activeSheet == nil)
        #expect(fixture.vault.alertTitle == "This Vault Is Read-Only")

        fixture.vault.alertTitle = nil
        fixture.sharing.beginOpenSharedSecrets()
        #expect(fixture.vault.activeSheet == nil)
        #expect(fixture.vault.alertTitle == "This Vault Is Read-Only")
    }

    @Test func theItemTypeMenuListsKeyPairAsUnavailableOnAFormat1Vault() throws {
        let fixture = formatV1()
        let keyPairTemplate = try #require(fixture.vault.defaultTemplate(for: .keyPair))
        let newDraft = fixture.vault.newItemDraft()

        let offered = fixture.vault.offeredTemplates(fixture.vault.templates, for: newDraft)
        #expect(!offered.contains { $0.id == keyPairTemplate.id })
        #expect(offered.count == fixture.vault.templates.count - 1)
        let groups = fixture.vault.unavailableTemplateGroups(for: newDraft)
        #expect(groups.map(\.notice.feature) == [.keyPairs])
        #expect(groups.first?.notice.title == "Key Pairs Need the New Vault Format")
        #expect(groups.first?.templates.map(\.id) == [keyPairTemplate.id])

        // An item that already is a Key Pair keeps the choice.
        let legacy = try legacyKeyPairItem(in: fixture)
        let legacyDraft = fixture.vault.draft(forItemID: legacy.id)
        #expect(fixture.vault.offeredTemplates(fixture.vault.templates, for: legacyDraft).contains { $0.id == keyPairTemplate.id })
        #expect(fixture.vault.unavailableTemplateGroups(for: legacyDraft).isEmpty)

        // Format 2 offers everything.
        let format2 = formatV2()
        #expect(format2.vault.offeredTemplates(format2.vault.templates, for: format2.vault.newItemDraft()).count == format2.vault.templates.count)
        #expect(format2.vault.unavailableTemplateGroups(for: format2.vault.newItemDraft()).isEmpty)
    }

    @Test func aCustomTemplateCannotBeSetToKeyPairOnAFormat1Vault() throws {
        let fixture = formatV1()
        let newTemplate = TemplateDraft(id: nil, name: "Mine", itemType: .generic, fieldDefinitions: [])
        let offered = fixture.vault.selectableTemplateItemTypes(for: newTemplate)
        #expect(!offered.contains(.keyPair))
        #expect(offered.count == SecretItemType.allCases.count - 1)

        // A saved Key Pair template, from before the gate, keeps its type.
        let saved = try TemplateRepository(store: fixture.container.memoryStore) { .unrestricted }.saveTemplate(
            TemplateDraft(id: nil, name: "Old keys", itemType: .keyPair, fieldDefinitions: [])
        )
        fixture.vault.reload()
        let editing = TemplateDraft(id: saved.id, name: saved.name, itemType: .keyPair, fieldDefinitions: [])
        #expect(fixture.vault.selectableTemplateItemTypes(for: editing).contains(.keyPair))

        let format2 = formatV2()
        #expect(format2.vault.selectableTemplateItemTypes(for: newTemplate) == SecretItemType.allCases)
    }

    @Test func aFormat1VaultRefusesANewKeyPairTemplateWhicheverWayItIsMade() throws {
        let fixture = formatV1()
        let repository = fixture.container.templateRepository

        // New.
        #expect(throws: VaultFeatureUnavailableError.self) {
            try repository.saveTemplate(TemplateDraft(id: nil, name: "Mine", itemType: .keyPair, fieldDefinitions: []))
        }
        // A duplicate of the built-in Key Pair template, as Settings → Templates makes one. The
        // alert gives the gate's reason, not a failed save.
        let builtIn = try #require(fixture.vault.defaultTemplate(for: .keyPair))
        var duplicate = fixture.vault.draftForTemplate(builtIn)
        duplicate.id = nil
        duplicate.name = "\(builtIn.name) Copy"
        #expect(fixture.vault.saveTemplate(duplicate) == nil)
        #expect(fixture.vault.alertTitle == "Key Pairs Need the New Vault Format")
        // A type change.
        let generic = try repository.saveTemplate(TemplateDraft(id: nil, name: "Plain", itemType: .generic, fieldDefinitions: []))
        #expect(throws: VaultFeatureUnavailableError.self) {
            try repository.saveTemplate(TemplateDraft(id: generic.id, name: "Plain", itemType: .keyPair, fieldDefinitions: []))
        }
        #expect(fixture.container.memoryStore.customTemplates.map(\.itemType) == [.generic])

        // A Key Pair template from before the gate stays editable.
        let legacy = try TemplateRepository(store: fixture.container.memoryStore) { .unrestricted }.saveTemplate(
            TemplateDraft(id: nil, name: "Old keys", itemType: .keyPair, fieldDefinitions: [])
        )
        let renamed = try repository.saveTemplate(TemplateDraft(id: legacy.id, name: "Old keys, renamed", itemType: .keyPair, fieldDefinitions: []))
        #expect(renamed.itemType == .keyPair)

        // Format 2 allows all of it.
        let format2 = formatV2()
        _ = try format2.container.templateRepository.saveTemplate(TemplateDraft(id: nil, name: "Mine", itemType: .keyPair, fieldDefinitions: []))
    }

    // MARK: - Sharing

    @Test func aFormat1VaultNeverCreatesASharingKey() {
        let fixture = formatV1()
        #expect(!fixture.sharing.isAvailable)
        #expect(fixture.sharing.unavailableNotice?.title == "Sharing Needs the New Vault Format")

        // What Settings calls when the key sheet appears: quietly nothing, not an error.
        #expect(fixture.sharing.ensureIdentity() == nil)
        #expect(fixture.vault.alertTitle == nil)
        #expect(fixture.container.memoryStore.sharing == nil)

        fixture.sharing.copyMyPublicKey()
        #expect(fixture.vault.alertTitle == "Sharing Needs the New Vault Format")
        fixture.vault.alertTitle = nil
        #expect(fixture.sharing.myPublicKeyFileData() == nil)
        #expect(fixture.vault.alertTitle == "Sharing Needs the New Vault Format")
        #expect(fixture.container.memoryStore.sharing == nil)
    }

    @Test func shareAndOpenExplainInsteadOfOpeningOnAFormat1Vault() throws {
        let fixture = formatV1()
        var draft = fixture.vault.newItemDraft()
        draft.title = "Plain secret"
        let item = try fixture.container.itemRepository.saveItem(draft)
        fixture.vault.reload()

        fixture.sharing.beginShare(itemIDs: [item.id])
        #expect(fixture.vault.activeSheet == nil)
        #expect(fixture.vault.alertTitle == "Sharing Needs the New Vault Format")

        fixture.vault.alertTitle = nil
        fixture.sharing.beginOpenSharedSecrets()
        #expect(fixture.vault.activeSheet == nil)
        #expect(fixture.vault.alertTitle == "Sharing Needs the New Vault Format")
        #expect(fixture.container.memoryStore.sharing == nil)
    }

    @Test func aFormat1VaultRefusesNewContacts() throws {
        let fixture = formatV1()
        let someone = try SecretSharingService().makeIdentity().publicIdentity.text
        #expect(fixture.sharing.addContact(name: "Invented Contact", keyText: someone) == nil)
        #expect(fixture.sharing.contacts.isEmpty)
        #expect(fixture.container.memoryStore.sharing == nil)
        #expect(fixture.vault.alertMessage?.contains("upgraded to the PassStore 2 format") == true)
    }

    @Test func sharingDataAlreadyInAFormat1VaultStaysVisibleButUnchanged() throws {
        let fixture = formatV1()
        let (identity, contact) = try legacySharingState(in: fixture)

        // Visible, as Settings shows it.
        #expect(fixture.sharing.hasIdentity)
        #expect(fixture.sharing.myFingerprint == identity.publicIdentity.fingerprint.displayString)
        #expect(fixture.sharing.contacts.map(\.id) == [contact.id])

        // Not used, and nothing added or trusted.
        #expect(fixture.sharing.ensureIdentity() == nil)
        fixture.sharing.setVerified(true, contactID: contact.id)
        #expect(!fixture.sharing.resetIdentity())
        let newKey = try SecretSharingService().makeIdentity().publicIdentity.text
        #expect(!fixture.sharing.replaceKey(ofContact: contact.id, with: newKey))
        #expect(fixture.container.memoryStore.sharing?.contacts.map(\.isVerified) == [false])
        #expect(fixture.container.memoryStore.sharing?.contacts.map(\.publicKeyText) == [contact.publicKeyText])
        #expect(fixture.container.memoryStore.sharing?.identity?.publicIdentity == identity.publicIdentity)
    }

    /// Taking data away loses nothing PassStore 1.x would keep, so a format 1 vault may do it.
    @Test func aFormat1VaultMayRemoveContactsAndTheirVerification() throws {
        let fixture = formatV1()
        let service = SecretSharingService()
        let kept = SharingContact(name: "Kept Contact", publicKey: try service.makeIdentity().publicIdentity, isVerified: true)
        let removed = SharingContact(name: "Removed Contact", publicKey: try service.makeIdentity().publicIdentity)
        fixture.container.memoryStore.sharing = VaultSharingState(identity: try service.makeIdentity(), contacts: [kept, removed])
        try fixture.container.memoryStore.persist()
        fixture.vault.reload()
        #expect(fixture.sharing.canRemoveSharingData)

        fixture.sharing.setVerified(false, contactID: kept.id)
        fixture.sharing.removeContact(removed.id)
        #expect(fixture.vault.alertTitle == nil)
        #expect(fixture.container.memoryStore.sharing?.contacts.map(\.id) == [kept.id])
        #expect(fixture.container.memoryStore.sharing?.contacts.map(\.isVerified) == [false])
        #expect(fixture.sharing.contacts.map(\.id) == [kept.id])
    }

    @Test func aReadOnlySessionRemovesNoContact() throws {
        let container = FormatTestContainers.formatV1("Gate-ReadOnlyRemoval")
        let service = SecretSharingService()
        let contact = SharingContact(name: "Invented Contact", publicKey: try service.makeIdentity().publicIdentity, isVerified: true)
        container.memoryStore.sharing = VaultSharingState(identity: try service.makeIdentity(), contacts: [contact])
        try container.memoryStore.persist()
        container.sessionManager.lock()
        #expect(container.sessionManager.unlockWithPasswordSynchronously(
            FormatTestContainers.password,
            access: .readOnly(featureName: "a future feature", minimumAppVersion: "9.0")
        ))
        let fixture = fixture(container)
        #expect(!fixture.sharing.canRemoveSharingData)

        fixture.sharing.setVerified(false, contactID: contact.id)
        fixture.sharing.removeContact(contact.id)
        #expect(fixture.container.memoryStore.sharing?.contacts.map(\.isVerified) == [true])
        #expect(fixture.vault.alertMessage?.contains("update PassStore to make changes") == true)
    }

    @Test func resettingTheSharingKeyOnAFormat1VaultExplainsBeforeMakingKeys() throws {
        let fixture = formatV1()
        let (identity, _) = try legacySharingState(in: fixture)
        #expect(!fixture.sharing.resetIdentity())
        // The gate's reason, not a failed save of keys made for nothing.
        #expect(fixture.vault.alertTitle == "Sharing Needs the New Vault Format")
        #expect(fixture.container.memoryStore.sharing?.identity?.publicIdentity == identity.publicIdentity)
    }

    @Test func theSharingNoteWarnsAboutLosingOnlyWhatTheVaultHolds() throws {
        let empty = formatV1()
        #expect(empty.sharing.unavailableNoteText == "Sharing is available once this vault is upgraded to the PassStore 2 format.")

        let holding = formatV1()
        try legacySharingState(in: holding)
        let text = try #require(holding.sharing.unavailableNoteText)
        #expect(text.contains("delete your sharing key and contacts"))

        let format2 = formatV2()
        #expect(format2.sharing.unavailableNoteText == nil)
    }

    @Test func sharingWorksBetweenTwoFormat2Vaults() throws {
        let alice = formatV2("Alice")
        let bob = formatV2("Bob")
        #expect(alice.sharing.isAvailable && alice.sharing.unavailableNotice == nil)
        let bobKey = try #require(bob.sharing.ensureIdentity()).publicIdentity.text
        #expect(bob.container.memoryStore.sharing?.identity != nil)

        var draft = alice.vault.newItemDraft()
        draft.title = "Shared secret"
        let item = try alice.container.itemRepository.saveItem(draft)
        alice.vault.reload()
        let contact = try #require(alice.sharing.addContact(name: "Bob", keyText: bobKey))
        alice.sharing.beginShare(itemIDs: [item.id])
        #expect(alice.vault.activeSheet?.id == VaultSheet.shareItems.id)
        alice.sharing.shareRecipientID = contact.id
        #expect(alice.sharing.sealShare())
        let share = try #require(alice.sharing.sealedShare)

        bob.sharing.beginOpenSharedSecrets()
        #expect(bob.vault.activeSheet?.id == VaultSheet.openSharedSecrets.id)
        #expect(bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "from-alice.pshare"))
        #expect(bob.sharing.preview?.summary.itemCount == 1)
        #expect(bob.vault.alertTitle == nil && alice.vault.alertTitle == nil)
    }

    /// `openShare` has no check of its own: without a sharing key it cannot open anything.
    @Test func aShareAddressedToAFormat1VaultIsNotOpened() throws {
        // The sender is on format 2; the recipient's format 1 vault holds a key from before the gate.
        let alice = formatV2("Alice")
        let bob = formatV1("Bob")
        let (bobIdentity, _) = try legacySharingState(in: bob)
        var draft = alice.vault.newItemDraft()
        draft.title = "Shared secret"
        let item = try alice.container.itemRepository.saveItem(draft)
        alice.vault.reload()
        let contact = try #require(alice.sharing.addContact(name: "Bob", keyText: bobIdentity.publicIdentity.text))
        alice.sharing.beginShare(itemIDs: [item.id])
        alice.sharing.shareRecipientID = contact.id
        #expect(alice.sharing.sealShare())
        let share = try #require(alice.sharing.sealedShare)

        #expect(!bob.sharing.openShare(data: share.binaryRepresentation, sourceName: "from-alice.pshare"))
        #expect(bob.sharing.preview == nil)
        #expect(bob.vault.activeSheet == nil)
        #expect(!titles(bob).contains("Shared secret"))
    }
}
