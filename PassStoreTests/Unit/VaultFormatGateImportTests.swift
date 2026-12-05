import CryptoKit
import Foundation
import Testing
@testable import PassStore

/// Vault format v2, PR 1 (design decision 6), for the paths that write whole snapshots past the
/// item repository: restoring a backup (replace, merge, keep-both copies, legacy JSON) and opening
/// a share. A format 1 vault takes Key Pair items and templates as Generic Secrets with the same
/// values, never takes a backup's sharing key and contacts, and says so before writing. Every
/// name, value and key here is invented.
@MainActor
struct VaultFormatGateImportTests {
    private static let backupPassword = "backup-password"
    private static let publicKeyValue = "ssh-ed25519 AAAAinvented"

    // MARK: - Fixtures

    private func vault(_ container: AppContainer) -> VaultViewModel {
        let vault = VaultViewModel(container: container)
        vault.reload()
        return vault
    }

    /// A Key Pair item as a build before the gate wrote one: through a repository with no session.
    @discardableResult
    private func keyPairItem(in container: AppContainer, id: UUID? = nil, title: String = "Old deploy key") throws -> SecretItemEntity {
        let vault = vault(container)
        var draft = vault.newItemDraft(template: vault.defaultTemplate(for: .keyPair))
        draft.id = id
        draft.title = title
        if let index = draft.fieldDrafts.firstIndex(where: { $0.key == KeyPairItemFields.publicKey }) {
            draft.fieldDrafts[index].value = Self.publicKeyValue
        }
        return try SecretItemRepository(store: container.memoryStore) { .unrestricted }.saveItem(draft)
    }

    private func plainItem(in container: AppContainer, title: String) throws {
        var draft = vault(container).newItemDraft()
        draft.title = title
        _ = try container.itemRepository.saveItem(draft)
    }

    @discardableResult
    private func sharingState(in container: AppContainer, contactName: String) throws -> SharingIdentity {
        let service = SecretSharingService()
        let identity = try service.makeIdentity()
        let contact = SharingContact(name: contactName, publicKey: try service.makeIdentity().publicIdentity)
        container.memoryStore.sharing = VaultSharingState(identity: identity, contacts: [contact])
        try container.memoryStore.persist()
        return identity
    }

    private struct Backup {
        let data: Data
        let keyPairID: UUID
    }

    /// A backup holding a Key Pair item, a Key Pair template, a plain item, and a sharing key with
    /// one contact: what a format 2 vault's backup can carry.
    private func backup() throws -> Backup {
        let source = FormatTestContainers.formatV1("GateImport-Source-\(UUID().uuidString)")
        let keyPair = try keyPairItem(in: source)
        try plainItem(in: source, title: "Plain secret")
        _ = try TemplateRepository(store: source.memoryStore) { .unrestricted }.saveTemplate(
            TemplateDraft(id: nil, name: "Server keys", itemType: .keyPair, fieldDefinitions: [])
        )
        try sharingState(in: source, contactName: "Backup Contact")
        let data = try source.exportService.exportFullBackupSynchronously(
            backup: ExportedBackupPayload(
                vault: source.memoryStore.makeSnapshot(),
                settings: source.settings.makeSettingsSnapshot()
            ),
            password: Self.backupPassword
        )
        return Backup(data: data, keyPairID: keyPair.id)
    }

    private func stage(_ data: Data, password: String = backupPassword, in vault: VaultViewModel) async throws -> ImportPreview {
        vault.stageImport(data: data, fileName: "backup.pstore")
        #expect(await vault.prepareImport(password: password))
        return try #require(vault.importPreview)
    }

    private func item(_ container: AppContainer, titled title: String) throws -> SecretItemEntity {
        try #require(container.memoryStore.items.first { $0.title == title })
    }

    private func publicKey(of item: SecretItemEntity) -> String? {
        item.fields.first { $0.fieldKey == KeyPairItemFields.publicKey }?.plainValue
    }

    private func hasNoKeyPairs(_ container: AppContainer) -> Bool {
        !container.memoryStore.items.contains { $0.type == .keyPair }
            && !container.memoryStore.customTemplates.contains { $0.itemType == .keyPair }
    }

    // MARK: - Backups

    @Test func replacingAFormat1VaultRestoresKeyPairsAsGenericSecretsAndKeepsItsOwnSharing() async throws {
        let backup = try backup()
        let target = FormatTestContainers.formatV1("GateImport-Replace")
        let ownIdentity = try sharingState(in: target, contactName: "Own Contact")
        try plainItem(in: target, title: "Discarded")
        let vault = vault(target)

        let preview = try await stage(backup.data, in: vault)
        #expect(preview.formatAdjustment.notice(for: .replace) ==
            "1 Key Pair item will be restored as a Generic Secret, 1 Key Pair template will be restored as a "
            + "Generic Secret template and the backup’s sharing key and 1 contact are left out, because this vault "
            + "is still in the PassStore 1 format. Restoring this backup again after the vault is upgraded brings "
            + "everything back as it is in the backup.")
        #expect(vault.applyStagedImport(mode: .replace) != nil)

        let restored = try item(target, titled: "Old deploy key")
        #expect(restored.id == backup.keyPairID)
        #expect(restored.type == .generic)
        #expect(publicKey(of: restored) == Self.publicKeyValue)
        // The built-in Key Pair template belongs to the type it no longer has.
        #expect(restored.template == nil)
        #expect(target.memoryStore.customTemplates.map(\.itemType) == [.generic])
        #expect(hasNoKeyPairs(target))
        #expect(Set(target.memoryStore.items.map(\.title)) == ["Old deploy key", "Plain secret"])
        // The vault keeps its own sharing key and contact.
        #expect(target.memoryStore.sharing?.identity?.publicIdentity == ownIdentity.publicIdentity)
        #expect(target.memoryStore.sharing?.contacts.map(\.name) == ["Own Contact"])

        // A format 2 vault takes the backup as it is, so its preview has nothing to say.
        let format2 = FormatTestContainers.formatV2("GateImport-Format2")
        let format2Preview = try await stage(backup.data, in: VaultViewModel(container: format2))
        #expect(format2Preview.formatAdjustment == ImportFormatAdjustment())
        #expect(format2Preview.formatAdjustment.notice(for: .replace) == nil)
    }

    @Test func replacingAFormat1VaultWithoutSharingDoesNotTakeTheBackups() async throws {
        let backup = try backup()
        let target = FormatTestContainers.formatV1("GateImport-ReplaceNoSharing")
        let vault = vault(target)
        _ = try await stage(backup.data, in: vault)
        #expect(vault.applyStagedImport(mode: .replace) != nil)
        #expect(target.memoryStore.sharing == nil)
        #expect(hasNoKeyPairs(target))
    }

    @Test func mergingIntoAFormat1VaultRestoresKeyPairsAsGenericSecretsOnce() async throws {
        let backup = try backup()
        let target = FormatTestContainers.formatV1("GateImport-Merge")
        try plainItem(in: target, title: "Kept")
        let vault = vault(target)

        let preview = try await stage(backup.data, in: vault)
        // A merge never takes a backup's sharing data, so it does not mention it.
        let notice = try #require(preview.formatAdjustment.notice(for: .merge))
        #expect(notice.hasPrefix("1 Key Pair item will be restored as a Generic Secret and 1 Key Pair template"))
        #expect(!notice.contains("sharing"))
        let outcome = try #require(vault.applyStagedImport(mode: .merge))
        #expect(outcome.addedItems == 2)

        let restored = try item(target, titled: "Old deploy key")
        #expect(restored.type == .generic)
        #expect(publicKey(of: restored) == Self.publicKeyValue)
        #expect(hasNoKeyPairs(target))
        #expect(target.memoryStore.sharing == nil)

        // The same backup again finds everything already here, Generic Secret included.
        let again = try await stage(backup.data, in: vault)
        #expect(again.identicalItemCount == 2)
        #expect(again.formatAdjustment.notice(for: .merge) == nil)
        let second = try #require(vault.applyStagedImport(mode: .merge))
        #expect(second.addedItems == 0)
        #expect(target.memoryStore.items.count == 3)
    }

    @Test func aKeepBothCopyInAFormat1VaultIsAGenericSecret() async throws {
        let backup = try backup()
        let target = FormatTestContainers.formatV1("GateImport-KeepBoth")
        // The vault already holds this Key Pair item, from before the gate, with other contents.
        try keyPairItem(in: target, id: backup.keyPairID, title: "Local deploy key")
        let vault = vault(target)

        let preview = try await stage(backup.data, in: vault)
        #expect(preview.conflictingItemCount == 1)
        #expect(preview.formatAdjustment.notice(for: .merge)?.hasPrefix("1 Key Pair item will be restored") == true)
        #expect(vault.applyStagedImport(mode: .merge) != nil)

        let copy = try item(target, titled: "Old deploy key (imported)")
        #expect(copy.type == .generic)
        #expect(publicKey(of: copy) == Self.publicKeyValue)
        // What the vault already held stays as it was.
        let local = try item(target, titled: "Local deploy key")
        #expect(local.id == backup.keyPairID && local.type == .keyPair)
        #expect(target.memoryStore.items.filter { $0.type == .keyPair }.count == 1)

        // Restoring it again adds no second copy.
        _ = try await stage(backup.data, in: vault)
        #expect(vault.applyStagedImport(mode: .merge)?.addedItems == 0)
    }

    // MARK: - Legacy JSON exports

    private func legacyKeyPairPayload() -> ExportedItemPayload {
        ExportedItemPayload(
            id: UUID(),
            workspaceName: nil,
            title: "Legacy deploy key",
            type: SecretItemType.keyPair.title,
            environment: EnvironmentKind.dev.title,
            notes: "",
            tags: [],
            isFavorite: false,
            createdAt: .now,
            updatedAt: .now,
            fields: [
                ExportedFieldPayload(
                    key: KeyPairItemFields.publicKey,
                    label: "Public Key",
                    value: Self.publicKeyValue,
                    kind: FieldKind.multiline.rawValue,
                    isSensitive: false
                )
            ]
        )
    }

    private func encryptedLegacyExport(_ items: [ExportedItemPayload]) throws -> Data {
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        var vaultKey = crypto.generateVaultKey()
        defer { VaultCryptoService.overwrite(&vaultKey) }
        let wrappedKey = try crypto.wrapVaultKey(vaultKey, password: Self.backupPassword)
        let sealed = try AES.GCM.seal(try JSONEncoder().encode(items), using: SymmetricKey(data: vaultKey))
        let payload = VaultEnvelope(
            version: 1,
            nonce: Data(sealed.nonce).base64EncodedString(),
            ciphertext: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString(),
            createdAt: .now
        )
        return try JSONEncoder().encode(EncryptedExportEnvelope(version: 2, kdf: wrappedKey, payload: payload, createdAt: .now))
    }

    @Test(arguments: [ImportPreview.Mode.replace, .merge])
    func aLegacyKeyPairEntryArrivesInAFormat1VaultAsAGenericSecret(mode: ImportPreview.Mode) async throws {
        let data = try encryptedLegacyExport([legacyKeyPairPayload()])
        let target = FormatTestContainers.formatV1("GateImport-Legacy-\(mode.rawValue)")
        let vault = vault(target)

        let preview = try await stage(data, in: vault)
        #expect(preview.formatAdjustment.notice(for: mode)?.hasPrefix("1 Key Pair item will be restored as a Generic Secret, because") == true)
        #expect(vault.applyStagedImport(mode: mode) != nil)

        let restored = try item(target, titled: "Legacy deploy key")
        #expect(restored.type == .generic)
        #expect(publicKey(of: restored) == Self.publicKeyValue)
        #expect(hasNoKeyPairs(target))
    }

    // MARK: - Shares

    /// Alice shares a Key Pair item with Bob. Both vaults are format 1 with the gate open, because
    /// importing into a format 2 vault needs its rollback copy (vault format v2 PR 7).
    private func openedKeyPairShare() throws -> (bob: AppContainer, bobVault: VaultViewModel) {
        let alice = FormatTestContainers.formatV1("GateImport-Alice")
        alice.featureGate.treatsFormat1AsFormat2ForTesting = true
        let bob = FormatTestContainers.formatV1("GateImport-Bob")
        bob.featureGate.treatsFormat1AsFormat2ForTesting = true
        let aliceVault = vault(alice)
        let bobVault = vault(bob)

        let item = try alice.itemRepository.saveItem({
            var draft = aliceVault.newItemDraft(template: aliceVault.defaultTemplate(for: .keyPair))
            draft.title = "Shared deploy key"
            return draft
        }())
        aliceVault.reload()
        let bobKey = try #require(bobVault.sharing.ensureIdentity()).publicIdentity.text
        let contact = try #require(aliceVault.sharing.addContact(name: "Bob", keyText: bobKey))
        aliceVault.sharing.beginShare(itemIDs: [item.id])
        aliceVault.sharing.shareRecipientID = contact.id
        #expect(aliceVault.sharing.sealShare())
        let share = try #require(aliceVault.sharing.sealedShare)

        #expect(bobVault.sharing.openShare(data: share.binaryRepresentation, sourceName: "from-alice.pshare"))
        #expect(bobVault.sharing.preview?.plan.needsKeyPairs == true)
        return (bob, bobVault)
    }

    @Test func aShareIsImportedOnlyWhereTheVaultAllowsIt() throws {
        let (bob, bobVault) = try openedKeyPairShare()
        // The share was opened; then the vault turns out to be format 1 after all.
        bob.featureGate.treatsFormat1AsFormat2ForTesting = false

        #expect(!bobVault.sharing.importOpenedShare())
        #expect(bobVault.alertTitle == "Sharing Needs the New Vault Format")
        #expect(!bob.memoryStore.items.contains { $0.title == "Shared deploy key" })

        // Where the vault allows it, the same share is imported, Key Pair and all.
        bob.featureGate.treatsFormat1AsFormat2ForTesting = true
        #expect(bobVault.sharing.importOpenedShare())
        #expect(bob.memoryStore.items.first { $0.title == "Shared deploy key" }?.type == .keyPair)
    }
}
