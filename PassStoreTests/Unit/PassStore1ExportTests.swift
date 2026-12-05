import Foundation
import Testing
@testable import PassStore

/// Vault format v2, PR 9: format 2 is written by default, and "Export for PassStore 1.x…" writes a
/// backup PassStore 1.4 restores (design §7.4, "Downgrade"): Key Pair items and templates become
/// Generic Secrets with the same values, the sharing key and contacts are left out, and the sheet
/// says so before the export. Every name, value and key here is invented.
@MainActor
struct PassStore1ExportTests {
    private static let backupPassword = "backup-password"
    private static let publicKeyValue = "ssh-ed25519 AAAAinvented"
    private static let privateKeyValue = "-----BEGIN OPENSSH PRIVATE KEY-----\ninvented\n-----END OPENSSH PRIVATE KEY-----"
    /// Every `typeRawValue` PassStore 1.4.0 knows (tag `v1.4.0`, `SecretItemType`).
    private static let passStore140Types: Set<String> = [
        "generic", "envGroup", "database", "apiCredential", "s3Compatible",
        "serverSSH", "websiteService", "savedCommand", "customTemplate",
    ]

    private func vault(_ container: AppContainer) -> VaultViewModel {
        let vault = VaultViewModel(container: container)
        vault.reload()
        return vault
    }

    /// A format 2 vault with a Key Pair item, a Key Pair template, a plain item, and a sharing key
    /// with two contacts.
    private func sourceVault() throws -> AppContainer {
        let container = FormatTestContainers.formatV2("PassStore1Export-\(UUID().uuidString)")
        let vault = vault(container)
        var keyPair = vault.newItemDraft(template: vault.defaultTemplate(for: .keyPair))
        keyPair.title = "Deploy key"
        for (key, value) in [(KeyPairItemFields.publicKey, Self.publicKeyValue), (KeyPairItemFields.privateKey, Self.privateKeyValue)] {
            if let index = keyPair.fieldDrafts.firstIndex(where: { $0.key == key }) {
                keyPair.fieldDrafts[index].value = value
            }
        }
        _ = try container.itemRepository.saveItem(keyPair)
        var plain = vault.newItemDraft()
        plain.title = "Plain secret"
        _ = try container.itemRepository.saveItem(plain)
        _ = try container.templateRepository.saveTemplate(
            TemplateDraft(id: nil, name: "Server keys", itemType: .keyPair, fieldDefinitions: [])
        )
        let service = SecretSharingService()
        container.memoryStore.sharing = VaultSharingState(
            identity: try service.makeIdentity(),
            contacts: [
                SharingContact(name: "First Contact", publicKey: try service.makeIdentity().publicIdentity),
                SharingContact(name: "Second Contact", publicKey: try service.makeIdentity().publicIdentity),
            ]
        )
        try container.memoryStore.persist()
        return container
    }

    /// Runs the export sheet's action and returns the file it would save.
    private func export(_ vault: VaultViewModel, forPassStore1: Bool) async throws -> Data {
        #expect(await vault.exportSelectedItems(
            password: Self.backupPassword,
            confirmation: Self.backupPassword,
            forPassStore1: forPassStore1
        ))
        vault.completeExportAfterSheetDismissed()
        return try #require(vault.exportFileDocument?.data)
    }

    private func restore(_ data: Data, with container: AppContainer) throws -> VaultSnapshot {
        guard case let .fullBackup(backup) = try container.exportService.importPayloadSynchronously(
            from: data,
            password: Self.backupPassword
        ) else {
            Issue.record("Not a full backup")
            return .empty
        }
        return backup.vault
    }

    // MARK: - The export

    @Test func theSheetSaysWhatPassStore1LosesBeforeTheExport() throws {
        let vault = vault(try sourceVault())

        let loss = vault.passStore1ExportLoss
        #expect(loss == PassStore1ExportLoss(keyPairItems: 1, keyPairTemplates: 1, hasSharingKey: true, contacts: 2))
        #expect(loss.notice.prefix(2) == [
            "1 Key Pair item and 1 Key Pair template become Generic Secrets, with the same fields and values.",
            "Your sharing key and 2 contacts are left out.",
        ])
        // A vault with neither still hears what any vault loses.
        #expect(PassStore1ExportLoss().notice.count == 1)
    }

    @Test func anExportForPassStore1HoldsOnlyWhatPassStore1Knows() async throws {
        let source = try sourceVault()
        let vault = vault(source)

        let data = try await export(vault, forPassStore1: true)
        #expect(vault.exportDefaultFilename == "PassStore-1.x-Backup")
        let restored = try restore(data, with: source)

        #expect(restored.items.allSatisfy { Self.passStore140Types.contains($0.typeRawValue) })
        #expect(restored.customTemplates.allSatisfy { Self.passStore140Types.contains($0.itemTypeRawValue) })
        #expect(restored.sharing == nil)
        #expect(Set(restored.items.map(\.title)) == ["Deploy key", "Plain secret"])
        let keyPair = try #require(restored.items.first { $0.title == "Deploy key" })
        #expect(keyPair.typeRawValue == SecretItemType.generic.rawValue)
        // Same fields and values; the built-in Key Pair template no longer fits the type.
        let values = Dictionary(uniqueKeysWithValues: keyPair.fields.map { ($0.fieldKey, $0.plainValue) })
        #expect(values[KeyPairItemFields.publicKey] == Self.publicKeyValue)
        #expect(values[KeyPairItemFields.privateKey] == Self.privateKeyValue)
        #expect(keyPair.templateID == nil)
        #expect(restored.customTemplates.map(\.name) == ["Server keys"])

        // The vault itself is unchanged.
        #expect(source.memoryStore.items.contains { $0.type == .keyPair })
        #expect(source.memoryStore.sharing?.contacts.count == 2)
    }

    @Test func anOrdinaryBackupStillHoldsKeyPairsAndSharing() async throws {
        let source = try sourceVault()
        let vault = vault(source)

        let restored = try restore(try await export(vault, forPassStore1: false), with: source)

        #expect(vault.exportDefaultFilename == "PassStore-Backup")
        #expect(restored.items.contains { $0.typeRawValue == SecretItemType.keyPair.rawValue })
        #expect(restored.sharing?.contacts.count == 2)
    }

    /// It leaves data out, so saving it is not the backup the reminder asks for.
    @Test func savingAnExportForPassStore1DoesNotCountAsABackup() async throws {
        let source = try sourceVault()
        let vault = vault(source)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("passstore-1x-\(UUID().uuidString).pstore")

        _ = try await export(vault, forPassStore1: true)
        vault.handleExportFileCompletion(.success(url))
        #expect(source.settings.lastBackupExportedAt == nil)

        _ = try await export(vault, forPassStore1: false)
        vault.handleExportFileCompletion(.success(url))
        #expect(source.settings.lastBackupExportedAt != nil)
    }

    // MARK: - Format 2 by default

    @Test func newVaultsAreFormat2UnlessTheSwitchIsOff() throws {
        for writesFormatOne in [false, true] {
            let defaults = UserDefaults(suiteName: "PassStore1Export-default-\(UUID().uuidString)")!
            if writesFormatOne { _ = defaults.writingFormatOne() }
            #expect(AppSettingsStore(defaults: defaults).writesVaultFormatV2 == !writesFormatOne)

            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("passstore-default-format-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: directory) }
            let container = AppContainer(
                inMemory: true,
                defaults: defaults,
                keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
                encryptedVaultStore: FileEncryptedVaultStore(baseDirectory: directory, managedDirectory: directory)
            )
            container.sessionManager.createVaultSynchronously(password: FormatTestContainers.password)

            let names = Set(try FileManager.default.contentsOfDirectory(atPath: directory.path))
            #expect(names.contains("vault.v2") == !writesFormatOne)
        }
    }
}
