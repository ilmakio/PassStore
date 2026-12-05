import Foundation
import Testing
@testable import PassStore

/// Vault format v2, §6 and §10: data written by a newer PassStore survives being opened, edited,
/// saved, merged, exported and re-imported here; unknown feature levels give read-only or refused
/// sessions; and the `JSONValue` decoder that keeps that data is bounded.
@MainActor
struct VaultForwardCompatibilityTests {
    private static let password = "test-password"
    private static let backupPassword = "backup-password"

    private static let workspaceID = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    private static let unsupportedItemID = UUID(uuidString: "22222222-2222-4222-8222-222222222222")!
    private static let unrelatedItemID = UUID(uuidString: "33333333-3333-4333-8333-333333333333")!
    private static let edgeItemID = UUID(uuidString: "55555555-5555-4555-8555-555555555555")!
    private static let templateID = UUID(uuidString: "44444444-4444-4444-8444-444444444444")!

    /// A vault as a hypothetical PassStore 2.1 might write it: unknown members at every level,
    /// an unknown item type, an unknown field kind, an unknown environment and a template built
    /// on the unknown type. Everything this build does know is in the form `makeSnapshot` writes,
    /// so a lossless round trip is JSON-equal to this text.
    private static let synthetic21Payload = """
    {
      "workspaces": [{
        "id": "11111111-1111-4111-8111-111111111111", "name": "Platform", "icon": "shippingbox",
        "colorHex": "#4A7AFF", "notes": "", "isArchived": false, "createdAt": 780000000,
        "updatedAt": 780000000, "sortOrder": 0,
        "futureWorkspaceSetting": {"pinned": true, "rank": 3}
      }],
      "items": [
        {
          "id": "22222222-2222-4222-8222-222222222222", "title": "Quantum Key",
          "typeRawValue": "quantumKey", "environmentRawValue": "prod", "notes": "n",
          "tagsRawValue": "alpha,beta", "isFavorite": true, "isArchived": false,
          "createdAt": 780000000, "updatedAt": 780000500, "lastAccessedAt": 780000900,
          "workspaceID": "11111111-1111-4111-8111-111111111111",
          "templateID": "44444444-4444-4444-8444-444444444444",
          "fields": [{
            "id": "66666666-6666-4666-8666-666666666666", "fieldKey": "material",
            "labelSnapshot": "Material", "kindRawValue": "latticeKey", "isSensitive": true,
            "isCopyable": false, "isMasked": true, "sortOrder": 0, "plainValue": "opaque",
            "previousValues": [{
              "id": "77777777-7777-4777-8777-777777777777", "value": "older",
              "replacedAt": 779000000, "futureRotationReason": "scheduled"
            }],
            "futureFieldPolicy": {"minLength": 32, "alphabet": null, "tags": ["x", -0.25, false]}
          }],
          "changeHistory": [], "ignoredHealthIssues": [],
          "futureItemMember": [1, 2, {"deep": {"deeper": "yes"}}]
        },
        {
          "id": "33333333-3333-4333-8333-333333333333", "title": "Unrelated",
          "typeRawValue": "generic", "environmentRawValue": "dev", "notes": "",
          "tagsRawValue": "", "isFavorite": false, "isArchived": false,
          "createdAt": 780000000, "updatedAt": 780000000,
          "fields": [{
            "id": "88888888-8888-4888-8888-888888888888", "fieldKey": "token",
            "labelSnapshot": "Token", "kindRawValue": "secret", "isSensitive": true,
            "isCopyable": true, "isMasked": true, "sortOrder": 0, "plainValue": "v1",
            "previousValues": [], "futureFieldPolicy": "keep"
          }],
          "changeHistory": [], "ignoredHealthIssues": [],
          "futureItemMember": "still here"
        },
        {
          "id": "55555555-5555-4555-8555-555555555555", "title": "Edge Box",
          "typeRawValue": "serverSSH", "environmentRawValue": "edge", "notes": "",
          "tagsRawValue": "", "isFavorite": false, "isArchived": false,
          "createdAt": 780000000, "updatedAt": 780000000,
          "fields": [], "changeHistory": [], "ignoredHealthIssues": []
        }
      ],
      "customTemplates": [{
        "id": "44444444-4444-4444-8444-444444444444", "itemTypeRawValue": "quantumKey",
        "name": "Quantum", "createdAt": 780000000, "updatedAt": 780000000,
        "fieldDefinitions": [{
          "id": "99999999-9999-4999-8999-999999999999", "key": "material", "label": "Material",
          "kindRawValue": "latticeKey", "isSensitive": true, "isCopyable": false,
          "isMaskedByDefault": true, "sortOrder": 0, "futureDefinitionHint": "pq"
        }],
        "futureTemplateMember": 7
      }],
      "masterPasswordHistory": [],
      "privateSidebarTagsOrder": [],
      "privateSidebarEnvironmentsOrder": [],
      "futureVaultMember": {"version": "2.1", "list": [null, true, -0.25, 9007199254740992]}
    }
    """

    // MARK: - Helpers

    private func makeContainer(
        _ label: String,
        store: EncryptedVaultStore = InMemoryEncryptedVaultStore(),
        biometricHardware: Bool = false
    ) -> AppContainer {
        let defaults = UserDefaults(suiteName: "ForwardCompat-\(label)-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: biometricHardware),
            encryptedVaultStore: store
        )
        container.sessionManager.createVaultSynchronously(password: Self.password)
        return container
    }

    private func syntheticSnapshot() throws -> VaultSnapshot {
        try JSONDecoder().decode(VaultSnapshot.self, from: Data(Self.synthetic21Payload.utf8))
    }

    private func json(_ data: Data) throws -> JSONValue {
        try JSONDecoder().decode(JSONValue.self, from: data)
    }

    private func json(_ snapshot: VaultSnapshot) throws -> JSONValue {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try json(encoder.encode(snapshot))
    }

    /// The vault exactly as it is stored: decrypted payload bytes, parsed without a schema.
    private func storedJSON(in store: EncryptedVaultStore) throws -> JSONValue {
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        var key = try crypto.unwrapVaultKey(try store.loadMetadata().wrappedVaultKey, password: Self.password)
        defer { VaultCryptoService.overwrite(&key) }
        return try json(crypto.decryptEnvelopePayload(try store.loadEnvelope(), using: key))
    }

    private func encryptedBackup(from container: AppContainer) throws -> Data {
        try container.exportService.exportFullBackupSynchronously(
            backup: ExportedBackupPayload(
                vault: container.memoryStore.makeSnapshot(),
                settings: container.settings.makeSettingsSnapshot()
            ),
            password: Self.backupPassword
        )
    }

    private func importBackup(_ data: Data, into container: AppContainer, mode: ImportPreview.Mode) async throws -> ImportOutcome {
        let viewModel = VaultViewModel(container: container)
        viewModel.stageImport(data: data, fileName: "backup.pstore")
        #expect(await viewModel.prepareImport(password: Self.backupPassword))
        return try #require(viewModel.applyStagedImport(mode: mode))
    }

    private func draft(for item: SecretItemEntity, in container: AppContainer) throws -> SecretItemDraft {
        SecretItemDraft(
            id: item.id,
            title: item.title,
            type: item.type,
            workspaceID: item.workspace?.id,
            environment: item.environmentValue,
            notes: item.notes,
            tags: item.tags,
            isFavorite: item.isFavorite,
            fieldDrafts: try container.itemRepository.resolveFields(for: item).map {
                FieldDraft(
                    id: $0.id, key: $0.key, label: $0.label, value: $0.value, kind: $0.kind,
                    isSensitive: $0.isSensitive, isCopyable: $0.isCopyable, isMasked: $0.isMasked,
                    sortOrder: $0.sortOrder
                )
            },
            templateID: item.template?.id
        )
    }

    private func item(_ id: UUID, in container: AppContainer) throws -> SecretItemEntity {
        try #require(container.memoryStore.items.first { $0.id == id })
    }

    // MARK: - Forward compatibility round trip

    @Test func aNewerVaultSurvivesUnlockEditSaveMergeExportAndReimport() async throws {
        let expected = try json(Data(Self.synthetic21Payload.utf8))
        let store = InMemoryEncryptedVaultStore()
        let source = makeContainer("Source", store: store)

        // Saved, then read back from the encrypted store by a fresh unlock: decode, load into
        // entities, rebuild the snapshot, encode.
        try source.memoryStore.replaceContents(with: syntheticSnapshot())
        source.sessionManager.lock()
        #expect(source.sessionManager.unlockWithPasswordSynchronously(Self.password))
        #expect(try storedJSON(in: store) == expected)
        #expect(try json(source.memoryStore.makeSnapshot()) == expected)

        // The raw type, kind and environment are kept, not replaced by fallbacks.
        let unsupported = try item(Self.unsupportedItemID, in: source)
        #expect(unsupported.typeRawValue == "quantumKey")
        #expect(unsupported.fields.first?.kindRawValue == "latticeKey")
        #expect(try item(Self.edgeItemID, in: source).environmentRawValue == "edge")

        // Edit an unrelated item and save. Only that item changes; its own unknown members stay.
        let unrelated = try item(Self.unrelatedItemID, in: source)
        var edit = try draft(for: unrelated, in: source)
        edit.title = "Unrelated, renamed"
        _ = try source.itemRepository.saveItem(edit)
        source.sessionManager.lock()
        #expect(source.sessionManager.unlockWithPasswordSynchronously(Self.password))

        let afterEdit = try storedJSON(in: store)
        #expect(afterEdit.removingItem(Self.unrelatedItemID) == expected.removingItem(Self.unrelatedItemID))
        let editedItem = try #require(afterEdit.item(Self.unrelatedItemID))
        #expect(editedItem["title"] == .string("Unrelated, renamed"))
        #expect(editedItem["futureItemMember"] == .string("still here"))
        #expect(editedItem["fields"]?.arrayValue?.first?["futureFieldPolicy"] == .string("keep"))

        // Merge the backup into an empty vault: the result is the same vault. The password
        // history is the only thing a merge keeps local by design.
        let afterEditSnapshot = try json(source.memoryStore.makeSnapshot())
        let backup = try encryptedBackup(from: source)
        let merged = makeContainer("Merged")
        let mergeOutcome = try await importBackup(backup, into: merged, mode: .merge)
        #expect(mergeOutcome.addedItems == 3)
        #expect(try json(merged.memoryStore.makeSnapshot()).removing("masterPasswordHistory")
            == afterEditSnapshot.removing("masterPasswordHistory"))

        // Merging the same backup again finds every item identical, unknown members included.
        let secondMerge = try await importBackup(backup, into: merged, mode: .merge)
        #expect(secondMerge.addedItems == 0)
        #expect(secondMerge.skippedIdentical == 3)

        // Export the merged vault and restore it into a third one.
        let reexported = try encryptedBackup(from: merged)
        let restored = makeContainer("Restored")
        _ = try await importBackup(reexported, into: restored, mode: .replace)
        #expect(try json(restored.memoryStore.makeSnapshot()).removing("masterPasswordHistory")
            == afterEditSnapshot.removing("masterPasswordHistory"))
    }

    @Test func recordsFromANewerVersionAreReadOnly() throws {
        let container = makeContainer("ReadOnlyRecords")
        try container.memoryStore.replaceContents(with: syntheticSnapshot())

        let unsupported = try item(Self.unsupportedItemID, in: container)
        let edge = try item(Self.edgeItemID, in: container)
        let unrelated = try item(Self.unrelatedItemID, in: container)
        let template = try #require(container.memoryStore.customTemplates.first)
        #expect(unsupported.hasUnsupportedContent)
        #expect(edge.hasUnsupportedContent)
        #expect(!unrelated.hasUnsupportedContent)
        #expect(template.hasUnsupportedContent)
        let before = try json(container.memoryStore.makeSnapshot())

        #expect(throws: VaultCryptoError.unsupportedRecordIsReadOnly) {
            _ = try container.itemRepository.saveItem(try draft(for: unsupported, in: container))
        }
        #expect(throws: VaultCryptoError.unsupportedRecordIsReadOnly) {
            _ = try container.itemRepository.saveItem(try draft(for: edge, in: container))
        }
        #expect(throws: VaultCryptoError.unsupportedRecordIsReadOnly) {
            _ = try container.itemRepository.duplicateItem(unsupported)
        }
        #expect(throws: VaultCryptoError.unsupportedRecordIsReadOnly) {
            _ = try container.templateRepository.saveTemplate(TemplateDraft(
                id: template.id, name: "Renamed", itemType: .generic, fieldDefinitions: []
            ))
        }
        #expect(try json(container.memoryStore.makeSnapshot()) == before)

        // A supported item duplicates with its unknown members.
        let copy = try container.itemRepository.duplicateItem(unrelated)
        #expect(copy.unknownMembers == ["futureItemMember": .string("still here")])
        #expect(copy.fields.first?.unknownMembers == ["futureFieldPolicy": .string("keep")])
    }

    /// Copying to another environment builds a new item from a draft, which would turn an item
    /// from a newer PassStore into a generic one and drop its unknown data. Refused like Duplicate.
    @Test func anUnsupportedItemCannotBeCopiedToAnotherEnvironment() throws {
        let container = makeContainer("EnvironmentCopy")
        try container.memoryStore.replaceContents(with: syntheticSnapshot())
        let viewModel = VaultViewModel(container: container)
        viewModel.reload()
        let before = try json(container.memoryStore.makeSnapshot())
        let refusal = VaultCryptoError.unsupportedRecordIsReadOnly.localizedDescription

        // Refused when the plan is built: no sheet is offered.
        viewModel.beginEnvironmentCopy(itemIDs: [Self.unsupportedItemID], to: .preset(.dev))
        #expect(viewModel.environmentCopy == nil)
        #expect(viewModel.alertMessage == refusal)
        viewModel.alertMessage = nil

        // And when a plan reaches the copy anyway.
        viewModel.environmentCopy = VaultViewModel.EnvironmentCopyPlan(
            workspaceID: Self.workspaceID,
            sourceIDs: [Self.unsupportedItemID],
            subject: "Quantum Key",
            destination: .preset(.dev),
            destinationOptions: [.preset(.dev)],
            mode: .all,
            fields: []
        )
        viewModel.performEnvironmentCopy()
        #expect(viewModel.alertMessage == refusal)
        #expect(try json(container.memoryStore.makeSnapshot()) == before)
    }

    /// A merge into a vault that already has the workspace and the template: identity ignores
    /// unknown members (no "(imported)" copies), and the backup's members are added where the
    /// local record has none, never overwriting one, as at the vault's top level.
    @Test func mergingIntoAnExistingWorkspaceAndTemplateKeepsTheBackupsUnknownMembers() async throws {
        let source = makeContainer("MergeSource")
        try source.memoryStore.replaceContents(with: syntheticSnapshot())
        let backup = try encryptedBackup(from: source)

        // The same vault, as an older build left it: the workspace and the template lost the
        // backup's members, the workspace has one of its own, and the template has a different
        // value under the same name.
        let local = Self.synthetic21Payload
            .replacingOccurrences(of: #""futureWorkspaceSetting": {"pinned": true, "rank": 3}"#, with: #""localSetting": 1"#)
            .replacingOccurrences(of: #""futureTemplateMember": 7"#, with: #""futureTemplateMember": 8"#)
            .replacingOccurrences(of: #", "futureDefinitionHint": "pq""#, with: "")
        #expect(local != Self.synthetic21Payload)
        let target = makeContainer("MergeTarget")
        try target.memoryStore.replaceContents(
            with: JSONDecoder().decode(VaultSnapshot.self, from: Data(local.utf8))
        )
        #expect(!target.memoryStore.items.isEmpty)

        let outcome = try await importBackup(backup, into: target, mode: .merge)
        #expect(outcome.addedWorkspaces == 0)
        #expect(outcome.addedItems == 0)
        #expect(outcome.skippedIdentical == 3)

        let merged = target.memoryStore.makeSnapshot()
        #expect(merged.workspaces.count == 1)
        #expect(merged.customTemplates.count == 1)
        #expect(merged.workspaces.first?.unknownMembers == [
            "localSetting": .number(1),
            "futureWorkspaceSetting": .object(["pinned": .bool(true), "rank": .number(3)]),
        ])
        #expect(merged.customTemplates.first?.unknownMembers == ["futureTemplateMember": .number(8)])
        #expect(merged.customTemplates.first?.fieldDefinitions.first?.unknownMembers
            == ["futureDefinitionHint": .string("pq")])
    }

    /// A share carries what this build can show. A crafted one must not plant opaque data in the
    /// recipient's templates, on either side of the trip.
    @Test func aShareCarriesNoUnknownMembers() throws {
        let snapshot = try syntheticSnapshot()
        #expect(snapshot.customTemplates.first?.unknownMembers.isEmpty == false)
        #expect(snapshot.customTemplates.first?.fieldDefinitions.first?.unknownMembers.isEmpty == false)

        func expectNoUnknownMembers(_ vault: VaultSnapshot) {
            #expect(vault.unknownMembers.isEmpty)
            #expect(vault.workspaces.allSatisfy { $0.unknownMembers.isEmpty })
            #expect(vault.items.allSatisfy { $0.unknownMembers.isEmpty && $0.fields.allSatisfy(\.unknownMembers.isEmpty) })
            #expect(vault.customTemplates.count == 1)
            #expect(vault.customTemplates.allSatisfy {
                $0.unknownMembers.isEmpty && $0.fieldDefinitions.allSatisfy(\.unknownMembers.isEmpty)
            })
        }
        expectNoUnknownMembers(SharedSecretsPayload(sharing: snapshot).vault)

        // The recipient's side: a payload written without sanitising, as a crafted share would be.
        let createdAt = Date(timeIntervalSinceReferenceDate: 780_000_000)
        let crafted = JSONValue.object([
            "version": .number(Double(SharedSecretsPayload.currentVersion)),
            "createdAt": .number(createdAt.timeIntervalSinceReferenceDate),
            "vault": try json(snapshot),
        ])
        let opened = try SharedSecretsPayload.decode(JSONEncoder().encode(crafted))
        expectNoUnknownMembers(opened.vault)
        #expect(opened.vault.customTemplates.first?.fieldDefinitions.count == 1)
    }

    // MARK: - Feature levels and read-only sessions

    @Test func featureLevelsGiveReadWriteReadOnlyOrRefused() throws {
        typealias Feature = VaultFormatV2.Feature
        let preserve = Feature(level: 0, name: "notes.rich", minimumAppVersion: "2.1")
        let write = Feature(level: 1, name: "vault.audit-log", minimumAppVersion: "2.1")
        let read = Feature(level: 2, name: "payload.compressed", minimumAppVersion: "3.0")

        #expect(VaultFormatV2.knownFeatureNames.isEmpty)
        #expect(try VaultFormatV2.sessionAccess(for: []) == .readWrite)
        #expect(try VaultFormatV2.sessionAccess(for: [preserve]) == .readWrite)
        #expect(try VaultFormatV2.sessionAccess(for: [preserve, write])
            == .readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1"))
        #expect(throws: VaultCryptoError.vaultNeedsNewerVersion(minimumAppVersion: "3.0")) {
            _ = try VaultFormatV2.sessionAccess(for: [write, read])
        }
        #expect(try VaultFormatV2.sessionAccess(for: [write, read], knownFeatureNames: ["payload.compressed"])
            == .readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1"))

        #expect(VaultCryptoError.vaultIsReadOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1").errorDescription
            == "This vault uses vault.audit-log from PassStore 2.1. You can view it; update PassStore to make changes.")
        #expect(VaultCryptoError.vaultNeedsNewerVersion(minimumAppVersion: "3.0").errorDescription
            == "This vault needs PassStore 3.0 or later.")
    }

    @Test func aReadOnlySessionShowsEverythingAndWritesNothing() throws {
        let store = VaultMemoryStore()
        let repository = SecretItemRepository(store: store) { .unrestricted }
        var writes = 0
        let readOnly = VaultSessionAccess.readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1")
        let refusal = VaultCryptoError.vaultIsReadOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1")
        store.activate(snapshot: try syntheticSnapshot(), access: readOnly) { writes += 1 }

        #expect(store.isUnlocked)
        #expect(store.isReadOnly)
        #expect(store.items.count == 3)
        let unrelated = try #require(store.items.first { $0.id == Self.unrelatedItemID })
        let before = try json(store.makeSnapshot())

        // Refused before anything changes, so memory still matches the file.
        var edit = SecretItemDraft(
            id: unrelated.id, title: "Changed", type: .generic, workspaceID: nil,
            environment: .preset(.dev), notes: "", tags: [], isFavorite: false, fieldDrafts: []
        )
        #expect(throws: refusal) { _ = try repository.saveItem(edit) }
        edit.id = nil
        #expect(throws: refusal) { _ = try repository.saveItem(edit) }
        #expect(throws: refusal) { try repository.trashItem(unrelated) }
        #expect(throws: refusal) { try store.persist() }
        // Not even the "last used" stamp changes in memory.
        try repository.recordItemAccess(unrelated)
        #expect(try json(store.makeSnapshot()) == before)

        // "Last used" stamps are not queued for a write that could never happen.
        store.persistSoon()
        #expect(!store.takePendingPersist())
        store.flushPendingPersist()
        #expect(writes == 0)

        store.clear()
        #expect(!store.isReadOnly)
        store.activate(snapshot: .empty) { writes += 1 }
        try store.persist()
        #expect(writes == 1)
    }

    /// The session, not only the memory store: every path that writes the vault files directly
    /// (sidebar orders, the Touch ID flag, a password change, the rollback copy, Keep My Version,
    /// the re-wrap at unlock) is refused, and nothing is written.
    @Test func aReadOnlySessionWritesNothingThroughAnyPath() async throws {
        let store = CountingVaultStore()
        let container = makeContainer("ReadOnlySession", store: store, biometricHardware: true)
        let session = container.sessionManager
        try container.memoryStore.replaceContents(with: syntheticSnapshot())
        session.lock()
        let readOnly = VaultSessionAccess.readOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1")
        let refusal = VaultCryptoError.vaultIsReadOnly(featureName: "vault.audit-log", minimumAppVersion: "2.1")

        // Turning Touch ID on while locked makes a read-write unlock rewrite the metadata.
        container.settings.biometricsEnabled = true
        let saves = store.saveCount
        let storedBefore = try storedJSON(in: store)

        #expect(session.unlockWithPasswordSynchronously(Self.password, access: readOnly))
        #expect(session.access == readOnly)
        #expect(container.memoryStore.isReadOnly)
        #expect(container.memoryStore.items.count == 3)
        #expect(store.saveCount == saves)

        #expect(throws: refusal) { try session.saveCurrentVault() }
        #expect(throws: refusal) { try session.overwriteForeignChange() }
        #expect(throws: refusal) { try session.writeRollbackCopy() }
        #expect(store.rollbackCopyDate() == nil)
        #expect(throws: refusal) { try session.syncBiometricPreferenceIfUnlocked() }
        await #expect(throws: refusal) {
            try await session.changeMasterPassword(current: Self.password, to: "another-password")
        }

        let viewModel = VaultViewModel(container: container)
        viewModel.reload()
        let tagsOrder = container.settings.sidebarTagsOrder
        viewModel.reorderSidebarTags(["beta", "alpha"])
        #expect(container.settings.sidebarTagsOrder == tagsOrder)
        #expect(viewModel.alertMessage == refusal.localizedDescription)

        #expect(store.saveCount == saves)
        #expect(try storedJSON(in: store) == storedBefore)

        // Locking ends it: the next read-write session writes again.
        session.lock()
        #expect(session.access == .readWrite)
        #expect(session.unlockWithPasswordSynchronously(Self.password))
        try session.saveCurrentVault()
        #expect(store.saveCount > saves)
    }

    // MARK: - JSONValue

    @Test func jsonValueRoundTripsEveryKind() throws {
        let text = #"{"a":null,"b":true,"c":-0.25,"d":9007199254740992,"e":"ü\n\"","f":[1,"x",[],{}],"g":{"h":false},"i":[true,1]}"#
        let value = try json(Data(text.utf8))
        let expected = JSONValue.object([
            "a": .null,
            "b": .bool(true),
            "c": .number(-0.25),
            "d": .number(9_007_199_254_740_992),
            "e": .string("ü\n\""),
            "f": .array([.number(1), .string("x"), .array([]), .object([:])]),
            "g": .object(["h": .bool(false)]),
            "i": .array([.bool(true), .number(1)]),
        ])
        #expect(value == expected)
        #expect(try json(JSONEncoder().encode(value)) == expected)
    }

    /// Out of a double's range: the decode fails as a whole (the vault or backup does not open)
    /// instead of keeping a value that would be written back changed.
    @Test func aNumberOutsideADoublesRangeFailsTheDecode() throws {
        #expect(throws: DecodingError.self) { _ = try json(Data("[1e400]".utf8)) }
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(SecretValueVersion.self, from: Data(
                #"{"id":"77777777-7777-4777-8777-777777777777","value":"v","replacedAt":0,"future":-1e400}"#.utf8
            ))
        }
    }

    @Test func jsonValueDepthIsBoundedRelativeToItsRecord() throws {
        func nested(_ depth: Int) -> String {
            String(repeating: "[", count: depth) + String(repeating: "]", count: depth)
        }
        #expect(try json(Data(nested(JSONValue.maximumDepth).utf8)) != .null)
        #expect(throws: DecodingError.self) {
            _ = try json(Data(nested(JSONValue.maximumDepth + 1).utf8))
        }

        // Inside a record the limit counts from the unknown member, not from the document root.
        func field(memberDepth: Int) -> Data {
            Data("""
            {"id":"88888888-8888-4888-8888-888888888888","fieldKey":"k","labelSnapshot":"K",
             "kindRawValue":"text","isSensitive":false,"isCopyable":true,"isMasked":false,
             "sortOrder":0,"plainValue":"","future":\(nested(memberDepth))}
            """.utf8)
        }
        let accepted = try JSONDecoder().decode(FieldValueSnapshot.self, from: field(memberDepth: JSONValue.maximumDepth))
        #expect(accepted.unknownMembers["future"] != nil)
        #expect(throws: DecodingError.self) {
            _ = try JSONDecoder().decode(FieldValueSnapshot.self, from: field(memberDepth: JSONValue.maximumDepth + 1))
        }
    }

    @Test func unknownDataIsLimitedPerVault() throws {
        let limit = JSONValue.maximumUnknownBytesPerVault
        let fits = VaultSnapshot(
            workspaces: [], items: [], customTemplates: [],
            unknownMembers: ["blob": .string(String(repeating: "a", count: limit - 64))]
        )
        try fits.validateResourceLimits()

        let tooLarge = VaultSnapshot(
            workspaces: [], items: [], customTemplates: [],
            unknownMembers: ["blob": .string(String(repeating: "a", count: limit))]
        )
        #expect(throws: VaultCryptoError.vaultContentsTooLarge) { try tooLarge.validateResourceLimits() }

        // The budget is for the whole vault, not per record.
        let half = String(repeating: "a", count: limit / 2 + 1)
        let spread = VaultSnapshot(
            workspaces: [
                WorkspaceSnapshot(
                    id: UUID(), name: "W", icon: "shippingbox", colorHex: "#4A7AFF", notes: "",
                    isArchived: false, createdAt: .now, updatedAt: .now, unknownMembers: ["x": .string(half)]
                ),
            ],
            items: [], customTemplates: [],
            unknownMembers: ["y": .string(half)]
        )
        #expect(throws: VaultCryptoError.vaultContentsTooLarge) { try spread.validateResourceLimits() }
    }

    @Test func anUnknownMemberCannotReplaceAKnownOne() throws {
        let version = SecretValueVersion(
            value: "real",
            unknownMembers: ["value": .string("forged"), "extra": .number(1)]
        )
        let decoded = try JSONDecoder().decode(SecretValueVersion.self, from: JSONEncoder().encode(version))
        #expect(decoded.value == "real")
        #expect(decoded.unknownMembers == ["extra": .number(1)])
    }

    /// A vault with nothing unknown in it must encode byte for byte as before: backup identity
    /// digests and the durable-write comparisons depend on the exact bytes.
    @Test func aCurrentVaultEncodesExactlyAsBefore() throws {
        let canonical = ##"{"customTemplates":[{"createdAt":780000000,"fieldDefinitions":[{"id":"99999999-9999-4999-8999-999999999999","isCopyable":true,"isMaskedByDefault":false,"isSensitive":false,"key":"host","kindRawValue":"url","label":"Host","sortOrder":0}],"id":"44444444-4444-4444-8444-444444444444","itemTypeRawValue":"customTemplate","name":"Mine","updatedAt":780000000}],"items":[{"changeHistory":[],"createdAt":780000000,"environmentRawValue":"prod","fields":[{"fieldKey":"password","id":"66666666-6666-4666-8666-666666666666","isCopyable":true,"isMasked":true,"isSensitive":true,"kindRawValue":"secret","labelSnapshot":"Password","plainValue":"new","previousValues":[{"id":"77777777-7777-4777-8777-777777777777","replacedAt":779000000,"value":"old"}],"sortOrder":0}],"id":"22222222-2222-4222-8222-222222222222","ignoredHealthIssues":[],"isArchived":false,"isFavorite":true,"lastAccessedAt":780000900,"notes":"n","tagsRawValue":"a,b","templateID":"44444444-4444-4444-8444-444444444444","title":"Database","typeRawValue":"database","updatedAt":780000500,"workspaceID":"11111111-1111-4111-8111-111111111111"}],"masterPasswordHistory":[],"privateSidebarEnvironmentsOrder":[],"privateSidebarTagsOrder":["a"],"workspaces":[{"colorHex":"#4A7AFF","createdAt":780000000,"icon":"shippingbox","id":"11111111-1111-4111-8111-111111111111","isArchived":false,"name":"Platform","notes":"","sortOrder":0,"updatedAt":780000000}]}"##
        let snapshot = try JSONDecoder().decode(VaultSnapshot.self, from: Data(canonical.utf8))
        #expect(snapshot.unknownMembers.isEmpty)
        #expect(snapshot.items.allSatisfy { $0.unknownMembers.isEmpty && $0.fields.allSatisfy(\.unknownMembers.isEmpty) })
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        #expect(String(decoding: try encoder.encode(snapshot), as: UTF8.self) == canonical)
    }

    /// The golden file was written by the build before unknown members existed (commit 820b657)
    /// from an invented vault with every optional member set: custom environment name, expiry,
    /// trash date, last access, linked file, `.env` layout, change history, ignored health issues,
    /// declared environments, linked folder, password history, sidebar orders and a sharing state
    /// (identity and contact from fixed invented seeds). This build must write it byte for byte.
    @Test func aVaultWrittenBeforeUnknownMembersEncodesByteForByte() throws {
        let bundle = Bundle(for: ForwardCompatibilityBundleToken.self)
        let url = try #require(bundle.url(forResource: "vault-snapshot-before-unknown-members", withExtension: "json"))
        let golden = try Data(contentsOf: url)
        let snapshot = try JSONDecoder().decode(VaultSnapshot.self, from: golden)

        let item = try #require(snapshot.items.first)
        let workspace = try #require(snapshot.workspaces.first)
        #expect(item.customEnvironmentName != nil && item.expiresAt != nil && item.deletedAt != nil)
        #expect(item.lastAccessedAt != nil && item.linkedFile != nil && item.envLayout != nil)
        #expect(!item.changeHistory.isEmpty && !item.ignoredHealthIssues.isEmpty)
        #expect(item.fields.first?.previousValues.isEmpty == false)
        #expect(workspace.environments?.isEmpty == false && workspace.linkedFolder != nil)
        #expect(snapshot.sharing?.identity != nil && snapshot.sharing?.contacts.count == 1)
        #expect(snapshot.sharing?.itemOrigins.isEmpty == false)
        #expect(snapshot.unknownMembers.isEmpty && workspace.unknownMembers.isEmpty && item.unknownMembers.isEmpty)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        #expect(try encoder.encode(snapshot) == golden)
    }
}

private final class ForwardCompatibilityBundleToken {}

/// Counts the writes that reach the vault files.
@MainActor
private final class CountingVaultStore: EncryptedVaultStore {
    private let base = InMemoryEncryptedVaultStore()
    private(set) var saveCount = 0

    func hasVault() -> Bool { base.hasVault() }
    func loadMetadata() throws -> VaultMetadata { try base.loadMetadata() }
    func loadEnvelope() throws -> VaultEnvelope { try base.loadEnvelope() }
    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        saveCount += 1
        try base.save(metadata: metadata, envelope: envelope)
    }
    func resetSecureVault() throws { try base.resetSecureVault() }
    func resetLegacyArtifacts() throws { try base.resetLegacyArtifacts() }
    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws {
        try base.writeRollbackCopy(settingsEnvelope: settingsEnvelope)
    }
    func rollbackCopyDate() -> Date? { base.rollbackCopyDate() }
    func loadRollbackCopy() throws -> RollbackCopy { try base.loadRollbackCopy() }
    func discardRollbackCopy() throws { try base.discardRollbackCopy() }
    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws {
        try base.rewrapRollbackCopy(with: wrappedVaultKey)
    }
}

// MARK: - JSON helpers for the comparisons above

private extension JSONValue {
    subscript(key: String) -> JSONValue? {
        guard case let .object(members) = self else { return nil }
        return members[key]
    }

    var arrayValue: [JSONValue]? {
        guard case let .array(values) = self else { return nil }
        return values
    }

    func removing(_ keys: String...) -> JSONValue {
        guard case var .object(members) = self else { return self }
        for key in keys { members[key] = nil }
        return .object(members)
    }

    func item(_ id: UUID) -> JSONValue? {
        self["items"]?.arrayValue?.first { $0["id"] == .string(id.uuidString) }
    }

    func removingItem(_ id: UUID) -> JSONValue {
        guard case var .object(members) = self, let items = members["items"]?.arrayValue else { return self }
        members["items"] = .array(items.filter { $0["id"] != .string(id.uuidString) })
        return .object(members)
    }
}
