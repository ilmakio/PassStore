import Foundation

/// What a sealed share carries: a subset of a vault in the same snapshot types a full backup
/// uses, so an opened share can go through the existing import preview and merge path.
///
/// App settings are never part of a share, unlike `ExportedBackupPayload`: they describe the
/// sender's machine, not the secrets.
///
/// Sanitising (see `sanitized(_:)`) runs on both sides: when the sender builds the payload,
/// and again on the recipient's side after decryption, so a hand-crafted share cannot smuggle
/// in state that a share never legitimately contains.
nonisolated struct SharedSecretsPayload: Codable, Sendable {
    static let currentVersion = 1

    let version: Int
    let createdAt: Date
    let vault: VaultSnapshot

    /// Builds a payload from the items, workspaces and templates the user chose to share.
    init(sharing snapshot: VaultSnapshot, createdAt: Date = .now) {
        version = Self.currentVersion
        self.createdAt = createdAt
        vault = Self.sanitized(snapshot)
    }

    private init(version: Int, createdAt: Date, vault: VaultSnapshot) {
        self.version = version
        self.createdAt = createdAt
        self.vault = vault
    }

    /// Keeps the secrets and what is needed to file them, and drops everything that is the
    /// sender's private history or a reference to the sender's machine:
    ///
    /// - master password history and private sidebar orderings (they can name clients);
    /// - per-item change history, dismissed health warnings, last-access time, trash state;
    /// - every field's previous values (old secrets the recipient was never given);
    /// - linked file references (a path and bookmark on the sender's disk);
    /// - a workspace's notes and linked folder (the same kind of path and bookmark);
    /// - members written by a newer PassStore, on every record: a share carries what this build
    ///   can show, and a crafted share must not plant opaque data a merge would then keep forever.
    static func sanitized(_ snapshot: VaultSnapshot) -> VaultSnapshot {
        VaultSnapshot(
            workspaces: snapshot.workspaces.map(sanitized),
            items: snapshot.items.map(sanitized),
            customTemplates: snapshot.customTemplates.map(sanitized),
            masterPasswordHistory: [],
            privateSidebarTagsOrder: [],
            privateSidebarEnvironmentsOrder: []
        )
    }

    /// A workspace travels only so the recipient can file the items in it.
    private static func sanitized(_ workspace: WorkspaceSnapshot) -> WorkspaceSnapshot {
        WorkspaceSnapshot(
            id: workspace.id,
            name: workspace.name,
            icon: workspace.icon,
            colorHex: workspace.colorHex,
            notes: "",
            isArchived: workspace.isArchived,
            createdAt: workspace.createdAt,
            updatedAt: workspace.updatedAt,
            sortOrder: workspace.sortOrder,
            environments: workspace.environments,
            linkedFolder: nil
        )
    }

    /// Templates travel whole, minus members a newer PassStore wrote, on them and their fields.
    private static func sanitized(_ template: TemplateSnapshot) -> TemplateSnapshot {
        TemplateSnapshot(
            id: template.id,
            itemTypeRawValue: template.itemTypeRawValue,
            name: template.name,
            createdAt: template.createdAt,
            updatedAt: template.updatedAt,
            fieldDefinitions: template.fieldDefinitions.map { definition in
                TemplateFieldSnapshot(
                    id: definition.id,
                    key: definition.key,
                    label: definition.label,
                    kindRawValue: definition.kindRawValue,
                    isSensitive: definition.isSensitive,
                    isCopyable: definition.isCopyable,
                    isMaskedByDefault: definition.isMaskedByDefault,
                    sortOrder: definition.sortOrder
                )
            }
        )
    }

    private static func sanitized(_ item: SecretItemSnapshot) -> SecretItemSnapshot {
        SecretItemSnapshot(
            id: item.id,
            title: item.title,
            typeRawValue: item.typeRawValue,
            environmentRawValue: item.environmentRawValue,
            customEnvironmentName: item.customEnvironmentName,
            notes: item.notes,
            tagsRawValue: item.tagsRawValue,
            isFavorite: item.isFavorite,
            isArchived: item.isArchived,
            createdAt: item.createdAt,
            updatedAt: item.updatedAt,
            lastAccessedAt: nil,
            expiresAt: item.expiresAt,
            deletedAt: nil,
            workspaceID: item.workspaceID,
            templateID: item.templateID,
            fields: item.fields.map { field in
                FieldValueSnapshot(
                    id: field.id,
                    fieldKey: field.fieldKey,
                    labelSnapshot: field.labelSnapshot,
                    kindRawValue: field.kindRawValue,
                    isSensitive: field.isSensitive,
                    isCopyable: field.isCopyable,
                    isMasked: field.isMasked,
                    sortOrder: field.sortOrder,
                    plainValue: field.plainValue,
                    previousValues: []
                )
            },
            changeHistory: [],
            ignoredHealthIssues: [],
            linkedFile: nil,
            envLayout: item.envLayout
        )
    }

    // MARK: Encoding

    func encoded() throws -> Data {
        try vault.validateResourceLimits()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }

    /// Decodes untrusted bytes. The caller has already bounded their size. Applies the same
    /// structural limits as a backup import, then sanitises.
    static func decode(_ data: Data) throws -> SharedSecretsPayload {
        let decoded = try JSONDecoder().decode(SharedSecretsPayload.self, from: data)
        guard decoded.version == currentVersion else {
            throw SecretSharingError.cannotOpen
        }
        try decoded.vault.validateResourceLimits()
        return SharedSecretsPayload(
            version: decoded.version,
            createdAt: decoded.createdAt,
            vault: sanitized(decoded.vault)
        )
    }
}
