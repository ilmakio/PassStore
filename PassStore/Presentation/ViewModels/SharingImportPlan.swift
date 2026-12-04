import Foundation

/// What opening a share would do to this vault, worked out before anything is written.
///
/// A share keeps the sender's item ids, so a second share of the same item from the same person
/// lands on the item the first one created. Unlike a backup merge, which never overwrites and
/// files a changed item as a separate "(imported)" copy, a share *updates* that item: that is
/// the point of sending it again. The comparison only looks at what a share carries — title,
/// type, environment, notes, tags, expiry, `.env` layout and fields — so the recipient's own
/// history, previous values, favourites, workspace and linked file never make an item look
/// changed, and are never touched by an update.
nonisolated struct SharingImportPlan: Sendable {
    enum Change: Sendable, Equatable {
        /// Not in the vault yet: added.
        case new
        /// In the vault with different contents: updated in place, its old values kept in history.
        case updated
        /// In the vault with the same contents: left alone.
        case unchanged
    }

    struct Entry: Identifiable, Sendable, Equatable {
        let id: UUID
        let title: String
        let typeRawValue: String
        let change: Change
        /// The local copy is in Recently Deleted. Updating it puts it back.
        let wasInTrash: Bool
    }

    let entries: [Entry]
    /// Items to append, already pointing at this vault's workspace and template ids.
    let newItems: [SecretItemSnapshot]
    /// Incoming contents for items that exist locally, template ids already remapped.
    let updatedItems: [SecretItemSnapshot]
    /// Workspaces the new items need that this vault does not have (matched by id, then by name).
    let workspacesToAdd: [WorkspaceSnapshot]
    /// Custom templates the items use that this vault does not have.
    let templatesToAdd: [TemplateSnapshot]

    var newCount: Int { entries.filter { $0.change == .new }.count }
    var updatedCount: Int { entries.filter { $0.change == .updated }.count }
    var unchangedCount: Int { entries.filter { $0.change == .unchanged }.count }
    var hasChanges: Bool { !newItems.isEmpty || !updatedItems.isEmpty }

    /// - Parameters:
    ///   - current: this vault, trash included.
    ///   - incoming: the opened share's snapshot, already sanitised and normalised.
    ///   - builtInTemplateIDs: ids that always exist and are never added.
    static func make(
        current: VaultSnapshot,
        incoming: VaultSnapshot,
        builtInTemplateIDs: Set<UUID>,
        receivedAt: Date = .now,
        receivedDetail: String? = nil
    ) -> SharingImportPlan {
        let localItems = Dictionary(current.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

        // Templates first: both new and updated items refer to them.
        var templateRemap: [UUID: UUID] = [:]
        var templatesToAdd: [TemplateSnapshot] = []
        let usedTemplateIDs = Set(incoming.items.compactMap(\.templateID))
        for template in incoming.customTemplates where usedTemplateIDs.contains(template.id) {
            if builtInTemplateIDs.contains(template.id) || current.customTemplates.contains(where: { $0.id == template.id }) {
                templateRemap[template.id] = template.id
            } else if let sameName = current.customTemplates.first(where: {
                $0.itemTypeRawValue == template.itemTypeRawValue
                    && $0.name.localizedCaseInsensitiveCompare(template.name) == .orderedSame
            }) {
                templateRemap[template.id] = sameName.id
            } else {
                templatesToAdd.append(template)
                templateRemap[template.id] = template.id
            }
        }

        var workspaceRemap: [UUID: UUID] = [:]
        var workspacesToAdd: [WorkspaceSnapshot] = []
        func localWorkspaceID(for id: UUID) -> UUID? {
            if let mapped = workspaceRemap[id] { return mapped }
            guard let workspace = incoming.workspaces.first(where: { $0.id == id }) else { return nil }
            let mapped: UUID
            if current.workspaces.contains(where: { $0.id == id }) {
                mapped = id
            } else if let sameName = current.workspaces.first(where: {
                $0.name.localizedCaseInsensitiveCompare(workspace.name) == .orderedSame
            }) {
                mapped = sameName.id
            } else {
                workspacesToAdd.append(workspace)
                mapped = id
            }
            workspaceRemap[id] = mapped
            return mapped
        }

        var entries: [Entry] = []
        var newItems: [SecretItemSnapshot] = []
        var updatedItems: [SecretItemSnapshot] = []
        var seen: Set<UUID> = []
        for item in incoming.items where seen.insert(item.id).inserted {
            let templateID = item.templateID.map { templateRemap[$0] ?? $0 }
            if let local = localItems[item.id] {
                let unchanged = isSameSharedContent(local, item)
                entries.append(Entry(
                    id: item.id,
                    title: item.title,
                    typeRawValue: item.typeRawValue,
                    change: unchanged ? .unchanged : .updated,
                    wasInTrash: local.deletedAt != nil
                ))
                if !unchanged {
                    updatedItems.append(copy(item, workspaceID: local.workspaceID, templateID: templateID))
                }
            } else {
                entries.append(Entry(
                    id: item.id,
                    title: item.title,
                    typeRawValue: item.typeRawValue,
                    change: .new,
                    wasInTrash: false
                ))
                var added = copy(item, workspaceID: item.workspaceID.flatMap(localWorkspaceID), templateID: templateID)
                added = copy(
                    added,
                    workspaceID: added.workspaceID,
                    templateID: added.templateID,
                    lastAccessedAt: receivedAt,
                    history: [SecretItemChangeEntry(kind: .created, changedAt: receivedAt, detail: receivedDetail)]
                )
                newItems.append(added)
            }
        }

        return SharingImportPlan(
            entries: entries,
            newItems: newItems,
            updatedItems: updatedItems,
            workspacesToAdd: workspacesToAdd,
            templatesToAdd: templatesToAdd
        )
    }

    /// Equal on everything a share carries, after the same trimming the editor applies on save,
    /// so applying an update and opening the same share again reports it as unchanged.
    static func isSameSharedContent(_ lhs: SecretItemSnapshot, _ rhs: SecretItemSnapshot) -> Bool {
        trimmed(lhs.title) == trimmed(rhs.title)
            && lhs.typeRawValue == rhs.typeRawValue
            && lhs.environmentRawValue == rhs.environmentRawValue
            && (lhs.customEnvironmentName.map(trimmed) ?? "") == (rhs.customEnvironmentName.map(trimmed) ?? "")
            && trimmed(lhs.notes) == trimmed(rhs.notes)
            && tags(lhs.tagsRawValue) == tags(rhs.tagsRawValue)
            && lhs.expiresAt == rhs.expiresAt
            && lhs.envLayout == rhs.envLayout
            && fields(lhs.fields) == fields(rhs.fields)
    }

    private struct ComparableField: Equatable {
        let key: String
        let label: String
        let kind: String
        let isSensitive: Bool
        let isCopyable: Bool
        let isMasked: Bool
        let sortOrder: Int
        let value: String
    }

    private static func fields(_ fields: [FieldValueSnapshot]) -> [ComparableField] {
        fields.map {
            ComparableField(
                key: trimmed($0.fieldKey),
                label: trimmed($0.labelSnapshot),
                kind: $0.kindRawValue,
                isSensitive: $0.isSensitive,
                isCopyable: $0.isCopyable,
                isMasked: $0.isMasked,
                sortOrder: $0.sortOrder,
                value: $0.plainValue
            )
        }
        .sorted {
            if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
            return $0.key < $1.key
        }
    }

    private static func tags(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { trimmed(String($0)) }
            .filter { !$0.isEmpty }
    }

    private static func trimmed(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func copy(
        _ item: SecretItemSnapshot,
        workspaceID: UUID?,
        templateID: UUID?,
        lastAccessedAt: Date? = nil,
        history: [SecretItemChangeEntry]? = nil
    ) -> SecretItemSnapshot {
        SecretItemSnapshot(
            id: item.id,
            title: item.title,
            typeRawValue: item.typeRawValue,
            environmentRawValue: item.environmentRawValue,
            customEnvironmentName: item.customEnvironmentName,
            notes: item.notes,
            tagsRawValue: item.tagsRawValue,
            // The sender's favourites are theirs. An update keeps the recipient's own flag.
            isFavorite: false,
            isArchived: item.isArchived,
            createdAt: item.createdAt,
            updatedAt: item.updatedAt,
            lastAccessedAt: lastAccessedAt ?? item.lastAccessedAt,
            expiresAt: item.expiresAt,
            deletedAt: nil,
            workspaceID: workspaceID,
            templateID: templateID,
            fields: item.fields,
            changeHistory: history ?? item.changeHistory,
            ignoredHealthIssues: [],
            linkedFile: nil,
            envLayout: item.envLayout
        )
    }
}
