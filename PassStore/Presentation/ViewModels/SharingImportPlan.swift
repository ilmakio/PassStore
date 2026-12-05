import Foundation

/// What opening a share would do to this vault, worked out before anything is written.
///
/// A share keeps the sender's item ids, so a second share of the same item lands on the item
/// the first one created. Ids are not secret, though: everyone an item was ever shared with has
/// its id. An item already in the vault is therefore only ever *updated in place* when the share
/// is signed by a contact the owner verified, and that contact is where the item came from
/// (`VaultSharingState.itemOrigins`) — or the item has no recorded origin and the owner confirms
/// the update for that one item. In every other case the incoming version is added next to the
/// existing item as a separate copy with a new id, and the existing item is not touched.
///
/// The comparison only looks at what a share carries — title, type, environment, notes, tags,
/// expiry, `.env` layout and fields — so the recipient's own history, previous values,
/// favourites, workspace and linked file never make an item look changed, and are never
/// touched by an update.
nonisolated struct SharingImportPlan: Sendable {
    /// Why an incoming item that collides with an existing one is added as a copy.
    enum CopyReason: Sendable, Equatable {
        /// Anonymous, signed by an unknown key, or by a contact who is not verified.
        case senderNotVerified
        /// The existing item came from a different sender.
        case differentOrigin
        /// The existing item has no recorded origin (it is the owner's own, or arrived
        /// anonymously): updating it needs the owner's say-so, item by item.
        case needsConfirmation
    }

    enum Change: Sendable, Equatable {
        /// Not in the vault yet: added.
        case new
        /// In the vault with different contents, from its verified origin: updated in place,
        /// its old values kept in history.
        case updated
        /// In the vault with different contents, but the sender may not change it: added as a
        /// separate item, and the existing one is left exactly as it is.
        case copied(CopyReason)
        /// Already in the vault with the same contents: nothing is added.
        case unchanged
    }

    struct Entry: Identifiable, Sendable, Equatable {
        /// The incoming item's id, as the sender has it.
        let id: UUID
        let title: String
        let typeRawValue: String
        let change: Change
        /// The local copy is in Recently Deleted. Updating it puts it back.
        let wasInTrash: Bool
    }

    /// The title a copy gets, after the backup merge's "(imported)" convention.
    static func copyTitle(for title: String) -> String { "\(title) (shared)" }

    let entries: [Entry]
    /// Items to append (new ones and copies), already pointing at this vault's workspace and
    /// template ids. Copies carry a new id.
    let newItems: [SecretItemSnapshot]
    /// Incoming contents for items to update in place, template ids already remapped.
    let updatedItems: [SecretItemSnapshot]
    /// Workspaces the added items need that this vault does not have (matched by id, then by name).
    let workspacesToAdd: [WorkspaceSnapshot]
    /// Custom templates the items use that this vault does not have.
    let templatesToAdd: [TemplateSnapshot]

    var newCount: Int { entries.filter { $0.change == .new }.count }
    var updatedCount: Int { entries.filter { $0.change == .updated }.count }
    var copiedCount: Int { entries.filter { if case .copied = $0.change { true } else { false } }.count }
    var unchangedCount: Int { entries.filter { $0.change == .unchanged }.count }
    var hasChanges: Bool { !newItems.isEmpty || !updatedItems.isEmpty }

    /// Whether writing this plan stores Key Pair items or templates, which only a vault that
    /// allows `.keyPairs` may hold. New items and templates are appended to the snapshot directly,
    /// past the item repository's check, so the import asks this itself.
    var needsKeyPairs: Bool {
        let types = newItems.map(\.typeRawValue) + updatedItems.map(\.typeRawValue) + templatesToAdd.map(\.itemTypeRawValue)
        return types.contains { SecretItemType(rawValue: $0)?.requiredFormatFeature == .keyPairs }
    }

    /// - Parameters:
    ///   - current: this vault, trash included.
    ///   - incoming: the opened share's snapshot, already sanitised and normalised.
    ///   - builtInTemplateIDs: ids that always exist and are never added.
    ///   - verifiedSender: the sender's fingerprint when the share is signed by a verified
    ///     contact; nil for every other sender, which can never update an item in place.
    ///   - itemOrigins: where items already received in shares came from.
    ///   - confirmedUpdates: items without a recorded origin the owner agreed to update.
    ///   - makeCopyID: a fresh id for each copy.
    static func make(
        current: VaultSnapshot,
        incoming: VaultSnapshot,
        builtInTemplateIDs: Set<UUID>,
        verifiedSender: String? = nil,
        itemOrigins: [UUID: String] = [:],
        confirmedUpdates: Set<UUID> = [],
        receivedAt: Date = .now,
        receivedDetail: String? = nil,
        makeCopyID: () -> UUID = UUID.init
    ) -> SharingImportPlan {
        let localItems = Dictionary(current.items.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

        // Templates first: every item refers to them.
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

        func added(_ item: SecretItemSnapshot, id: UUID, title: String, templateID: UUID?) -> SecretItemSnapshot {
            copy(
                item,
                id: id,
                title: title,
                workspaceID: item.workspaceID.flatMap(localWorkspaceID),
                templateID: templateID,
                lastAccessedAt: receivedAt,
                history: [SecretItemChangeEntry(kind: .created, changedAt: receivedAt, detail: receivedDetail)]
            )
        }

        var entries: [Entry] = []
        var newItems: [SecretItemSnapshot] = []
        var updatedItems: [SecretItemSnapshot] = []
        var seen: Set<UUID> = []
        for item in incoming.items where seen.insert(item.id).inserted {
            let templateID = item.templateID.map { templateRemap[$0] ?? $0 }
            guard let local = localItems[item.id] else {
                entries.append(Entry(id: item.id, title: item.title, typeRawValue: item.typeRawValue, change: .new, wasInTrash: false))
                newItems.append(added(item, id: item.id, title: item.title, templateID: templateID))
                continue
            }

            let change: Change
            if isSameSharedContent(local, item) {
                change = .unchanged
            } else if let verifiedSender {
                switch itemOrigins[item.id] {
                case verifiedSender?:
                    change = .updated
                case nil where confirmedUpdates.contains(item.id):
                    change = .updated
                case nil:
                    change = .copied(.needsConfirmation)
                case .some:
                    change = .copied(.differentOrigin)
                }
            } else {
                change = .copied(.senderNotVerified)
            }

            switch change {
            case .updated:
                updatedItems.append(copy(item, workspaceID: local.workspaceID, templateID: templateID))
                entries.append(Entry(id: item.id, title: item.title, typeRawValue: item.typeRawValue, change: .updated, wasInTrash: local.deletedAt != nil))
            case .copied:
                let title = copyTitle(for: item.title)
                let candidate = copy(item, title: title, workspaceID: nil, templateID: templateID)
                // Opening the same share twice must not pile up copies: a copy that would be
                // identical to an item already here is reported as unchanged instead.
                if current.items.contains(where: { $0.deletedAt == nil && isSameSharedContent($0, candidate) }) {
                    entries.append(Entry(id: item.id, title: item.title, typeRawValue: item.typeRawValue, change: .unchanged, wasInTrash: false))
                } else {
                    entries.append(Entry(id: item.id, title: item.title, typeRawValue: item.typeRawValue, change: change, wasInTrash: false))
                    newItems.append(added(item, id: makeCopyID(), title: title, templateID: templateID))
                }
            case .new, .unchanged:
                entries.append(Entry(id: item.id, title: item.title, typeRawValue: item.typeRawValue, change: change, wasInTrash: false))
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
        id: UUID? = nil,
        title: String? = nil,
        workspaceID: UUID?,
        templateID: UUID?,
        lastAccessedAt: Date? = nil,
        history: [SecretItemChangeEntry]? = nil
    ) -> SecretItemSnapshot {
        SecretItemSnapshot(
            id: id ?? item.id,
            title: title ?? item.title,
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
