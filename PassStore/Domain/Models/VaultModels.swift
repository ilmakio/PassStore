import Foundation
import Observation

@Observable
final class WorkspaceEntity: Identifiable, Hashable {
    let id: UUID
    var name: String
    var icon: String
    var colorHex: String
    var notes: String
    var isArchived: Bool
    var createdAt: Date
    var updatedAt: Date
    var sortOrder: Int
    var items: [SecretItemEntity]
    /// Environments this workspace declares, in the order they should be offered.
    ///
    /// Empty is the normal state for a workspace that is just a folder of secrets, and for
    /// every workspace in a vault written before 1.3 — in both cases the environments actually
    /// in use are derived from the items. See `WorkspaceEnvironment.resolvedList`.
    var environments: [WorkspaceEnvironment]
    /// The folder on disk this workspace belongs to, once the owner has linked one.
    var linkedFolder: LinkedFolderReference?
    /// Members a newer PassStore wrote on this record. Carried to the snapshot unchanged.
    var unknownMembers: [String: JSONValue]

    init(
        id: UUID = UUID(),
        name: String,
        icon: String = "shippingbox",
        colorHex: String = "#4A7AFF",
        notes: String = "",
        isArchived: Bool = false,
        createdAt: Date = .now,
        updatedAt: Date = .now,
        sortOrder: Int = 0,
        items: [SecretItemEntity] = [],
        environments: [WorkspaceEnvironment] = [],
        linkedFolder: LinkedFolderReference? = nil,
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.name = name
        self.icon = icon
        self.colorHex = colorHex
        self.notes = notes
        self.isArchived = isArchived
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.sortOrder = sortOrder
        self.items = items
        self.environments = environments
        self.linkedFolder = linkedFolder
        self.unknownMembers = unknownMembers
    }

    static func == (lhs: WorkspaceEntity, rhs: WorkspaceEntity) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

@Observable
final class SecretItemEntity: Identifiable, Hashable {
    let id: UUID
    var title: String
    var typeRawValue: String
    var environmentRawValue: String
    var customEnvironmentName: String?
    var notes: String
    var tagsRawValue: String
    var isFavorite: Bool
    var isArchived: Bool
    var createdAt: Date
    var updatedAt: Date
    var lastAccessedAt: Date?
    /// When this credential stops working, if its owner knows.
    ///
    /// Optional and unset by default: most secrets have no expiry, and inventing one for them
    /// would turn the health report into a wall of warnings about nothing.
    var expiresAt: Date?
    /// When this item was put in the trash, if it is there.
    ///
    /// Deleting used to be final, with one level of in-memory undo that died with the session.
    /// Deleting the wrong secret is not a mistake anybody should have to pay for permanently.
    var deletedAt: Date?
    weak var workspace: WorkspaceEntity?
    weak var template: SecretFieldTemplateEntity?
    var fields: [SecretFieldValueEntity]
    /// Newest-first audit trail. Never contains secret values — see `SecretItemChangeKind`.
    var changeHistory: [SecretItemChangeEntry]
    /// Health findings the owner chose to dismiss. Keyed to the value that produced them,
    /// so rotating a secret brings its finding back instead of hiding it forever.
    var ignoredHealthIssues: [IgnoredHealthIssue]
    /// The `.env` (or other text file) this item was imported from, if any.
    var linkedFile: LinkedFileReference?
    /// The shape of the `.env` this item holds — comments, ordering, blank lines, quoting — with
    /// no values in it. Nil for items that were never imported from one.
    var envLayout: EnvDocumentLayout?
    /// Members a newer PassStore wrote on this record. Carried to the snapshot unchanged.
    var unknownMembers: [String: JSONValue]

    init(
        id: UUID = UUID(),
        title: String,
        type: SecretItemType,
        environment: EnvironmentValue = .preset(.dev),
        notes: String = "",
        tags: [String] = [],
        isFavorite: Bool = false,
        isArchived: Bool = false,
        createdAt: Date = .now,
        updatedAt: Date = .now,
        lastAccessedAt: Date? = nil,
        expiresAt: Date? = nil,
        deletedAt: Date? = nil,
        workspace: WorkspaceEntity? = nil,
        template: SecretFieldTemplateEntity? = nil,
        fields: [SecretFieldValueEntity] = [],
        changeHistory: [SecretItemChangeEntry] = [],
        ignoredHealthIssues: [IgnoredHealthIssue] = [],
        linkedFile: LinkedFileReference? = nil,
        envLayout: EnvDocumentLayout? = nil,
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.title = title
        self.typeRawValue = type.rawValue
        self.environmentRawValue = environment.kind.rawValue
        self.customEnvironmentName = environment.customName
        self.notes = notes
        self.tagsRawValue = tags.joined(separator: ",")
        self.isFavorite = isFavorite
        self.isArchived = isArchived
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.lastAccessedAt = lastAccessedAt
        self.expiresAt = expiresAt
        self.deletedAt = deletedAt
        self.workspace = workspace
        self.template = template
        self.fields = fields
        self.changeHistory = changeHistory
        self.ignoredHealthIssues = ignoredHealthIssues
        self.linkedFile = linkedFile
        self.envLayout = envLayout
        self.unknownMembers = unknownMembers
    }

    static func == (lhs: SecretItemEntity, rhs: SecretItemEntity) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

@Observable
final class SecretFieldValueEntity: Identifiable, Hashable {
    let id: UUID
    var fieldKey: String
    var labelSnapshot: String
    var kindRawValue: String
    var isSensitive: Bool
    var isCopyable: Bool
    var isMasked: Bool
    var sortOrder: Int
    var secretReference: String?
    var plainValue: String
    /// Newest-first previous values of this field.
    ///
    /// Unlike the 1.1.1 audit trail — which records only *that* a secret changed — this keeps
    /// the value itself, so a rotated password can be read back or restored. It rides inside
    /// the same encrypted envelope as everything else and is capped by
    /// `SecretItemRepository.valueHistoryLimit`; the owner can switch it off or purge it.
    var previousValues: [SecretValueVersion]
    /// Members a newer PassStore wrote on this record. Carried to the snapshot unchanged.
    var unknownMembers: [String: JSONValue]
    weak var item: SecretItemEntity?

    init(
        id: UUID = UUID(),
        fieldKey: String,
        labelSnapshot: String,
        kind: FieldKind,
        isSensitive: Bool,
        isCopyable: Bool = true,
        isMasked: Bool = false,
        sortOrder: Int = 0,
        secretReference: String? = nil,
        plainValue: String = "",
        previousValues: [SecretValueVersion] = [],
        unknownMembers: [String: JSONValue] = [:],
        item: SecretItemEntity? = nil
    ) {
        self.id = id
        self.fieldKey = fieldKey
        self.labelSnapshot = labelSnapshot
        self.kindRawValue = kind.rawValue
        self.isSensitive = isSensitive
        self.isCopyable = isCopyable
        self.isMasked = isMasked
        self.sortOrder = sortOrder
        self.secretReference = secretReference
        self.plainValue = plainValue
        self.previousValues = previousValues
        self.unknownMembers = unknownMembers
        self.item = item
    }

    static func == (lhs: SecretFieldValueEntity, rhs: SecretFieldValueEntity) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

@Observable
final class SecretFieldTemplateEntity: Identifiable, Hashable {
    let id: UUID
    var itemTypeRawValue: String
    var name: String
    var isBuiltIn: Bool
    var createdAt: Date
    var updatedAt: Date
    var fieldDefinitions: [SecretFieldDefinitionEntity]
    /// Members a newer PassStore wrote on this record. Carried to the snapshot unchanged.
    var unknownMembers: [String: JSONValue]

    init(
        id: UUID = UUID(),
        itemType: SecretItemType,
        name: String,
        isBuiltIn: Bool,
        createdAt: Date = .now,
        updatedAt: Date = .now,
        fieldDefinitions: [SecretFieldDefinitionEntity] = [],
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.itemTypeRawValue = itemType.rawValue
        self.name = name
        self.isBuiltIn = isBuiltIn
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.fieldDefinitions = fieldDefinitions
        self.unknownMembers = unknownMembers
    }

    static func == (lhs: SecretFieldTemplateEntity, rhs: SecretFieldTemplateEntity) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

@Observable
final class SecretFieldDefinitionEntity: Identifiable, Hashable {
    let id: UUID
    var key: String
    var label: String
    var kindRawValue: String
    var isSensitive: Bool
    var isCopyable: Bool
    var isMaskedByDefault: Bool
    var sortOrder: Int
    /// Members a newer PassStore wrote on this record. Carried to the snapshot unchanged.
    var unknownMembers: [String: JSONValue]
    weak var template: SecretFieldTemplateEntity?

    init(
        id: UUID = UUID(),
        key: String,
        label: String,
        kind: FieldKind,
        isSensitive: Bool,
        isCopyable: Bool = true,
        isMaskedByDefault: Bool = false,
        sortOrder: Int = 0,
        unknownMembers: [String: JSONValue] = [:],
        template: SecretFieldTemplateEntity? = nil
    ) {
        self.id = id
        self.key = key
        self.label = label
        self.kindRawValue = kind.rawValue
        self.isSensitive = isSensitive
        self.isCopyable = isCopyable
        self.isMaskedByDefault = isMaskedByDefault
        self.sortOrder = sortOrder
        self.unknownMembers = unknownMembers
        self.template = template
    }

    static func == (lhs: SecretFieldDefinitionEntity, rhs: SecretFieldDefinitionEntity) -> Bool {
        lhs.id == rhs.id
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

/// Which environment a secret targets.
///
/// Actor-independent because the types built on it are: `WorkspaceEnvironment` resolves lists off
/// the main actor and `EnvFileDiscoveryService` classifies file names inside a detached task, and
/// both are `nonisolated`. Leaving this one on the main actor made every such use a warning that
/// the Swift 6 language mode turns into an error.
nonisolated struct EnvironmentValue: Codable, Hashable {
    let kind: EnvironmentKind
    let customName: String?

    static func preset(_ kind: EnvironmentKind) -> EnvironmentValue {
        EnvironmentValue(kind: kind, customName: nil)
    }

    static func custom(_ name: String) -> EnvironmentValue {
        EnvironmentValue(kind: .custom, customName: name)
    }

    var title: String {
        kind == .custom ? (customName?.isEmpty == false ? customName! : "Custom") : kind.title
    }
}

struct FieldDraft: Identifiable, Hashable {
    var id: UUID = UUID()
    var key: String
    var label: String
    var value: String
    var kind: FieldKind
    var isSensitive: Bool
    var isCopyable: Bool
    var isMasked: Bool
    var sortOrder: Int
    var secretReference: String?

    init(
        id: UUID = UUID(),
        key: String,
        label: String,
        value: String = "",
        kind: FieldKind,
        isSensitive: Bool,
        isCopyable: Bool = true,
        isMasked: Bool = false,
        sortOrder: Int = 0,
        secretReference: String? = nil
    ) {
        self.id = id
        self.key = key
        self.label = label
        self.value = value
        self.kind = kind
        self.isSensitive = isSensitive
        self.isCopyable = isCopyable
        self.isMasked = isMasked
        self.sortOrder = sortOrder
        self.secretReference = secretReference
    }
}

struct SecretItemDraft: Identifiable, Equatable {
    var id: UUID?
    var title: String
    var type: SecretItemType
    var workspaceID: UUID?
    var environment: EnvironmentValue
    var notes: String
    var tags: [String]
    var isFavorite: Bool
    var isArchived: Bool = false
    /// Unset means "no expiry", which is what almost every secret has.
    var expiresAt: Date?
    var fieldDrafts: [FieldDraft]
    var templateID: UUID?
    /// Carried through the editor so saving does not drop an existing file link.
    var linkedFile: LinkedFileReference?
    /// Carried through for the same reason: an edit must not cost the item the formatting of the
    /// `.env` it came from.
    var envLayout: EnvDocumentLayout?

    static let empty = SecretItemDraft(
        title: "",
        type: .generic,
        workspaceID: nil,
        environment: .preset(.dev),
        notes: "",
        tags: [],
        isFavorite: false,
        fieldDrafts: []
    )
}

struct WorkspaceDraft: Equatable {
    var id: UUID?
    var name: String
    var icon: String
    var colorHex: String
    var notes: String
    /// Declared environments, carried through the editor. Renaming one here moves the items
    /// that were in it — see `VaultViewModel.saveWorkspace(_:)`.
    var environments: [WorkspaceEnvironment] = []

    static let empty = WorkspaceDraft(name: "", icon: "shippingbox", colorHex: "#4A7AFF", notes: "")
}

struct TemplateFieldDraft: Identifiable, Hashable {
    var id: UUID = UUID()
    var key: String
    var label: String
    var kind: FieldKind
    var isSensitive: Bool
    var isCopyable: Bool
    var isMaskedByDefault: Bool
    var sortOrder: Int
}

struct TemplateDraft {
    var id: UUID?
    var name: String
    var itemType: SecretItemType
    var fieldDefinitions: [TemplateFieldDraft]
}

struct FieldResolvedValue: Identifiable, Hashable {
    let id: UUID
    let key: String
    let label: String
    let value: String
    let kind: FieldKind
    let isSensitive: Bool
    let isCopyable: Bool
    let isMasked: Bool
    let sortOrder: Int
    /// Newest-first previous values, empty when history is off or the field never changed.
    let previousValues: [SecretValueVersion]

    init(
        id: UUID,
        key: String,
        label: String,
        value: String,
        kind: FieldKind,
        isSensitive: Bool,
        isCopyable: Bool,
        isMasked: Bool,
        sortOrder: Int,
        previousValues: [SecretValueVersion] = []
    ) {
        self.id = id
        self.key = key
        self.label = label
        self.value = value
        self.kind = kind
        self.isSensitive = isSensitive
        self.isCopyable = isCopyable
        self.isMasked = isMasked
        self.sortOrder = sortOrder
        self.previousValues = previousValues
    }
}

/// Shared rules for reading meaning out of a field's key and label.
enum SecretFieldClassification {
    /// True for fields that hold a rotatable login password rather than some other secret.
    /// Used both to offer the generator and to date credentials in the health audit.
    static func isPasswordLike(key: String, label: String) -> Bool {
        let descriptor = "\(key) \(label)".lowercased()
        return descriptor.contains("password") || descriptor.contains("passphrase")
    }
}

// MARK: - Secret value history

/// A value a field used to hold, and when it stopped holding it.
///
/// This is the one structure in the vault that stores an *old* secret on purpose. That is a
/// real trade-off — a rotated password stays recoverable until the history is trimmed — so
/// it is capped, purgeable per item, and switchable off entirely in Settings.
nonisolated struct SecretValueVersion: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    private(set) var value: String
    /// When this value was replaced by a newer one.
    let replacedAt: Date
    /// Members written by a newer PassStore, kept and written back unchanged.
    private(set) var unknownMembers: [String: JSONValue]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, value, replacedAt
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)

    init(id: UUID = UUID(), value: String, replacedAt: Date = .now, unknownMembers: [String: JSONValue] = [:]) {
        self.id = id
        self.value = value
        self.replacedAt = replacedAt
        self.unknownMembers = unknownMembers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        value = try container.decodeIfPresent(String.self, forKey: .value) ?? ""
        replacedAt = try container.decodeIfPresent(Date.self, forKey: .replacedAt) ?? .now
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(value, forKey: .value)
        try container.encode(replacedAt, forKey: .replacedAt)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }

    mutating func securelyClear() {
        // Unknown members may hold secret material too; dropping them is the best available.
        unknownMembers = [:]
        guard !value.isEmpty else { return }
        value = String(repeating: "\0", count: value.utf8.count)
        value.removeAll(keepingCapacity: false)
    }
}

// MARK: - Linked files

/// A file on disk this item mirrors — in practice the `.env` it was imported from.
///
/// The bookmark is what survives the sandbox across launches; `displayPath` exists so the UI
/// can name the file even when the bookmark no longer resolves.
nonisolated struct LinkedFileReference: Codable, Hashable, Sendable {
    /// Security-scoped bookmark. Nil when the link was restored from a backup taken on
    /// another Mac, in which case the file has to be re-picked.
    var bookmark: Data?
    var displayPath: String
    /// Digest of the file contents at the last successful sync, in either direction.
    var syncedDigest: String?
    var syncedAt: Date?
    /// Digest of what the vault held at the last sync, so local edits can be told apart
    /// from on-disk edits instead of guessing.
    var syncedVaultDigest: String?
    /// Whether the file was stored parsed into one field per key, or as one blob.
    var parsedIntoFields: Bool
    /// A newly selected file whose contents did not match the vault when it was linked.
    /// No side is considered authoritative until the owner explicitly pulls or pushes.
    var requiresInitialSync: Bool
    /// Digest of each variable's value at the last sync, keyed by variable name.
    ///
    /// The whole-file digests can only say *that* something moved. These say which side moved for
    /// each variable, which is what makes "this one changed on disk — take it" possible without
    /// deciding anything about the rest of the file. Nil for links made before 1.2.1, where the
    /// answer is honestly unknown.
    var syncedFieldDigests: [String: String]?

    init(
        bookmark: Data? = nil,
        displayPath: String,
        syncedDigest: String? = nil,
        syncedAt: Date? = nil,
        syncedVaultDigest: String? = nil,
        parsedIntoFields: Bool = true,
        requiresInitialSync: Bool = false,
        syncedFieldDigests: [String: String]? = nil
    ) {
        self.bookmark = bookmark
        self.displayPath = displayPath
        self.syncedDigest = syncedDigest
        self.syncedAt = syncedAt
        self.syncedVaultDigest = syncedVaultDigest
        self.parsedIntoFields = parsedIntoFields
        self.requiresInitialSync = requiresInitialSync
        self.syncedFieldDigests = syncedFieldDigests
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        bookmark = try container.decodeIfPresent(Data.self, forKey: .bookmark)
        displayPath = try container.decodeIfPresent(String.self, forKey: .displayPath) ?? ""
        syncedDigest = try container.decodeIfPresent(String.self, forKey: .syncedDigest)
        syncedAt = try container.decodeIfPresent(Date.self, forKey: .syncedAt)
        syncedVaultDigest = try container.decodeIfPresent(String.self, forKey: .syncedVaultDigest)
        parsedIntoFields = try container.decodeIfPresent(Bool.self, forKey: .parsedIntoFields) ?? true
        requiresInitialSync = try container.decodeIfPresent(Bool.self, forKey: .requiresInitialSync) ?? false
        syncedFieldDigests = try container.decodeIfPresent([String: String].self, forKey: .syncedFieldDigests)
    }

    var fileName: String {
        (displayPath as NSString).lastPathComponent
    }

    /// Path with the home directory abbreviated, which is what the UI should show.
    var abbreviatedPath: String {
        (displayPath as NSString).abbreviatingWithTildeInPath
    }
}

// MARK: - Backup import

/// What a `.pstore` contains, shown before anything is written.
///
/// Restoring used to replace the entire vault the instant the password was accepted, with no
/// preview and no way back. Now the contents are summarised first and the owner picks how to
/// apply them.
struct ImportPreview {
    enum Mode: String, CaseIterable, Identifiable {
        /// Discard the current vault and take the backup as-is.
        case replace
        /// Keep everything current and add what the backup has and the vault does not.
        case merge

        var id: String { rawValue }

        var title: String {
            switch self {
            case .replace: "Replace"
            case .merge: "Merge"
            }
        }

        var explanation: String {
            switch self {
            case .replace:
                "Everything currently in your vault is discarded and replaced by the backup."
            case .merge:
                "Your current items are kept. Anything the backup has and your vault does not is added; nothing is overwritten."
            }
        }
    }

    let itemCount: Int
    let workspaceCount: Int
    let templateCount: Int
    let createdAt: Date?
    let fileName: String
    /// Items whose id already exists locally with different contents. Merge imports these
    /// as separate copies rather than overwriting.
    let conflictingItemCount: Int
    /// Items the vault already has byte-for-byte; merge skips these entirely.
    let identicalItemCount: Int
    /// True for legacy v1/v2 exports, which carry items only — no settings, no workspaces.
    let isLegacyFormat: Bool
    /// What a format 1 vault takes differently from the backup. Empty for a format 2 vault.
    var formatAdjustment = ImportFormatAdjustment()

    var newItemCount: Int { max(0, itemCount - conflictingItemCount - identicalItemCount) }
}

/// What restoring a backup changes or leaves out because the vault is still format 1 (vault
/// format v2, decision 6).
///
/// PassStore 1.x turns Key Pair items into Generic Secrets and drops the sharing key and contacts
/// the next time it saves a format 1 vault. So a restore into one does that up front, and the
/// preview says so before anything is written: Key Pair items and templates arrive as Generic
/// Secrets with the same fields and values (nothing secret is lost, and the type can be set back
/// after the upgrade), and the backup's sharing data stays out, leaving the vault's own.
struct ImportFormatAdjustment: Equatable {
    /// Key Pair items restored as Generic Secrets by a replace: all of the backup's.
    var keyPairItemsReplacing = 0
    /// The same for a merge, which skips the ones the vault already holds.
    var keyPairItemsMerging = 0
    /// Key Pair templates restored as Generic Secret templates by a replace, and by a merge.
    var keyPairTemplatesReplacing = 0
    var keyPairTemplatesMerging = 0
    /// The backup holds a sharing key, which a replace leaves out.
    var leavesOutSharingKey = false
    /// Contacts in the backup, which a replace leaves out.
    var leftOutContacts = 0

    /// What the preview says for `mode`; nil when the restore changes nothing. A merge never takes
    /// the backup's sharing data, whatever the format, so only a replace mentions it.
    func notice(for mode: ImportPreview.Mode) -> String? {
        let keyPairItems = mode == .replace ? keyPairItemsReplacing : keyPairItemsMerging
        let keyPairTemplates = mode == .replace ? keyPairTemplatesReplacing : keyPairTemplatesMerging
        var parts: [String] = []
        if keyPairItems > 0 {
            parts.append(keyPairItems == 1
                ? "1 Key Pair item will be restored as a Generic Secret"
                : "\(keyPairItems) Key Pair items will be restored as Generic Secrets")
        }
        if keyPairTemplates > 0 {
            parts.append(keyPairTemplates == 1
                ? "1 Key Pair template will be restored as a Generic Secret template"
                : "\(keyPairTemplates) Key Pair templates will be restored as Generic Secret templates")
        }
        if mode == .replace, let sharing = leftOutSharing {
            parts.append(sharing)
        }
        guard !parts.isEmpty else { return nil }
        let sentence = Self.joined(parts)
        return sentence.prefix(1).uppercased() + sentence.dropFirst()
            + ", because this vault is still in the PassStore 1 format. "
            + "Restoring this backup again after the vault is upgraded brings everything back as it is in the backup."
    }

    private var leftOutSharing: String? {
        let contacts = leftOutContacts == 1 ? "1 contact" : "\(leftOutContacts) contacts"
        switch (leavesOutSharingKey, leftOutContacts > 0) {
        case (true, true): return "the backup’s sharing key and \(contacts) are left out"
        case (true, false): return "the backup’s sharing key is left out"
        case (false, true): return "the backup’s \(contacts) \(leftOutContacts == 1 ? "is" : "are") left out"
        case (false, false): return nil
        }
    }

    fileprivate static func joined(_ parts: [String]) -> String {
        guard parts.count > 1 else { return parts.first ?? "" }
        return parts.dropLast().joined(separator: ", ") + " and " + (parts.last ?? "")
    }
}

/// What "Export for PassStore 1.x…" changes or leaves out (vault format v2, design §7.4,
/// "Downgrade"). PassStore 1.x restores the same `.pstore` backup, but has no Key Pair type and no
/// sharing, so the export converts or drops them, and the sheet says so before anything is written.
struct PassStore1ExportLoss: Equatable {
    var keyPairItems = 0
    var keyPairTemplates = 0
    var hasSharingKey = false
    var contacts = 0

    /// The sentences the sheet shows: what this vault loses, then what any vault loses.
    var notice: [String] {
        var converted: [String] = []
        if keyPairItems > 0 {
            converted.append(keyPairItems == 1 ? "1 Key Pair item" : "\(keyPairItems) Key Pair items")
        }
        if keyPairTemplates > 0 {
            converted.append(keyPairTemplates == 1 ? "1 Key Pair template" : "\(keyPairTemplates) Key Pair templates")
        }
        var sentences: [String] = []
        if !converted.isEmpty {
            sentences.append(ImportFormatAdjustment.joined(converted)
                + " become Generic Secrets, with the same fields and values.")
        }
        let contactsText = contacts == 1 ? "1 contact" : "\(contacts) contacts"
        switch (hasSharingKey, contacts > 0) {
        case (true, true): sentences.append("Your sharing key and \(contactsText) are left out.")
        case (true, false): sentences.append("Your sharing key is left out.")
        case (false, true): sentences.append("Your \(contactsText) \(contacts == 1 ? "is" : "are") left out.")
        case (false, false): break
        }
        sentences.append("PassStore 1.x ignores anything else that only newer versions know about. It cannot open this vault itself: restore the file there with File › Restore Backup….")
        return sentences
    }
}

/// Result of applying an import, for the confirmation message.
struct ImportOutcome {
    let mode: ImportPreview.Mode
    let addedItems: Int
    let addedWorkspaces: Int
    let skippedIdentical: Int

    var summary: String {
        switch mode {
        case .replace:
            return "Vault replaced with \(addedItems) \(addedItems == 1 ? "item" : "items")."
        case .merge:
            var parts = ["\(addedItems) \(addedItems == 1 ? "item" : "items") added"]
            if addedWorkspaces > 0 {
                parts.append("\(addedWorkspaces) \(addedWorkspaces == 1 ? "workspace" : "workspaces") added")
            }
            if skippedIdentical > 0 {
                parts.append("\(skippedIdentical) already present")
            }
            return parts.joined(separator: ", ") + "."
        }
    }
}

// MARK: - Audit history

/// One recorded change to an item.
///
/// `detail` carries a field *label* at most. Storing a value here — even a redacted one —
/// would put plaintext secrets in a structure the UI renders unmasked, so it never happens.
nonisolated struct SecretItemChangeEntry: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let kindRawValue: String
    let changedAt: Date
    let detail: String?

    var kind: SecretItemChangeKind {
        SecretItemChangeKind(rawValue: kindRawValue) ?? .detailsUpdated
    }

    init(id: UUID = UUID(), kind: SecretItemChangeKind, changedAt: Date = .now, detail: String? = nil) {
        self.id = id
        self.kindRawValue = kind.rawValue
        self.changedAt = changedAt
        self.detail = detail
    }

    /// Older vaults never wrote history, so every field tolerates absence rather than
    /// failing the whole vault decode.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        kindRawValue = try container.decodeIfPresent(String.self, forKey: .kindRawValue) ?? SecretItemChangeKind.detailsUpdated.rawValue
        changedAt = try container.decodeIfPresent(Date.self, forKey: .changedAt) ?? .now
        detail = try container.decodeIfPresent(String.self, forKey: .detail)
    }
}

/// A vault-health finding the owner dismissed.
///
/// The identity includes a digest of the offending value, so an ignore silently stops
/// applying the moment that value changes — dismissing a weak password hides today's
/// warning, not tomorrow's.
nonisolated struct IgnoredHealthIssue: Identifiable, Codable, Hashable, Sendable {
    let kindRawValue: String
    let fieldKey: String
    let valueDigest: String
    let ignoredAt: Date

    var id: String { "\(kindRawValue)|\(fieldKey)|\(valueDigest)" }

    init(kindRawValue: String, fieldKey: String, valueDigest: String, ignoredAt: Date = .now) {
        self.kindRawValue = kindRawValue
        self.fieldKey = fieldKey
        self.valueDigest = valueDigest
        self.ignoredAt = ignoredAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        kindRawValue = try container.decodeIfPresent(String.self, forKey: .kindRawValue) ?? ""
        fieldKey = try container.decodeIfPresent(String.self, forKey: .fieldKey) ?? ""
        valueDigest = try container.decodeIfPresent(String.self, forKey: .valueDigest) ?? ""
        ignoredAt = try container.decodeIfPresent(Date.self, forKey: .ignoredAt) ?? .now
    }
}

/// When the master password was set or rotated.
///
/// Lives inside the encrypted vault payload, not in `vault.meta`: the metadata file is
/// plaintext on disk, and when someone changes their master password is nobody's business.
nonisolated struct MasterPasswordChangeEntry: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let kindRawValue: String
    let changedAt: Date

    var kind: MasterPasswordChangeKind {
        MasterPasswordChangeKind(rawValue: kindRawValue) ?? .changed
    }

    init(id: UUID = UUID(), kind: MasterPasswordChangeKind, changedAt: Date = .now) {
        self.id = id
        self.kindRawValue = kind.rawValue
        self.changedAt = changedAt
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        kindRawValue = try container.decodeIfPresent(String.self, forKey: .kindRawValue) ?? MasterPasswordChangeKind.changed.rawValue
        changedAt = try container.decodeIfPresent(Date.self, forKey: .changedAt) ?? .now
    }
}

// MARK: - Bulk edit

/// Edits applied across a multi-selection. Every action defaults to "leave it alone",
/// so an empty draft is a no-op and the sheet can only ever do what was explicitly asked.
struct BulkEditDraft {
    var tagsToAdd: [String] = []
    var tagsToRemove: [String] = []
    var workspaceAction: BulkEditWorkspaceAction = .keep
    var environmentAction: BulkEditEnvironmentAction = .keep
    var favoriteAction: BulkEditBooleanAction = .keep
    var archiveAction: BulkEditBooleanAction = .keep

    static let empty = BulkEditDraft()

    var hasChanges: Bool {
        !tagsToAdd.isEmpty
            || !tagsToRemove.isEmpty
            || workspaceAction != .keep
            || environmentAction != .keep
            || favoriteAction != .keep
            || archiveAction != .keep
    }

    /// Human summary for the confirm button, e.g. "2 tags added, moved to workspace".
    var summary: String {
        var parts: [String] = []
        if !tagsToAdd.isEmpty { parts.append("\(tagsToAdd.count) \(tagsToAdd.count == 1 ? "tag" : "tags") added") }
        if !tagsToRemove.isEmpty { parts.append("\(tagsToRemove.count) \(tagsToRemove.count == 1 ? "tag" : "tags") removed") }
        switch workspaceAction {
        case .keep: break
        case .move: parts.append("moved to workspace")
        case .clear: parts.append("workspace cleared")
        }
        if case .set = environmentAction { parts.append("environment set") }
        switch favoriteAction {
        case .keep: break
        case .enable: parts.append("favorited")
        case .disable: parts.append("unfavorited")
        }
        switch archiveAction {
        case .keep: break
        case .enable: parts.append("archived")
        case .disable: parts.append("restored")
        }
        return parts.isEmpty ? "No changes" : parts.joined(separator: ", ")
    }
}

nonisolated struct ExportedItemPayload: Codable, Sendable {
    let id: UUID
    let workspaceName: String?
    let title: String
    let type: String
    let environment: String
    let notes: String
    let tags: [String]
    let isFavorite: Bool
    let createdAt: Date
    let updatedAt: Date
    let fields: [ExportedFieldPayload]
}

nonisolated struct ExportedFieldPayload: Codable, Sendable {
    let key: String
    let label: String
    let value: String
    let kind: String
    let isSensitive: Bool
}

// MARK: - Full Backup Payload (v3)

nonisolated struct ExportedSettingsPayload: Codable, Sendable {
    let autoLockInterval: TimeInterval
    let clipboardClearInterval: TimeInterval
    let biometricsEnabled: Bool
    let globalCommandPaletteHotkeyEnabled: Bool
    let sidebarLibraryExpanded: Bool
    let sidebarWorkspacesExpanded: Bool
    let sidebarTypesExpanded: Bool
    let sidebarTagsExpanded: Bool
    let sidebarEnvironmentsExpanded: Bool
    let sidebarTypesOrder: [String]
    let sidebarTagsOrder: [String]
    let sidebarEnvironmentsOrder: [String]
    /// Added in 1.2.0. Backups written earlier decode these to their defaults.
    let unlocksWithBiometricsAutomatically: Bool
    let locksOnSystemLock: Bool
    let keepsSecretValueHistory: Bool
    let checksLinkedFilesOnFocus: Bool
    let itemSortOrderRawValue: String

    init(
        autoLockInterval: TimeInterval,
        clipboardClearInterval: TimeInterval,
        biometricsEnabled: Bool,
        globalCommandPaletteHotkeyEnabled: Bool,
        sidebarLibraryExpanded: Bool,
        sidebarWorkspacesExpanded: Bool,
        sidebarTypesExpanded: Bool,
        sidebarTagsExpanded: Bool,
        sidebarEnvironmentsExpanded: Bool,
        sidebarTypesOrder: [String],
        sidebarTagsOrder: [String],
        sidebarEnvironmentsOrder: [String],
        unlocksWithBiometricsAutomatically: Bool = true,
        locksOnSystemLock: Bool = true,
        keepsSecretValueHistory: Bool = true,
        checksLinkedFilesOnFocus: Bool = true,
        itemSortOrderRawValue: String = ItemSortOrder.title.rawValue
    ) {
        self.autoLockInterval = autoLockInterval
        self.clipboardClearInterval = clipboardClearInterval
        self.biometricsEnabled = biometricsEnabled
        self.globalCommandPaletteHotkeyEnabled = globalCommandPaletteHotkeyEnabled
        self.sidebarLibraryExpanded = sidebarLibraryExpanded
        self.sidebarWorkspacesExpanded = sidebarWorkspacesExpanded
        self.sidebarTypesExpanded = sidebarTypesExpanded
        self.sidebarTagsExpanded = sidebarTagsExpanded
        self.sidebarEnvironmentsExpanded = sidebarEnvironmentsExpanded
        self.sidebarTypesOrder = sidebarTypesOrder
        self.sidebarTagsOrder = sidebarTagsOrder
        self.sidebarEnvironmentsOrder = sidebarEnvironmentsOrder
        self.unlocksWithBiometricsAutomatically = unlocksWithBiometricsAutomatically
        self.locksOnSystemLock = locksOnSystemLock
        self.keepsSecretValueHistory = keepsSecretValueHistory
        self.checksLinkedFilesOnFocus = checksLinkedFilesOnFocus
        self.itemSortOrderRawValue = itemSortOrderRawValue
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        autoLockInterval = try container.decode(TimeInterval.self, forKey: .autoLockInterval)
        clipboardClearInterval = try container.decode(TimeInterval.self, forKey: .clipboardClearInterval)
        biometricsEnabled = try container.decode(Bool.self, forKey: .biometricsEnabled)
        globalCommandPaletteHotkeyEnabled = try container.decode(Bool.self, forKey: .globalCommandPaletteHotkeyEnabled)
        sidebarLibraryExpanded = try container.decode(Bool.self, forKey: .sidebarLibraryExpanded)
        sidebarWorkspacesExpanded = try container.decode(Bool.self, forKey: .sidebarWorkspacesExpanded)
        sidebarTypesExpanded = try container.decode(Bool.self, forKey: .sidebarTypesExpanded)
        sidebarTagsExpanded = try container.decode(Bool.self, forKey: .sidebarTagsExpanded)
        sidebarEnvironmentsExpanded = try container.decode(Bool.self, forKey: .sidebarEnvironmentsExpanded)
        sidebarTypesOrder = try container.decode([String].self, forKey: .sidebarTypesOrder)
        sidebarTagsOrder = try container.decode([String].self, forKey: .sidebarTagsOrder)
        sidebarEnvironmentsOrder = try container.decode([String].self, forKey: .sidebarEnvironmentsOrder)
        unlocksWithBiometricsAutomatically = try container.decodeIfPresent(Bool.self, forKey: .unlocksWithBiometricsAutomatically) ?? true
        locksOnSystemLock = try container.decodeIfPresent(Bool.self, forKey: .locksOnSystemLock) ?? true
        keepsSecretValueHistory = try container.decodeIfPresent(Bool.self, forKey: .keepsSecretValueHistory) ?? true
        checksLinkedFilesOnFocus = try container.decodeIfPresent(Bool.self, forKey: .checksLinkedFilesOnFocus) ?? true
        itemSortOrderRawValue = try container.decodeIfPresent(String.self, forKey: .itemSortOrderRawValue) ?? ItemSortOrder.title.rawValue
    }
}

nonisolated struct ExportedBackupPayload: Codable, Sendable {
    let vault: VaultSnapshot
    let settings: ExportedSettingsPayload
}

nonisolated struct WrappedVaultKey: Codable, Equatable, Sendable {
    /// KDF algorithm. Nil or "pbkdf2-sha256" = legacy PBKDF2; "argon2id" = Argon2id.
    let kdfAlgorithm: String?
    let salt: String
    /// PBKDF2: iteration count. Argon2id: opslimit (number of passes).
    let iterations: Int
    /// Argon2id only: memory limit in bytes (e.g. 268_435_456 = 256 MB). Nil for PBKDF2.
    let memoryLimit: Int?
    let nonce: String
    let ciphertext: String
    let tag: String
}

nonisolated struct VaultMetadata: Codable, Sendable {
    let version: Int
    var wrappedVaultKey: WrappedVaultKey
    var biometricUnlockEnabled: Bool
    var updatedAt: Date
    /// Incremented once per successful save.
    ///
    /// This is what makes a vault kept in a synced folder safe to open on two Macs. A wall-clock
    /// comparison cannot do the job — the clocks disagree, and a sync client writes the file
    /// whenever it feels like it — but a counter that only this app increments can say
    /// definitively "someone else wrote since you read this".
    var writeCounter: Int
    /// Opaque per-install identifier of whoever wrote last.
    ///
    /// Random, and deliberately not the machine's name: `vault.meta` sits unencrypted next to the
    /// ciphertext, and which Macs hold a copy of a vault is nobody's business. It exists only so
    /// a vault that came back from a sync conflict can be told apart from one this install wrote.
    var lastWriterID: String?

    init(
        version: Int,
        wrappedVaultKey: WrappedVaultKey,
        biometricUnlockEnabled: Bool,
        updatedAt: Date,
        writeCounter: Int = 0,
        lastWriterID: String? = nil
    ) {
        self.version = version
        self.wrappedVaultKey = wrappedVaultKey
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.updatedAt = updatedAt
        self.writeCounter = writeCounter
        self.lastWriterID = lastWriterID
    }

    /// Vaults written before 1.4 have no counter. Starting them at zero is right: the first save
    /// this version performs moves them to one, and every later comparison is meaningful.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        wrappedVaultKey = try container.decode(WrappedVaultKey.self, forKey: .wrappedVaultKey)
        biometricUnlockEnabled = try container.decode(Bool.self, forKey: .biometricUnlockEnabled)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        writeCounter = try container.decodeIfPresent(Int.self, forKey: .writeCounter) ?? 0
        lastWriterID = try container.decodeIfPresent(String.self, forKey: .lastWriterID)
    }
}

nonisolated struct VaultEnvelope: Codable, Equatable, Sendable {
    let version: Int
    let nonce: String
    let ciphertext: String
    let tag: String
    let createdAt: Date
}

nonisolated struct EncryptedExportEnvelope: Codable, Sendable {
    let version: Int
    let kdf: WrappedVaultKey
    let payload: VaultEnvelope
    let createdAt: Date
}

nonisolated struct VaultSnapshot: Codable, Sendable {
    var workspaces: [WorkspaceSnapshot]
    var items: [SecretItemSnapshot]
    var customTemplates: [TemplateSnapshot]
    /// Newest-first. Added in 1.1.1; vaults written before that decode to an empty trail.
    var masterPasswordHistory: [MasterPasswordChangeEntry]
    /// User-defined labels can disclose project or client names, so their presentation order
    /// belongs in the encrypted snapshot rather than in plaintext UserDefaults. Optional lets
    /// 1.2 migrate builds that wrote these values outside the vault.
    var privateSidebarTagsOrder: [String]?
    var privateSidebarEnvironmentsOrder: [String]?
    /// Added for sharing: this vault's sharing identity and its contacts. Nil — so the key is
    /// absent and the vault encodes exactly as before — until sharing is first used. PassStore
    /// 1.4.x and earlier ignore the key and drop it the next time they save the vault.
    var sharing: VaultSharingState?
    /// Top-level members written by a newer PassStore, kept and written back unchanged.
    var unknownMembers: [String: JSONValue]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case workspaces, items, customTemplates, masterPasswordHistory
        case privateSidebarTagsOrder, privateSidebarEnvironmentsOrder, sharing
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)

    static let empty = VaultSnapshot(
        workspaces: [],
        items: [],
        customTemplates: [],
        masterPasswordHistory: [],
        privateSidebarTagsOrder: [],
        privateSidebarEnvironmentsOrder: []
    )

    init(
        workspaces: [WorkspaceSnapshot],
        items: [SecretItemSnapshot],
        customTemplates: [TemplateSnapshot],
        masterPasswordHistory: [MasterPasswordChangeEntry] = [],
        privateSidebarTagsOrder: [String]? = [],
        privateSidebarEnvironmentsOrder: [String]? = [],
        sharing: VaultSharingState? = nil,
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.workspaces = workspaces
        self.items = items
        self.customTemplates = customTemplates
        self.masterPasswordHistory = masterPasswordHistory
        self.privateSidebarTagsOrder = privateSidebarTagsOrder
        self.privateSidebarEnvironmentsOrder = privateSidebarEnvironmentsOrder
        self.sharing = sharing
        self.unknownMembers = unknownMembers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        workspaces = try container.decode([WorkspaceSnapshot].self, forKey: .workspaces)
        items = try container.decode([SecretItemSnapshot].self, forKey: .items)
        customTemplates = try container.decode([TemplateSnapshot].self, forKey: .customTemplates)
        masterPasswordHistory = try container.decodeIfPresent([MasterPasswordChangeEntry].self, forKey: .masterPasswordHistory) ?? []
        privateSidebarTagsOrder = try container.decodeIfPresent([String].self, forKey: .privateSidebarTagsOrder)
        privateSidebarEnvironmentsOrder = try container.decodeIfPresent([String].self, forKey: .privateSidebarEnvironmentsOrder)
        sharing = try container.decodeIfPresent(VaultSharingState.self, forKey: .sharing)
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(workspaces, forKey: .workspaces)
        try container.encode(items, forKey: .items)
        try container.encode(customTemplates, forKey: .customTemplates)
        try container.encode(masterPasswordHistory, forKey: .masterPasswordHistory)
        try container.encodeIfPresent(privateSidebarTagsOrder, forKey: .privateSidebarTagsOrder)
        try container.encodeIfPresent(privateSidebarEnvironmentsOrder, forKey: .privateSidebarEnvironmentsOrder)
        try container.encodeIfPresent(sharing, forKey: .sharing)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

nonisolated struct WorkspaceSnapshot: Codable, Sendable {
    let id: UUID
    let name: String
    let icon: String
    let colorHex: String
    let notes: String
    let isArchived: Bool
    let createdAt: Date
    let updatedAt: Date
    let sortOrder: Int
    /// Added in 1.3.0. Nil — not an empty array — when the workspace declares nothing, so the
    /// key is absent from the encoded snapshot and a vault that uses no environments encodes
    /// byte-for-byte as it did in 1.2. Backup identity digests depend on that.
    let environments: [WorkspaceEnvironment]?
    /// Added in 1.3.0, and absent unless the owner linked a folder.
    let linkedFolder: LinkedFolderReference?
    /// Members written by a newer PassStore, kept and written back unchanged.
    let unknownMembers: [String: JSONValue]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, name, icon, colorHex, notes, isArchived, createdAt, updatedAt, sortOrder
        case environments, linkedFolder
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)

    init(
        id: UUID,
        name: String,
        icon: String,
        colorHex: String,
        notes: String,
        isArchived: Bool,
        createdAt: Date,
        updatedAt: Date,
        sortOrder: Int = 0,
        environments: [WorkspaceEnvironment]? = nil,
        linkedFolder: LinkedFolderReference? = nil,
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.name = name
        self.icon = icon
        self.colorHex = colorHex
        self.notes = notes
        self.isArchived = isArchived
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.sortOrder = sortOrder
        self.environments = environments
        self.linkedFolder = linkedFolder
        self.unknownMembers = unknownMembers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        icon = try container.decode(String.self, forKey: .icon)
        colorHex = try container.decode(String.self, forKey: .colorHex)
        notes = try container.decode(String.self, forKey: .notes)
        isArchived = try container.decode(Bool.self, forKey: .isArchived)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        sortOrder = try container.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0
        environments = try container.decodeIfPresent([WorkspaceEnvironment].self, forKey: .environments)
        linkedFolder = try container.decodeIfPresent(LinkedFolderReference.self, forKey: .linkedFolder)
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(name, forKey: .name)
        try container.encode(icon, forKey: .icon)
        try container.encode(colorHex, forKey: .colorHex)
        try container.encode(notes, forKey: .notes)
        try container.encode(isArchived, forKey: .isArchived)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encode(updatedAt, forKey: .updatedAt)
        try container.encode(sortOrder, forKey: .sortOrder)
        try container.encodeIfPresent(environments, forKey: .environments)
        try container.encodeIfPresent(linkedFolder, forKey: .linkedFolder)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

nonisolated struct SecretItemSnapshot: Codable, Sendable {
    let id: UUID
    let title: String
    let typeRawValue: String
    let environmentRawValue: String
    let customEnvironmentName: String?
    let notes: String
    let tagsRawValue: String
    let isFavorite: Bool
    let isArchived: Bool
    let createdAt: Date
    let updatedAt: Date
    let lastAccessedAt: Date?
    /// Added in 1.4. Absent in vaults written earlier.
    let expiresAt: Date?
    /// Added in 1.4. Absent in vaults written earlier, which had no trash.
    let deletedAt: Date?
    let workspaceID: UUID?
    let templateID: UUID?
    let fields: [FieldValueSnapshot]
    /// Added in 1.1.1. Absent in vaults written by 1.1.0 and earlier.
    let changeHistory: [SecretItemChangeEntry]
    let ignoredHealthIssues: [IgnoredHealthIssue]
    /// Added in 1.2.0.
    let linkedFile: LinkedFileReference?
    /// Added in 1.2.1. Absent in vaults written earlier, and in items never imported from a file.
    let envLayout: EnvDocumentLayout?
    /// Members written by a newer PassStore, kept and written back unchanged.
    let unknownMembers: [String: JSONValue]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, title, typeRawValue, environmentRawValue, customEnvironmentName, notes, tagsRawValue
        case isFavorite, isArchived, createdAt, updatedAt, lastAccessedAt, expiresAt, deletedAt
        case workspaceID, templateID, fields, changeHistory, ignoredHealthIssues, linkedFile, envLayout
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)

    init(
        id: UUID,
        title: String,
        typeRawValue: String,
        environmentRawValue: String,
        customEnvironmentName: String?,
        notes: String,
        tagsRawValue: String,
        isFavorite: Bool,
        isArchived: Bool,
        createdAt: Date,
        updatedAt: Date,
        lastAccessedAt: Date?,
        expiresAt: Date? = nil,
        deletedAt: Date? = nil,
        workspaceID: UUID?,
        templateID: UUID?,
        fields: [FieldValueSnapshot],
        changeHistory: [SecretItemChangeEntry] = [],
        ignoredHealthIssues: [IgnoredHealthIssue] = [],
        linkedFile: LinkedFileReference? = nil,
        envLayout: EnvDocumentLayout? = nil,
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.title = title
        self.typeRawValue = typeRawValue
        self.environmentRawValue = environmentRawValue
        self.customEnvironmentName = customEnvironmentName
        self.notes = notes
        self.tagsRawValue = tagsRawValue
        self.isFavorite = isFavorite
        self.isArchived = isArchived
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.lastAccessedAt = lastAccessedAt
        self.expiresAt = expiresAt
        self.deletedAt = deletedAt
        self.workspaceID = workspaceID
        self.templateID = templateID
        self.fields = fields
        self.changeHistory = changeHistory
        self.ignoredHealthIssues = ignoredHealthIssues
        self.linkedFile = linkedFile
        self.envLayout = envLayout
        self.unknownMembers = unknownMembers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        title = try container.decode(String.self, forKey: .title)
        typeRawValue = try container.decode(String.self, forKey: .typeRawValue)
        environmentRawValue = try container.decode(String.self, forKey: .environmentRawValue)
        customEnvironmentName = try container.decodeIfPresent(String.self, forKey: .customEnvironmentName)
        notes = try container.decode(String.self, forKey: .notes)
        tagsRawValue = try container.decode(String.self, forKey: .tagsRawValue)
        isFavorite = try container.decode(Bool.self, forKey: .isFavorite)
        isArchived = try container.decode(Bool.self, forKey: .isArchived)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        lastAccessedAt = try container.decodeIfPresent(Date.self, forKey: .lastAccessedAt)
        expiresAt = try container.decodeIfPresent(Date.self, forKey: .expiresAt)
        deletedAt = try container.decodeIfPresent(Date.self, forKey: .deletedAt)
        workspaceID = try container.decodeIfPresent(UUID.self, forKey: .workspaceID)
        templateID = try container.decodeIfPresent(UUID.self, forKey: .templateID)
        fields = try container.decode([FieldValueSnapshot].self, forKey: .fields)
        changeHistory = try container.decodeIfPresent([SecretItemChangeEntry].self, forKey: .changeHistory) ?? []
        ignoredHealthIssues = try container.decodeIfPresent([IgnoredHealthIssue].self, forKey: .ignoredHealthIssues) ?? []
        linkedFile = try container.decodeIfPresent(LinkedFileReference.self, forKey: .linkedFile)
        envLayout = try container.decodeIfPresent(EnvDocumentLayout.self, forKey: .envLayout)
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(title, forKey: .title)
        try container.encode(typeRawValue, forKey: .typeRawValue)
        try container.encode(environmentRawValue, forKey: .environmentRawValue)
        try container.encodeIfPresent(customEnvironmentName, forKey: .customEnvironmentName)
        try container.encode(notes, forKey: .notes)
        try container.encode(tagsRawValue, forKey: .tagsRawValue)
        try container.encode(isFavorite, forKey: .isFavorite)
        try container.encode(isArchived, forKey: .isArchived)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encode(updatedAt, forKey: .updatedAt)
        try container.encodeIfPresent(lastAccessedAt, forKey: .lastAccessedAt)
        try container.encodeIfPresent(expiresAt, forKey: .expiresAt)
        try container.encodeIfPresent(deletedAt, forKey: .deletedAt)
        try container.encodeIfPresent(workspaceID, forKey: .workspaceID)
        try container.encodeIfPresent(templateID, forKey: .templateID)
        try container.encode(fields, forKey: .fields)
        try container.encode(changeHistory, forKey: .changeHistory)
        try container.encode(ignoredHealthIssues, forKey: .ignoredHealthIssues)
        try container.encodeIfPresent(linkedFile, forKey: .linkedFile)
        try container.encodeIfPresent(envLayout, forKey: .envLayout)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

nonisolated struct FieldValueSnapshot: Codable, Sendable {
    let id: UUID
    let fieldKey: String
    let labelSnapshot: String
    let kindRawValue: String
    let isSensitive: Bool
    let isCopyable: Bool
    let isMasked: Bool
    let sortOrder: Int
    let plainValue: String
    /// Added in 1.2.0. Absent in vaults written earlier.
    let previousValues: [SecretValueVersion]
    /// Members written by a newer PassStore, kept and written back unchanged.
    let unknownMembers: [String: JSONValue]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, fieldKey, labelSnapshot, kindRawValue, isSensitive, isCopyable, isMasked, sortOrder
        case plainValue, previousValues
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)

    init(
        id: UUID,
        fieldKey: String,
        labelSnapshot: String,
        kindRawValue: String,
        isSensitive: Bool,
        isCopyable: Bool,
        isMasked: Bool,
        sortOrder: Int,
        plainValue: String,
        previousValues: [SecretValueVersion] = [],
        unknownMembers: [String: JSONValue] = [:]
    ) {
        self.id = id
        self.fieldKey = fieldKey
        self.labelSnapshot = labelSnapshot
        self.kindRawValue = kindRawValue
        self.isSensitive = isSensitive
        self.isCopyable = isCopyable
        self.isMasked = isMasked
        self.sortOrder = sortOrder
        self.plainValue = plainValue
        self.previousValues = previousValues
        self.unknownMembers = unknownMembers
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        fieldKey = try container.decode(String.self, forKey: .fieldKey)
        labelSnapshot = try container.decode(String.self, forKey: .labelSnapshot)
        kindRawValue = try container.decode(String.self, forKey: .kindRawValue)
        isSensitive = try container.decode(Bool.self, forKey: .isSensitive)
        isCopyable = try container.decode(Bool.self, forKey: .isCopyable)
        isMasked = try container.decode(Bool.self, forKey: .isMasked)
        sortOrder = try container.decode(Int.self, forKey: .sortOrder)
        plainValue = try container.decode(String.self, forKey: .plainValue)
        previousValues = try container.decodeIfPresent([SecretValueVersion].self, forKey: .previousValues) ?? []
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(fieldKey, forKey: .fieldKey)
        try container.encode(labelSnapshot, forKey: .labelSnapshot)
        try container.encode(kindRawValue, forKey: .kindRawValue)
        try container.encode(isSensitive, forKey: .isSensitive)
        try container.encode(isCopyable, forKey: .isCopyable)
        try container.encode(isMasked, forKey: .isMasked)
        try container.encode(sortOrder, forKey: .sortOrder)
        try container.encode(plainValue, forKey: .plainValue)
        try container.encode(previousValues, forKey: .previousValues)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

nonisolated struct TemplateSnapshot: Codable, Sendable {
    let id: UUID
    let itemTypeRawValue: String
    let name: String
    let createdAt: Date
    let updatedAt: Date
    let fieldDefinitions: [TemplateFieldSnapshot]
    /// Members written by a newer PassStore, kept and written back unchanged.
    var unknownMembers: [String: JSONValue] = [:]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, itemTypeRawValue, name, createdAt, updatedAt, fieldDefinitions
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)
}

extension TemplateSnapshot {
    // In an extension so the memberwise initialiser stays available.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        itemTypeRawValue = try container.decode(String.self, forKey: .itemTypeRawValue)
        name = try container.decode(String.self, forKey: .name)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        updatedAt = try container.decode(Date.self, forKey: .updatedAt)
        fieldDefinitions = try container.decode([TemplateFieldSnapshot].self, forKey: .fieldDefinitions)
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(itemTypeRawValue, forKey: .itemTypeRawValue)
        try container.encode(name, forKey: .name)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encode(updatedAt, forKey: .updatedAt)
        try container.encode(fieldDefinitions, forKey: .fieldDefinitions)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

nonisolated struct TemplateFieldSnapshot: Codable, Sendable {
    let id: UUID
    let key: String
    let label: String
    let kindRawValue: String
    let isSensitive: Bool
    let isCopyable: Bool
    let isMaskedByDefault: Bool
    let sortOrder: Int
    /// Members written by a newer PassStore, kept and written back unchanged.
    var unknownMembers: [String: JSONValue] = [:]

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case id, key, label, kindRawValue, isSensitive, isCopyable, isMaskedByDefault, sortOrder
    }

    private static let knownMemberNames = UnknownMembers.names(of: CodingKeys.self)
}

extension TemplateFieldSnapshot {
    // In an extension so the memberwise initialiser stays available.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(UUID.self, forKey: .id)
        key = try container.decode(String.self, forKey: .key)
        label = try container.decode(String.self, forKey: .label)
        kindRawValue = try container.decode(String.self, forKey: .kindRawValue)
        isSensitive = try container.decode(Bool.self, forKey: .isSensitive)
        isCopyable = try container.decode(Bool.self, forKey: .isCopyable)
        isMaskedByDefault = try container.decode(Bool.self, forKey: .isMaskedByDefault)
        sortOrder = try container.decode(Int.self, forKey: .sortOrder)
        unknownMembers = try UnknownMembers.decode(from: decoder, knownNames: Self.knownMemberNames)
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(id, forKey: .id)
        try container.encode(key, forKey: .key)
        try container.encode(label, forKey: .label)
        try container.encode(kindRawValue, forKey: .kindRawValue)
        try container.encode(isSensitive, forKey: .isSensitive)
        try container.encode(isCopyable, forKey: .isCopyable)
        try container.encode(isMaskedByDefault, forKey: .isMaskedByDefault)
        try container.encode(sortOrder, forKey: .sortOrder)
        try UnknownMembers.encode(unknownMembers, to: encoder, knownNames: Self.knownMemberNames)
    }
}

// MARK: - Vault health audit

struct VaultHealthFinding: Identifiable, Hashable {
    enum Kind: String, Hashable {
        case reused
        case weak
        /// Past the date its owner gave it. A dead credential, not a weak one.
        case expired
        /// Inside `VaultHealthFinding.expiryWarningWindow` of that date.
        case expiring
        case stale
        /// No encrypted backup yet, or the last one is older than the owner's threshold and the
        /// vault has changed since. About the whole vault, not about an item.
        case backupOverdue

        /// Lower sorts first. An expired credential outranks everything: it has already stopped
        /// working, so it is the only finding that is a fact rather than a judgement.
        ///
        /// A missing or old backup comes straight after it. It is a fact too — there is no copy to
        /// go back to — and it puts every secret in the vault at risk at once, where a reused or
        /// weak value puts one at risk. It stays below expiry because an expired credential is
        /// already broken, while a missing backup only matters on the day something goes wrong.
        var severity: Int {
            switch self {
            case .expired: 0
            case .backupOverdue: 1
            case .reused: 2
            case .weak: 3
            case .expiring: 4
            case .stale: 5
            }
        }

        var title: String {
            switch self {
            case .reused: "Reused"
            case .weak: "Weak"
            case .expired: "Expired"
            case .expiring: "Expiring"
            case .stale: "Stale"
            case .backupOverdue: "Backup"
            }
        }

        var systemImage: String {
            switch self {
            case .reused: "arrow.triangle.2.circlepath"
            case .weak: "exclamationmark.shield"
            case .expired: "calendar.badge.exclamationmark"
            case .expiring: "calendar.badge.clock"
            case .stale: "clock.badge.exclamationmark"
            case .backupOverdue: "externaldrive.badge.exclamationmark"
            }
        }

        /// True for the kinds that are about a date rather than about a value.
        ///
        /// They are still dismissed by digest — of the date — so silencing an expiry warning lasts
        /// exactly until that date is moved.
        var isAboutADate: Bool {
            switch self {
            case .expired, .expiring, .stale, .backupOverdue: true
            case .reused, .weak: false
            }
        }

        /// True for findings about the vault as a whole. They have no item to reveal and nothing
        /// on an item to record a dismissal against; the backup reminder has its own setting.
        var isVaultWide: Bool { self == .backupOverdue }
    }

    let id: String
    let kind: Kind
    /// The item this finding is about; nil for a vault-wide finding such as `.backupOverdue`.
    let itemID: UUID?
    let itemTitle: String
    /// Human-readable explanation. Never contains a secret value.
    let detail: String
    /// Field this finding is about; empty for item-level findings such as `.stale`.
    let fieldKey: String
    /// Digest of the offending value, so an ignore expires when the value is rotated.
    /// Empty for `.stale`, which is dated rather than valued.
    let valueDigest: String
    /// For `.stale`: the date the finding is measured against. An ignore recorded before
    /// this date is out of date and stops applying.
    let referenceDate: Date?

    init(
        id: String,
        kind: Kind,
        itemID: UUID?,
        itemTitle: String,
        detail: String,
        fieldKey: String = "",
        valueDigest: String = "",
        referenceDate: Date? = nil
    ) {
        self.id = id
        self.kind = kind
        self.itemID = itemID
        self.itemTitle = itemTitle
        self.detail = detail
        self.fieldKey = fieldKey
        self.valueDigest = valueDigest
        self.referenceDate = referenceDate
    }

    /// The dismissal record this finding would produce.
    var ignoreRecord: IgnoredHealthIssue {
        IgnoredHealthIssue(kindRawValue: kind.rawValue, fieldKey: fieldKey, valueDigest: valueDigest)
    }

    /// True when `ignored` still describes this exact finding.
    ///
    /// Value-based findings match on the digest, so changing the secret invalidates the
    /// dismissal. `.stale` has no value to key on, so it matches only while the item has
    /// not been touched since the dismissal.
    func isSilenced(by ignored: IgnoredHealthIssue) -> Bool {
        guard ignored.kindRawValue == kind.rawValue, ignored.fieldKey == fieldKey else { return false }
        guard kind == .stale else { return ignored.valueDigest == valueDigest }
        guard let referenceDate else { return true }
        return ignored.ignoredAt >= referenceDate
    }
}

extension VaultHealthFinding {
    /// How long before an expiry date PassStore starts saying so.
    ///
    /// Thirty days is the shortest window in which rotating a credential is a task you can
    /// schedule rather than an emergency: it survives a holiday, and it is long enough to raise a
    /// ticket against whoever owns the other end of the key.
    static let expiryWarningWindow: TimeInterval = 30 * 24 * 3_600
}

struct VaultHealthReport {
    let auditedItemCount: Int
    let findings: [VaultHealthFinding]
    /// Findings that were produced but suppressed by an explicit dismissal.
    let ignoredFindings: [VaultHealthFinding]

    init(auditedItemCount: Int, findings: [VaultHealthFinding], ignoredFindings: [VaultHealthFinding] = []) {
        self.auditedItemCount = auditedItemCount
        self.findings = findings
        self.ignoredFindings = ignoredFindings
    }

    func count(of kind: VaultHealthFinding.Kind) -> Int {
        findings.filter { $0.kind == kind }.count
    }

    var isClean: Bool { findings.isEmpty }

    var ignoredCount: Int { ignoredFindings.count }
}

struct ParsedEnvDocument {
    var notes: String
    var entries: [ParsedEnvEntry]
}

enum EnvImportSource {
    case file(URL)
    case pastedText(String)
}

struct ParsedEnvEntry: Identifiable, Hashable {
    var id: UUID = UUID()
    var key: String
    var value: String
    var isSensitive: Bool
}

extension SecretItemEntity {
    var type: SecretItemType {
        get { SecretItemType(rawValue: typeRawValue) ?? .generic }
        set { typeRawValue = newValue.rawValue }
    }

    var environmentValue: EnvironmentValue {
        get {
            let kind = EnvironmentKind(rawValue: environmentRawValue) ?? .dev
            return kind == .custom ? .custom(customEnvironmentName ?? "Custom") : .preset(kind)
        }
        set {
            environmentRawValue = newValue.kind.rawValue
            customEnvironmentName = newValue.customName
        }
    }

    var tags: [String] {
        get {
            tagsRawValue
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        }
        set {
            tagsRawValue = newValue
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: ",")
        }
    }
}

extension SecretItemEntity {
    /// When a password field on this item was last rotated, as recorded in the audit trail.
    ///
    /// Nil for items that predate history or have never had a password changed — callers
    /// fall back to `updatedAt`, which is what the audit did before 1.1.1.
    var passwordLastChangedAt: Date? {
        changeHistory
            .filter { $0.kind.isPasswordRotation }
            .map(\.changedAt)
            .max()
    }

    /// The date the staleness audit measures against: a password's own rotation date when
    /// known, otherwise the item's last edit. Renaming an item no longer makes its
    /// two-year-old password look fresh.
    var healthReferenceDate: Date {
        passwordLastChangedAt ?? updatedAt
    }

    /// Where this item stands relative to the expiry its owner gave it.
    ///
    /// Computed rather than stored: it depends on the current date, and a stored answer would be
    /// wrong by tomorrow.
    var expiryState: SecretItemExpiryState {
        guard let expiresAt else { return .none }
        let now = Date()
        if expiresAt <= now { return .expired(expiresAt) }
        guard expiresAt.timeIntervalSince(now) <= VaultHealthFinding.expiryWarningWindow else {
            return .current(expiresAt)
        }
        return .expiring(expiresAt)
    }
    /// True while this item is in the trash. It is hidden from every destination except
    /// Recently Deleted, and from search, counts, the palette and the health report.
    var isDeleted: Bool { deletedAt != nil }

    var orderedChangeHistory: [SecretItemChangeEntry] {
        changeHistory.sorted { $0.changedAt > $1.changedAt }
    }
}

/// What to say about an item's expiry, if anything.
nonisolated enum SecretItemExpiryState: Equatable, Sendable {
    /// No expiry was given, which is the normal case.
    case none
    /// Set, and far enough away to be nobody's problem today.
    case current(Date)
    case expiring(Date)
    case expired(Date)

    var date: Date? {
        switch self {
        case .none: nil
        case let .current(date), let .expiring(date), let .expired(date): date
        }
    }

    /// True only for the two states worth putting on screen unprompted.
    var needsAttention: Bool {
        switch self {
        case .expiring, .expired: true
        case .none, .current: false
        }
    }
}

// MARK: - Records from a newer PassStore

extension SecretItemEntity {
    /// True when a newer PassStore wrote this item with a type, environment or field kind this
    /// build does not know. The raw values are kept, so the item is shown but not edited here:
    /// saving it through the editor would replace them with `.generic`, `.dev` or `.text`.
    var hasUnsupportedContent: Bool {
        SecretItemType(rawValue: typeRawValue) == nil
            || EnvironmentKind(rawValue: environmentRawValue) == nil
            || fields.contains { FieldKind(rawValue: $0.kindRawValue) == nil }
    }
}

extension SecretFieldTemplateEntity {
    /// True when a newer PassStore wrote this template with an item type or field kind this
    /// build does not know. Read-only here for the same reason as an item.
    var hasUnsupportedContent: Bool {
        SecretItemType(rawValue: itemTypeRawValue) == nil
            || fieldDefinitions.contains { FieldKind(rawValue: $0.kindRawValue) == nil }
    }
}

extension SecretFieldValueEntity {
    var kind: FieldKind {
        get { FieldKind(rawValue: kindRawValue) ?? .text }
        set { kindRawValue = newValue.rawValue }
    }
}

extension SecretFieldTemplateEntity {
    var itemType: SecretItemType {
        get { SecretItemType(rawValue: itemTypeRawValue) ?? .generic }
        set { itemTypeRawValue = newValue.rawValue }
    }
}

extension SecretFieldDefinitionEntity {
    var kind: FieldKind {
        get { FieldKind(rawValue: kindRawValue) ?? .text }
        set { kindRawValue = newValue.rawValue }
    }
}

// MARK: - Session access

/// Whether an unlocked session may write the vault.
///
/// A vault in format v2 lists the features it uses. One this build does not know may say that an
/// unaware app can read but must not write (level 1), and the session then opens read-only:
/// everything is visible and nothing is saved. Vault format 1 always opens read-write.
nonisolated enum VaultSessionAccess: Equatable, Sendable {
    case readWrite
    /// `featureName` and `minimumAppVersion` come from the feature that forbids writing.
    case readOnly(featureName: String, minimumAppVersion: String)

    /// A format 2 vault opened while this build does not write format 2 (`labs.vaultFormatV2`
    /// off). No feature in a header can look like it: feature names have no spaces.
    static let formatV2WritingOff = VaultSessionAccess.readOnly(featureName: "vault format 2", minimumAppVersion: "2.0")

    /// A format 1 copy of a vault this Mac has already opened in format 2 (design §5.2): an older
    /// copy put back, viewed until the owner chooses to use it.
    static let olderFormatCopy = VaultSessionAccess.readOnly(featureName: "older format copy", minimumAppVersion: "2.0")

    /// What a read-only session says about itself. "Update PassStore" is right for a feature from
    /// a newer version, and wrong for a 2.0 build that only has writing format 2 switched off.
    static func readOnlyExplanation(featureName: String, minimumAppVersion: String) -> String {
        let access = readOnly(featureName: featureName, minimumAppVersion: minimumAppVersion)
        if access == formatV2WritingOff {
            return "This vault is in the PassStore 2 format, which this build of PassStore can open but not save yet. You can view it; changes cannot be saved."
        }
        if access == olderFormatCopy {
            return "This is an older copy of a vault this Mac has already opened in the PassStore 2 format. You can view it; changes are saved only once you choose to use this version."
        }
        return "This vault uses \(featureName) from PassStore \(minimumAppVersion). You can view it; update PassStore to make changes."
    }
}
