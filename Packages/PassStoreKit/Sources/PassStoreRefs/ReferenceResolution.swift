import Foundation

// MARK: - Catalog

/// The metadata of one field, as the resolver sees it. Never a value.
public struct CatalogField: Hashable, Sendable {
    /// The field's stable key (`fieldKey` in the vault).
    public var key: String
    /// The label shown in the app.
    public var label: String
    public var isSensitive: Bool
    /// A time-based one-time-code field. Reading it yields the current code, never the shared
    /// secret.
    public var isOneTimeCode: Bool

    public init(key: String, label: String, isSensitive: Bool, isOneTimeCode: Bool = false) {
        self.key = key
        self.label = label
        self.isSensitive = isSensitive
        self.isOneTimeCode = isOneTimeCode
    }
}

/// An item's environment.
public struct CatalogEnvironment: Hashable, Sendable {
    public var title: String
    /// One of the built-in environments (Local, Dev, Staging, Prod) rather than a custom one.
    public var isPreset: Bool

    public init(title: String, isPreset: Bool) {
        self.title = title
        self.isPreset = isPreset
    }
}

/// The metadata of one item, as the resolver sees it. Never a value.
public struct CatalogItem: Hashable, Sendable, Identifiable {
    public var id: UUID
    public var title: String
    /// `nil` when the item belongs to no workspace.
    public var workspace: String?
    public var environment: CatalogEnvironment?
    /// Set by the catalog's owner for an archived item, and for an item whose workspace is
    /// archived.
    public var isArchived: Bool
    public var isTrashed: Bool
    /// In the order the app shows them.
    public var fields: [CatalogField]

    public init(
        id: UUID,
        title: String,
        workspace: String? = nil,
        environment: CatalogEnvironment? = nil,
        isArchived: Bool = false,
        isTrashed: Bool = false,
        fields: [CatalogField]
    ) {
        self.id = id
        self.title = title
        self.workspace = workspace
        self.environment = environment
        self.isArchived = isArchived
        self.isTrashed = isTrashed
        self.fields = fields
    }
}

// MARK: - Resolution results

public struct ResolutionOptions: Hashable, Sendable {
    /// `--include-archived`. Trashed items stay excluded either way.
    public var includeArchived: Bool

    public init(includeArchived: Bool = false) {
        self.includeArchived = includeArchived
    }
}

/// The field a reference resolved to.
public struct ResolvedField: Hashable, Sendable {
    public var itemID: UUID
    public var fieldKey: String
    /// The caller must produce the current code, never the stored shared secret.
    public var isOneTimeCode: Bool

    public init(itemID: UUID, fieldKey: String, isOneTimeCode: Bool) {
        self.itemID = itemID
        self.fieldKey = fieldKey
        self.isOneTimeCode = isOneTimeCode
    }

    /// `ps://id/<UUID>/<field key>`.
    public var reference: ItemReference { .id(itemID, field: fieldKey) }
}

/// One of the matches an ambiguous reference had, printed as `ps://id/<UUID>[/<field key>]`.
public struct ResolutionCandidate: Hashable, Sendable {
    public var itemID: UUID
    /// Set when the ambiguity is between fields of one item.
    public var fieldKey: String?

    public init(itemID: UUID, fieldKey: String? = nil) {
        self.itemID = itemID
        self.fieldKey = fieldKey
    }

    public var reference: ItemReference { .id(itemID, field: fieldKey) }
    public var uri: String { ReferenceParser.format(reference) ?? "" }
}

/// Why a well-formed reference did not resolve to exactly one field.
public enum ResolutionError: Error, Hashable, Sendable {
    /// Nothing matched. The segment is the first one that ruled out every candidate, or
    /// `.field` when the field was omitted and the item has no sensitive field.
    case notFound(ReferenceSegment)
    /// More than one candidate (exit code 4). Candidates are listed in catalog order.
    case ambiguous(ReferenceSegment, candidates: [ResolutionCandidate])
}

extension ResolutionError: CustomStringConvertible {
    public var description: String {
        switch self {
        case .notFound(.field):
            "The item has no such field, or no single sensitive field to pick when none is named."
        case let .notFound(segment):
            "No \(segment.displayName) matches the reference."
        case let .ambiguous(.field, candidates):
            "The reference matches \(candidates.count) fields; name one of them."
        case let .ambiguous(_, candidates):
            "The reference matches \(candidates.count) items; use one of the ps://id/ references."
        }
    }
}

// MARK: - Resolver

/// Something that resolves references. The app implements it over the unlocked vault; the
/// `passstore` tool never does.
public protocol ReferenceResolving {
    func resolve(_ reference: ItemReference, options: ResolutionOptions) throws(ResolutionError) -> ResolvedField
}

/// The resolution rules, applied to a snapshot of vault metadata.
///
/// - Names are matched trimmed and case-insensitively, exactly: never by prefix or fuzzily.
/// - Environments match by title. When a reference still matches several items and some are in
///   a preset environment, those win over items in a custom environment with the same title.
/// - A field name matches a field key first; only if no key matches is it compared with the
///   labels.
/// - Trashed items never match. Archived items match only with `includeArchived`.
/// - Anything that leaves more than one candidate is ambiguous, whether a segment was omitted
///   or not. An omitted field resolves only to the item's single sensitive field, one-time-code
///   fields included.
public struct CatalogResolver: ReferenceResolving, Sendable {
    public var items: [CatalogItem]

    public init(items: [CatalogItem]) {
        self.items = items
    }

    /// The key two names are compared by: trimmed, then lowercased. This is the rule the app
    /// already uses for environment titles (`WorkspaceEnvironment.matchKey`). Swift string
    /// equality is canonical, so precomposed and decomposed spellings compare equal.
    public static func matchKey(_ name: String) -> String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    public func resolve(_ reference: ItemReference, options: ResolutionOptions) throws(ResolutionError) -> ResolvedField {
        let item = try resolveItem(reference.target, options: options)
        return try resolveField(reference.field, in: item)
    }

    /// The items a workspace and environment selection leaves, before any title is applied, in
    /// catalog order. Used for listing and for `run`, which select by workspace and environment
    /// only. No preset preference is applied: every item whose environment matches is returned.
    public func candidates(
        workspace: WorkspaceSelector,
        environment: EnvironmentSelector,
        options: ResolutionOptions
    ) -> [CatalogItem] {
        filter(eligible(options), workspace: workspace).flatMap { filter($0, environment: environment) } ?? []
    }

    // MARK: Items

    private func eligible(_ options: ResolutionOptions) -> [CatalogItem] {
        items.filter { !$0.isTrashed && (options.includeArchived || !$0.isArchived) }
    }

    private func resolveItem(_ target: ItemReference.Target, options: ResolutionOptions) throws(ResolutionError) -> CatalogItem {
        let candidates = eligible(options)
        switch target {
        case let .id(id):
            guard let item = candidates.first(where: { $0.id == id }) else { throw .notFound(.id) }
            return item
        case let .path(workspace, environment, title):
            guard let inWorkspace = filter(candidates, workspace: workspace) else { throw .notFound(.workspace) }
            guard let inEnvironment = filter(inWorkspace, environment: environment) else { throw .notFound(.environment) }
            let key = Self.matchKey(title)
            var matches = inEnvironment.filter { Self.matchKey($0.title) == key }
            if matches.count > 1, case .named = environment {
                // Presets win: when the same title exists both in a preset environment and in a
                // custom one whose title merely equals the preset's, the name means the preset.
                let presets = matches.filter { $0.environment?.isPreset == true }
                if !presets.isEmpty { matches = presets }
            }
            switch matches.count {
            case 0:
                throw .notFound(.item)
            case 1:
                return matches[0]
            default:
                throw .ambiguous(.item, candidates: matches.map { ResolutionCandidate(itemID: $0.id) })
            }
        }
    }

    /// `nil` when a named workspace matches no item at all, so the error can name the segment.
    private func filter(_ items: [CatalogItem], workspace: WorkspaceSelector) -> [CatalogItem]? {
        switch workspace {
        case .any:
            return items
        case .none:
            let matches = items.filter { $0.workspace == nil }
            return matches.isEmpty ? nil : matches
        case let .named(name):
            let key = Self.matchKey(name)
            let matches = items.filter { $0.workspace.map(Self.matchKey) == key }
            return matches.isEmpty ? nil : matches
        }
    }

    private func filter(_ items: [CatalogItem], environment: EnvironmentSelector) -> [CatalogItem]? {
        guard case let .named(name) = environment else { return items }
        let key = Self.matchKey(name)
        let matches = items.filter { $0.environment.map { Self.matchKey($0.title) } == key }
        return matches.isEmpty ? nil : matches
    }

    // MARK: Fields

    private func resolveField(_ name: String?, in item: CatalogItem) throws(ResolutionError) -> ResolvedField {
        let matches: [CatalogField]
        if let name {
            let key = Self.matchKey(name)
            let byKey = item.fields.filter { Self.matchKey($0.key) == key }
            matches = byKey.isEmpty ? item.fields.filter { Self.matchKey($0.label) == key } : byKey
        } else {
            matches = item.fields.filter(\.isSensitive)
        }
        switch matches.count {
        case 0:
            throw .notFound(.field)
        case 1:
            return ResolvedField(itemID: item.id, fieldKey: matches[0].key, isOneTimeCode: matches[0].isOneTimeCode)
        default:
            throw .ambiguous(.field, candidates: matches.map { ResolutionCandidate(itemID: item.id, fieldKey: $0.key) })
        }
    }
}
