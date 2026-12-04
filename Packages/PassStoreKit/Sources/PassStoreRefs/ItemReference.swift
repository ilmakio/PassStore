import Foundation

/// Which workspace a path reference names.
public enum WorkspaceSelector: Hashable, Sendable {
    /// No workspace was given (flag form only). Resolves only if a single candidate remains.
    case any
    /// `-`: items that belong to no workspace.
    case none
    /// A workspace name, matched trimmed and case-insensitively.
    case named(String)
}

/// Which environment a path reference names.
public enum EnvironmentSelector: Hashable, Sendable {
    /// `-`, or no `--env` flag: any environment, resolved only if a single candidate remains.
    case any
    /// An environment title (a preset such as `Prod`, or a custom one), matched trimmed and
    /// case-insensitively.
    case named(String)
}

/// One segment of a reference, used to say precisely where a reference went wrong.
public enum ReferenceSegment: String, Hashable, Sendable, CaseIterable {
    case workspace
    case environment
    case item
    case field
    case id
}

/// A parsed reference to an item, and optionally to one of its fields.
///
/// A reference is only a description of what to look for. It is resolved by the app, never by
/// the command-line tool, against the vault's metadata.
public struct ItemReference: Hashable, Sendable {
    public enum Target: Hashable, Sendable {
        /// `ps://<workspace>/<environment>/<item>`, or the equivalent flags.
        case path(workspace: WorkspaceSelector, environment: EnvironmentSelector, item: String)
        /// `ps://id/<UUID>`.
        case id(UUID)
    }

    public var target: Target
    /// The field key or label. `nil` means "the item's single sensitive field".
    public var field: String?

    public init(target: Target, field: String? = nil) {
        self.target = target
        self.field = field
    }

    public static func path(
        workspace: WorkspaceSelector,
        environment: EnvironmentSelector,
        item: String,
        field: String? = nil
    ) -> ItemReference {
        ItemReference(target: .path(workspace: workspace, environment: environment, item: item), field: field)
    }

    public static func id(_ id: UUID, field: String? = nil) -> ItemReference {
        ItemReference(target: .id(id), field: field)
    }
}

extension ItemReference: CustomStringConvertible {
    /// The `ps://` spelling when there is one, otherwise a description of the flags.
    public var description: String {
        if let uri = ReferenceParser.format(self) { return uri }
        guard case let .path(workspace, environment, item) = target else { return "ps://?" }
        var parts: [String] = []
        switch workspace {
        case .any: break
        case .none: parts.append("--workspace -")
        case let .named(name): parts.append("--workspace \(name)")
        }
        if case let .named(name) = environment { parts.append("--env \(name)") }
        parts.append("--item \(item)")
        if let field { parts.append("--field \(field)") }
        return parts.joined(separator: " ")
    }
}
