import CryptoKit
import Foundation
import PassStoreIPC

/// What a request does. An open vocabulary so access-log entries written by a newer build
/// still decode.
public struct AccessVerb: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let status: AccessVerb = "status"
    public static let list: AccessVerb = "list"
    /// Dynamic shell completions (metadata, like `list`).
    public static let completions: AccessVerb = "completions"
    public static let get: AccessVerb = "get"
    public static let copy: AccessVerb = "copy"
    public static let run: AccessVerb = "run"
    /// `scan --staged` from the pre-commit hook.
    public static let scanStaged: AccessVerb = "scanStaged"
    /// `scan <path>...`.
    public static let scanPaths: AccessVerb = "scanPaths"
    /// SSH `REQUEST_IDENTITIES`.
    public static let sshIdentities: AccessVerb = "sshIdentities"
    /// SSH `SIGN_REQUEST`.
    public static let sshSign: AccessVerb = "sshSign"
}

/// One field of one item, after the app resolved the reference. `fieldKey` is `nil` when the
/// whole item is meant (a `.env` item injected by `run`).
public struct ItemFieldReference: Hashable, Codable, Comparable, Sendable {
    public var itemID: UUID
    public var fieldKey: String?

    public init(itemID: UUID, fieldKey: String? = nil) {
        self.itemID = itemID
        self.fieldKey = fieldKey
    }

    public static func < (lhs: ItemFieldReference, rhs: ItemFieldReference) -> Bool {
        (lhs.itemID.uuidString, lhs.fieldKey ?? "") < (rhs.itemID.uuidString, rhs.fieldKey ?? "")
    }

    private enum CodingKeys: String, CodingKey {
        case itemID = "item"
        case fieldKey = "field"
    }
}

/// The metadata filter of `list` and completions. Part of the window scope.
public struct ListFilter: Hashable, Codable, Sendable {
    public var workspace: String?
    public var noWorkspace: Bool
    public var environment: String?
    public var includeArchived: Bool

    public init(workspace: String? = nil, noWorkspace: Bool = false, environment: String? = nil, includeArchived: Bool = false) {
        self.workspace = workspace
        self.noWorkspace = noWorkspace
        self.environment = environment
        self.includeArchived = includeArchived
    }
}

/// `get` or `copy` of one value.
public struct ValueAccess: Hashable, Sendable {
    public var target: ItemFieldReference
    /// For the prompt.
    public var itemTitle: String
    public var fieldLabel: String

    public init(target: ItemFieldReference, itemTitle: String, fieldLabel: String) {
        self.target = target
        self.itemTitle = itemTitle
        self.fieldLabel = fieldLabel
    }
}

/// One variable `run` would inject.
public struct RunVariable: Hashable, Sendable {
    public enum Origin: Hashable, Sendable {
        /// A key of a `.env` item selected by workspace, environment or `--item`.
        case envItem
        /// `--var NAME=ref` (D12: the only way to inject a non-`.env` item).
        case explicitVariable
        /// A field of an item that is not a `.env` item, without `--var`. Never allowed (D12);
        /// listed so the app's resolver cannot silently produce one.
        case implicitFromOtherItem
    }

    public var name: String
    public var source: ItemFieldReference
    public var origin: Origin

    public init(name: String, source: ItemFieldReference, origin: Origin) {
        self.name = name
        self.source = source
        self.origin = origin
    }
}

/// `run`: the command the tool will exec and the variables it would receive.
public struct RunAccess: Hashable, Sendable {
    /// The executable the tool resolved with the inherited `PATH`.
    public var executablePath: String
    /// The full argument vector, `argv[0]` included. Shown in the prompt; only its digest is
    /// kept in windows and the access log.
    public var arguments: [String]
    public var workingDirectory: String
    public var variables: [RunVariable]
    /// Titles of the items the variables come from, for the prompt ("from api · Prod").
    public var sourceTitles: [String]
    /// `--allow-reserved`.
    public var allowReserved: Bool

    public init(
        executablePath: String,
        arguments: [String],
        workingDirectory: String,
        variables: [RunVariable],
        sourceTitles: [String] = [],
        allowReserved: Bool = false
    ) {
        self.executablePath = executablePath
        self.arguments = arguments
        self.workingDirectory = workingDirectory
        self.variables = variables
        self.sourceTitles = sourceTitles
        self.allowReserved = allowReserved
    }

    /// `sha256:` + hex of the argument vector, each argument encoded as a big-endian `UInt32`
    /// byte length followed by its UTF-8 bytes (so `["a b"]` and `["a", "b"]` differ).
    public var argumentsDigest: String { Self.digest(of: arguments) }

    /// The executable's file name.
    public var programName: String {
        executablePath.split(separator: "/").last.map(String.init) ?? executablePath
    }

    /// The items and fields the variables come from.
    public var targets: Set<ItemFieldReference> { Set(variables.map(\.source)) }

    public static func digest(of arguments: [String]) -> String {
        var hasher = SHA256()
        for argument in arguments {
            let bytes = Array(argument.utf8)
            var length = UInt32(truncatingIfNeeded: bytes.count).bigEndian
            withUnsafeBytes(of: &length) { hasher.update(bufferPointer: $0) }
            hasher.update(data: bytes)
        }
        return "sha256:" + hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

/// `scan --staged`.
public struct StagedScanAccess: Hashable, Sendable {
    /// The repository's top-level path (part of the window scope).
    public var repositoryPath: String
    /// `--strict`: fail closed while the vault is locked (D10).
    public var strict: Bool

    public init(repositoryPath: String, strict: Bool = false) {
        self.repositoryPath = repositoryPath
        self.strict = strict
    }
}

/// Whether an agent connection is used from a remote host (§5.5).
public enum SSHForwarding: String, Hashable, Codable, Sendable {
    /// `session-bind@openssh.com` with `is_forwarding = 0`.
    case notForwarded
    /// `session-bind@openssh.com` with `is_forwarding = 1`.
    case forwarded
    /// The client never bound the session.
    case unknown
}

/// What the data in an SSH sign request is (§5.4).
public enum SSHSignPurpose: Hashable, Sendable {
    /// Userauth data. `hostKeyFingerprint` comes from the hostbound form or a matching
    /// `session-bind`; `hostName` only if the user named that host key in the vault.
    case authentication(user: String, hostKeyFingerprint: String?, hostName: String?)
    /// `SSHSIG` data (for example git commit signing).
    case signature(namespace: String)
    /// Anything else: shown as a byte count, approved per request only.
    case unrecognized(byteCount: Int)
}

/// An SSH `SIGN_REQUEST`.
public struct SSHSignAccess: Hashable, Sendable {
    /// `SHA256:` fingerprint of the key.
    public var keyFingerprint: String
    /// The vault item that holds the key.
    public var keyItemID: UUID
    /// For the prompt.
    public var keyName: String
    public var purpose: SSHSignPurpose
    public var forwarding: SSHForwarding

    public init(keyFingerprint: String, keyItemID: UUID, keyName: String, purpose: SSHSignPurpose, forwarding: SSHForwarding) {
        self.keyFingerprint = keyFingerprint
        self.keyItemID = keyItemID
        self.keyName = keyName
        self.purpose = purpose
        self.forwarding = forwarding
    }
}

/// A request after the app resolved its references, as the policy engine sees it.
public enum AccessRequest: Hashable, Sendable {
    case status
    case list(ListFilter)
    case completions(ListFilter)
    case get(ValueAccess)
    case copy(ValueAccess)
    case run(RunAccess)
    case scanStaged(StagedScanAccess)
    case scanPaths
    case sshIdentities
    case sshSign(SSHSignAccess)

    public var verb: AccessVerb {
        switch self {
        case .status: .status
        case .list: .list
        case .completions: .completions
        case .get: .get
        case .copy: .copy
        case .run: .run
        case .scanStaged: .scanStaged
        case .scanPaths: .scanPaths
        case .sshIdentities: .sshIdentities
        case .sshSign: .sshSign
        }
    }
}

/// Environment variable names `run` refuses unless `--allow-reserved` (§4.3).
public enum ReservedVariableNames {
    public static let exact: Set<String> = ["PATH", "BASH_ENV", "ENV", "IFS", "PS4", "SHELLOPTS", "PROMPT_COMMAND"]
    public static let prefixes: [String] = ["DYLD_", "LD_", "PASSSTORE_"]

    public static func isReserved(_ name: String) -> Bool {
        exact.contains(name) || prefixes.contains { name.hasPrefix($0) }
    }
}
