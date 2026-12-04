import Foundation
import Security

// MARK: - Open string vocabularies

/// A string-valued code from an open set. Decoding never fails on a value this build does not
/// know; the receiver decides what an unknown value means.
public protocol OpenVocabulary: RawRepresentable, Codable, Hashable, Sendable, ExpressibleByStringLiteral
where RawValue == String {
    init(rawValue: String)
}

extension OpenVocabulary {
    public init(stringLiteral value: String) { self.init(rawValue: value) }

    public init(from decoder: Decoder) throws {
        self.init(rawValue: try decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }
}

/// What an `error` response is about. See `exitCode` for how the tool reports each one.
public struct ErrorCode: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// The request did not decode or failed validation. From our own tool this is a bug.
    public static let malformedRequest: ErrorCode = "malformedRequest"
    /// A reference in the request is not well formed.
    public static let invalidReference: ErrorCode = "invalidReference"
    public static let notFound: ErrorCode = "notFound"
    /// `candidates` lists the matches as `ps://id/` references.
    public static let ambiguous: ErrorCode = "ambiguous"
    /// `reason` says by whom.
    public static let denied: ErrorCode = "denied"
    public static let lockedTimeout: ErrorCode = "lockedTimeout"
    /// The tool's protocol version is outside the app's range.
    public static let incompatibleVersion: ErrorCode = "incompatibleVersion"
    /// The message type is unknown to the app, or was sent out of sequence.
    public static let unsupportedRequest: ErrorCode = "unsupportedRequest"
    /// The feature is off, or the build cannot serve it (for example an unsigned build).
    public static let unavailable: ErrorCode = "unavailable"
    public static let internalError: ErrorCode = "internalError"

    /// The exit code the tool uses for this error. Codes this build does not know are internal
    /// errors.
    public var exitCode: ExitCode {
        switch self {
        case .invalidReference: .usage
        case .notFound: .notFound
        case .ambiguous: .ambiguous
        case .denied: .denied
        case .lockedTimeout: .lockedTimeout
        case .incompatibleVersion, .unsupportedRequest, .unavailable: .appUnavailable
        default: .internalError
        }
    }
}

/// Who or what denied a request (exit code 5).
public struct DenialReason: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let user: DenialReason = "user"
    public static let policy: DenialReason = "policy"
    /// The request came from a remote or headless session.
    public static let remote: DenialReason = "remote"
    public static let rateLimited: DenialReason = "rateLimited"
}

/// A progress event sent while a request waits. Unknown kinds are shown as a generic wait.
public struct EventKind: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    public static let awaitingApproval: EventKind = "awaitingApproval"
    public static let awaitingUnlock: EventKind = "awaitingUnlock"
}

/// What a scan covers.
public struct ScanMode: OpenVocabulary {
    public let rawValue: String
    public init(rawValue: String) { self.rawValue = rawValue }

    /// The blobs staged in a git index (`scan --staged`).
    public static let staged: ScanMode = "staged"
    /// Files named on the command line (`scan <path>...`).
    public static let paths: ScanMode = "paths"
}

// MARK: - Shared payload parts

/// A reference as it travels on the wire. Structured rather than a `ps://` string, because the
/// flag form can say "any workspace", which has no `ps://` spelling.
///
/// Exactly one shape is valid: `id` (with an optional `field`), or `item` with optional
/// `workspace` / `noWorkspace` / `environment` / `field`. The app re-validates every name.
public struct WireReference: Codable, Hashable, Sendable {
    public var id: UUID?
    public var workspace: String?
    /// `true` for `-`: the item belongs to no workspace. Absent means false.
    public var noWorkspace: Bool?
    /// Absent means any environment.
    public var environment: String?
    public var item: String?
    public var field: String?

    public init(
        id: UUID? = nil,
        workspace: String? = nil,
        noWorkspace: Bool? = nil,
        environment: String? = nil,
        item: String? = nil,
        field: String? = nil
    ) {
        self.id = id
        self.workspace = workspace
        self.noWorkspace = noWorkspace
        self.environment = environment
        self.item = item
        self.field = field
    }
}

public struct VariableRequest: Codable, Hashable, Sendable {
    /// The environment variable name (`--var NAME=ref`).
    public var name: String
    public var reference: WireReference

    public init(name: String, reference: WireReference) {
        self.name = name
        self.reference = reference
    }
}

public struct VariableValue: Codable, Hashable, Sendable {
    public var name: String
    public var value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

public struct FieldSummary: Codable, Hashable, Sendable {
    public var key: String
    public var label: String
    public var isSensitive: Bool
    public var isOneTimeCode: Bool

    public init(key: String, label: String, isSensitive: Bool, isOneTimeCode: Bool) {
        self.key = key
        self.label = label
        self.isSensitive = isSensitive
        self.isOneTimeCode = isOneTimeCode
    }
}

/// Item metadata for `list`. Never a value.
public struct ItemSummary: Codable, Hashable, Sendable {
    public var id: UUID
    public var title: String
    public var workspace: String?
    public var environment: String?
    public var isArchived: Bool
    public var fields: [FieldSummary]

    public init(
        id: UUID,
        title: String,
        workspace: String?,
        environment: String?,
        isArchived: Bool,
        fields: [FieldSummary]
    ) {
        self.id = id
        self.title = title
        self.workspace = workspace
        self.environment = environment
        self.isArchived = isArchived
        self.fields = fields
    }
}

/// Where a vault value was found by `scan`. Never the value itself.
public struct ScanFinding: Codable, Hashable, Sendable {
    /// Path relative to the repository (staged) or as given on the command line (paths).
    public var path: String
    /// 1-based.
    public var line: Int
    public var itemID: UUID
    public var itemTitle: String
    public var fieldKey: String
    public var fieldLabel: String

    public init(path: String, line: Int, itemID: UUID, itemTitle: String, fieldKey: String, fieldLabel: String) {
        self.path = path
        self.line = line
        self.itemID = itemID
        self.itemTitle = itemTitle
        self.fieldKey = fieldKey
        self.fieldLabel = fieldLabel
    }
}

// MARK: - Client → app

/// The first message on every connection. Its shape is frozen across protocol versions, so
/// that any two builds can at least tell each other which versions they speak.
public struct ClientHello: Codable, Hashable, Sendable {
    /// The one protocol version this tool speaks.
    public var proto: Int
    public var cliVersion: String
    public var cliBuild: String
    /// Fresh random bytes the app must echo in its `hello` (`ServerHello.nonce`). Optional and
    /// additive: an app that does not know the field ignores it. A reply that does not echo it
    /// was not written in answer to this connection's `hello` (for example, written in advance
    /// by a listener that then `exec`'d a signed program), and the tool refuses it.
    public var nonce: Data?
    /// Protocol 3 (XPC): the tool's own audit token (`PeerAuditToken.data`, 32 bytes), read
    /// with `task_info(TASK_AUDIT_TOKEN)`. XPC does not hand the app the sender's token (that
    /// getter is SPI), so the tool reports it; the app accepts it only if its pid is the one XPC
    /// reports for this message and its euid is the app's user. Required in protocol 3.
    public var auditToken: Data?

    public init(proto: Int = ProtocolVersion.current, cliVersion: String, cliBuild: String, nonce: Data? = nil, auditToken: Data? = nil) {
        self.proto = proto
        self.cliVersion = cliVersion
        self.cliBuild = cliBuild
        self.nonce = nonce
        self.auditToken = auditToken
    }

    /// A protocol 3 `hello` carrying this process's own audit token. It holds nothing secret:
    /// the tool sends it before the app has proven itself.
    public static func xpc(cliVersion: String, cliBuild: String) throws(PeerTokenError) -> ClientHello {
        ClientHello(proto: ProtocolVersion.xpcCurrent, cliVersion: cliVersion, cliBuild: cliBuild, auditToken: try PeerAuditToken.current().data)
    }
}

public struct StatusRequest: Codable, Hashable, Sendable {
    public init() {}
}

public struct ListRequest: Codable, Hashable, Sendable {
    public var workspace: String?
    public var noWorkspace: Bool?
    public var environment: String?
    public var includeArchived: Bool?

    public init(workspace: String? = nil, noWorkspace: Bool? = nil, environment: String? = nil, includeArchived: Bool? = nil) {
        self.workspace = workspace
        self.noWorkspace = noWorkspace
        self.environment = environment
        self.includeArchived = includeArchived
    }
}

/// `get` and `copy`.
public struct ValueRequest: Codable, Hashable, Sendable {
    public var reference: WireReference
    public var includeArchived: Bool?

    public init(reference: WireReference, includeArchived: Bool? = nil) {
        self.reference = reference
        self.includeArchived = includeArchived
    }
}

/// `run`: asks for the variables to inject. The tool, not the app, execs the command.
public struct RunRequest: Codable, Hashable, Sendable {
    public var workspace: String?
    public var noWorkspace: Bool?
    public var environment: String?
    /// `--item` titles: restricts the `.env` items used.
    public var items: [String]?
    /// `--var NAME=ref`.
    public var variables: [VariableRequest]?
    /// The executable the tool resolved with the inherited `PATH`. Absolute.
    public var executablePath: String
    /// The full argument vector, `argv[0]` included. Shown in the approval prompt.
    public var arguments: [String]
    /// Absolute.
    public var workingDirectory: String
    public var includeArchived: Bool?
    /// `--allow-reserved`.
    public var allowReserved: Bool?
    /// `EnvironmentDigest.digest(of:)` of the environment the child inherits, before the
    /// vault's variables are added. Optional; without it the request never gets or uses an
    /// approval window.
    public var environmentDigest: String?
    /// The resolved executable file as the tool found it just before asking. Optional; without
    /// it the request never gets or uses an approval window.
    public var executable: ExecutableIdentity?

    public init(
        workspace: String? = nil,
        noWorkspace: Bool? = nil,
        environment: String? = nil,
        items: [String]? = nil,
        variables: [VariableRequest]? = nil,
        executablePath: String,
        arguments: [String],
        workingDirectory: String,
        includeArchived: Bool? = nil,
        allowReserved: Bool? = nil,
        environmentDigest: String? = nil,
        executable: ExecutableIdentity? = nil
    ) {
        self.environmentDigest = environmentDigest
        self.executable = executable
        self.workspace = workspace
        self.noWorkspace = noWorkspace
        self.environment = environment
        self.items = items
        self.variables = variables
        self.executablePath = executablePath
        self.arguments = arguments
        self.workingDirectory = workingDirectory
        self.includeArchived = includeArchived
        self.allowReserved = allowReserved
    }
}

/// The identity of the program file `run` will exec: which file (device, inode), and which
/// contents as far as the file system and the code signature can tell (size, modification
/// time, cdhash). An approval window binds to it, so a program edited or replaced on disk is
/// asked about again.
public struct ExecutableIdentity: Codable, Hashable, Sendable {
    /// `st_dev`.
    public var device: UInt64
    /// `st_ino`.
    public var inode: UInt64
    /// `st_size`.
    public var size: Int64
    /// `st_mtimespec`.
    public var modifiedSeconds: Int64
    public var modifiedNanoseconds: Int64
    /// The code directory hash of a signed Mach-O (`kSecCodeInfoUnique`); absent otherwise.
    public var cdhash: Data?
    /// The file starts with `#!`: it is a script, run by an interpreter whose code (and the
    /// code it loads) the identity above does not cover.
    public var isScript: Bool

    public init(device: UInt64, inode: UInt64, size: Int64, modifiedSeconds: Int64, modifiedNanoseconds: Int64, cdhash: Data? = nil, isScript: Bool) {
        self.device = device
        self.inode = inode
        self.size = size
        self.modifiedSeconds = modifiedSeconds
        self.modifiedNanoseconds = modifiedNanoseconds
        self.cdhash = cdhash
        self.isScript = isScript
    }
}

/// Starts a scan. Followed by any number of `scanChunk` messages and one `scanEnd`.
public struct ScanBegin: Codable, Hashable, Sendable {
    public var mode: ScanMode
    /// The repository's top-level path for `staged` (part of the approval scope). Absolute.
    public var repositoryPath: String?

    public init(mode: ScanMode, repositoryPath: String? = nil) {
        self.mode = mode
        self.repositoryPath = repositoryPath
    }
}

/// Part of one blob. Chunks of a blob are consecutive; `last` closes the blob.
public struct ScanChunk: Codable, Hashable, Sendable {
    public var path: String
    /// Base64 on the wire, at most `ScanLimits.maximumChunkLength` bytes decoded.
    public var data: Data
    public var last: Bool

    public init(path: String, data: Data, last: Bool) {
        self.path = path
        self.data = data
        self.last = last
    }
}

public struct ScanEnd: Codable, Hashable, Sendable {
    public init() {}
}

/// Every message the tool sends to the app.
public enum ClientMessage: Hashable, Sendable {
    case hello(ClientHello)
    case status(StatusRequest)
    case list(ListRequest)
    case get(ValueRequest)
    case copy(ValueRequest)
    case run(RunRequest)
    case scanBegin(ScanBegin)
    case scanChunk(ScanChunk)
    case scanEnd(ScanEnd)
    /// A type this build does not know. Received only; never encoded.
    case unknown(type: String)
}

// MARK: - App → client

/// Protocol 2: the first frame on every connection, sent by the app before it reads anything.
///
/// ## Why the app speaks first
///
/// The app identifies the tool by the peer's audit token (`PeerBinding`). The kernel reports
/// whichever process used the socket last, in the image it runs now, and credits bytes written
/// before an `exec` to the new image. If the tool spoke first, an impostor could connect, write
/// the hello and the request, then `exec` a genuinely signed program (keeping the descriptor
/// open in a forked child) before the app looked: the app would see the signed program, and
/// the child would read the answer.
///
/// With a challenge, nothing useful can be written before the app has looked: every frame must
/// carry a nonce that does not exist until the app has captured the peer's token, and a
/// connection with bytes already waiting at that moment is refused. Learning the nonce means
/// reading it from the socket, which makes the reader the process the kernel reports; that
/// reader must then be the very image the app captured, or the re-verification after `hello`
/// fails.
///
/// What remains: a process that shares the descriptor and waits in `select()` does not change
/// what the kernel reports (waiting in `poll` or `kqueue` does), and can read an answer once
/// it arrives. Only the tool's own descriptor hygiene prevents that.
public struct ServerChallenge: Codable, Hashable, Sendable {
    /// Random bytes from the system's CSPRNG, base64 on the wire.
    public var nonce: Data

    public init(nonce: Data) {
        self.nonce = nonce
    }

    /// Bytes in a fresh nonce: 256 bits.
    public static let nonceLength = 32

    /// A fresh challenge, or nil if the system could not provide random bytes.
    public static func random() -> ServerChallenge? {
        var bytes = [UInt8](repeating: 0, count: nonceLength)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return nil }
        return ServerChallenge(nonce: Data(bytes))
    }

    /// Compares in time independent of where the bytes differ.
    public func matches(_ echoed: Data?) -> Bool {
        guard let echoed, echoed.count == nonce.count else { return false }
        var difference: UInt8 = 0
        for (a, b) in zip(nonce, echoed) { difference |= a ^ b }
        return difference == 0
    }
}

/// The app's answer to `ClientHello`. Frozen like `ClientHello`.
public struct ServerHello: Codable, Hashable, Sendable {
    /// The version the rest of the connection uses: the tool's own when it is in range,
    /// otherwise `maxProto`.
    public var proto: Int
    public var appVersion: String
    public var appBuild: String
    public var minProto: Int
    public var maxProto: Int
    /// Optional features this app serves within the negotiated version. Empty in version 1.
    public var capabilities: [String]
    /// `ClientHello.nonce`, echoed. Absent when the tool sent none.
    public var nonce: Data?

    public init(proto: Int, appVersion: String, appBuild: String, minProto: Int, maxProto: Int, capabilities: [String] = [], nonce: Data? = nil) {
        self.proto = proto
        self.appVersion = appVersion
        self.appBuild = appBuild
        self.minProto = minProto
        self.maxProto = maxProto
        self.capabilities = capabilities
        self.nonce = nonce
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        proto = try container.decode(Int.self, forKey: .proto)
        appVersion = try container.decode(String.self, forKey: .appVersion)
        appBuild = try container.decode(String.self, forKey: .appBuild)
        minProto = try container.decode(Int.self, forKey: .minProto)
        maxProto = try container.decode(Int.self, forKey: .maxProto)
        capabilities = try container.decodeIfPresent([String].self, forKey: .capabilities) ?? []
        nonce = try container.decodeIfPresent(Data.self, forKey: .nonce)
    }
}

public struct Event: Codable, Hashable, Sendable {
    public var kind: EventKind

    public init(kind: EventKind) {
        self.kind = kind
    }
}

public struct StatusResult: Codable, Hashable, Sendable {
    public var isLocked: Bool

    public init(isLocked: Bool) {
        self.isLocked = isLocked
    }
}

public struct ListResult: Codable, Hashable, Sendable {
    public var items: [ItemSummary]

    public init(items: [ItemSummary]) {
        self.items = items
    }
}

/// The value `get` asked for. For a one-time-code field, the current code.
public struct ValueResult: Codable, Hashable, Sendable {
    public var itemID: UUID
    public var fieldKey: String
    public var value: String

    public init(itemID: UUID, fieldKey: String, value: String) {
        self.itemID = itemID
        self.fieldKey = fieldKey
        self.value = value
    }
}

/// `copy` succeeded. The value never left the app.
public struct CopyResult: Codable, Hashable, Sendable {
    public var itemID: UUID
    public var fieldKey: String
    /// When the app will clear the clipboard, if it will.
    public var clearAfterSeconds: Int?

    public init(itemID: UUID, fieldKey: String, clearAfterSeconds: Int? = nil) {
        self.itemID = itemID
        self.fieldKey = fieldKey
        self.clearAfterSeconds = clearAfterSeconds
    }
}

public struct RunResult: Codable, Hashable, Sendable {
    public var variables: [VariableValue]

    public init(variables: [VariableValue]) {
        self.variables = variables
    }
}

public struct ScanResult: Codable, Hashable, Sendable {
    public var findings: [ScanFinding]

    public init(findings: [ScanFinding]) {
        self.findings = findings
    }
}

public struct ErrorResponse: Codable, Hashable, Sendable {
    public var code: ErrorCode
    /// Human-readable, for stderr. Never contains a value.
    public var message: String
    /// For `ambiguous`: `ps://id/` references, one per match.
    public var candidates: [String]
    /// For `denied`.
    public var reason: DenialReason?

    public init(code: ErrorCode, message: String, candidates: [String] = [], reason: DenialReason? = nil) {
        self.code = code
        self.message = message
        self.candidates = candidates
        self.reason = reason
    }

    private enum CodingKeys: String, CodingKey {
        case code, message, candidates, reason
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        code = try container.decode(ErrorCode.self, forKey: .code)
        message = try container.decode(String.self, forKey: .message)
        candidates = try container.decodeIfPresent([String].self, forKey: .candidates) ?? []
        reason = try container.decodeIfPresent(DenialReason.self, forKey: .reason)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(code, forKey: .code)
        try container.encode(message, forKey: .message)
        if !candidates.isEmpty { try container.encode(candidates, forKey: .candidates) }
        try container.encodeIfPresent(reason, forKey: .reason)
    }

    public var exitCode: ExitCode { code.exitCode }
}

/// Every message the app sends to the tool.
public enum ServerMessage: Hashable, Sendable {
    /// Protocol 2: always the first frame (see `ServerChallenge`).
    case challenge(ServerChallenge)
    case hello(ServerHello)
    case event(Event)
    case status(StatusResult)
    case list(ListResult)
    case value(ValueResult)
    case copied(CopyResult)
    case run(RunResult)
    case scan(ScanResult)
    case error(ErrorResponse)
    /// A type this build does not know. Received only; never encoded.
    case unknown(type: String)
}
