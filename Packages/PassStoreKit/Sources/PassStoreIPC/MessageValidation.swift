import Foundation
import PassStoreRefs

extension WireReference {
    /// The wire form of a parsed reference.
    public init(_ reference: ItemReference) {
        self.init(field: reference.field)
        switch reference.target {
        case let .id(uuid):
            id = uuid
        case let .path(workspace, environment, item):
            switch workspace {
            case .any: break
            case .none: noWorkspace = true
            case let .named(name): self.workspace = name
            }
            if case let .named(name) = environment { self.environment = name }
            self.item = item
        }
    }

    /// The reference this describes, with every name checked against the parser's rules. The
    /// app must call this rather than trust the tool's parsing.
    public func itemReference() throws(MessageError) -> ItemReference {
        do {
            let field = try self.field.map { value throws(ReferenceSyntaxError) in
                try ReferenceParser.validatedFlag(value, as: .field)
            }
            if let id {
                guard workspace == nil, noWorkspace == nil, environment == nil, item == nil else {
                    throw MessageError.invalidField("reference")
                }
                return .id(id, field: field)
            }
            guard let item else { throw MessageError.missingField("reference.item") }
            let workspace = try MessageValidator.workspaceSelector(name: workspace, none: noWorkspace, path: "reference")
            let environment = try MessageValidator.environmentSelector(environment)
            return .path(
                workspace: workspace,
                environment: environment,
                item: try ReferenceParser.validatedFlag(item, as: .item),
                field: field
            )
        } catch let error as MessageError {
            throw error
        } catch let error as ReferenceSyntaxError {
            throw .invalidReference(error)
        } catch {
            throw .invalidField("reference")
        }
    }
}

/// Checks the contents of a decoded message from the tool. The tool validates the same rules
/// before sending, but the app never relies on that.
public enum MessageValidator {
    /// Bound for free-form strings that are shown to the user (versions, paths, arguments).
    public static let maximumStringByteCount = 4096
    /// Bound for version and build strings.
    public static let maximumVersionByteCount = 64
    /// Bound for `ClientHello.nonce` (decoded bytes); at least 16 are required.
    public static let maximumNonceByteCount = 64

    public static func validate(_ message: ClientMessage) throws(MessageError) {
        switch message {
        case let .hello(hello):
            try checkLabel(hello.cliVersion, path: "cliVersion", limit: maximumVersionByteCount)
            try checkLabel(hello.cliBuild, path: "cliBuild", limit: maximumVersionByteCount)
            if let nonce = hello.nonce, !(16...maximumNonceByteCount).contains(nonce.count) { throw .invalidField("nonce") }
            if let token = hello.auditToken, token.count != PeerAuditToken.byteCount { throw .invalidField("auditToken") }
        case .status, .scanEnd, .unknown:
            break
        case let .list(request):
            _ = try workspaceSelector(name: request.workspace, none: request.noWorkspace, path: "")
            _ = try environmentSelector(request.environment)
        case let .get(request), let .copy(request):
            _ = try request.reference.itemReference()
        case let .run(request):
            try validate(request)
        case let .scanBegin(begin):
            guard begin.mode == .staged || begin.mode == .paths else { throw .invalidField("mode") }
            if let path = begin.repositoryPath { try checkAbsolutePath(path, path: "repositoryPath") }
            if begin.mode == .staged, begin.repositoryPath == nil { throw .missingField("repositoryPath") }
        case let .scanChunk(chunk):
            try checkLabel(chunk.path, path: "path", limit: maximumStringByteCount)
            guard chunk.data.count <= ScanLimits.maximumChunkLength else { throw .invalidField("data") }
        }
    }

    private static func validate(_ request: RunRequest) throws(MessageError) {
        if let digest = request.environmentDigest, !EnvironmentDigest.isWellFormed(digest) {
            throw .invalidField("environmentDigest")
        }
        if let cdhash = request.executable?.cdhash, !(cdhash.count == 20 || cdhash.count == 32) {
            throw .invalidField("executable.cdhash")
        }
        _ = try workspaceSelector(name: request.workspace, none: request.noWorkspace, path: "")
        _ = try environmentSelector(request.environment)
        for (index, item) in (request.items ?? []).enumerated() {
            do {
                _ = try ReferenceParser.validatedFlag(item, as: .item)
            } catch {
                throw .invalidField("items.[\(index)]")
            }
        }
        for (index, variable) in (request.variables ?? []).enumerated() {
            let name = variable.name
            guard !name.isEmpty, !name.contains("="), !name.utf8.contains(0),
                  name.utf8.count <= maximumStringByteCount
            else { throw .invalidField("variables.[\(index)].name") }
            _ = try variable.reference.itemReference()
        }
        try checkAbsolutePath(request.executablePath, path: "executablePath")
        try checkAbsolutePath(request.workingDirectory, path: "workingDirectory")
        guard !request.arguments.isEmpty else { throw .invalidField("arguments") }
        for (index, argument) in request.arguments.enumerated()
        where argument.utf8.contains(0) || argument.utf8.count > maximumStringByteCount {
            throw .invalidField("arguments.[\(index)]")
        }
    }

    static func workspaceSelector(name: String?, none: Bool?, path: String) throws(MessageError) -> WorkspaceSelector {
        let key = path.isEmpty ? "workspace" : path + ".workspace"
        switch (name, none ?? false) {
        case (nil, false):
            return .any
        case (nil, true):
            return .none
        case (_?, true):
            throw .invalidField(key)
        case let (name?, false):
            do {
                return .named(try ReferenceParser.validatedFlag(name, as: .workspace))
            } catch {
                throw .invalidReference(error)
            }
        }
    }

    static func environmentSelector(_ name: String?) throws(MessageError) -> EnvironmentSelector {
        guard let name else { return .any }
        do {
            return .named(try ReferenceParser.validatedFlag(name, as: .environment))
        } catch {
            throw .invalidReference(error)
        }
    }

    /// Non-empty, bounded, and free of control characters (these strings are displayed).
    private static func checkLabel(_ value: String, path: String, limit: Int) throws(MessageError) {
        guard !value.isEmpty, value.utf8.count <= limit,
              !value.unicodeScalars.contains(where: { $0.properties.generalCategory == .control })
        else { throw .invalidField(path) }
    }

    private static func checkAbsolutePath(_ value: String, path: String) throws(MessageError) {
        try checkLabel(value, path: path, limit: maximumStringByteCount)
        guard value.hasPrefix("/") else { throw .invalidField(path) }
    }
}
