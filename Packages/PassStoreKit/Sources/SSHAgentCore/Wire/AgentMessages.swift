import PassStoreIPC

/// Message numbers of the SSH agent protocol (RFC 9987 §8.1, which OpenSSH's `PROTOCOL.agent`
/// now refers to).
public enum AgentMessageType: UInt8, Sendable, CaseIterable {
    // Agent → client.
    case failure = 5
    case success = 6
    case identitiesAnswer = 12
    case signResponse = 14
    case extensionFailure = 28
    case extensionResponse = 29

    // Client → agent.
    case requestIdentities = 11
    case signRequest = 13
    case addIdentity = 17
    case removeIdentity = 18
    case removeAllIdentities = 19
    case addSmartcardKey = 20
    case removeSmartcardKey = 21
    case lock = 22
    case unlock = 23
    case addIdentityConstrained = 25
    case addSmartcardKeyConstrained = 26
    case `extension` = 27
}

/// Flags of `SSH_AGENTC_SIGN_REQUEST` (RFC 9987 §8.3).
public struct AgentSignFlags: OptionSet, Hashable, Sendable {
    public let rawValue: UInt32
    public init(rawValue: UInt32) { self.rawValue = rawValue }

    /// Bit 0 is reserved for historical implementations; it is never honoured.
    public static let reservedLegacy = AgentSignFlags(rawValue: 0x01)
    public static let rsaSHA2_256 = AgentSignFlags(rawValue: 0x02)
    public static let rsaSHA2_512 = AgentSignFlags(rawValue: 0x04)

    /// Every flag this agent understands.
    public static let known: AgentSignFlags = [.rsaSHA2_256, .rsaSHA2_512]
}

/// Extension names this agent implements.
public enum AgentExtensionName {
    public static let query = "query"
    public static let sessionBind = "session-bind@openssh.com"
    /// What `query` answers, as OpenSSH's own agent does: the extensions other than `query`.
    public static let advertised = [sessionBind]
}

/// Hard limits. They mirror OpenSSH's agent so a real client never hits them.
public enum AgentLimits {
    /// The largest message, length prefix excluded: 256 KiB (`AGENT_MAX_LEN`). A larger or
    /// zero length closes the connection as soon as its header arrives.
    public static let maximumMessageLength = 256 * 1024
    /// Concurrent connections a server should accept. Enforced by the server, not here.
    public static let maximumConnections = 32
    /// `session-bind` session identifiers longer than this are refused (`AGENT_MAX_SID_LEN`).
    public static let maximumSessionIDLength = 128
    /// Bindings recorded per connection (`AGENT_MAX_SESSION_IDS`).
    public static let maximumBindingsPerConnection = 16
    /// Refused `session-bind` requests one connection may make; the next refusal closes it.
    /// `ssh` binds once per hop and never retries a refused binding, so only a client probing
    /// the agent (each refusal may cost a signature verification) reaches it.
    public static let maximumRefusedBindings = 4
    /// Identities offered by default; `ssh` gives up after `MaxAuthTries` (6) attempts.
    public static let defaultIdentityLimit = 5
    /// Longest key blob accepted in a request (an 16 384-bit RSA key is about 2 KiB).
    public static let maximumKeyBlobLength = 16 * 1024
    /// Longest extension name accepted.
    public static let maximumExtensionNameLength = 256
}

/// A message that cannot be what its type byte says. The connection must be closed.
public enum AgentProtocolError: Error, Hashable, Sendable {
    case malformed(type: UInt8, SSHWireError)
}

/// One public key offered to clients, with its comment.
public struct AgentIdentity: Hashable, Sendable {
    public let publicKey: SSHPublicKey
    public let comment: String

    public init(publicKey: SSHPublicKey, comment: String) {
        self.publicKey = publicKey
        self.comment = comment
    }
}

/// A parsed `SSH_AGENTC_SIGN_REQUEST`.
public struct AgentSignRequest: Hashable, Sendable {
    /// The key the client wants used, as it sent it (not necessarily a key we know or parse).
    public let keyBlob: [UInt8]
    public let data: [UInt8]
    public let flags: AgentSignFlags

    public init(keyBlob: [UInt8], data: [UInt8], flags: AgentSignFlags) {
        self.keyBlob = keyBlob
        self.data = data
        self.flags = flags
    }
}

/// A request from a client, parsed strictly: every field present, nothing left over.
public enum AgentRequest: Hashable, Sendable {
    case requestIdentities
    case sign(AgentSignRequest)
    /// `SSH_AGENTC_EXTENSION`: the name, then contents whose layout depends on the name.
    case `extension`(name: String, contents: [UInt8])
    /// Any other type, known or not. Its contents are not parsed (they may hold a private key
    /// being added) and the reply is `SSH_AGENT_FAILURE`.
    case unsupported(type: UInt8)

    /// Parses one message: its type byte, then its contents (the frame minus the length).
    public static func parse(_ message: [UInt8]) throws(AgentProtocolError) -> AgentRequest {
        var reader = SSHWireReader(message)
        guard let type = try? reader.readByte() else {
            throw .malformed(type: 0, .truncated)
        }
        do throws(SSHWireError) {
            switch type {
            case AgentMessageType.requestIdentities.rawValue:
                try reader.expectEnd()
                return .requestIdentities
            case AgentMessageType.signRequest.rawValue:
                let key = try reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength)
                let data = try reader.readString()
                let flags = try reader.readUInt32()
                try reader.expectEnd()
                return .sign(AgentSignRequest(keyBlob: Array(key), data: Array(data), flags: AgentSignFlags(rawValue: flags)))
            case AgentMessageType.extension.rawValue:
                let name = try reader.readText(maximumLength: AgentLimits.maximumExtensionNameLength)
                return .extension(name: name, contents: Array(reader.readRemaining()))
            default:
                return .unsupported(type: type)
            }
        } catch {
            throw .malformed(type: type, error)
        }
    }

    /// The message bytes (without the length prefix). Used by tests and clients.
    public var encoded: [UInt8] {
        SSHWireWriter.build { writer in
            switch self {
            case .requestIdentities:
                writer.writeByte(AgentMessageType.requestIdentities.rawValue)
            case let .sign(request):
                writer.writeByte(AgentMessageType.signRequest.rawValue)
                writer.writeString(request.keyBlob)
                writer.writeString(request.data)
                writer.writeUInt32(request.flags.rawValue)
            case let .extension(name, contents):
                writer.writeByte(AgentMessageType.extension.rawValue)
                writer.writeString(name)
                writer.writeRaw(contents)
            case let .unsupported(type):
                writer.writeByte(type)
            }
        }
    }
}

/// A reply to a client.
public enum AgentResponse: Hashable, Sendable {
    case failure
    case success
    case identities([AgentIdentity])
    /// The SSH signature blob: `string algorithm; string signature`.
    case signature([UInt8])
    case extensionFailure
    case extensionResponse(name: String, contents: [UInt8])

    /// The message bytes (without the length prefix).
    public var encoded: [UInt8] {
        SSHWireWriter.build { writer in
            switch self {
            case .failure:
                writer.writeByte(AgentMessageType.failure.rawValue)
            case .success:
                writer.writeByte(AgentMessageType.success.rawValue)
            case let .identities(identities):
                writer.writeByte(AgentMessageType.identitiesAnswer.rawValue)
                writer.writeUInt32(UInt32(identities.count))
                for identity in identities {
                    writer.writeString(identity.publicKey.blob)
                    writer.writeString(identity.comment)
                }
            case let .signature(blob):
                writer.writeByte(AgentMessageType.signResponse.rawValue)
                writer.writeString(blob)
            case .extensionFailure:
                writer.writeByte(AgentMessageType.extensionFailure.rawValue)
            case let .extensionResponse(name, contents):
                writer.writeByte(AgentMessageType.extensionResponse.rawValue)
                writer.writeString(name)
                writer.writeRaw(contents)
            }
        }
    }

    /// The reply as it goes on the wire: length prefix, then the message.
    public var framed: [UInt8] {
        // Replies are built from bounded inputs, so this cannot exceed the frame limit.
        (try? FrameEncoder.frame(encoded, maximumPayloadLength: Int(UInt32.max))) ?? []
    }

    /// Parses a reply. Identity keys must be of a supported type. Used by tests and clients.
    public static func parse(_ message: [UInt8]) throws(AgentProtocolError) -> AgentResponse {
        var reader = SSHWireReader(message)
        guard let type = try? reader.readByte() else { throw .malformed(type: 0, .truncated) }
        do throws(SSHWireError) {
            let response: AgentResponse
            switch type {
            case AgentMessageType.failure.rawValue: response = .failure
            case AgentMessageType.success.rawValue: response = .success
            case AgentMessageType.extensionFailure.rawValue: response = .extensionFailure
            case AgentMessageType.identitiesAnswer.rawValue:
                let count = try reader.readUInt32()
                // Each identity is at least 8 bytes, so a count beyond that cannot be honest.
                guard Int(count) <= reader.remainingCount / 8 else { throw .truncated }
                var identities: [AgentIdentity] = []
                for _ in 0..<count {
                    let blob = try reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength)
                    guard let key = try? SSHPublicKey(blob: Array(blob)) else { throw .invalidValue }
                    let comment = try reader.readString()
                    identities.append(AgentIdentity(publicKey: key, comment: String(decoding: comment, as: UTF8.self)))
                }
                response = .identities(identities)
            case AgentMessageType.signResponse.rawValue:
                response = .signature(Array(try reader.readString()))
            case AgentMessageType.extensionResponse.rawValue:
                let name = try reader.readText(maximumLength: AgentLimits.maximumExtensionNameLength)
                response = .extensionResponse(name: name, contents: Array(reader.readRemaining()))
            default:
                throw .invalidValue
            }
            try reader.expectEnd()
            return response
        } catch {
            throw .malformed(type: type, error)
        }
    }
}
