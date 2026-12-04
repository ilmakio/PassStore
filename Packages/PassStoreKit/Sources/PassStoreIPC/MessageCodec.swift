import Foundation
import PassStoreRefs

/// Why a frame's payload is not a usable message.
///
/// Cases carry key paths and rule names only, never payload content: a payload can hold a
/// secret, and these errors can end up in logs.
public enum MessageError: Error, Hashable, Sendable {
    /// Not a JSON object (or not JSON at all).
    case notJSONObject
    /// The object has no string `type`.
    case missingType
    /// A required field is absent. The associated value is its key path.
    case missingField(String)
    /// A field has the wrong type or an unacceptable value. The associated value is its key path.
    case invalidField(String)
    /// A reference in the message is not well formed.
    case invalidReference(ReferenceSyntaxError)
    /// `.unknown` messages are received, never sent.
    case cannotEncodeUnknownType
    /// The encoded message does not fit in a frame.
    case frame(FrameError)
}

/// Encodes and decodes messages as frame payloads.
///
/// ## Wire format
///
/// Each payload is one UTF-8 JSON object with a string `type` and the message's fields beside
/// it. Encoding is deterministic: keys sorted, no insignificant whitespace, `/` unescaped,
/// UUIDs uppercase, `Data` as standard Base64, absent optionals omitted.
///
/// On `cli.sock` (protocols 1–2) each payload is a length-prefixed frame (`frame(_:)`), and in
/// protocol 2 every message from the tool carries the connection's challenge
/// (`encode(_:challenge:)`). Over XPC (protocol 3) the same payload, without a challenge
/// (`encode(_:)`), is the one data field of an `XPCEnvelope`; there is no `challenge` message.
///
/// ## Versioning rules
///
/// - `hello` is always the first message in each direction, and its shape never changes.
/// - Receivers ignore fields they do not know.
/// - A field added within a protocol version is optional, and its absence means the old
///   behaviour. A field whose absence would weaken a security check needs a new version.
/// - A new message type, or a change to an existing field's meaning, needs a new version or a
///   capability the app advertises in its `hello`.
/// - An unknown `type` decodes to `.unknown`: the app answers `unsupportedRequest` and closes;
///   the tool treats it as an incompatible app (exit 7). An unknown event kind is a generic
///   wait, not an error.
public enum MessageCodec {
    // MARK: Encoding

    public static func encode(_ message: ClientMessage) throws(MessageError) -> [UInt8] {
        switch message {
        case let .hello(payload): try encode(payload, type: "hello")
        case let .status(payload): try encode(payload, type: "status")
        case let .list(payload): try encode(payload, type: "list")
        case let .get(payload): try encode(payload, type: "get")
        case let .copy(payload): try encode(payload, type: "copy")
        case let .run(payload): try encode(payload, type: "run")
        case let .scanBegin(payload): try encode(payload, type: "scanBegin")
        case let .scanChunk(payload): try encode(payload, type: "scanChunk")
        case let .scanEnd(payload): try encode(payload, type: "scanEnd")
        case .unknown: throw .cannotEncodeUnknownType
        }
    }

    /// Protocol 2: the message with the connection's challenge echoed in a top-level
    /// `challenge` field (Base64), as every message from the tool must carry it.
    public static func encode(_ message: ClientMessage, challenge: Data) throws(MessageError) -> [UInt8] {
        switch message {
        case let .hello(payload): try encode(payload, type: "hello", challenge: challenge)
        case let .status(payload): try encode(payload, type: "status", challenge: challenge)
        case let .list(payload): try encode(payload, type: "list", challenge: challenge)
        case let .get(payload): try encode(payload, type: "get", challenge: challenge)
        case let .copy(payload): try encode(payload, type: "copy", challenge: challenge)
        case let .run(payload): try encode(payload, type: "run", challenge: challenge)
        case let .scanBegin(payload): try encode(payload, type: "scanBegin", challenge: challenge)
        case let .scanChunk(payload): try encode(payload, type: "scanChunk", challenge: challenge)
        case let .scanEnd(payload): try encode(payload, type: "scanEnd", challenge: challenge)
        case .unknown: throw .cannotEncodeUnknownType
        }
    }

    public static func frame(_ message: ClientMessage, challenge: Data) throws(MessageError) -> [UInt8] {
        try framed(encode(message, challenge: challenge))
    }

    public static func encode(_ message: ServerMessage) throws(MessageError) -> [UInt8] {
        switch message {
        case let .challenge(payload): try encode(payload, type: "challenge")
        case let .hello(payload): try encode(payload, type: "hello")
        case let .event(payload): try encode(payload, type: "event")
        case let .status(payload): try encode(payload, type: "status")
        case let .list(payload): try encode(payload, type: "list")
        case let .value(payload): try encode(payload, type: "value")
        case let .copied(payload): try encode(payload, type: "copied")
        case let .run(payload): try encode(payload, type: "run")
        case let .scan(payload): try encode(payload, type: "scan")
        case let .error(payload): try encode(payload, type: "error")
        case .unknown: throw .cannotEncodeUnknownType
        }
    }

    /// The message as a complete `cli.sock` frame.
    public static func frame(_ message: ClientMessage) throws(MessageError) -> [UInt8] {
        try framed(encode(message))
    }

    public static func frame(_ message: ServerMessage) throws(MessageError) -> [UInt8] {
        try framed(encode(message))
    }

    // MARK: Decoding

    /// Decodes a message from the tool, without validating its contents. The app should call
    /// `MessageValidator.validate(_:)` next.
    public static func decodeClientMessage(_ payload: some Collection<UInt8>) throws(MessageError) -> ClientMessage {
        let data = Data(payload)
        let type = try messageType(in: data)
        switch type {
        case "hello": return .hello(try decode(ClientHello.self, from: data))
        case "status": return .status(try decode(StatusRequest.self, from: data))
        case "list": return .list(try decode(ListRequest.self, from: data))
        case "get": return .get(try decode(ValueRequest.self, from: data))
        case "copy": return .copy(try decode(ValueRequest.self, from: data))
        case "run": return .run(try decode(RunRequest.self, from: data))
        case "scanBegin": return .scanBegin(try decode(ScanBegin.self, from: data))
        case "scanChunk": return .scanChunk(try decode(ScanChunk.self, from: data))
        case "scanEnd": return .scanEnd(try decode(ScanEnd.self, from: data))
        default: return .unknown(type: type)
        }
    }

    /// A message from the tool and the challenge it echoed (nil when absent or not Base64).
    public static func decodeClientMessageWithChallenge(_ payload: some Collection<UInt8>) throws(MessageError) -> (message: ClientMessage, challenge: Data?) {
        let data = Data(payload)
        let message = try decodeClientMessage(data)
        let decoder = JSONDecoder()
        decoder.dataDecodingStrategy = .base64
        let challenge = (try? decoder.decode(ChallengeProbe.self, from: data))?.challenge
        return (message, challenge)
    }

    public static func decodeServerMessage(_ payload: some Collection<UInt8>) throws(MessageError) -> ServerMessage {
        let data = Data(payload)
        let type = try messageType(in: data)
        switch type {
        case "challenge": return .challenge(try decode(ServerChallenge.self, from: data))
        case "hello": return .hello(try decode(ServerHello.self, from: data))
        case "event": return .event(try decode(Event.self, from: data))
        case "status": return .status(try decode(StatusResult.self, from: data))
        case "list": return .list(try decode(ListResult.self, from: data))
        case "value": return .value(try decode(ValueResult.self, from: data))
        case "copied": return .copied(try decode(CopyResult.self, from: data))
        case "run": return .run(try decode(RunResult.self, from: data))
        case "scan": return .scan(try decode(ScanResult.self, from: data))
        case "error": return .error(try decode(ErrorResponse.self, from: data))
        default: return .unknown(type: type)
        }
    }

    // MARK: Internals

    private struct Tagged<Payload: Encodable>: Encodable {
        let type: String
        let payload: Payload
        var challenge: Data?

        func encode(to encoder: Encoder) throws {
            try payload.encode(to: encoder)
            var container = encoder.container(keyedBy: TypeKey.self)
            try container.encode(type, forKey: .type)
            try container.encodeIfPresent(challenge, forKey: .challenge)
        }
    }

    private enum TypeKey: String, CodingKey {
        case type
        case challenge
    }

    private struct ChallengeProbe: Decodable {
        let challenge: Data?
    }

    private struct TypeProbe: Decodable {
        let type: String
    }

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        encoder.dataEncodingStrategy = .base64
        return encoder
    }

    private static func encode(_ payload: some Encodable, type: String, challenge: Data? = nil) throws(MessageError) -> [UInt8] {
        do {
            return Array(try encoder().encode(Tagged(type: type, payload: payload, challenge: challenge)))
        } catch {
            throw .invalidField("")
        }
    }

    private static func framed(_ payload: [UInt8]) throws(MessageError) -> [UInt8] {
        do {
            return try FrameEncoder.frame(payload)
        } catch {
            throw .frame(error)
        }
    }

    private static func messageType(in data: Data) throws(MessageError) -> String {
        guard (try? JSONSerialization.jsonObject(with: data)) is [String: Any] else { throw .notJSONObject }
        do {
            return try JSONDecoder().decode(TypeProbe.self, from: data).type
        } catch {
            throw .missingType
        }
    }

    private static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws(MessageError) -> T {
        let decoder = JSONDecoder()
        decoder.dataDecodingStrategy = .base64
        do {
            return try decoder.decode(type, from: data)
        } catch let error as DecodingError {
            throw map(error)
        } catch {
            throw .notJSONObject
        }
    }

    private static func map(_ error: DecodingError) -> MessageError {
        func path(_ codingPath: [CodingKey], _ last: CodingKey? = nil) -> String {
            (codingPath + (last.map { [$0] } ?? [])).map { key in
                key.intValue.map { "[\($0)]" } ?? key.stringValue
            }.joined(separator: ".")
        }
        switch error {
        case let .keyNotFound(key, context):
            return .missingField(path(context.codingPath, key))
        case let .valueNotFound(_, context), let .typeMismatch(_, context), let .dataCorrupted(context):
            return .invalidField(path(context.codingPath))
        @unknown default:
            return .notJSONObject
        }
    }
}
