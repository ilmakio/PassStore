import Foundation
import PassStoreRefs

/// Why a payload is not a usable message.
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
}

/// Encodes and decodes the payloads of terminal-access messages.
///
/// ## Wire format
///
/// Each payload is one UTF-8 JSON object with a string `type` and the message's fields beside
/// it. Encoding is deterministic: keys sorted, no insignificant whitespace, `/` unescaped,
/// UUIDs uppercase, `Data` as standard Base64, absent optionals omitted.
///
/// Each payload is the one data field of an `XPCEnvelope` (protocol 3), which bounds its size.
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

    public static func encode(_ message: ServerMessage) throws(MessageError) -> [UInt8] {
        switch message {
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

    public static func decodeServerMessage(_ payload: some Collection<UInt8>) throws(MessageError) -> ServerMessage {
        let data = Data(payload)
        let type = try messageType(in: data)
        switch type {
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

        func encode(to encoder: Encoder) throws {
            try payload.encode(to: encoder)
            var container = encoder.container(keyedBy: TypeKey.self)
            try container.encode(type, forKey: .type)
        }
    }

    private enum TypeKey: String, CodingKey {
        case type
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

    /// The encoder's output can hold a secret: it is zeroed once copied into the returned
    /// bytes, which the caller wipes in turn. Best effort: `JSONEncoder`'s internal buffers are
    /// not reachable.
    private static func encode(_ payload: some Encodable, type: String) throws(MessageError) -> [UInt8] {
        var data: Data
        do {
            data = try encoder().encode(Tagged(type: type, payload: payload))
        } catch {
            throw .invalidField("")
        }
        defer { wipe(&data) }
        return Array(data)
    }

    /// Zeroes `data` in place. A fresh encoder result is uniquely referenced, so this writes
    /// to its own storage rather than to a copy.
    static func wipe(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            memset_s(base, buffer.count, 0, buffer.count)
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
