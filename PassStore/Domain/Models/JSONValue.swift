import Foundation

/// A piece of vault data this build does not understand and must not lose.
///
/// A newer PassStore can add members to any record in the vault. Before 2.0 the decoder dropped
/// what it did not know and the next save deleted it for good. Every vault record now keeps those
/// members as `JSONValue`s and writes them back unchanged (vault format v2, §6).
///
/// Bounded, because the same decoder reads `.pstore` backups from strangers: one value nests at
/// most `maximumDepth` levels, and one vault or backup holds at most
/// `maximumUnknownBytesPerVault` of it (checked by `VaultSnapshot.validateResourceLimits`).
///
/// Numbers are doubles. A newer writer must store any number a double cannot hold exactly as a
/// string, so nothing is rounded on the way through. A number outside a double's range (such as
/// `1e400`) makes the whole decode fail rather than turn into infinity or a string: the vault or
/// backup does not open, which is the safe outcome, since a lossy copy would be written back.
nonisolated enum JSONValue: Hashable, Sendable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    static let maximumDepth = 64
    static let maximumUnknownBytesPerVault = 16 * 1_024 * 1_024

    /// Roughly how many bytes this value takes as JSON, for the unknown-data budget. It bounds
    /// the memory the decoded data occupies, not the exact size of what is written: strings are
    /// counted without escaping, so one full of control characters (six bytes each as `\u0000`)
    /// encodes larger than counted, and containers and numbers are rounded generously.
    var approximateEncodedSize: Int {
        switch self {
        case .null, .bool: 5
        case .number: 24
        case let .string(value): value.utf8.count + 2
        case let .array(values): values.reduce(2) { $0 + $1.approximateEncodedSize + 1 }
        case let .object(members): members.approximateEncodedSize
        }
    }
}

extension [String: JSONValue] {
    /// The JSON size of these members as an object, for the unknown-data budget.
    nonisolated var approximateEncodedSize: Int {
        reduce(2) { $0 + $1.key.utf8.count + 4 + $1.value.approximateEncodedSize }
    }
}

/// Any member name. Used to read and write members that no `CodingKeys` enum lists.
nonisolated struct JSONMemberKey: CodingKey, Hashable, Sendable {
    let stringValue: String
    var intValue: Int? { nil }

    init(_ stringValue: String) {
        self.stringValue = stringValue
    }

    init?(stringValue: String) {
        self.stringValue = stringValue
    }

    init?(intValue: Int) {
        nil
    }
}

extension JSONValue: Codable {
    nonisolated init(from decoder: Decoder) throws {
        try self.init(from: decoder, depth: 1)
    }

    /// `depth` is this value's level, counting the outermost unknown value as 1. Children are
    /// read through `superDecoder` so the depth travels with them instead of relying on the
    /// absolute coding path, which also counts the known records above.
    nonisolated init(from decoder: Decoder, depth: Int) throws {
        guard depth <= Self.maximumDepth else {
            throw DecodingError.dataCorrupted(DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "Unrecognised vault data is nested more than \(Self.maximumDepth) levels deep."
            ))
        }
        if let object = try? decoder.container(keyedBy: JSONMemberKey.self) {
            var members: [String: JSONValue] = [:]
            members.reserveCapacity(object.allKeys.count)
            for key in object.allKeys {
                members[key.stringValue] = try JSONValue(from: object.superDecoder(forKey: key), depth: depth + 1)
            }
            self = .object(members)
            return
        }
        if var array = try? decoder.unkeyedContainer() {
            var values: [JSONValue] = []
            if let count = array.count { values.reserveCapacity(count) }
            while !array.isAtEnd {
                values.append(try JSONValue(from: array.superDecoder(), depth: depth + 1))
            }
            self = .array(values)
            return
        }
        let single = try decoder.singleValueContainer()
        if single.decodeNil() {
            self = .null
        } else if let value = try? single.decode(Bool.self) {
            self = .bool(value)
        } else if let value = try? single.decode(Double.self) {
            self = .number(value)
        } else {
            self = .string(try single.decode(String.self))
        }
    }

    nonisolated func encode(to encoder: Encoder) throws {
        switch self {
        case .null:
            var container = encoder.singleValueContainer()
            try container.encodeNil()
        case let .bool(value):
            var container = encoder.singleValueContainer()
            try container.encode(value)
        case let .number(value):
            var container = encoder.singleValueContainer()
            try container.encode(value)
        case let .string(value):
            var container = encoder.singleValueContainer()
            try container.encode(value)
        case let .array(values):
            var container = encoder.unkeyedContainer()
            for value in values {
                try container.encode(value)
            }
        case let .object(members):
            var container = encoder.container(keyedBy: JSONMemberKey.self)
            for (key, value) in members {
                try container.encode(value, forKey: JSONMemberKey(key))
            }
        }
    }
}

/// Reads and writes the members of a record that its `CodingKeys` do not list.
///
/// Each record decodes its known keys as before, then hands the same decoder here to collect the
/// rest. On encode the record writes its known keys first and this adds the others to the same
/// object. A record with no unknown members encodes exactly as it did before they existed.
nonisolated enum UnknownMembers {
    static func decode(from decoder: Decoder, knownNames: Set<String>) throws -> [String: JSONValue] {
        let container = try decoder.container(keyedBy: JSONMemberKey.self)
        var unknown: [String: JSONValue] = [:]
        for key in container.allKeys where !knownNames.contains(key.stringValue) {
            unknown[key.stringValue] = try JSONValue(from: container.superDecoder(forKey: key), depth: 1)
        }
        return unknown
    }

    /// A name that is also a known key is skipped: writing it would replace the known value.
    static func encode(_ members: [String: JSONValue], to encoder: Encoder, knownNames: Set<String>) throws {
        guard !members.isEmpty else { return }
        var container = encoder.container(keyedBy: JSONMemberKey.self)
        for (key, value) in members where !knownNames.contains(key) {
            try container.encode(value, forKey: JSONMemberKey(key))
        }
    }

    static func names<Keys: CodingKey & CaseIterable>(of _: Keys.Type) -> Set<String> {
        Set(Keys.allCases.map(\.stringValue))
    }
}
