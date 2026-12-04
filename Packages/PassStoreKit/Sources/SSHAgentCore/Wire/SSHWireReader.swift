/// Errors from reading SSH wire encodings (RFC 4251 §5). Every one means the input is not what
/// it claims to be; none of them is recoverable by reading further.
public enum SSHWireError: Error, Hashable, Sendable {
    /// The input ended before a field was complete.
    case truncated
    /// Bytes were left over after the last field.
    case trailingData(byteCount: Int)
    /// A length prefix is larger than the limit for that field.
    case fieldTooLong(length: Int, limit: Int)
    /// An `mpint` is negative, or not minimally encoded.
    case invalidMPInt
    /// A name or text field contains a NUL byte, is not UTF-8, or has a control character.
    case invalidText
    /// A field holds a value that is out of range for its meaning (a bad tag, flag or magic).
    case invalidValue
}

/// A bounds-checked cursor over SSH wire data.
///
/// It never reads past the end and never trusts a length prefix beyond what is actually
/// present, so a hostile length cannot make it allocate: every returned slice is a view into
/// the input, copied only by callers that keep it.
public struct SSHWireReader: Sendable {
    /// The largest `mpint` it accepts: 16 384 bits plus a sign byte, as in OpenSSH.
    public static let maximumMPIntLength = 16384 / 8 + 1

    private let bytes: ArraySlice<UInt8>
    private var index: Int

    public init(_ bytes: [UInt8]) {
        self.bytes = bytes[...]
        index = self.bytes.startIndex
    }

    public init(_ bytes: ArraySlice<UInt8>) {
        self.bytes = bytes
        index = bytes.startIndex
    }

    /// Bytes not yet read.
    public var remainingCount: Int { bytes.endIndex - index }
    public var isAtEnd: Bool { index == bytes.endIndex }

    /// Throws unless every byte has been read.
    public func expectEnd() throws(SSHWireError) {
        guard isAtEnd else { throw .trailingData(byteCount: remainingCount) }
    }

    public mutating func readByte() throws(SSHWireError) -> UInt8 {
        guard index < bytes.endIndex else { throw .truncated }
        defer { index += 1 }
        return bytes[index]
    }

    /// An RFC 4251 `boolean`: any non-zero byte is true.
    public mutating func readBool() throws(SSHWireError) -> Bool {
        try readByte() != 0
    }

    public mutating func readUInt32() throws(SSHWireError) -> UInt32 {
        let field = try readBytes(count: 4)
        return field.reduce(0) { $0 << 8 | UInt32($1) }
    }

    /// Exactly `count` raw bytes.
    public mutating func readBytes(count: Int) throws(SSHWireError) -> ArraySlice<UInt8> {
        guard count >= 0, count <= remainingCount else { throw .truncated }
        defer { index += count }
        return bytes[index..<(index + count)]
    }

    /// Everything not yet read.
    public mutating func readRemaining() -> ArraySlice<UInt8> {
        defer { index = bytes.endIndex }
        return bytes[index...]
    }

    /// A `string`: `uint32` length, then that many bytes.
    public mutating func readString(maximumLength: Int = Int(UInt32.max)) throws(SSHWireError) -> ArraySlice<UInt8> {
        let length = Int(try readUInt32())
        guard length <= maximumLength else { throw .fieldTooLong(length: length, limit: maximumLength) }
        return try readBytes(count: length)
    }

    /// A `string` that holds a name or human-readable text: UTF-8, no NUL, no C0/C1 control
    /// characters (so it can be shown in a prompt without being able to rewrite it).
    public mutating func readText(maximumLength: Int = 1024) throws(SSHWireError) -> String {
        let field = try readString(maximumLength: maximumLength)
        return try Self.text(field)
    }

    /// Like `readText`, but keeps the raw bytes when they are not displayable text. Comments
    /// are free-form in OpenSSH, so they are never a reason to reject a key.
    public mutating func readComment(maximumLength: Int = 4096) throws(SSHWireError) -> [UInt8] {
        Array(try readString(maximumLength: maximumLength))
    }

    /// An `mpint`: two's-complement big-endian, minimal. Only non-negative values are accepted
    /// (every SSH use is non-negative). Returns the magnitude without the sign byte; zero is
    /// empty.
    public mutating func readMPInt(maximumLength: Int = maximumMPIntLength) throws(SSHWireError) -> ArraySlice<UInt8> {
        let field = try readString(maximumLength: maximumLength)
        guard let first = field.first else { return field }
        guard first & 0x80 == 0 else { throw .invalidMPInt }
        if first == 0 {
            // A leading zero is only allowed to stop the next byte reading as a sign bit.
            guard field.count > 1, field[field.startIndex + 1] & 0x80 != 0 else { throw .invalidMPInt }
            return field.dropFirst()
        }
        return field
    }

    static func text(_ field: some Collection<UInt8>) throws(SSHWireError) -> String {
        guard !field.contains(0), let string = String(validating: field, as: UTF8.self) else {
            throw .invalidText
        }
        for scalar in string.unicodeScalars where scalar.properties.generalCategory == .control {
            throw .invalidText
        }
        return string
    }
}
