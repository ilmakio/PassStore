/// Builds SSH wire encodings (RFC 4251 §5).
public struct SSHWireWriter: Sendable {
    public private(set) var bytes: [UInt8] = []

    public init() {}

    public mutating func writeByte(_ value: UInt8) {
        bytes.append(value)
    }

    public mutating func writeBool(_ value: Bool) {
        bytes.append(value ? 1 : 0)
    }

    public mutating func writeUInt32(_ value: UInt32) {
        bytes.append(UInt8(truncatingIfNeeded: value >> 24))
        bytes.append(UInt8(truncatingIfNeeded: value >> 16))
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value))
    }

    /// Raw bytes with no length prefix.
    public mutating func writeRaw(_ value: some Collection<UInt8>) {
        bytes.append(contentsOf: value)
    }

    /// A `string`. The caller keeps values far below 4 GiB (agent messages are ≤ 256 KiB).
    public mutating func writeString(_ value: some Collection<UInt8>) {
        precondition(value.count <= Int(UInt32.max))
        writeUInt32(UInt32(value.count))
        bytes.append(contentsOf: value)
    }

    public mutating func writeString(_ value: String) {
        writeString(Array(value.utf8))
    }

    /// An `mpint` from an unsigned big-endian magnitude (leading zeros allowed in the input).
    public mutating func writeMPInt(unsigned magnitude: some Collection<UInt8>) {
        let trimmed = magnitude.drop { $0 == 0 }
        if let first = trimmed.first, first & 0x80 != 0 {
            writeUInt32(UInt32(trimmed.count + 1))
            bytes.append(0)
        } else {
            writeUInt32(UInt32(trimmed.count))
        }
        bytes.append(contentsOf: trimmed)
    }
}

extension SSHWireWriter {
    /// Builds a value in one expression.
    public static func build(_ body: (inout SSHWireWriter) -> Void) -> [UInt8] {
        var writer = SSHWireWriter()
        body(&writer)
        return writer.bytes
    }
}
