import Foundation

/// Private key material, kept in a single allocation that is zeroed when wiped or released.
///
/// `Data` and `[UInt8]` are copy-on-write, so zeroing one copy can leave another intact, and a
/// `String` cannot be zeroed at all. This type owns one heap buffer that is never copied behind
/// its back, so `wipe()` reaches every byte that was stored in it. It is the same idea as
/// `VaultCryptoService.overwrite`, which zeroes a `Data` before letting it go, except that it uses
/// `memset_s`, which the compiler is not allowed to remove as a dead store.
///
/// Anything copied *out* (`utf8String()`, a `Data` handed to another API) is outside this type's
/// reach. Callers should copy out as late as possible, and only when they have to.
///
/// Not `Sendable`: `wipe()` mutates the shared buffer, and a wipe racing a read is exactly the bug
/// this type exists to avoid.
nonisolated final class SensitiveBytes {
    private let storage: UnsafeMutableRawBufferPointer
    /// The number of bytes in use. Zero after `wipe()`.
    private(set) var count: Int
    private(set) var isWiped = false

    /// `count` zero bytes.
    init(count: Int) {
        precondition(count >= 0, "A byte count cannot be negative")
        // Never allocate zero bytes: a zero-length allocation has no address to wipe or free, and
        // it isn't worth a special case.
        storage = UnsafeMutableRawBufferPointer.allocate(
            byteCount: max(count, 1),
            alignment: MemoryLayout<UInt64>.alignment
        )
        storage.initializeMemory(as: UInt8.self, repeating: 0)
        self.count = count
    }

    /// A copy of `bytes`. The source is not wiped; that is the caller's job.
    convenience init(copying bytes: some ContiguousBytes) {
        let byteCount = bytes.withUnsafeBytes { $0.count }
        self.init(count: byteCount)
        bytes.withUnsafeBytes { source in
            guard let base = source.baseAddress, byteCount > 0 else { return }
            storage.baseAddress?.copyMemory(from: base, byteCount: byteCount)
        }
    }

    /// Copies `data` in and then zeroes and empties `data`, so the material only lives here.
    convenience init(consuming data: inout Data) {
        self.init(copying: data)
        Self.zero(&data)
    }

    /// Copies the UTF-8 of `text` in. The `String` itself cannot be wiped, so this is for text
    /// the caller already holds, such as a key the user pasted.
    convenience init(utf8 text: String) {
        var bytes = Array(text.utf8)
        self.init(copying: bytes)
        Self.zero(&bytes)
    }

    deinit {
        wipe()
        storage.deallocate()
    }

    func withUnsafeBytes<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) rethrows -> Result {
        try body(UnsafeRawBufferPointer(rebasing: storage[0..<count]))
    }

    func withUnsafeMutableBytes<Result>(
        _ body: (UnsafeMutableRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try body(UnsafeMutableRawBufferPointer(rebasing: storage[0..<count]))
    }

    subscript(index: Int) -> UInt8 {
        precondition(index >= 0 && index < count, "Index out of range")
        return storage[index]
    }

    /// Zeroes every byte and makes the buffer empty. Safe to call more than once.
    func wipe() {
        if let base = storage.baseAddress {
            _ = memset_s(base, storage.count, 0, storage.count)
        }
        count = 0
        isWiped = true
    }

    /// The bytes as UTF-8 text. The returned `String` is a copy this type cannot wipe, so ask for
    /// it only at the point where text is really needed.
    func utf8String() -> String {
        withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
    }

    /// Bytes `range` as a new, separately wiped buffer.
    func slice(_ range: Range<Int>) -> SensitiveBytes {
        precondition(range.lowerBound >= 0 && range.upperBound <= count, "Range out of bounds")
        return withUnsafeBytes { SensitiveBytes(copying: UnsafeRawBufferPointer(rebasing: $0[range])) }
    }

    /// Byte-for-byte comparison that does not stop at the first difference.
    func constantTimeEquals(_ other: some ContiguousBytes) -> Bool {
        withUnsafeBytes { mine in
            other.withUnsafeBytes { theirs in
                guard mine.count == theirs.count else { return false }
                var difference: UInt8 = 0
                for index in 0..<mine.count {
                    difference |= mine[index] ^ theirs[index]
                }
                return difference == 0
            }
        }
    }

    // MARK: - Wiping other containers

    static func zero(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    static func zero(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            _ = memset_s(base, buffer.count, 0, buffer.count)
        }
        bytes.removeAll(keepingCapacity: false)
    }
}

/// Writes into a `SensitiveBytes` sized in advance, so the material is never in a growable buffer
/// that could reallocate and leave an unwiped copy behind.
nonisolated struct SensitiveWriter {
    let output: SensitiveBytes
    private(set) var offset = 0

    init(capacity: Int) {
        output = SensitiveBytes(count: capacity)
    }

    var isFull: Bool { offset == output.count }

    mutating func append(_ byte: UInt8) {
        precondition(offset < output.count, "SensitiveWriter capacity exceeded")
        output.withUnsafeMutableBytes { $0[offset] = byte }
        offset += 1
    }

    mutating func append(_ bytes: UnsafeRawBufferPointer) {
        precondition(offset + bytes.count <= output.count, "SensitiveWriter capacity exceeded")
        guard let source = bytes.baseAddress, !bytes.isEmpty else { return }
        output.withUnsafeMutableBytes { destination in
            (destination.baseAddress! + offset).copyMemory(from: source, byteCount: bytes.count)
        }
        offset += bytes.count
    }

    mutating func append(_ bytes: some ContiguousBytes) {
        bytes.withUnsafeBytes { append($0) }
    }

    mutating func append(_ bytes: SensitiveBytes) {
        bytes.withUnsafeBytes { append($0) }
    }

    mutating func append(ascii text: String) {
        for byte in text.utf8 { append(byte) }
    }

    /// Big-endian, as in the SSH wire format.
    mutating func appendUInt32(_ value: UInt32) {
        append(UInt8(truncatingIfNeeded: value >> 24))
        append(UInt8(truncatingIfNeeded: value >> 16))
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }

    /// The finished buffer. Traps if the size worked out in advance was wrong, which would be a
    /// format bug, not a runtime condition.
    func finish() -> SensitiveBytes {
        precondition(isFull, "SensitiveWriter was sized for \(output.count) bytes but \(offset) were written")
        return output
    }
}

/// Base64 and PEM armour that read from and write to `SensitiveBytes`, because Foundation's
/// encoders hand back `Data` or `String` copies that cannot be wiped reliably.
nonisolated enum SensitiveBase64 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)

    static func encodedLength(of byteCount: Int) -> Int {
        (byteCount + 2) / 3 * 4
    }

    /// Standard, padded base64 with no line breaks.
    static func encode(_ bytes: SensitiveBytes) -> SensitiveBytes {
        var writer = SensitiveWriter(capacity: encodedLength(of: bytes.count))
        bytes.withUnsafeBytes { appendEncoded($0, to: &writer, lineLength: nil) }
        return writer.finish()
    }

    /// `-----BEGIN label-----`, the base64 body wrapped at `lineLength`, `-----END label-----`,
    /// each line ending in a newline.
    static func pem(label: String, body: SensitiveBytes, lineLength: Int) -> SensitiveBytes {
        precondition(lineLength > 0)
        let header = "-----BEGIN \(label)-----\n"
        let footer = "-----END \(label)-----\n"
        let encoded = encodedLength(of: body.count)
        let lineBreaks = (encoded + lineLength - 1) / lineLength
        var writer = SensitiveWriter(capacity: header.utf8.count + encoded + lineBreaks + footer.utf8.count)
        writer.append(ascii: header)
        body.withUnsafeBytes { appendEncoded($0, to: &writer, lineLength: lineLength) }
        writer.append(ascii: footer)
        return writer.finish()
    }

    private static func appendEncoded(
        _ bytes: UnsafeRawBufferPointer,
        to writer: inout SensitiveWriter,
        lineLength: Int?
    ) {
        var column = 0
        func emit(_ character: UInt8) {
            writer.append(character)
            column += 1
            if let lineLength, column == lineLength {
                writer.append(UInt8(ascii: "\n"))
                column = 0
            }
        }

        var index = 0
        while index < bytes.count {
            let remaining = bytes.count - index
            let b0 = UInt32(bytes[index])
            let b1 = remaining > 1 ? UInt32(bytes[index + 1]) : 0
            let b2 = remaining > 2 ? UInt32(bytes[index + 2]) : 0
            let triple = (b0 << 16) | (b1 << 8) | b2
            emit(alphabet[Int((triple >> 18) & 0x3F)])
            emit(alphabet[Int((triple >> 12) & 0x3F)])
            emit(remaining > 1 ? alphabet[Int((triple >> 6) & 0x3F)] : UInt8(ascii: "="))
            emit(remaining > 2 ? alphabet[Int(triple & 0x3F)] : UInt8(ascii: "="))
            index += 3
        }
        if lineLength != nil, column != 0 {
            writer.append(UInt8(ascii: "\n"))
        }
    }

    /// Decodes standard base64, skipping ASCII whitespace. Nil on any other character or on
    /// malformed padding.
    static func decode(_ text: UnsafeRawBufferPointer) -> SensitiveBytes? {
        // First pass: count significant characters and check the alphabet, so the output can be
        // sized exactly.
        var significant = 0
        var padding = 0
        for byte in text {
            if isWhitespace(byte) { continue }
            if byte == UInt8(ascii: "=") {
                padding += 1
            } else {
                guard padding == 0, value(of: byte) != nil else { return nil }
            }
            significant += 1
        }
        guard significant % 4 == 0, padding <= 2 else { return nil }
        let outputCount = significant / 4 * 3 - padding
        var writer = SensitiveWriter(capacity: outputCount)

        var quad: UInt32 = 0
        var filled = 0
        var produced = 0
        for byte in text where !isWhitespace(byte) {
            let sextet = byte == UInt8(ascii: "=") ? 0 : UInt32(value(of: byte)!)
            quad = (quad << 6) | sextet
            filled += 1
            if filled == 4 {
                for shift in [16, 8, 0] where produced < outputCount {
                    writer.append(UInt8(truncatingIfNeeded: quad >> UInt32(shift)))
                    produced += 1
                }
                quad = 0
                filled = 0
            }
        }
        return writer.finish()
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private static func value(of byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): byte - UInt8(ascii: "A")
        case UInt8(ascii: "a")...UInt8(ascii: "z"): byte - UInt8(ascii: "a") + 26
        case UInt8(ascii: "0")...UInt8(ascii: "9"): byte - UInt8(ascii: "0") + 52
        case UInt8(ascii: "+"): 62
        case UInt8(ascii: "/"): 63
        default: nil
        }
    }
}

/// Printing, `dump()` or string interpolation shows the size, never the contents.
nonisolated extension SensitiveBytes: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "SensitiveBytes(\(count) bytes, redacted)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [], displayStyle: .class) }
}
