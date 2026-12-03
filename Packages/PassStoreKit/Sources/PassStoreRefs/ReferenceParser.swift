import Foundation

/// Parses and prints references.
///
/// Grammar:
///
/// ```
/// ref = "ps://" ws "/" env "/" item [ "/" field ]  |  "ps://id/" UUID [ "/" field ]
/// ws  = workspace name | "-"     ("-": the item belongs to no workspace)
/// env = environment title | "-"  ("-": any environment, if unambiguous)
/// ```
///
/// Rules this parser applies on top of the grammar:
///
/// - Every segment is percent-decoded UTF-8. `/` and `%` inside a name must be encoded as
///   `%2F` and `%25`; any other byte may be. Raw non-ASCII characters are accepted as they are.
/// - The scheme is exactly `ps://`, lowercase.
/// - A first segment spelled `id` (ASCII, any case, not encoded) selects the id form. A
///   workspace whose name is "id" is written with a percent-encoded letter, e.g. `%69d`.
/// - The sentinel `-` is recognised only when the raw segment is a single `-`. A workspace or
///   environment whose name is "-" is written `%2D`.
/// - Empty segments (`//`, a trailing `/`), whitespace-only segments and control characters
///   (Unicode general category Cc, raw or encoded) are rejected rather than guessed at.
/// - Leading and trailing whitespace inside a name is kept; matching trims it later.
/// - `?` and `#` have no special meaning: they are ordinary characters in a name.
public enum ReferenceParser {
    /// The reference scheme, including the authority slashes.
    public static let scheme = "ps://"
    /// The first segment of the id form.
    public static let idKeyword = "id"
    /// The `-` sentinel for workspace and environment.
    public static let sentinel = "-"
    /// A hard bound on input size, in UTF-8 bytes, so a parser fed arbitrary input does bounded
    /// work. It applies to a whole `ps://` reference and to each flag value.
    public static let maximumByteCount = 4096

    // MARK: - Parsing a ps:// reference

    public static func parse(_ string: String) throws(ReferenceSyntaxError) -> ItemReference {
        let bytes = Array(string.utf8)
        guard !bytes.isEmpty else { throw .empty }
        guard bytes.count <= maximumByteCount else {
            throw .tooLong(byteCount: bytes.count, maximum: maximumByteCount)
        }
        let schemeBytes = Array(scheme.utf8)
        guard bytes.starts(with: schemeBytes) else { throw .missingScheme }

        // Split what follows the scheme on "/", keeping empty segments so they can be reported.
        var segments: [RawSegment] = []
        var start = schemeBytes.count
        guard start < bytes.count else { throw .missingSegment(.workspace) }
        for index in start...bytes.count where index == bytes.count || bytes[index] == slash {
            segments.append(RawSegment(bytes: bytes[start..<index], offset: start))
            start = index + 1
        }

        if segments[0].isIDKeyword {
            return try parseIDForm(segments)
        }
        return try parsePathForm(segments)
    }

    private static func parseIDForm(_ segments: [RawSegment]) throws(ReferenceSyntaxError) -> ItemReference {
        guard segments.count >= 2 else { throw .missingSegment(.id) }
        guard segments.count <= 3 else { throw .tooManySegments(found: segments.count, maximum: 3) }
        guard !segments[1].bytes.isEmpty else { throw .emptySegment(.id) }
        let text = try decode(segments[1], as: .id)
        guard text.utf8.count == 36, let uuid = UUID(uuidString: text) else { throw .invalidUUID }
        let field = segments.count == 3 ? try name(segments[2], as: .field) : nil
        return .id(uuid, field: field)
    }

    private static func parsePathForm(_ segments: [RawSegment]) throws(ReferenceSyntaxError) -> ItemReference {
        switch segments.count {
        case 1: throw .missingSegment(.environment)
        case 2: throw .missingSegment(.item)
        case 3, 4: break
        default: throw .tooManySegments(found: segments.count, maximum: 4)
        }

        let workspace: WorkspaceSelector = segments[0].isSentinel
            ? .none
            : .named(try name(segments[0], as: .workspace))
        let environment: EnvironmentSelector = segments[1].isSentinel
            ? .any
            : .named(try name(segments[1], as: .environment))
        let item = try name(segments[2], as: .item)
        let field = segments.count == 4 ? try name(segments[3], as: .field) : nil
        return .path(workspace: workspace, environment: environment, item: item, field: field)
    }

    // MARK: - Building a reference from flags

    /// The reference that `--workspace`, `--env`, `--item` and `--field` describe. Flag values
    /// are taken literally: no percent-decoding. `-` keeps its meaning (no workspace / any
    /// environment), so a workspace literally named "-" needs the `ps://` form with `%2D`.
    public static func reference(
        workspace: String? = nil,
        environment: String? = nil,
        item: String,
        field: String? = nil
    ) throws(ReferenceSyntaxError) -> ItemReference {
        let workspaceSelector: WorkspaceSelector
        switch workspace {
        case nil: workspaceSelector = .any
        case sentinel?: workspaceSelector = .none
        case let value?: workspaceSelector = .named(try validatedFlag(value, as: .workspace))
        }
        let environmentSelector: EnvironmentSelector
        switch environment {
        case nil, sentinel?: environmentSelector = .any
        case let value?: environmentSelector = .named(try validatedFlag(value, as: .environment))
        }
        let itemName = try validatedFlag(item, as: .item)
        let fieldName = try field.map { value throws(ReferenceSyntaxError) in try validatedFlag(value, as: .field) }
        return .path(workspace: workspaceSelector, environment: environmentSelector, item: itemName, field: fieldName)
    }

    /// Checks a name that did not come through the `ps://` parser (a flag value, or a name
    /// decoded from the wire) against the same rules a parsed segment obeys.
    public static func validatedFlag(_ value: String, as segment: ReferenceSegment) throws(ReferenceSyntaxError) -> String {
        guard !value.isEmpty else { throw .emptySegment(segment) }
        let byteCount = value.utf8.count
        guard byteCount <= maximumByteCount else { throw .tooLong(byteCount: byteCount, maximum: maximumByteCount) }
        try checkName(value, as: segment)
        return value
    }

    // MARK: - Printing

    /// The canonical `ps://` spelling of a reference, or `nil` when the reference has none (a
    /// flag-form reference with no workspace, which means "any workspace").
    ///
    /// `parse(format(r)) == r` for every reference `parse` can return.
    public static func format(_ reference: ItemReference) -> String? {
        var result = scheme
        switch reference.target {
        case let .id(uuid):
            result += idKeyword + "/" + uuid.uuidString
        case let .path(workspace, environment, item):
            switch workspace {
            case .any: return nil
            case .none: result += sentinel
            case let .named(name): result += encode(name, sentinelSensitive: true, keywordSensitive: true)
            }
            result += "/"
            switch environment {
            case .any: result += sentinel
            case let .named(name): result += encode(name, sentinelSensitive: true, keywordSensitive: false)
            }
            result += "/" + encode(item, sentinelSensitive: false, keywordSensitive: false)
        }
        if let field = reference.field {
            result += "/" + encode(field, sentinelSensitive: false, keywordSensitive: false)
        }
        return result
    }

    /// Percent-encodes one name for use as a segment.
    ///
    /// Encodes `/`, `%` and control characters; encodes the `-` sentinel and the `id` keyword
    /// where they would otherwise be read as syntax. Everything else is left readable.
    public static func encode(_ name: String, sentinelSensitive: Bool, keywordSensitive: Bool) -> String {
        if sentinelSensitive, name == sentinel { return "%2D" }
        var output = ""
        var isFirst = true
        let encodeFirst = keywordSensitive && isIDKeyword(Array(name.utf8)[...])
        for scalar in name.unicodeScalars {
            let mustEncode = scalar == "/" || scalar == "%"
                || scalar.properties.generalCategory == .control
                || (isFirst && encodeFirst)
            if mustEncode {
                for byte in String(scalar).utf8 { output += percentEscape(byte) }
            } else {
                output.unicodeScalars.append(scalar)
            }
            isFirst = false
        }
        return output
    }

    // MARK: - Segment helpers

    private static let slash = UInt8(ascii: "/")
    private static let percent = UInt8(ascii: "%")

    private struct RawSegment {
        let bytes: ArraySlice<UInt8>
        /// Byte offset of the segment in the whole reference.
        let offset: Int

        var isSentinel: Bool { bytes.count == 1 && bytes.first == UInt8(ascii: "-") }
        var isIDKeyword: Bool { ReferenceParser.isIDKeyword(bytes) }
    }

    private static func isIDKeyword(_ bytes: ArraySlice<UInt8>) -> Bool {
        guard bytes.count == 2 else { return false }
        let first = bytes[bytes.startIndex] | 0x20
        let second = bytes[bytes.startIndex + 1] | 0x20
        return first == UInt8(ascii: "i") && second == UInt8(ascii: "d")
    }

    private static func name(_ segment: RawSegment, as kind: ReferenceSegment) throws(ReferenceSyntaxError) -> String {
        guard !segment.bytes.isEmpty else { throw .emptySegment(kind) }
        let value = try decode(segment, as: kind)
        try checkName(value, as: kind)
        return value
    }

    private static func checkName(_ value: String, as kind: ReferenceSegment) throws(ReferenceSyntaxError) {
        if value.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) {
            throw .controlCharacter(kind)
        }
        if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw .blankSegment(kind)
        }
    }

    private static func decode(_ segment: RawSegment, as kind: ReferenceSegment) throws(ReferenceSyntaxError) -> String {
        var decoded: [UInt8] = []
        decoded.reserveCapacity(segment.bytes.count)
        var index = segment.bytes.startIndex
        while index < segment.bytes.endIndex {
            let byte = segment.bytes[index]
            guard byte == percent else {
                decoded.append(byte)
                index += 1
                continue
            }
            let byteOffset = segment.offset + (index - segment.bytes.startIndex)
            guard index + 2 < segment.bytes.endIndex,
                  let high = hexValue(segment.bytes[index + 1]),
                  let low = hexValue(segment.bytes[index + 2])
            else { throw .invalidPercentEncoding(kind, byteOffset: byteOffset) }
            decoded.append(high << 4 | low)
            index += 3
        }
        guard let string = String(validating: decoded, as: UTF8.self) else { throw .invalidUTF8(kind) }
        return string
    }

    private static func hexValue(_ byte: UInt8) -> UInt8? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): byte - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): byte - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): byte - UInt8(ascii: "A") + 10
        default: nil
        }
    }

    private static func percentEscape(_ byte: UInt8) -> String {
        let digits = Array("0123456789ABCDEF")
        return "%" + String(digits[Int(byte >> 4)]) + String(digits[Int(byte & 0x0F)])
    }
}
