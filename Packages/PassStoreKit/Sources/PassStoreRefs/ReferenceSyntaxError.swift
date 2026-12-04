/// Why a reference could not be parsed. Every case maps to exit code 2 (usage).
///
/// Descriptions name the segment and the rule, and never repeat a whole reference back: a
/// reference is not a secret, but it can end up in logs, so errors stay terse.
public enum ReferenceSyntaxError: Error, Hashable, Sendable {
    /// The reference is empty.
    case empty
    /// The reference is longer than `ReferenceParser.maximumByteCount` UTF-8 bytes.
    case tooLong(byteCount: Int, maximum: Int)
    /// The reference does not start with `ps://` (lowercase).
    case missingScheme
    /// A path reference has fewer than three segments (`workspace/environment/item`), or an id
    /// reference has no UUID.
    case missingSegment(ReferenceSegment)
    /// More segments than the form allows.
    case tooManySegments(found: Int, maximum: Int)
    /// A segment is empty (`//`, or a trailing `/`).
    case emptySegment(ReferenceSegment)
    /// A segment is only whitespace. Matching trims names, so it could never match anything.
    case blankSegment(ReferenceSegment)
    /// A `%` is not followed by two hexadecimal digits. `byteOffset` is the position of the `%`
    /// in the UTF-8 bytes of the whole reference.
    case invalidPercentEncoding(ReferenceSegment, byteOffset: Int)
    /// The percent-decoded bytes of a segment are not valid UTF-8.
    case invalidUTF8(ReferenceSegment)
    /// A segment contains a control character, raw or percent-encoded.
    case controlCharacter(ReferenceSegment)
    /// The segment after `ps://id/` is not a UUID.
    case invalidUUID
}

extension ReferenceSyntaxError: CustomStringConvertible {
    public var description: String {
        switch self {
        case .empty:
            "The reference is empty."
        case let .tooLong(byteCount, maximum):
            "The reference is \(byteCount) bytes long; the limit is \(maximum)."
        case .missingScheme:
            "References start with ps:// (for example ps://Workspace/Prod/Item/field)."
        case let .missingSegment(segment):
            "The reference has no \(segment.displayName) segment."
        case let .tooManySegments(found, maximum):
            "The reference has \(found) segments; at most \(maximum) are allowed. Encode a / inside a name as %2F."
        case let .emptySegment(segment):
            "The \(segment.displayName) segment is empty."
        case let .blankSegment(segment):
            "The \(segment.displayName) segment is only whitespace."
        case let .invalidPercentEncoding(segment, byteOffset):
            "The \(segment.displayName) segment has a % at byte \(byteOffset) that is not followed by two hexadecimal digits. Encode a literal % as %25."
        case let .invalidUTF8(segment):
            "The \(segment.displayName) segment does not decode to valid UTF-8."
        case let .controlCharacter(segment):
            "The \(segment.displayName) segment contains a control character."
        case .invalidUUID:
            "The segment after ps://id/ is not a UUID."
        }
    }
}

extension ReferenceSegment {
    var displayName: String {
        switch self {
        case .workspace: "workspace"
        case .environment: "environment"
        case .item: "item"
        case .field: "field"
        case .id: "item id"
        }
    }
}
