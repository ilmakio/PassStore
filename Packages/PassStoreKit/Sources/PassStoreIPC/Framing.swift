/// Length-prefixed frames over a byte stream: a `UInt32` big-endian payload length, then the
/// payload. The SSH agent protocol is framed this way (`SSHAgentCore`, `SSHSocketServer`).
///
/// Limits are enforced, never worked around: a frame whose declared length is zero or above the
/// limit is rejected as soon as its 4-byte header arrives, before any of its body is buffered,
/// and the stream is then unusable. Nothing is ever truncated to fit.
public enum FrameLimits {
    /// The maximum payload of one message between the tool and the app (`XPCEnvelope`), and
    /// the default bound of `FrameDecoder`: 1 MiB.
    public static let cliMaximumPayloadLength = 1 << 20
    /// The size of the length prefix.
    public static let headerLength = 4
}

public enum FrameError: Error, Hashable, Sendable {
    /// A frame declared a payload length of zero.
    case emptyFrame
    /// A frame's payload is longer than the limit. `length` is the declared (or attempted) length.
    case frameTooLarge(length: Int, limit: Int)
    /// The stream ended inside a frame.
    case truncated(bufferedByteCount: Int)
    /// The decoder already failed; the connection must be closed.
    case decoderFailed
}

public enum FrameEncoder {
    /// The bytes that carry `payload` as one frame.
    public static func frame(
        _ payload: some Collection<UInt8>,
        maximumPayloadLength: Int = FrameLimits.cliMaximumPayloadLength
    ) throws(FrameError) -> [UInt8] {
        let length = payload.count
        guard length > 0 else { throw .emptyFrame }
        guard length <= maximumPayloadLength, length <= Int(UInt32.max) else {
            throw .frameTooLarge(length: length, limit: maximumPayloadLength)
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(FrameLimits.headerLength + length)
        let prefix = UInt32(length).bigEndian
        withUnsafeBytes(of: prefix) { bytes.append(contentsOf: $0) }
        bytes.append(contentsOf: payload)
        return bytes
    }
}

/// Incremental frame decoder. Feed it whatever each `read` returned, in order; it returns the
/// frames that became complete.
///
/// It never holds more than one header plus one maximum-size payload, however the input is
/// chunked, so a peer cannot make it allocate more than the limit.
public struct FrameDecoder: Sendable {
    public let maximumPayloadLength: Int

    private var header: [UInt8] = []
    private var payload: [UInt8] = []
    /// The payload length of the frame being read, once its header is complete.
    private var expectedLength: Int?
    private var failure: FrameError?

    public init(maximumPayloadLength: Int = FrameLimits.cliMaximumPayloadLength) {
        precondition(maximumPayloadLength > 0 && maximumPayloadLength <= Int(UInt32.max))
        self.maximumPayloadLength = maximumPayloadLength
        header.reserveCapacity(FrameLimits.headerLength)
    }

    /// Bytes received but not yet returned as part of a frame.
    public var bufferedByteCount: Int {
        header.count + payload.count + (expectedLength == nil ? 0 : FrameLimits.headerLength)
    }

    /// Whether an earlier call failed. A failed decoder rejects every further call.
    public var hasFailed: Bool { failure != nil }

    /// Consumes `bytes` and returns every frame they complete, in order.
    ///
    /// On error, the frames completed earlier in the same chunk are discarded with it: the
    /// connection is to be dropped, not partially served.
    public mutating func push(_ bytes: some Collection<UInt8>) throws(FrameError) -> [[UInt8]] {
        if failure != nil { throw .decoderFailed }
        var frames: [[UInt8]] = []
        var index = bytes.startIndex
        while index != bytes.endIndex {
            if let expected = expectedLength {
                let wanted = expected - payload.count
                let end = bytes.index(index, offsetBy: wanted, limitedBy: bytes.endIndex) ?? bytes.endIndex
                payload.append(contentsOf: bytes[index..<end])
                index = end
                if payload.count == expected {
                    frames.append(payload)
                    payload = []
                    expectedLength = nil
                }
            } else {
                header.append(bytes[index])
                index = bytes.index(after: index)
                if header.count == FrameLimits.headerLength {
                    let length = header.reduce(0) { $0 << 8 | Int($1) }
                    header.removeAll(keepingCapacity: true)
                    try check(length)
                    expectedLength = length
                    payload.reserveCapacity(length)
                }
            }
        }
        return frames
    }

    /// Call when the peer closes the stream. Throws if it closed inside a frame.
    public mutating func finish() throws(FrameError) {
        if failure != nil { throw .decoderFailed }
        let buffered = bufferedByteCount
        if buffered > 0 || expectedLength != nil {
            fail(.truncated(bufferedByteCount: buffered))
            throw .truncated(bufferedByteCount: buffered)
        }
    }

    private mutating func check(_ length: Int) throws(FrameError) {
        if length == 0 {
            fail(.emptyFrame)
            throw .emptyFrame
        }
        if length > maximumPayloadLength {
            let error = FrameError.frameTooLarge(length: length, limit: maximumPayloadLength)
            fail(error)
            throw error
        }
    }

    private mutating func fail(_ error: FrameError) {
        failure = error
        header = []
        payload = []
        expectedLength = nil
    }
}
