import PassStoreIPC
import Testing

private func header(_ length: UInt32) -> [UInt8] {
    withUnsafeBytes(of: length.bigEndian) { Array($0) }
}

private func decodeAll(_ chunks: [[UInt8]], limit: Int = FrameLimits.cliMaximumPayloadLength) throws -> [[UInt8]] {
    var decoder = FrameDecoder(maximumPayloadLength: limit)
    var frames: [[UInt8]] = []
    for chunk in chunks { frames += try decoder.push(chunk) }
    try decoder.finish()
    return frames
}

@Suite("Frame codec")
struct FramingTests {
    let payloads: [[UInt8]] = [Array("{\"type\":\"hello\"}".utf8), [0x00], Array(repeating: 0xAB, count: 300)]

    var stream: [UInt8] {
        get throws { try payloads.flatMap { try FrameEncoder.frame($0) } }
    }

    @Test func encodesBigEndianLengthPrefix() throws {
        #expect(try FrameEncoder.frame([1, 2, 3]) == [0, 0, 0, 3, 1, 2, 3])
        #expect(try FrameEncoder.frame(Array(repeating: 7, count: 258)).prefix(4) == [0, 0, 1, 2])
    }

    @Test func roundTripsConcatenatedFrames() throws {
        #expect(try decodeAll([try stream]) == payloads)
    }

    @Test func splitAtEveryByteBoundary() throws {
        let bytes = try stream
        for split in 0...bytes.count {
            let frames = try decodeAll([Array(bytes[..<split]), Array(bytes[split...])])
            #expect(frames == payloads, "split at \(split)")
        }
    }

    @Test func splitAtEveryPairOfBoundaries() throws {
        let bytes = try FrameEncoder.frame([1, 2, 3]) + FrameEncoder.frame([4]) + FrameEncoder.frame([5, 6])
        for first in 0...bytes.count {
            for second in first...bytes.count {
                let chunks = [Array(bytes[..<first]), Array(bytes[first..<second]), Array(bytes[second...])]
                #expect(try decodeAll(chunks) == [[1, 2, 3], [4], [5, 6]])
            }
        }
    }

    @Test func oneByteAtATime() throws {
        let bytes = try stream
        var decoder = FrameDecoder()
        var frames: [[UInt8]] = []
        for byte in bytes {
            frames += try decoder.push(CollectionOfOne(byte))
            #expect(decoder.bufferedByteCount <= FrameLimits.headerLength + 300)
        }
        try decoder.finish()
        #expect(frames == payloads)
    }

    @Test func emptyPushIsHarmless() throws {
        var decoder = FrameDecoder()
        #expect(try decoder.push([UInt8]()).isEmpty)
        try decoder.finish()
    }

    @Test func acceptsExactlyTheLimit() throws {
        let payload = [UInt8](repeating: 1, count: 64)
        #expect(try decodeAll([try FrameEncoder.frame(payload, maximumPayloadLength: 64)], limit: 64) == [payload])
        let atCLILimit = [UInt8](repeating: 2, count: FrameLimits.cliMaximumPayloadLength)
        #expect(try decodeAll([try FrameEncoder.frame(atCLILimit)]) == [atCLILimit])
    }

    @Test func rejectsOversizeFromTheHeaderAlone() {
        var decoder = FrameDecoder(maximumPayloadLength: 64)
        #expect(throws: FrameError.frameTooLarge(length: 65, limit: 64)) { try decoder.push(header(65)) }
        #expect(decoder.hasFailed)
        #expect(decoder.bufferedByteCount == 0)
        #expect(throws: FrameError.decoderFailed) { try decoder.push([0]) }
        #expect(throws: FrameError.decoderFailed) { try decoder.finish() }
    }

    @Test func rejectsTheLargestDeclaredLength() {
        var decoder = FrameDecoder()
        #expect(throws: FrameError.frameTooLarge(length: Int(UInt32.max), limit: FrameLimits.cliMaximumPayloadLength)) {
            try decoder.push(header(.max))
        }
    }

    @Test func rejectsOversizeEvenAfterValidFramesInTheSameRead() throws {
        var decoder = FrameDecoder(maximumPayloadLength: 8)
        let bytes = try FrameEncoder.frame([1], maximumPayloadLength: 8) + header(9) + [UInt8](repeating: 0, count: 9)
        #expect(throws: FrameError.frameTooLarge(length: 9, limit: 8)) { try decoder.push(bytes) }
    }

    @Test func encoderRefusesRatherThanTruncates() {
        #expect(throws: FrameError.frameTooLarge(length: 9, limit: 8)) {
            try FrameEncoder.frame([UInt8](repeating: 0, count: 9), maximumPayloadLength: 8)
        }
        #expect(throws: FrameError.emptyFrame) { try FrameEncoder.frame([UInt8]()) }
    }

    @Test func rejectsZeroLength() {
        var decoder = FrameDecoder()
        #expect(throws: FrameError.emptyFrame) { try decoder.push(header(0)) }
        #expect(decoder.hasFailed)
    }

    @Test func reportsTruncationAtEndOfStream() throws {
        let bytes = try FrameEncoder.frame([1, 2, 3])
        for cut in 1..<bytes.count {
            var decoder = FrameDecoder()
            #expect(try decoder.push(bytes[..<cut]).isEmpty)
            #expect(throws: FrameError.truncated(bufferedByteCount: cut)) { try decoder.finish() }
        }
    }

    @Test func acceptsArbitraryCollections() throws {
        let bytes = try FrameEncoder.frame([9, 9])
        var decoder = FrameDecoder()
        #expect(try decoder.push(bytes[2...].dropFirst(0)).isEmpty)
        var fresh = FrameDecoder()
        #expect(try fresh.push(bytes.lazy.map { $0 }) == [[9, 9]])
    }

    /// Random payloads, random read sizes, fixed seed.
    @Test func randomStreamsRoundTrip() throws {
        var generator = SplitMix64(seed: 0xF4A3E)
        for _ in 0..<300 {
            let limit = Int.random(in: 1...2_048, using: &generator)
            let count = Int.random(in: 0...8, using: &generator)
            let payloads: [[UInt8]] = (0..<count).map { _ in
                (0..<Int.random(in: 1...limit, using: &generator)).map { _ in UInt8.random(in: 0...255, using: &generator) }
            }
            var bytes = try payloads.flatMap { try FrameEncoder.frame($0, maximumPayloadLength: limit) }
            var chunks: [[UInt8]] = []
            while !bytes.isEmpty {
                let size = min(bytes.count, Int.random(in: 1...700, using: &generator))
                chunks.append(Array(bytes.prefix(size)))
                bytes.removeFirst(size)
            }
            #expect(try decodeAll(chunks, limit: limit) == payloads)
        }
    }

    /// Garbage never crashes the decoder, never yields more bytes than it was given, never
    /// buffers more than one header plus one maximum payload, and stays failed once it fails.
    @Test func garbageIsRejectedOrDecodedWithinBounds() {
        var generator = SplitMix64(seed: 0x6A2BA6E)
        let limit = 512
        for _ in 0..<2_000 {
            var decoder = FrameDecoder(maximumPayloadLength: limit)
            var produced = 0
            var consumed = 0
            var failed = false
            for _ in 0..<Int.random(in: 1...6, using: &generator) {
                let chunk = (0..<Int.random(in: 0...400, using: &generator)).map { _ -> UInt8 in
                    // Bias towards small lengths so some garbage forms valid frames.
                    Bool.random(using: &generator) ? 0 : UInt8.random(in: 0...255, using: &generator)
                }
                consumed += chunk.count
                do {
                    let frames = try decoder.push(chunk)
                    #expect(!failed, "a failed decoder must keep failing")
                    for frame in frames {
                        #expect(!frame.isEmpty && frame.count <= limit)
                        produced += frame.count + FrameLimits.headerLength
                    }
                } catch {
                    failed = true
                    #expect(decoder.hasFailed)
                }
                #expect(decoder.bufferedByteCount <= FrameLimits.headerLength + limit)
            }
            #expect(produced <= consumed)
        }
    }
}
