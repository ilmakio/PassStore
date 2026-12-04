import Darwin
import Foundation
import PassStoreIPC
import PassStoreRefs
import Testing

@Suite("Exit codes")
struct ExitCodeTests {
    /// These numbers are a public contract: scripts test for them.
    @Test func valuesArePinned() {
        let expected: [ExitCode: Int32] = [
            .success: 0, .internalError: 1, .usage: 2, .notFound: 3, .ambiguous: 4, .denied: 5,
            .lockedTimeout: 6, .appUnavailable: 7, .refusedTTY: 8, .secretsFound: 10,
        ]
        #expect(ExitCode.allCases.count == expected.count)
        for code in ExitCode.allCases {
            #expect(code.rawValue == expected[code])
        }
    }

    @Test func referenceAndResolutionErrorsMap() {
        #expect(ExitCode(ReferenceSyntaxError.missingScheme) == .usage)
        #expect(ExitCode(ResolutionError.notFound(.item)) == .notFound)
        #expect(ExitCode(ResolutionError.ambiguous(.field, candidates: [])) == .ambiguous)
    }

    @Test func errorCodesMap() {
        let expected: [(ErrorCode, ExitCode)] = [
            (.malformedRequest, .internalError), (.invalidReference, .usage), (.notFound, .notFound),
            (.ambiguous, .ambiguous), (.denied, .denied), (.lockedTimeout, .lockedTimeout),
            (.incompatibleVersion, .appUnavailable), (.unsupportedRequest, .appUnavailable),
            (.unavailable, .appUnavailable), (.internalError, .internalError), ("somethingNew", .internalError),
        ]
        for (code, exit) in expected {
            #expect(code.exitCode == exit, "\(code.rawValue)")
        }
    }
}

@Suite("UNIX socket paths")
struct UnixSocketPathTests {
    @Test func limitMatchesDarwin() {
        #expect(UnixSocketPath.sunPathCapacity == 104)
        #expect(UnixSocketPath.maximumByteCount == 103)
    }

    private func path(bytes: Int, filler: String = "a") -> String {
        // "/" plus filler; filler may be multi-byte, so build to an exact byte count.
        var result = "/"
        while result.utf8.count + filler.utf8.count <= bytes { result += filler }
        while result.utf8.count < bytes { result += "a" }
        return result
    }

    @Test(arguments: [1, 2, 102, 103])
    func acceptsUpToTheLimit(_ bytes: Int) throws {
        let value = path(bytes: bytes)
        #expect(value.utf8.count == bytes)
        #expect(try UnixSocketPath(value).byteCount == bytes)
    }

    @Test(arguments: [104, 105, 4096])
    func rejectsBeyondTheLimit(_ bytes: Int) {
        #expect(throws: UnixSocketPathError.tooLong(byteCount: bytes, maximum: 103)) { try UnixSocketPath(path(bytes: bytes)) }
    }

    @Test func countsBytesNotCharacters() throws {
        // 51 "é" (2 bytes each) + "/" = 103 bytes in 52 characters: fits.
        let fits = "/" + String(repeating: "é", count: 51)
        #expect(fits.utf8.count == 103)
        _ = try UnixSocketPath(fits)
        // One more "é" is 105 bytes in only 53 characters: too long.
        let tooLong = fits + "é"
        #expect(tooLong.count == 53)
        #expect(throws: UnixSocketPathError.tooLong(byteCount: 105, maximum: 103)) { try UnixSocketPath(tooLong) }
        // Four-byte characters.
        let emoji = "/" + String(repeating: "🔑", count: 25) + "ab"
        #expect(emoji.utf8.count == 103)
        _ = try UnixSocketPath(emoji)
        #expect(throws: UnixSocketPathError.tooLong(byteCount: 104, maximum: 103)) { try UnixSocketPath(emoji + "c") }
    }

    @Test func normalizationChangesTheByteCount() throws {
        let precomposed = "/" + String(repeating: "a", count: 100) + "\u{E9}"  // 103 bytes
        let decomposed = "/" + String(repeating: "a", count: 100) + "e\u{301}"  // 104 bytes
        #expect(precomposed == decomposed)
        _ = try UnixSocketPath(precomposed)
        #expect(throws: UnixSocketPathError.tooLong(byteCount: 104, maximum: 103)) { try UnixSocketPath(decomposed) }
    }

    @Test func rejectsEmptyRelativeAndNUL() {
        #expect(throws: UnixSocketPathError.empty) { try UnixSocketPath("") }
        #expect(throws: UnixSocketPathError.notAbsolute) { try UnixSocketPath("sock/cli.sock") }
        #expect(throws: UnixSocketPathError.containsNUL) { try UnixSocketPath("/tmp/a\0b") }
    }

    @Test func sockaddrCarriesExactlyTheValidatedBytes() throws {
        let value = path(bytes: 103, filler: "é")
        let socketPath = try UnixSocketPath(value)
        var (address, length) = socketPath.sockaddr()
        #expect(Int32(address.sun_family) == AF_UNIX)
        let pathOffset = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)!
        #expect(Int(length) == pathOffset + 104)
        #expect(Int(address.sun_len) == Int(length))
        let stored = withUnsafeBytes(of: &address.sun_path) { Array($0) }
        #expect(Array(stored.prefix(103)) == Array(value.utf8))
        #expect(stored[103] == 0)
    }

    @Test func containerLocation() throws {
        let socket = try SocketLocation.path(inContainerData: "/Users/u/Library/Containers/app.makio.PassStore/Data/", socketName: SocketLocation.cliSocketName)
        #expect(socket.path == "/Users/u/Library/Containers/app.makio.PassStore/Data/sock/cli.sock")
        // The design's bound: the ssh socket fits for user names up to 38 bytes.
        func sshPath(user: String) throws -> UnixSocketPath {
            try SocketLocation.path(inContainerData: "/Users/\(user)/Library/Containers/app.makio.PassStore/Data", socketName: SocketLocation.sshSocketName)
        }
        _ = try sshPath(user: String(repeating: "u", count: 38))
        #expect(throws: UnixSocketPathError.self) { try sshPath(user: String(repeating: "u", count: 39)) }
    }
}

@Suite("Scan upload")
struct ScanUploadTests {
    private func chunk(_ path: String, _ count: Int, last: Bool) -> ScanChunk {
        ScanChunk(path: path, data: Data(repeating: 0x61, count: count), last: last)
    }

    @Test func reassemblesBlobsInOrder() throws {
        var accumulator = ScanUploadAccumulator()
        try accumulator.add(chunk("a", 3, last: false))
        try accumulator.add(chunk("a", 2, last: true))
        try accumulator.add(chunk("b", 1, last: true))
        let blobs = try accumulator.finish()
        #expect(blobs.map(\.path) == ["a", "b"])
        #expect(blobs.map(\.data.count) == [5, 1])
        // Data, plus each chunk's path and fixed overhead.
        #expect(accumulator.totalLength == 6 + 3 * (1 + ScanLimits.chunkOverhead))
    }

    @Test func enforcesTheLimits() throws {
        var accumulator = ScanUploadAccumulator()
        #expect(throws: ScanUploadError.chunkTooLarge(path: "a")) { try accumulator.add(chunk("a", ScanLimits.maximumChunkLength + 1, last: true)) }

        var blob = ScanUploadAccumulator()
        for _ in 0..<(ScanLimits.maximumBlobLength / ScanLimits.maximumChunkLength) {
            try blob.add(chunk("big", ScanLimits.maximumChunkLength, last: false))
        }
        #expect(throws: ScanUploadError.blobTooLarge(path: "big")) { try blob.add(chunk("big", 1, last: true)) }

        var total = ScanUploadAccumulator()
        var accepted = 0
        do {
            while true {
                try total.add(chunk("f\(accepted)", ScanLimits.maximumChunkLength, last: true))
                accepted += 1
            }
        } catch {
            #expect(error == .totalTooLarge)
        }
        #expect(accepted < ScanLimits.maximumTotalLength / ScanLimits.maximumChunkLength)
        #expect(total.totalLength <= ScanLimits.maximumTotalLength)
    }

    /// Empty chunks and long paths used to cost nothing, so a client could make the app hold
    /// gigabytes of paths before any policy check.
    @Test func emptyChunksAndPathsCountTowardTheTotal() throws {
        var accumulator = ScanUploadAccumulator()
        let longPath = String(repeating: "p", count: 4000)
        var accepted = 0
        do {
            while true {
                try accumulator.add(ScanChunk(path: "\(accepted)/" + longPath, data: Data(), last: true))
                accepted += 1
            }
        } catch {
            #expect(error == .totalTooLarge)
        }
        // About 32 MiB / (4 KB path + overhead): a few thousand, not hundreds of thousands.
        #expect(accepted <= ScanLimits.maximumTotalLength / (longPath.utf8.count + ScanLimits.chunkOverhead))
        #expect(accumulator.totalLength <= ScanLimits.maximumTotalLength)

        var repeated = ScanUploadAccumulator()
        do {
            while true { try repeated.add(ScanChunk(path: "a", data: Data(), last: false)) }
        } catch {
            #expect(error == .totalTooLarge)
        }
    }

    @Test func theNumberOfFilesIsCapped() throws {
        var accumulator = ScanUploadAccumulator()
        for index in 0..<ScanLimits.maximumBlobCount {
            try accumulator.add(ScanChunk(path: "\(index)", data: Data(), last: true))
        }
        #expect(throws: ScanUploadError.tooManyBlobs) { try accumulator.add(ScanChunk(path: "one-more", data: Data(), last: true)) }
    }

    @Test func rejectsOutOfSequenceChunks() throws {
        var interleaved = ScanUploadAccumulator()
        try interleaved.add(chunk("a", 1, last: false))
        #expect(throws: ScanUploadError.interleaved(path: "b")) { try interleaved.add(chunk("b", 1, last: true)) }

        var duplicate = ScanUploadAccumulator()
        try duplicate.add(chunk("a", 1, last: true))
        #expect(throws: ScanUploadError.duplicatePath(path: "a")) { try duplicate.add(chunk("a", 1, last: true)) }

        var unfinished = ScanUploadAccumulator()
        try unfinished.add(chunk("a", 1, last: false))
        #expect(throws: ScanUploadError.unfinishedBlob(path: "a")) { try unfinished.finish() }
    }
}
