import Foundation

/// Bounds on what `scan` sends.
public enum ScanLimits {
    /// Decoded bytes per `scanChunk`. Base64 grows it by a third, which leaves a 1 MiB message
    /// ample room for the path and the JSON around it.
    public static let maximumChunkLength = 512 * 1024
    /// Blobs larger than this are skipped by the tool and refused by the app, as in the app's
    /// own folder scanner.
    public static let maximumBlobLength = 4 * 1024 * 1024
    /// Total accounted bytes per scan: every chunk's data, plus its path and
    /// `chunkOverhead`, so a flood of empty chunks or long paths counts too.
    public static let maximumTotalLength = 32 * 1024 * 1024
    /// What one chunk costs on top of its data and path (the message around it, bookkeeping).
    public static let chunkOverhead = 64
    /// Files per scan, as many as the app's own folder scanner reads.
    public static let maximumBlobCount = 40_000

    /// The bytes `chunk` counts toward `maximumTotalLength`.
    public static func accountedLength(of chunk: ScanChunk) -> Int {
        chunk.data.count + chunk.path.utf8.count + chunkOverhead
    }
}

public enum ScanUploadError: Error, Hashable, Sendable {
    case chunkTooLarge(path: String)
    case blobTooLarge(path: String)
    case totalTooLarge
    /// More than `ScanLimits.maximumBlobCount` files.
    case tooManyBlobs
    /// A chunk for a new path arrived before the previous blob's `last` chunk.
    case interleaved(path: String)
    /// The same path was sent twice.
    case duplicatePath(path: String)
    /// `scanEnd` arrived inside a blob.
    case unfinishedBlob(path: String)
}

/// One blob, reassembled.
public struct ScanBlob: Hashable, Sendable {
    public var path: String
    public var data: Data

    public init(path: String, data: Data) {
        self.path = path
        self.data = data
    }
}

/// Reassembles `scanChunk` messages into blobs while enforcing `ScanLimits`. Used by the app.
public struct ScanUploadAccumulator: Sendable {
    public private(set) var blobs: [ScanBlob] = []
    /// Accounted bytes so far (`ScanLimits.accountedLength`), not only data.
    public private(set) var totalLength = 0
    private var current: ScanBlob?
    private var seenPaths: Set<String> = []

    public init() {}

    public mutating func add(_ chunk: ScanChunk) throws(ScanUploadError) {
        guard chunk.data.count <= ScanLimits.maximumChunkLength else { throw .chunkTooLarge(path: chunk.path) }
        if let current, current.path != chunk.path { throw .interleaved(path: chunk.path) }
        let accounted = ScanLimits.accountedLength(of: chunk)
        guard totalLength + accounted <= ScanLimits.maximumTotalLength else { throw .totalTooLarge }
        if current == nil {
            guard seenPaths.count < ScanLimits.maximumBlobCount else { throw .tooManyBlobs }
            guard seenPaths.insert(chunk.path).inserted else { throw .duplicatePath(path: chunk.path) }
        }
        var blob = current ?? ScanBlob(path: chunk.path, data: Data())
        guard blob.data.count + chunk.data.count <= ScanLimits.maximumBlobLength else {
            throw .blobTooLarge(path: chunk.path)
        }
        current = nil  // Leaves `blob` as the only owner, so appending does not copy.
        blob.data.append(chunk.data)
        totalLength += accounted
        if chunk.last {
            blobs.append(blob)
            current = nil
        } else {
            current = blob
        }
    }

    /// Call on `scanEnd`. Returns every blob, in the order they were sent.
    public func finish() throws(ScanUploadError) -> [ScanBlob] {
        if let current { throw .unfinishedBlob(path: current.path) }
        return blobs
    }
}
