import Foundation

/// Bounds on what `scan` sends.
public enum ScanLimits {
    /// Decoded bytes per `scanChunk`. Base64 grows it by a third, which leaves a 1 MiB frame
    /// ample room for the path and the JSON around it.
    public static let maximumChunkLength = 512 * 1024
    /// Blobs larger than this are skipped by the tool and refused by the app, as in the app's
    /// own folder scanner.
    public static let maximumBlobLength = 4 * 1024 * 1024
    /// Total decoded bytes per scan.
    public static let maximumTotalLength = 32 * 1024 * 1024
}

public enum ScanUploadError: Error, Hashable, Sendable {
    case chunkTooLarge(path: String)
    case blobTooLarge(path: String)
    case totalTooLarge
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
    public private(set) var totalLength = 0
    private var current: ScanBlob?
    private var seenPaths: Set<String> = []

    public init() {}

    public mutating func add(_ chunk: ScanChunk) throws(ScanUploadError) {
        guard chunk.data.count <= ScanLimits.maximumChunkLength else { throw .chunkTooLarge(path: chunk.path) }
        if let current, current.path != chunk.path { throw .interleaved(path: chunk.path) }
        if current == nil {
            guard seenPaths.insert(chunk.path).inserted else { throw .duplicatePath(path: chunk.path) }
        }
        var blob = current ?? ScanBlob(path: chunk.path, data: Data())
        guard blob.data.count + chunk.data.count <= ScanLimits.maximumBlobLength else {
            throw .blobTooLarge(path: chunk.path)
        }
        guard totalLength + chunk.data.count <= ScanLimits.maximumTotalLength else { throw .totalTooLarge }
        current = nil  // Leaves `blob` as the only owner, so appending does not copy.
        blob.data.append(chunk.data)
        totalLength += chunk.data.count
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
