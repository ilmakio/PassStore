import Darwin
import Foundation

/// The file operations the vault store performs, and nothing else.
///
/// It exists so the store's write sequences can be exercised one step at a time: tests swap in a
/// file system that stops after any step, the way a crash or a power cut would, and then open
/// the folder with a fresh store. Every method is one step that can be interrupted; the order the
/// store calls them in is what keeps a vault openable, so that order lives in the store and in
/// `writeDurably` below, not in the implementations.
protocol VaultFileSystem: AnyObject {
    func fileExists(at url: URL) -> Bool
    func isDirectory(at url: URL) -> Bool
    func modificationDate(at url: URL) -> Date?
    /// Names of the entries in a directory.
    func contentsOfDirectory(at url: URL) throws -> [String]
    /// At most `count` bytes from the start of the file. Callers pass one more than they accept,
    /// so an oversized file is detected without reading all of it.
    func readData(at url: URL, upToCount count: Int) throws -> Data

    /// Creates the directory and any missing parents with `permissions`. An existing directory is
    /// not an error.
    func createDirectory(at url: URL, permissions: mode_t) throws
    func setPermissions(_ permissions: mode_t, at url: URL) throws
    /// Creates an empty file that must not exist yet, with exactly `permissions`.
    func createFile(at url: URL, permissions: mode_t) throws
    /// Replaces the contents of an existing file.
    func write(_ data: Data, toFileAt url: URL) throws
    /// Makes the file's contents reach the storage medium, not just the drive's cache.
    func synchronizeFile(at url: URL) throws
    /// Atomically replaces `destination` with `source`.
    func rename(_ source: URL, to destination: URL) throws
    /// Like `rename`, but fails with `EEXIST` if `destination` already exists.
    func renameExclusively(_ source: URL, to destination: URL) throws
    /// Makes the directory's entries — files renamed into it or removed from it — durable.
    func synchronizeDirectory(at url: URL) throws
    /// Removes a file, or a directory and everything in it.
    func removeItem(at url: URL) throws
}

extension VaultFileSystem {
    /// Writes `data` so that `destination` holds either everything it held before or all of
    /// `data`, whatever happens — a thrown error, the process dying, or the power going.
    ///
    /// Owner-only temporary file → write → flush it to the medium → rename over the destination →
    /// flush the directory. The flush before the rename matters most: without it a power cut can
    /// leave the new name pointing at contents that never reached the disk.
    ///
    /// Nothing after the rename can throw. By then the new contents are live; reporting a failure
    /// would make callers roll their state back while the file holds the newer one.
    ///
    /// A caller writing several files whose renames need not reach the disk in any particular
    /// order can pass `synchronizingDirectory: false` and flush the folder once afterwards; each
    /// file's contents are still on the medium before its name points at them.
    func writeDurably(
        _ data: Data,
        to destination: URL,
        permissions: mode_t = 0o600,
        synchronizingDirectory: Bool = true
    ) throws {
        let directory = destination.deletingLastPathComponent()
        let temporary = directory.appendingPathComponent(
            ".\(destination.lastPathComponent).\(UUID().uuidString).tmp",
            isDirectory: false
        )
        do {
            try createFile(at: temporary, permissions: permissions)
            try write(data, toFileAt: temporary)
            try synchronizeFile(at: temporary)
            try rename(temporary, to: destination)
        } catch {
            if fileExists(at: temporary) {
                try? removeItem(at: temporary)
            }
            throw error
        }
        // A volume that cannot flush a directory (some network shares) still has the file
        // itself on disk; the rename is merely less certain to survive a power cut there.
        if synchronizingDirectory {
            try? synchronizeDirectory(at: directory)
        }
    }

    /// Removes every existing file in `urls`, then flushes the directories they were in so the
    /// removals survive a power cut. Tries every file even if one fails, and reports the first
    /// failure afterwards.
    func removeDurably(_ urls: [URL]) throws {
        var firstFailure: Error?
        var touchedDirectories: [URL] = []
        for url in urls where fileExists(at: url) {
            do {
                try removeItem(at: url)
                let directory = url.deletingLastPathComponent()
                if !touchedDirectories.contains(directory) { touchedDirectories.append(directory) }
            } catch {
                if firstFailure == nil { firstFailure = error }
            }
        }
        for directory in touchedDirectories {
            try? synchronizeDirectory(at: directory)
        }
        if let firstFailure { throw firstFailure }
    }
}

/// The real file system: POSIX calls where the durability guarantees live, Foundation elsewhere.
///
/// Not `final` only so tests can make one call fail the way a particular volume would.
class PosixVaultFileSystem: VaultFileSystem {
    private let fileManager = FileManager.default

    func fileExists(at url: URL) -> Bool {
        fileManager.fileExists(atPath: url.path)
    }

    func isDirectory(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        return fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
    }

    func modificationDate(at url: URL) -> Date? {
        (try? fileManager.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
    }

    func contentsOfDirectory(at url: URL) throws -> [String] {
        try fileManager.contentsOfDirectory(atPath: url.path)
    }

    func readData(at url: URL, upToCount count: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        return try handle.read(upToCount: count) ?? Data()
    }

    func createDirectory(at url: URL, permissions: mode_t) throws {
        try fileManager.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: permissions]
        )
    }

    func setPermissions(_ permissions: mode_t, at url: URL) throws {
        try fileManager.setAttributes([.posixPermissions: permissions], ofItemAtPath: url.path)
    }

    func createFile(at url: URL, permissions: mode_t) throws {
        let descriptor = try Self.open(url, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, permissions)
        defer { Darwin.close(descriptor) }
        // The mode given to open(2) is filtered through the umask; the file must be 0600
        // regardless of what the process inherited.
        guard fchmod(descriptor, permissions) == 0 else { throw Self.posixError() }
    }

    func write(_ data: Data, toFileAt url: URL) throws {
        let descriptor = try Self.open(url, O_WRONLY | O_TRUNC | O_NOFOLLOW)
        var closed = false
        defer { if !closed { Darwin.close(descriptor) } }
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard var cursor = buffer.baseAddress else { return }
            var remaining = buffer.count
            while remaining > 0 {
                let written = Darwin.write(descriptor, cursor, remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw Self.posixError()
                }
                cursor += written
                remaining -= written
            }
        }
        closed = true
        // A deferred write error can surface at close on some file systems.
        guard Darwin.close(descriptor) == 0 else { throw Self.posixError() }
    }

    func synchronizeFile(at url: URL) throws {
        let descriptor = try Self.open(url, O_RDONLY | O_NOFOLLOW)
        defer { Darwin.close(descriptor) }
        try Self.fullSynchronize(descriptor)
    }

    func rename(_ source: URL, to destination: URL) throws {
        guard Darwin.rename(source.path, destination.path) == 0 else { throw Self.posixError() }
    }

    func renameExclusively(_ source: URL, to destination: URL) throws {
        if renamex_np(source.path, destination.path, UInt32(RENAME_EXCL)) == 0 { return }
        let code = errno
        // exFAT and FAT report ENOTSUP when the destination is free (and EEXIST when it is not).
        // There the check and the rename cannot be one step; that race is the best they allow.
        guard code == ENOTSUP else { throw Self.posixError(code) }
        if fileExists(at: destination) { throw Self.posixError(EEXIST) }
        try rename(source, to: destination)
    }

    func synchronizeDirectory(at url: URL) throws {
        let descriptor = try Self.open(url, O_RDONLY | O_DIRECTORY)
        defer { Darwin.close(descriptor) }
        try Self.fullSynchronize(descriptor)
    }

    func removeItem(at url: URL) throws {
        try fileManager.removeItem(at: url)
    }

    // MARK: - POSIX helpers

    /// `fsync(2)` on macOS only hands the data to the drive, which may keep it in a volatile
    /// cache and write it later, out of order. `F_FULLFSYNC` also asks the drive to drain that
    /// cache. Volumes that do not implement it (some network shares) fall back to `fsync`.
    private static func fullSynchronize(_ descriptor: Int32) throws {
        if fcntl(descriptor, F_FULLFSYNC) == 0 { return }
        guard fsync(descriptor) == 0 else { throw posixError() }
    }

    private static func open(_ url: URL, _ flags: Int32, _ permissions: mode_t = 0) throws -> Int32 {
        while true {
            let descriptor = Darwin.open(url.path, flags | O_CLOEXEC, permissions)
            if descriptor >= 0 { return descriptor }
            if errno != EINTR { throw posixError() }
        }
    }

    private static func posixError(_ code: Int32 = errno) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
}
