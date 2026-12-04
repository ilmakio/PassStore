import Darwin
import Foundation

/// How far a flush goes.
nonisolated enum VaultSyncLevel: Sendable {
    /// `F_BARRIERFSYNC`: the data is handed to the drive, and everything flushed before this
    /// reaches the medium before anything issued after it. Ordering, not durability; cheap.
    case barrier
    /// `F_FULLFSYNC`: the drive empties its cache. Everything flushed before this is on the
    /// medium when it returns. A few milliseconds whatever the size.
    case full
}

/// A file opened by `createFile`, used for every later step on it, so the steps cannot be
/// redirected to another file by renaming or linking names in the folder between them.
nonisolated struct VaultFileHandle: Hashable, Sendable {
    let descriptor: Int32
    let url: URL
}

/// Which file an entry or a descriptor refers to: `st_dev` and `st_ino`.
nonisolated struct VaultFileIdentity: Hashable, Sendable {
    let device: UInt64
    let inode: UInt64
}

/// What `lstat`/`fstat` report, reduced to what the store checks.
nonisolated struct VaultFileStatus: Equatable, Sendable {
    enum Kind: Sendable { case regularFile, directory, symbolicLink, other }
    let identity: VaultFileIdentity
    let kind: Kind
    let permissions: mode_t
    let linkCount: Int
    let size: Int
    let modified: Date?
}

nonisolated enum VaultFileSystemError: LocalizedError, Equatable {
    /// The temporary file was linked, replaced or changed while it was being written.
    case temporaryFileChanged
    /// Something else took the temporary file's name between the check and the rename, so the
    /// destination now holds a file this process did not write.
    case replacedDuringRename(String)
    /// An exclusive write found the destination taken: something else created it after the
    /// caller last saw it missing. Nothing was written over it.
    case destinationExists(String)

    var errorDescription: String? {
        switch self {
        case .temporaryFileChanged:
            "A temporary vault file was changed by something else while it was being written, so it was not used."
        case let .replacedDuringRename(name):
            "\(name) was replaced by something else while PassStore was saving it. Check who else can write to the vault's folder."
        case let .destinationExists(name):
            "\(name) appeared in the vault's folder while PassStore was saving, so it was not written over."
        }
    }
}

/// A temporary file written and checked by `prepareTemporaryFile`, still open, so that after
/// the rename the destination can be compared with the file this process wrote.
nonisolated struct PreparedFile: Sendable {
    let url: URL
    let handle: VaultFileHandle
    let identity: VaultFileIdentity
}

/// The file operations the vault store performs, and nothing else.
///
/// It exists so the store's write sequences can be exercised one step at a time: tests swap in a
/// file system that stops after any step, the way a crash or a power cut would, and then open
/// the folder with a fresh store. Every mutating method is one step that can be interrupted; the
/// order the store calls them in is what keeps a vault openable, so that order lives in the store
/// and in the helpers below, not in the implementations.
nonisolated protocol VaultFileSystem: AnyObject, Sendable {
    func fileExists(at url: URL) -> Bool
    func isDirectory(at url: URL) -> Bool
    /// `lstat`: the entry itself, without following a symbolic link. Nil if there is none, and
    /// also when it cannot be looked at: use `entryStatus` wherever "missing" decides something.
    func linkStatus(at url: URL) -> VaultFileStatus?
    /// `lstat`, telling "there is no such entry" (nil: `ENOENT`, `ENOTDIR`) from "it could not be
    /// looked at" (`EIO`, `EACCES`, `ELOOP`, a timed-out network volume…, thrown). A save that
    /// takes a missing file as leave to write must never mistake the second for the first.
    func entryStatus(at url: URL) throws -> VaultFileStatus?
    func modificationDate(at url: URL) -> Date?
    /// Names of the entries in a directory.
    func contentsOfDirectory(at url: URL) throws -> [String]
    /// At most `count` bytes from the start of the file. Callers pass one more than they accept,
    /// so an oversized file is detected without reading all of it. Only a regular file is read:
    /// a symbolic link (not followed), a FIFO, a device or a directory is an error, at once.
    func readData(at url: URL, upToCount count: Int) throws -> Data

    /// Creates the directory and any missing parents with `permissions`. An existing directory is
    /// not an error.
    func createDirectory(at url: URL, permissions: mode_t) throws
    func setPermissions(_ permissions: mode_t, at url: URL) throws
    /// Creates and opens a file that must not exist yet, with exactly `permissions`, refusing a
    /// symbolic link in its place.
    func createFile(at url: URL, permissions: mode_t) throws -> VaultFileHandle
    /// Appends all of `data` to the open file.
    func write(_ data: Data, to file: VaultFileHandle) throws
    /// Flushes the open file; volumes that cannot do `level` fall back to the next weaker flush
    /// they support. Real errors (`EIO`, `ENOSPC`, …) are thrown, never papered over.
    func synchronize(_ file: VaultFileHandle, _ level: VaultSyncLevel) throws
    /// `fstat` of the open file.
    func status(of file: VaultFileHandle) throws -> VaultFileStatus
    func close(_ file: VaultFileHandle)
    /// Atomically replaces `destination` with `source`.
    func rename(_ source: URL, to destination: URL) throws
    /// Like `rename`, but fails with `EEXIST` if `destination` already exists.
    func renameExclusively(_ source: URL, to destination: URL) throws
    /// Makes the directory's entries — files renamed into it or removed from it — durable.
    /// Returns false when the volume cannot flush a directory at all; throws on a real error.
    @discardableResult
    func synchronizeDirectory(at url: URL, _ level: VaultSyncLevel) throws -> Bool
    /// Removes a file, or a directory and everything in it.
    func removeItem(at url: URL) throws
}

extension VaultFileSystem {
    /// Writes `data` to a new owner-only temporary file next to `destination` and returns its
    /// URL once the contents are flushed (ordered before anything issued later) and the file is
    /// verified to be the one this call created: a regular file with one link, the size written,
    /// and the mode it was created with (exactly `permissions` wherever the volume keeps modes).
    /// The caller renames it into place or removes it.
    ///
    /// The file stays open: pass it to `moveIntoPlace` or `discard`, exactly once.
    nonisolated func prepareTemporaryFile(
        _ data: Data,
        for destination: URL,
        permissions: mode_t = 0o600,
        level: VaultSyncLevel = .barrier
    ) throws -> PreparedFile {
        let temporary = destination.deletingLastPathComponent().appendingPathComponent(
            ".\(destination.lastPathComponent).\(UUID().uuidString).tmp",
            isDirectory: false
        )
        let file = try createFile(at: temporary, permissions: permissions)
        do {
            // Volumes without Unix permissions (exFAT, FAT, many network shares) report a fixed
            // mode whatever was asked for; what matters is that it does not change from here on.
            let created = try status(of: file)
            try write(data, to: file)
            try synchronize(file, level)
            let status = try status(of: file)
            // A second link means someone else can reach the file the vault is about to be
            // renamed from; no link means its name now belongs to something else.
            guard status.kind == .regularFile,
                  status.linkCount == 1,
                  status.permissions == created.permissions,
                  status.size == data.count else {
                throw VaultFileSystemError.temporaryFileChanged
            }
            return PreparedFile(url: temporary, handle: file, identity: status.identity)
        } catch {
            close(file)
            // Only a name goes; whatever it points to now is not overwritten.
            try? removeItem(at: temporary)
            throw error
        }
    }

    /// Renames a prepared file over `destination` and closes it. If the rename fails, the
    /// temporary file is removed and the error rethrown. If afterwards the destination is not the
    /// file that was prepared — someone swapped the temporary file's name in between — the
    /// rename has still happened, and this throws `replacedDuringRename` so the save fails
    /// loudly instead of reporting someone else's file as the vault.
    ///
    /// `exclusively`: the destination must not exist (`renameExclusively`); if it does, nothing
    /// is written over it and this throws `destinationExists`.
    nonisolated func moveIntoPlace(_ file: PreparedFile, at destination: URL, exclusively: Bool = false) throws {
        do {
            if exclusively {
                try renameExclusively(file.url, to: destination)
            } else {
                try rename(file.url, to: destination)
            }
        } catch {
            discard(file)
            if exclusively, (error as NSError).domain == NSPOSIXErrorDomain, (error as NSError).code == Int(EEXIST) {
                throw VaultFileSystemError.destinationExists(destination.lastPathComponent)
            }
            throw error
        }
        let landed = linkStatus(at: destination)?.identity
        close(file.handle)
        guard landed == file.identity else {
            throw VaultFileSystemError.replacedDuringRename(destination.lastPathComponent)
        }
    }

    /// Closes a prepared file that will not be used and removes its name.
    nonisolated func discard(_ file: PreparedFile) {
        close(file.handle)
        try? removeItem(at: file.url)
    }

    /// Writes `data` so that `destination` holds either everything it held before or all of
    /// `data`, whatever happens — a thrown error, the process dying, or the power going.
    ///
    /// Owner-only temporary file → write → barrier flush → rename over the destination → full
    /// flush of the directory. The barrier puts the contents on the medium before the rename can
    /// reach it; without it a power cut can leave the new name pointing at nothing.
    ///
    /// Nothing after the rename can throw, with one exception: the destination turning out not
    /// to be the file this call wrote (see `moveIntoPlace`). Otherwise the new contents are live,
    /// and reporting a failure would make callers roll their state back while the file holds the
    /// newer one.
    ///
    /// A caller writing several files whose renames need not reach the disk in any particular
    /// order passes `synchronizingDirectory: false` and flushes the folder once afterwards.
    ///
    /// `exclusively`: for a destination the caller expects to be missing (a new vault, "Save It
    /// Again"). The rename is `RENAME_EXCL` (design §3), so a file that appeared after the caller
    /// looked is never written over; this then throws `destinationExists`.
    nonisolated func writeDurably(
        _ data: Data,
        to destination: URL,
        permissions: mode_t = 0o600,
        synchronizingDirectory: Bool = true,
        exclusively: Bool = false
    ) throws {
        try moveIntoPlace(
            try prepareTemporaryFile(data, for: destination, permissions: permissions),
            at: destination,
            exclusively: exclusively
        )
        if synchronizingDirectory {
            // A volume that cannot flush a directory still has the file itself on disk; the
            // rename is merely less certain to survive a power cut there.
            _ = try? synchronizeDirectory(at: destination.deletingLastPathComponent(), .full)
        }
    }

    /// Removes every existing file in `urls`, then flushes the directories they were in so the
    /// removals survive a power cut. Tries every file even if one fails, and reports the first
    /// failure afterwards. With `strict`, a failed flush is reported too (a volume that cannot
    /// flush directories at all is not a failure).
    nonisolated func removeDurably(_ urls: [URL], strict: Bool = false) throws {
        var firstFailure: Error?
        var touchedDirectories: [URL] = []
        for url in urls where linkStatus(at: url) != nil {
            do {
                try removeItem(at: url)
                let directory = url.deletingLastPathComponent()
                if !touchedDirectories.contains(directory) { touchedDirectories.append(directory) }
            } catch {
                if firstFailure == nil { firstFailure = error }
            }
        }
        for directory in touchedDirectories {
            do {
                try synchronizeDirectory(at: directory, .full)
            } catch {
                if strict, firstFailure == nil { firstFailure = error }
            }
        }
        if let firstFailure { throw firstFailure }
    }
}

/// The real file system: POSIX calls where the durability guarantees live, Foundation elsewhere.
///
/// Holds no state. Not `final` only so tests can make one call fail the way a volume would.
nonisolated class PosixVaultFileSystem: VaultFileSystem, @unchecked Sendable {
    func fileExists(at url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }

    func isDirectory(at url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
    }

    func linkStatus(at url: URL) -> VaultFileStatus? {
        (try? entryStatus(at: url)) ?? nil
    }

    func entryStatus(at url: URL) throws -> VaultFileStatus? {
        var info = Darwin.stat()
        guard lstat(url.path, &info) == 0 else {
            let code = errno
            if code == ENOENT || code == ENOTDIR { return nil }
            throw Self.posixError(code)
        }
        return Self.status(info)
    }

    func modificationDate(at url: URL) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate]) as? Date
    }

    func contentsOfDirectory(at url: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: url.path)
    }

    func readData(at url: URL, upToCount count: Int) throws -> Data {
        // O_NOFOLLOW: a symbolic link is refused, not followed (to /dev/zero, say, or out of the
        // folder). O_NONBLOCK: opening a FIFO must not wait for a writer; it is then refused
        // below, like a device or a directory, before anything is read.
        let descriptor = try Self.open(url, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
        defer { Darwin.close(descriptor) }
        var info = Darwin.stat()
        guard fstat(descriptor, &info) == 0 else { throw Self.posixError() }
        guard info.st_mode & S_IFMT == S_IFREG else { throw Self.posixError(EFTYPE) }
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags & ~O_NONBLOCK) == 0 else { throw Self.posixError() }

        // Sized from the file, not from `count`: callers pass a 256 MiB bound.
        var data = Data()
        data.reserveCapacity(min(max(count, 0), Int(max(info.st_size, 0)) + 1))
        var chunk = [UInt8](repeating: 0, count: 64 * 1_024)
        while data.count < count {
            let wanted = min(chunk.count, count - data.count)
            let got = chunk.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress, wanted) }
            if got < 0 {
                if errno == EINTR { continue }
                throw Self.posixError()
            }
            if got == 0 { break }
            data.append(contentsOf: chunk[0..<got])
        }
        return data
    }

    func createDirectory(at url: URL, permissions: mode_t) throws {
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: permissions]
        )
    }

    func setPermissions(_ permissions: mode_t, at url: URL) throws {
        try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: url.path)
    }

    func createFile(at url: URL, permissions: mode_t) throws -> VaultFileHandle {
        let descriptor = try Self.open(url, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, permissions)
        // The mode given to open(2) is filtered through the umask; the file must be exactly
        // `permissions` regardless of what the process inherited.
        guard fchmod(descriptor, permissions) == 0 else {
            let code = errno
            Darwin.close(descriptor)
            unlink(url.path)
            throw Self.posixError(code)
        }
        return VaultFileHandle(descriptor: descriptor, url: url)
    }

    func write(_ data: Data, to file: VaultFileHandle) throws {
        try data.withUnsafeBytes { (buffer: UnsafeRawBufferPointer) in
            guard var cursor = buffer.baseAddress else { return }
            var remaining = buffer.count
            while remaining > 0 {
                let written = Darwin.write(file.descriptor, cursor, remaining)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw Self.posixError()
                }
                cursor += written
                remaining -= written
            }
        }
    }

    func synchronize(_ file: VaultFileHandle, _ level: VaultSyncLevel) throws {
        _ = try Self.flush(descriptor: file.descriptor, level)
    }

    func status(of file: VaultFileHandle) throws -> VaultFileStatus {
        var info = Darwin.stat()
        guard fstat(file.descriptor, &info) == 0 else { throw Self.posixError() }
        return Self.status(info)
    }

    func close(_ file: VaultFileHandle) {
        Darwin.close(file.descriptor)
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
        if try entryStatus(at: destination) != nil { throw Self.posixError(EEXIST) }
        try rename(source, to: destination)
    }

    @discardableResult
    func synchronizeDirectory(at url: URL, _ level: VaultSyncLevel) throws -> Bool {
        let descriptor = try Self.open(url, O_RDONLY | O_DIRECTORY)
        defer { Darwin.close(descriptor) }
        return try Self.flush(descriptor: descriptor, level)
    }

    func removeItem(at url: URL) throws {
        try FileManager.default.removeItem(at: url)
    }

    // MARK: - POSIX helpers

    /// `fsync(2)` on macOS only hands the data to the drive, which may keep it in a volatile
    /// cache and write it later, out of order. `F_BARRIERFSYNC` also orders it before later I/O;
    /// `F_FULLFSYNC` also asks the drive to drain that cache.
    ///
    /// Only "this volume does not do that" falls back to the next weaker flush. Anything else —
    /// an I/O error, a full disk — is the answer, and `fsync` returning 0 afterwards must not be
    /// allowed to turn it into a success.
    ///
    /// - Returns: false when even `fsync` is unsupported (some directories on network volumes).
    private static func flush(descriptor: Int32, _ level: VaultSyncLevel) throws -> Bool {
        try flush(
            level,
            control: { fcntl(descriptor, $0) == 0 ? 0 : errno },
            fsync: { Darwin.fsync(descriptor) == 0 ? 0 : errno }
        )
    }

    /// The fallback policy, with the system calls passed in (each returns 0 or an `errno`).
    static func flush(_ level: VaultSyncLevel, control: (Int32) -> Int32, fsync: () -> Int32) throws -> Bool {
        let commands: [Int32] = level == .full ? [F_FULLFSYNC] : [F_BARRIERFSYNC, F_FULLFSYNC]
        for command in commands {
            let code = control(command)
            if code == 0 { return true }
            guard isUnsupported(code) else { throw posixError(code) }
        }
        let code = fsync()
        if code == 0 { return true }
        guard isUnsupported(code) else { throw posixError(code) }
        return false
    }

    private static func isUnsupported(_ code: Int32) -> Bool {
        code == ENOTSUP || code == EINVAL || code == ENOTTY
    }

    private static func status(_ info: Darwin.stat) -> VaultFileStatus {
        let kind: VaultFileStatus.Kind = switch info.st_mode & S_IFMT {
        case S_IFREG: .regularFile
        case S_IFDIR: .directory
        case S_IFLNK: .symbolicLink
        default: .other
        }
        return VaultFileStatus(
            identity: VaultFileIdentity(device: UInt64(UInt32(bitPattern: info.st_dev)), inode: info.st_ino),
            kind: kind,
            permissions: info.st_mode & 0o7777,
            linkCount: Int(info.st_nlink),
            size: Int(info.st_size),
            modified: Date(timeIntervalSince1970: TimeInterval(info.st_mtimespec.tv_sec))
        )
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
