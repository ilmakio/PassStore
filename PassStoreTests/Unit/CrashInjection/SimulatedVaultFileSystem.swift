import Darwin
import Foundation
@testable import PassStore

/// An in-memory `VaultFileSystem` that can be interrupted after any step, or made to fail.
///
/// Every mutating call, and every read of a file or a directory listing, is one numbered, named
/// step. A run can be disturbed in these ways:
///
/// - **process death** after step *i*: step *i* happens, nothing after it does. Everything the
///   kernel had accepted stays, flushed or not.
/// - **power loss** after step *i*: as above, then everything that had not reached the medium
///   may be lost — see "Durability" below. There is usually more than one possible outcome, and
///   `restartedStates` lists all of them.
/// - **a failure** at step *i*, once (`.failure`), or for good from step *i* on: a full disk
///   (`.diskFull`: creating and writing files fails with `ENOSPC`, renames and removals still
///   work), a dying device (`.ioError`: every step, reads included, fails with `EIO`), or a volume whose
///   directory flushes fail (`.directoryFlushFailure`). The run carries on, so the caller's own
///   error handling is exercised.
///
/// After a disturbance, `restartedStates` is what a relaunched process can find; build a fresh
/// file system from each and open the folder with a fresh store. A state restarted after a
/// process death keeps what was not yet durable, so a later power cut — a second crash during
/// recovery — can still lose it.
///
/// **Durability.** File contents reach the medium only when the file is flushed
/// (`synchronize`, at either level); writes after that are not durable until the next flush.
/// Each file flush also acts as a barrier: everything issued before it reaches the medium before
/// anything issued after it. Directory operations (create, rename, remove) are otherwise in no
/// guaranteed order. A full flush of a directory makes everything issued before it durable. So
/// after a power cut, the possible states are: every barrier-separated group of operations up to
/// some point complete, any subset of the next group, nothing later. This is the documented
/// meaning of `F_BARRIERFSYNC`/`F_FULLFSYNC`; it does not model torn writes inside one file, or a
/// journal-less file system damaging a directory mid-update.
///
/// **Volume properties** that a snapshot carries to every file system built from it, restarted
/// ones included (`Snapshot.withoutDirectoryFlushes()`, `.withLiveClock()`):
///
/// - a volume that cannot flush a directory at all (some SMB and AFP shares):
///   `synchronizeDirectory` returns false, as the real one does there, and makes nothing durable;
/// - the clock files are stamped with: by default a fixed day in 1970, so every temporary file
///   is long past the housekeeping age; with the live clock, the moment the file system was built
///   plus one second per step, so a crash leaves fresh temporary files, and `Snapshot.aged(by:)`
///   moves them past that age.
final class SimulatedVaultFileSystem: VaultFileSystem, @unchecked Sendable {

    // MARK: - Steps

    enum StepKind: String, CaseIterable, Sendable {
        case createDirectory, setPermissions, createFile, write, synchronizeFile
        case rename, renameExclusively, synchronizeDirectory, remove
        /// Reads are steps too, so they can fail (once, or for good with `.ioError`).
        case read, list
    }

    /// One mutating call, as recorded in a run. Temporary file names are reduced to
    /// `.vault.package.*.tmp`, so the same operation records the same steps every time.
    struct Step: Hashable, CustomStringConvertible, Sendable {
        let index: Int
        let kind: StepKind
        let path: String
        let destination: String?

        /// `rename vault/.vault.package.*.tmp → vault/vault.package`
        var name: String {
            let source = Self.displayName(path)
            if let destination { return "\(kind.rawValue) \(source) → \(Self.displayName(destination))" }
            return "\(kind.rawValue) \(source)"
        }

        var description: String { "#\(index) \(name)" }

        static func displayName(_ path: String) -> String {
            let url = URL(fileURLWithPath: path)
            let folder = url.deletingLastPathComponent().lastPathComponent
            var name = url.lastPathComponent
            if name.hasSuffix(".tmp"), let range = name.range(
                of: #"\.[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\.tmp$"#,
                options: .regularExpression
            ) {
                name.replaceSubrange(range, with: ".*.tmp")
            }
            return "\(folder)/\(name)"
        }
    }

    enum Interruption: Equatable, Sendable {
        case processDeath(afterStep: Int)
        case powerLoss(afterStep: Int)
        case failure(atStep: Int)
        case diskFull(fromStep: Int)
        case ioError(fromStep: Int)
        case directoryFlushFailure(fromStep: Int)
    }

    enum Fault: Error, Equatable {
        /// Thrown by a step a `.failure` interruption targets.
        case injected
        /// Thrown by every call once the simulated process has died.
        case processGone
    }

    // MARK: - State

    fileprivate struct Inode: Hashable {
        var contents: Data
        var permissions: mode_t
        var modified: Date
    }

    fileprivate struct Directory: Hashable {
        var permissions: mode_t
        var entries: [String: Int] = [:]
    }

    /// One complete file system: what is live, or what is on the medium.
    fileprivate struct Volume: Hashable {
        var directories: [String: Directory] = ["/": Directory(permissions: 0o755)]
        var inodes: [Int: Inode] = [:]

        func inodeID(at path: String) -> Int? {
            directories[parent(of: path)]?.entries[name(of: path)]
        }

        func linkCount(of id: Int) -> Int {
            directories.values.reduce(0) { $0 + $1.entries.values.filter { $0 == id }.count }
        }

        /// Applies a recorded operation; an operation whose preconditions no longer hold (its
        /// file was never created on this medium, say) is skipped, as it would be on disk.
        mutating func apply(_ operation: Operation) {
            switch operation {
            case let .createDirectory(path, permissions):
                var missing: [String] = []
                var cursor = path
                while directories[cursor] == nil {
                    missing.append(cursor)
                    cursor = parent(of: cursor)
                }
                for created in missing.reversed() { directories[created] = Directory(permissions: permissions) }
            case let .createFile(path, id, permissions, modified):
                guard directories[parent(of: path)] != nil, inodeID(at: path) == nil else { return }
                inodes[id] = Inode(contents: Data(), permissions: permissions, modified: modified)
                directories[parent(of: path)]!.entries[name(of: path)] = id
            case let .contents(id, data, modified):
                guard inodes[id] != nil else { return }
                inodes[id]!.contents = data
                inodes[id]!.modified = modified
            case let .rename(source, destination):
                guard let id = inodeID(at: source), directories[parent(of: destination)] != nil,
                      directories[destination] == nil else { return }
                directories[parent(of: source)]!.entries[name(of: source)] = nil
                directories[parent(of: destination)]!.entries[name(of: destination)] = id
            case let .remove(path):
                if directories[path] != nil {
                    for key in directories.keys where key == path || key.hasPrefix(path + "/") {
                        directories[key] = nil
                    }
                } else {
                    directories[parent(of: path)]?.entries[name(of: path)] = nil
                }
            case let .setPermissions(path, permissions):
                if directories[path] != nil {
                    directories[path]!.permissions = permissions
                } else if let id = inodeID(at: path) {
                    inodes[id]!.permissions = permissions
                }
            case .barrier:
                break
            }
        }

        mutating func age(by interval: TimeInterval) {
            for id in inodes.keys { inodes[id]!.modified.addTimeInterval(-interval) }
        }
    }

    fileprivate enum Operation: Hashable {
        case createDirectory(String, mode_t)
        case createFile(String, Int, mode_t, Date)
        case contents(Int, Data, Date)
        case rename(String, String)
        case remove(String)
        case setPermissions(String, mode_t)
        case barrier

        func aged(by interval: TimeInterval) -> Operation {
            switch self {
            case let .createFile(path, id, permissions, modified):
                .createFile(path, id, permissions, modified.addingTimeInterval(-interval))
            case let .contents(id, data, modified):
                .contents(id, data, modified.addingTimeInterval(-interval))
            default:
                self
            }
        }
    }

    /// A frozen copy of the whole file system, from which any number of runs can start. Two
    /// snapshots are equal when they hold the same files, dates included, with the same
    /// operations not yet durable: every run from them goes the same way.
    struct Snapshot: Hashable, Sendable {
        fileprivate var live: Volume
        /// What is certainly on the medium.
        fileprivate var durable: Volume
        /// Issued since then, not yet certainly on the medium.
        fileprivate var pending: [Operation]
        fileprivate let nextInode: Int
        fileprivate var flushesDirectories = true
        fileprivate var usesLiveClock = false

        /// The same volume, as one that cannot flush a directory.
        func withoutDirectoryFlushes() -> Snapshot {
            var copy = self
            copy.flushesDirectories = false
            return copy
        }

        /// The same volume, stamping files with the time it is opened at (see "Volume properties").
        func withLiveClock() -> Snapshot {
            var copy = self
            copy.usesLiveClock = true
            return copy
        }

        /// The same volume with every file's date moved `interval` into the past, as if that long
        /// had gone by.
        func aged(by interval: TimeInterval) -> Snapshot {
            var copy = self
            copy.live.age(by: interval)
            copy.durable.age(by: interval)
            copy.pending = pending.map { $0.aged(by: interval) }
            return copy
        }

        /// The same snapshot with every file date, file contents and path passed through the given
        /// functions: what a test compares to tell states apart while ignoring what cannot change
        /// the outcome (a random value, a date only compared with the housekeeping age).
        func mapped(dates: (Date) -> Date, contents: (Data) -> Data, paths: (String) -> String) -> Snapshot {
            func map(_ volume: Volume) -> Volume {
                var mapped = Volume()
                mapped.directories = [:]
                for (path, directory) in volume.directories {
                    var entries: [String: Int] = [:]
                    for (entry, id) in directory.entries {
                        let full = path == "/" ? "/" + entry : path + "/" + entry
                        let renamed = name(of: paths(full))
                        precondition(entries[renamed] == nil, "two entries of \(path) map to \(renamed)")
                        entries[renamed] = id
                    }
                    mapped.directories[paths(path)] = Directory(permissions: directory.permissions, entries: entries)
                }
                mapped.inodes = volume.inodes.mapValues {
                    Inode(contents: contents($0.contents), permissions: $0.permissions, modified: dates($0.modified))
                }
                return mapped
            }
            var copy = self
            copy.live = map(live)
            copy.durable = map(durable)
            copy.pending = pending.map { operation in
                switch operation {
                case let .createDirectory(path, permissions): .createDirectory(paths(path), permissions)
                case let .createFile(path, id, permissions, modified): .createFile(paths(path), id, permissions, dates(modified))
                case let .contents(id, data, modified): .contents(id, contents(data), dates(modified))
                case let .rename(source, destination): .rename(paths(source), paths(destination))
                case let .remove(path): .remove(paths(path))
                case let .setPermissions(path, permissions): .setPermissions(paths(path), permissions)
                case .barrier: .barrier
                }
            }
            return copy
        }
    }

    private let lock = NSRecursiveLock()
    private var live: Volume
    private var durable: Volume
    private var pending: [Operation]
    private var nextInode: Int
    private var stepsTaken: [Step] = []
    private var statusFailures: [String: Int32] = [:]
    private var crashed = false
    private var inHook = false
    private let flushesDirectories: Bool
    private let usesLiveClock: Bool
    private let clockStart: Date
    let interruption: Interruption?
    /// Called before each step, outside any other call to it: lets a test act as another writer
    /// at an exact point of an operation. Its own steps are recorded as usual.
    var beforeStep: ((Step) -> Void)?
    /// Called when a file is created, with the step's index and the path, and after each write,
    /// with the file's contents so far: lets a test tell which step wrote what.
    var didCreateFile: ((_ step: Int, _ path: String) -> Void)?
    var didWrite: ((_ step: Int, _ path: String, _ contents: Data) -> Void)?
    private var firstFault: String?
    /// Where and how the first disturbance was thrown (`processGone`, `injected`, or the error of
    /// a failing volume), or nil while none was: until then the run has gone exactly as an
    /// undisturbed one. Two runs that agree on this went the same way after it too: after a crash
    /// every call fails alike, whether the power then goes or not, and a volume that fails from
    /// some step on fails every later call of the same kind.
    var fault: String? { lock.withLock { firstFault } }

    private func noteFault() {
        guard firstFault == nil else { return }
        let kind = switch interruption {
        case .processDeath, .powerLoss: "crash"
        case .failure: "failure"
        case .diskFull: "diskFull"
        case .ioError: "ioError"
        case .directoryFlushFailure: "directoryFlushFailure"
        case nil: "none"
        }
        firstFault = "\(kind) at #\(stepsTaken.count - (crashed ? 0 : 1))"
    }

    var steps: [Step] { lock.withLock { stepsTaken } }
    var hasCrashed: Bool { lock.withLock { crashed } }

    init(_ snapshot: Snapshot? = nil, interruption: Interruption? = nil) {
        live = snapshot?.live ?? Volume()
        durable = snapshot?.durable ?? Volume()
        pending = snapshot?.pending ?? []
        nextInode = snapshot?.nextInode ?? 1
        flushesDirectories = snapshot?.flushesDirectories ?? true
        usesLiveClock = snapshot?.usesLiveClock ?? false
        clockStart = usesLiveClock ? Date() : Date(timeIntervalSince1970: 1_000_000)
        self.interruption = interruption
    }

    /// The live state, with what is and is not yet durable.
    var snapshot: Snapshot {
        lock.withLock { makeSnapshot(live: live, durable: durable, pending: pending) }
    }

    private func makeSnapshot(live: Volume, durable: Volume, pending: [Operation]) -> Snapshot {
        Snapshot(
            live: live, durable: durable, pending: pending, nextInode: nextInode,
            flushesDirectories: flushesDirectories, usesLiveClock: usesLiveClock
        )
    }

    /// What a relaunched process can find. After a power loss: every state the medium can be in
    /// (see "Durability"). Otherwise: the live state, one entry.
    var restartedStates: [Snapshot] {
        if case .powerLoss = interruption, hasCrashed { return powerLossStates }
        return [snapshot]
    }

    /// Every state the medium can be in if the power goes now.
    var powerLossStates: [Snapshot] {
        lock.withLock {
            var groups: [[Operation]] = [[]]
            for operation in pending {
                if operation == .barrier { groups.append([]) } else { groups[groups.count - 1].append(operation) }
            }
            var volumes: [Volume] = []
            var complete = durable
            for group in groups {
                // Any subset of this group, on top of every group before it.
                let count = min(group.count, 12)
                for mask in 0..<(1 << count) {
                    var volume = complete
                    for (index, operation) in group.prefix(count).enumerated() where mask & (1 << index) != 0 {
                        volume.apply(operation)
                    }
                    if !volumes.contains(volume) { volumes.append(volume) }
                }
                for operation in group { complete.apply(operation) }
            }
            if !volumes.contains(complete) { volumes.append(complete) }
            return volumes.map { makeSnapshot(live: $0, durable: $0, pending: []) }
        }
    }

    // MARK: - Test conveniences

    /// Every file in `directory` and its contents, hidden files included.
    func files(in directory: URL) -> [String: Data] {
        lock.withLock {
            (live.directories[Self.key(directory)]?.entries ?? [:]).compactMapValues { live.inodes[$0]?.contents }
        }
    }

    func permissions(at url: URL) -> mode_t? {
        lock.withLock {
            let key = Self.key(url)
            if let directory = live.directories[key] { return directory.permissions }
            return live.inodeID(at: key).flatMap { live.inodes[$0]?.permissions }
        }
    }

    /// Makes `lstat` of `url` fail with `code` (`EIO`, `EACCES`, …) from now on, the way a dying
    /// disk or a network volume can, while the entry itself stays: `linkStatus` then reports
    /// nothing, as the real one does, and `entryStatus` throws. Not a step.
    func failStatus(at url: URL, with code: Int32) {
        lock.withLock { statusFailures[Self.key(url)] = code }
    }

    /// Takes a file away as if it had been removed and flushed long ago (another Mac, a sync
    /// service): not a step of the run.
    func evict(_ url: URL) {
        lock.withLock {
            let operation = Operation.remove(Self.key(url))
            live.apply(operation)
            durable.apply(operation)
        }
    }

    /// Puts a file in place as if it had been written and flushed long ago.
    func seed(_ data: Data, at url: URL) {
        lock.withLock {
            let key = Self.key(url)
            let id = nextInode
            nextInode += 1
            let operations: [Operation] = [
                .createDirectory(parent(of: key), 0o700),
                .remove(key),
                .createFile(key, id, 0o600, Date(timeIntervalSince1970: 0)),
                .contents(id, data, Date(timeIntervalSince1970: 0)),
            ]
            for operation in operations {
                live.apply(operation)
                durable.apply(operation)
            }
        }
    }

    // MARK: - Reads

    func fileExists(at url: URL) -> Bool {
        lock.withLock {
            guard !crashed else { return false }
            let key = Self.key(url)
            return live.directories[key] != nil || live.inodeID(at: key) != nil
        }
    }

    func isDirectory(at url: URL) -> Bool {
        lock.withLock { !crashed && live.directories[Self.key(url)] != nil }
    }

    func linkStatus(at url: URL) -> VaultFileStatus? {
        (try? entryStatus(at: url)) ?? nil
    }

    func entryStatus(at url: URL) throws -> VaultFileStatus? {
        try lock.withLock {
            guard !crashed else { return nil }
            let key = Self.key(url)
            if let code = statusFailures[key] { throw Self.posix(code) }
            if let directory = live.directories[key] {
                return VaultFileStatus(
                    identity: VaultFileIdentity(device: 1, inode: UInt64(UInt(bitPattern: key.hashValue))),
                    kind: .directory,
                    permissions: directory.permissions,
                    linkCount: 2,
                    size: 0,
                    modified: nil
                )
            }
            guard let id = live.inodeID(at: key) else { return nil }
            return status(ofInode: id)
        }
    }

    func modificationDate(at url: URL) -> Date? {
        linkStatus(at: url)?.modified
    }

    func contentsOfDirectory(at url: URL) throws -> [String] {
        try lock.withLock {
            let key = Self.key(url)
            try step(.list, key)
            defer { finish() }
            guard let directory = live.directories[key] else { throw Self.posix(ENOENT) }
            let subdirectories = live.directories.keys.filter { $0 != key && parent(of: $0) == key }.map(name(of:))
            return (Array(directory.entries.keys) + subdirectories).sorted()
        }
    }

    func readData(at url: URL, upToCount count: Int) throws -> Data {
        try lock.withLock {
            let key = Self.key(url)
            try step(.read, key)
            defer { finish() }
            guard let id = live.inodeID(at: key) else {
                throw Self.posix(live.directories[key] == nil ? ENOENT : EISDIR)
            }
            return live.inodes[id]!.contents.prefix(count)
        }
    }

    func status(of file: VaultFileHandle) throws -> VaultFileStatus {
        try lock.withLock {
            try requireAlive()
            guard live.inodes[Int(file.descriptor)] != nil else { throw Self.posix(EBADF) }
            return status(ofInode: Int(file.descriptor))
        }
    }

    func close(_ file: VaultFileHandle) {}

    // MARK: - Steps

    func createDirectory(at url: URL, permissions: mode_t) throws {
        try lock.withLock {
            let key = Self.key(url)
            try step(.createDirectory, key)
            if live.directories[key] != nil { return finish() }
            if live.inodeID(at: key) != nil { throw Self.posix(EEXIST) }
            record(.createDirectory(key, permissions))
            finish()
        }
    }

    func setPermissions(_ permissions: mode_t, at url: URL) throws {
        try lock.withLock {
            let key = Self.key(url)
            try step(.setPermissions, key)
            guard live.directories[key] != nil || live.inodeID(at: key) != nil else { throw Self.posix(ENOENT) }
            record(.setPermissions(key, permissions))
            finish()
        }
    }

    func createFile(at url: URL, permissions: mode_t) throws -> VaultFileHandle {
        try lock.withLock {
            let key = Self.key(url)
            try step(.createFile, key, allocates: true)
            guard live.directories[parent(of: key)] != nil else { throw Self.posix(ENOENT) }
            guard live.directories[key] == nil, live.inodeID(at: key) == nil else { throw Self.posix(EEXIST) }
            let id = nextInode
            nextInode += 1
            record(.createFile(key, id, permissions, clock))
            didCreateFile?(stepsTaken.count - 1, key)
            finish()
            return VaultFileHandle(descriptor: Int32(id), url: url)
        }
    }

    func write(_ data: Data, to file: VaultFileHandle) throws {
        try lock.withLock {
            let id = Int(file.descriptor)
            try step(.write, Self.key(file.url), allocates: true)
            guard live.inodes[id] != nil else { throw Self.posix(EBADF) }
            // Not recorded: unflushed writes never reach the medium in this model.
            live.inodes[id]!.contents.append(data)
            live.inodes[id]!.modified = clock
            didWrite?(stepsTaken.count - 1, Self.key(file.url), live.inodes[id]!.contents)
            finish()
        }
    }

    func synchronize(_ file: VaultFileHandle, _ level: VaultSyncLevel) throws {
        try lock.withLock {
            let id = Int(file.descriptor)
            try step(.synchronizeFile, Self.key(file.url))
            guard let inode = live.inodes[id] else { throw Self.posix(EBADF) }
            pending.append(.contents(id, inode.contents, inode.modified))
            pending.append(.barrier)
            finish()
        }
    }

    func rename(_ source: URL, to destination: URL) throws {
        try lock.withLock {
            try step(.rename, Self.key(source), Self.key(destination))
            try move(Self.key(source), to: Self.key(destination))
            finish()
        }
    }

    func renameExclusively(_ source: URL, to destination: URL) throws {
        try lock.withLock {
            let target = Self.key(destination)
            try step(.renameExclusively, Self.key(source), target)
            guard live.directories[target] == nil, live.inodeID(at: target) == nil else { throw Self.posix(EEXIST) }
            try move(Self.key(source), to: target)
            finish()
        }
    }

    @discardableResult
    func synchronizeDirectory(at url: URL, _ level: VaultSyncLevel) throws -> Bool {
        try lock.withLock {
            let key = Self.key(url)
            try step(.synchronizeDirectory, key, flushesDirectory: true)
            guard live.directories[key] != nil else { throw Self.posix(ENOENT) }
            guard flushesDirectories else {
                finish()
                return false
            }
            switch level {
            case .barrier:
                pending.append(.barrier)
            case .full:
                for operation in pending { durable.apply(operation) }
                pending = []
            }
            finish()
            return true
        }
    }

    func removeItem(at url: URL) throws {
        try lock.withLock {
            let key = Self.key(url)
            try step(.remove, key)
            guard live.directories[key] != nil || live.inodeID(at: key) != nil else { throw Self.posix(ENOENT) }
            record(.remove(key))
            finish()
        }
    }

    // MARK: - Internals

    /// One second per step, from a fixed day in 1970 or, with the live clock, from when this file
    /// system was built.
    private var clock: Date { clockStart.addingTimeInterval(TimeInterval(stepsTaken.count)) }

    private func requireAlive() throws {
        if crashed {
            noteFault()
            throw Fault.processGone
        }
    }

    private func record(_ operation: Operation) {
        live.apply(operation)
        pending.append(operation)
    }

    private func step(
        _ kind: StepKind,
        _ path: String,
        _ destination: String? = nil,
        allocates: Bool = false,
        flushesDirectory: Bool = false
    ) throws {
        try requireAlive()
        if let beforeStep, !inHook {
            inHook = true
            beforeStep(Step(index: stepsTaken.count, kind: kind, path: path, destination: destination))
            inHook = false
        }
        let index = stepsTaken.count
        stepsTaken.append(Step(index: index, kind: kind, path: path, destination: destination))
        let fault: Error? = switch interruption {
        case .failure(atStep: index): Fault.injected
        case let .diskFull(fromStep) where index >= fromStep && allocates: Self.posix(ENOSPC)
        case let .ioError(fromStep) where index >= fromStep: Self.posix(EIO)
        case let .directoryFlushFailure(fromStep) where index >= fromStep && flushesDirectory: Self.posix(EIO)
        default: nil
        }
        if let fault {
            noteFault()
            throw fault
        }
    }

    /// Called once a step has taken effect. Stops the simulated process if this was the step a
    /// crash targets.
    private func finish() {
        let index = stepsTaken.count - 1
        switch interruption {
        case let .processDeath(afterStep) where afterStep == index,
             let .powerLoss(afterStep) where afterStep == index:
            crashed = true
        default:
            break
        }
    }

    private func move(_ source: String, to destination: String) throws {
        guard live.inodeID(at: source) != nil else { throw Self.posix(ENOENT) }
        guard live.directories[parent(of: destination)] != nil else { throw Self.posix(ENOENT) }
        if live.directories[destination] != nil { throw Self.posix(EISDIR) }
        record(.rename(source, destination))
    }

    private func status(ofInode id: Int) -> VaultFileStatus {
        let inode = live.inodes[id]!
        return VaultFileStatus(
            identity: VaultFileIdentity(device: 1, inode: UInt64(id)),
            kind: .regularFile,
            permissions: inode.permissions,
            linkCount: live.linkCount(of: id),
            size: inode.contents.count,
            modified: inode.modified
        )
    }

    private static func key(_ url: URL) -> String {
        let path = url.standardizedFileURL.path
        return path.count > 1 && path.hasSuffix("/") ? String(path.dropLast()) : path
    }

    private static func posix(_ code: Int32) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
}

private func parent(of path: String) -> String {
    let parent = (path as NSString).deletingLastPathComponent
    return parent.isEmpty ? "/" : parent
}

private func name(of path: String) -> String {
    (path as NSString).lastPathComponent
}
