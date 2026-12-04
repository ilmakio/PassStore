import Darwin
import Foundation
@testable import PassStore

/// An in-memory `VaultFileSystem` that can be interrupted after any step.
///
/// Every mutating call is one numbered, named step. A run can be stopped in three ways:
///
/// - **process death** after step *i*: step *i* happens, nothing after it does. Everything the
///   kernel had accepted stays, synced or not.
/// - **power loss** after step *i*: as above, and then everything that was never flushed is
///   lost. File contents survive only as of their last `synchronizeFile`; directory entries
///   (files renamed in or removed, directories created) only as of the last
///   `synchronizeDirectory` of the directory holding them. A file whose name survived but whose
///   contents never reached the disk comes back empty.
/// - **failure** at step *i*: step *i* throws without doing anything and the run carries on, so
///   the caller's own error handling is exercised.
///
/// After an interruption, `restartedState` is what a relaunched process finds; build a fresh
/// file system from it and open the folder with a fresh store.
///
/// The model is deliberately pessimistic about what survives a power cut and does not try to be
/// more precise than that: a flush of a file does not make its name durable, and a directory flush
/// covers that directory's own entries only. It does not model torn writes inside one file.
@MainActor
final class SimulatedVaultFileSystem: VaultFileSystem {

    // MARK: - Steps

    enum StepKind: String, CaseIterable {
        case createDirectory, setPermissions, createFile, write, synchronizeFile
        case rename, renameExclusively, synchronizeDirectory, remove
    }

    /// One mutating call, as recorded in a run. Temporary file names are reduced to
    /// `.vault.package.*.tmp`, so the same operation records the same steps every time.
    struct Step: Hashable, CustomStringConvertible {
        let index: Int
        let kind: StepKind
        let path: String
        let destination: String?

        /// `rename .vault.package.*.tmp → vault.package`
        var name: String {
            let source = Self.displayName(path)
            if let destination { return "\(kind.rawValue) \(source) → \(Self.displayName(destination))" }
            return "\(kind.rawValue) \(source)"
        }

        var description: String { "#\(index) \(name)" }

        private static func displayName(_ path: String) -> String {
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

    enum Interruption: Equatable {
        case processDeath(afterStep: Int)
        case powerLoss(afterStep: Int)
        case failure(atStep: Int)
    }

    enum Fault: Error, Equatable {
        /// Thrown by a step a `.failure` interruption targets.
        case injected
        /// Thrown by every call once the simulated process has died.
        case processGone
    }

    private(set) var steps: [Step] = []
    let interruption: Interruption?
    private(set) var hasCrashed = false

    // MARK: - State

    fileprivate final class Inode {
        var contents: Data
        /// Contents as of the last flush; nil if the file was never flushed.
        var durableContents: Data?
        var permissions: mode_t
        var modified: Date

        init(contents: Data, durableContents: Data?, permissions: mode_t, modified: Date) {
            self.contents = contents
            self.durableContents = durableContents
            self.permissions = permissions
            self.modified = modified
        }
    }

    fileprivate struct Directory {
        var entries: [String: Inode] = [:]
        var durableEntries: [String: Inode] = [:]
        var permissions: mode_t
        /// False until the parent directory is flushed after this one was created.
        var isDurable: Bool
    }

    /// A frozen copy of the whole file system, from which any number of runs can start.
    struct Snapshot {
        fileprivate let directories: [String: Directory]
    }

    private var directories: [String: Directory]

    init(_ snapshot: Snapshot? = nil, interruption: Interruption? = nil) {
        self.directories = snapshot.map { Self.copy($0.directories, losingUnsyncedState: false) } ?? [:]
        self.interruption = interruption
        if directories["/"] == nil {
            directories["/"] = Directory(permissions: 0o755, isDurable: true)
        }
    }

    /// What a relaunched process finds: everything after a process death, only what was flushed
    /// after a power loss, and the live state otherwise.
    var restartedState: Snapshot {
        if case .powerLoss = interruption, hasCrashed {
            return Snapshot(directories: Self.copy(directories, losingUnsyncedState: true))
        }
        return Snapshot(directories: Self.copy(directories, losingUnsyncedState: false))
    }

    /// The live state, for a run that was not interrupted.
    var snapshot: Snapshot { Snapshot(directories: Self.copy(directories, losingUnsyncedState: false)) }

    // MARK: - Test conveniences

    /// Every file in `directory` and its contents, hidden files included.
    func files(in directory: URL) -> [String: Data] {
        (directories[Self.key(directory)]?.entries ?? [:]).mapValues(\.contents)
    }

    func permissions(at url: URL) -> mode_t? {
        if let directory = directories[Self.key(url)] { return directory.permissions }
        return inode(at: url)?.permissions
    }

    /// Puts a file in place as if it had been written and flushed long ago.
    func seed(_ data: Data, at url: URL) {
        let parent = Self.key(url.deletingLastPathComponent())
        if directories[parent] == nil { makeDirectories(parent, permissions: 0o700, durable: true) }
        let inode = Inode(contents: data, durableContents: data, permissions: 0o600, modified: Date(timeIntervalSince1970: 0))
        directories[parent]!.entries[url.lastPathComponent] = inode
        directories[parent]!.durableEntries[url.lastPathComponent] = inode
    }

    // MARK: - Reads

    func fileExists(at url: URL) -> Bool {
        guard !hasCrashed else { return false }
        return directories[Self.key(url)] != nil || inode(at: url) != nil
    }

    func isDirectory(at url: URL) -> Bool {
        guard !hasCrashed else { return false }
        return directories[Self.key(url)] != nil
    }

    func modificationDate(at url: URL) -> Date? {
        guard !hasCrashed else { return nil }
        return inode(at: url)?.modified
    }

    func contentsOfDirectory(at url: URL) throws -> [String] {
        try requireAlive()
        let key = Self.key(url)
        guard let directory = directories[key] else { throw Self.posix(ENOENT) }
        let subdirectories = directories.keys.filter { Self.parent(of: $0) == key && $0 != key }.map { Self.name(of: $0) }
        return (Array(directory.entries.keys) + subdirectories).sorted()
    }

    func readData(at url: URL, upToCount count: Int) throws -> Data {
        try requireAlive()
        guard let inode = inode(at: url) else {
            throw Self.posix(directories[Self.key(url)] == nil ? ENOENT : EISDIR)
        }
        return inode.contents.prefix(count)
    }

    // MARK: - Steps

    func createDirectory(at url: URL, permissions: mode_t) throws {
        try step(.createDirectory, url)
        let key = Self.key(url)
        if directories[key] != nil { return finish() }
        if inode(at: url) != nil { throw Self.posix(EEXIST) }
        makeDirectories(key, permissions: permissions, durable: false)
        finish()
    }

    func setPermissions(_ permissions: mode_t, at url: URL) throws {
        try step(.setPermissions, url)
        let key = Self.key(url)
        if directories[key] != nil {
            directories[key]!.permissions = permissions
        } else if let inode = inode(at: url) {
            inode.permissions = permissions
        } else {
            throw Self.posix(ENOENT)
        }
        finish()
    }

    func createFile(at url: URL, permissions: mode_t) throws {
        try step(.createFile, url)
        let parent = Self.key(url.deletingLastPathComponent())
        guard directories[parent] != nil else { throw Self.posix(ENOENT) }
        guard !fileExists(at: url) else { throw Self.posix(EEXIST) }
        directories[parent]!.entries[url.lastPathComponent] = Inode(
            contents: Data(),
            durableContents: nil,
            permissions: permissions,
            modified: clock
        )
        finish()
    }

    func write(_ data: Data, toFileAt url: URL) throws {
        try step(.write, url)
        guard let inode = inode(at: url) else { throw Self.posix(ENOENT) }
        inode.contents = data
        inode.modified = clock
        finish()
    }

    func synchronizeFile(at url: URL) throws {
        try step(.synchronizeFile, url)
        guard let inode = inode(at: url) else { throw Self.posix(ENOENT) }
        inode.durableContents = inode.contents
        finish()
    }

    func rename(_ source: URL, to destination: URL) throws {
        try step(.rename, source, destination)
        try move(source, to: destination)
        finish()
    }

    func renameExclusively(_ source: URL, to destination: URL) throws {
        try step(.renameExclusively, source, destination)
        guard !fileExists(at: destination) else { throw Self.posix(EEXIST) }
        try move(source, to: destination)
        finish()
    }

    func synchronizeDirectory(at url: URL) throws {
        try step(.synchronizeDirectory, url)
        let key = Self.key(url)
        guard directories[key] != nil else { throw Self.posix(ENOENT) }
        directories[key]!.durableEntries = directories[key]!.entries
        for child in directories.keys where Self.parent(of: child) == key && child != key {
            directories[child]!.isDurable = true
        }
        finish()
    }

    func removeItem(at url: URL) throws {
        try step(.remove, url)
        let key = Self.key(url)
        if directories[key] != nil {
            for path in directories.keys where path == key || path.hasPrefix(key + "/") {
                directories[path] = nil
            }
        } else {
            let parent = Self.key(url.deletingLastPathComponent())
            guard directories[parent]?.entries[url.lastPathComponent] != nil else { throw Self.posix(ENOENT) }
            directories[parent]!.entries[url.lastPathComponent] = nil
        }
        finish()
    }

    // MARK: - Internals

    /// A deterministic clock: one second per step.
    private var clock: Date { Date(timeIntervalSince1970: TimeInterval(1_000_000 + steps.count)) }

    private func requireAlive() throws {
        if hasCrashed { throw Fault.processGone }
    }

    private func step(_ kind: StepKind, _ url: URL, _ destination: URL? = nil) throws {
        try requireAlive()
        let index = steps.count
        steps.append(Step(index: index, kind: kind, path: Self.key(url), destination: destination.map(Self.key)))
        if interruption == .failure(atStep: index) {
            throw Fault.injected
        }
    }

    /// Called once a step has taken effect. Stops the simulated process if this was the step a
    /// crash targets.
    private func finish() {
        let index = steps.count - 1
        switch interruption {
        case let .processDeath(afterStep) where afterStep == index,
             let .powerLoss(afterStep) where afterStep == index:
            hasCrashed = true
        default:
            break
        }
    }

    private func move(_ source: URL, to destination: URL) throws {
        let sourceParent = Self.key(source.deletingLastPathComponent())
        let destinationParent = Self.key(destination.deletingLastPathComponent())
        guard let inode = directories[sourceParent]?.entries[source.lastPathComponent] else {
            throw Self.posix(ENOENT)
        }
        guard directories[destinationParent] != nil else { throw Self.posix(ENOENT) }
        if directories[Self.key(destination)] != nil { throw Self.posix(EISDIR) }
        directories[sourceParent]!.entries[source.lastPathComponent] = nil
        directories[destinationParent]!.entries[destination.lastPathComponent] = inode
    }

    private func inode(at url: URL) -> Inode? {
        directories[Self.key(url.deletingLastPathComponent())]?.entries[url.lastPathComponent]
    }

    private func makeDirectories(_ key: String, permissions: mode_t, durable: Bool) {
        var missing: [String] = []
        var cursor = key
        while directories[cursor] == nil {
            missing.append(cursor)
            cursor = Self.parent(of: cursor)
        }
        for path in missing.reversed() {
            directories[path] = Directory(permissions: permissions, isDurable: durable)
        }
    }

    private static func copy(_ source: [String: Directory], losingUnsyncedState: Bool) -> [String: Directory] {
        var copies: [ObjectIdentifier: Inode] = [:]
        func copied(_ inode: Inode) -> Inode {
            if let existing = copies[ObjectIdentifier(inode)] { return existing }
            let contents = losingUnsyncedState ? (inode.durableContents ?? Data()) : inode.contents
            let copy = Inode(
                contents: contents,
                durableContents: losingUnsyncedState ? contents : inode.durableContents,
                permissions: inode.permissions,
                modified: inode.modified
            )
            copies[ObjectIdentifier(inode)] = copy
            return copy
        }
        var result: [String: Directory] = [:]
        for (path, directory) in source {
            if losingUnsyncedState, !isDurable(path, in: source) { continue }
            let entries = losingUnsyncedState ? directory.durableEntries : directory.entries
            var copy = Directory(permissions: directory.permissions, isDurable: true)
            copy.entries = entries.mapValues(copied)
            copy.durableEntries = directory.durableEntries.mapValues(copied)
            copy.isDurable = losingUnsyncedState ? true : directory.isDurable
            result[path] = copy
        }
        return result
    }

    /// A directory survives a power cut only if it and every directory above it had been made
    /// durable.
    private static func isDurable(_ path: String, in directories: [String: Directory]) -> Bool {
        var cursor = path
        while cursor != "/" {
            guard let directory = directories[cursor], directory.isDurable else { return false }
            cursor = parent(of: cursor)
        }
        return true
    }

    private static func key(_ url: URL) -> String {
        let path = url.standardizedFileURL.path
        return path.count > 1 && path.hasSuffix("/") ? String(path.dropLast()) : path
    }

    private static func parent(of path: String) -> String {
        let parent = (path as NSString).deletingLastPathComponent
        return parent.isEmpty ? "/" : parent
    }

    private static func name(of path: String) -> String {
        (path as NSString).lastPathComponent
    }

    private static func posix(_ code: Int32) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code))
    }
}
