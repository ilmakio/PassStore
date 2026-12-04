import Darwin
import Foundation
import Testing
@testable import PassStore

private enum DurableWriteTestFailure: Error { case expected }

/// The real file system under the durable write: modes, atomic replacement, what happens when a
/// flush fails, which flush errors fall back, the order of the calls, and temporary files that
/// someone else links or swaps. Every test works in its own temporary folder.
@MainActor
struct DurableVaultWriteTests {

    private static func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-durable-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func mode(_ url: URL) throws -> Int {
        let attributes = try FileManager.default.attributesOfItem(atPath: url.path)
        return ((attributes[.posixPermissions] as? NSNumber)?.intValue ?? -1) & 0o777
    }

    private static func contents(_ directory: URL) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
    }

    // MARK: - writeDurably

    @Test func writesAnOwnerOnlyFileAndLeavesNoTemporaryFile() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")

        try PosixVaultFileSystem().writeDurably(Data("first".utf8), to: target)

        #expect(try Data(contentsOf: target) == Data("first".utf8))
        #expect(try Self.mode(target) == 0o600)
        #expect(try Self.contents(directory) == ["vault.package"])
    }

    @Test func replacesAnExistingFileWholeAndTightensItsMode() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        try Data("an older and much longer package".utf8).write(to: target)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: target.path)

        try PosixVaultFileSystem().writeDurably(Data("new".utf8), to: target)

        #expect(try Data(contentsOf: target) == Data("new".utf8))
        #expect(try Self.mode(target) == 0o600)
        #expect(try Self.contents(directory) == ["vault.package"])
    }

    @Test func aFailedRenameLeavesTheDestinationAndNoTemporaryFile() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        // A non-empty directory in the way makes rename(2) fail.
        let target = directory.appendingPathComponent("vault.enc")
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false)
        try Data("kept".utf8).write(to: target.appendingPathComponent("inside"))

        #expect(throws: (any Error).self) {
            try PosixVaultFileSystem().writeDurably(Data("new".utf8), to: target)
        }
        #expect(try Self.contents(directory) == ["vault.enc"])
        #expect(try Data(contentsOf: target.appendingPathComponent("inside")) == Data("kept".utf8))
    }

    @Test func aFailedFlushOfTheFileFailsTheWriteBeforeTheRename() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        try Data("previous".utf8).write(to: target)
        let fileSystem = RecordingFileSystem()
        fileSystem.failFileFlush = true

        #expect(throws: DurableWriteTestFailure.self) {
            try fileSystem.writeDurably(Data("new".utf8), to: target)
        }
        #expect(try Data(contentsOf: target) == Data("previous".utf8))
        #expect(try Self.contents(directory) == ["vault.package"])
        #expect(!fileSystem.calls.contains { $0.hasPrefix("rename") })
    }

    /// The rename has already happened, so the write has succeeded; a folder that cannot be
    /// flushed must not turn that into a reported failure.
    @Test func aFailedFlushOfTheFolderDoesNotFailTheWrite() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        let fileSystem = RecordingFileSystem()
        fileSystem.failDirectoryFlush = true

        try fileSystem.writeDurably(Data("new".utf8), to: target)

        #expect(try Data(contentsOf: target) == Data("new".utf8))
        #expect(fileSystem.calls.last == "synchronizeDirectory \(directory.lastPathComponent) full")
    }

    @Test func flushesTheFileWithABarrierBeforeTheRenameAndTheFolderFullyAfterIt() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileSystem = RecordingFileSystem()

        try fileSystem.writeDurably(Data("new".utf8), to: directory.appendingPathComponent("vault.package"))

        #expect(fileSystem.calls == [
            "createFile .vault.package.*.tmp",
            "write .vault.package.*.tmp",
            "synchronizeFile .vault.package.*.tmp barrier",
            "rename .vault.package.*.tmp → vault.package",
            "synchronizeDirectory \(directory.lastPathComponent) full",
        ])
    }

    @Test func removalsAreFlushedAndEveryFileIsTriedEvenAfterAFailure() throws {
        let directory = try Self.temporaryDirectory()
        let stuck = directory.appendingPathComponent("vault.meta")
        defer {
            try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: stuck.path)
            try? FileManager.default.removeItem(at: directory)
        }
        for name in ["vault.meta", "vault.enc"] {
            try Data(name.utf8).write(to: directory.appendingPathComponent(name))
        }
        try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: stuck.path)
        let fileSystem = RecordingFileSystem()

        #expect(throws: (any Error).self) {
            try fileSystem.removeDurably([stuck, directory.appendingPathComponent("vault.enc"), directory.appendingPathComponent("absent")])
        }
        #expect(try Self.contents(directory) == ["vault.meta"])
        #expect(fileSystem.calls.last == "synchronizeDirectory \(directory.lastPathComponent) full")
    }

    // MARK: - Someone else in the folder

    /// A second link added to the temporary file between its creation and its rename: whoever
    /// made it could reach the vault through it, so the file is not used.
    @Test func aTemporaryFileThatGainedASecondLinkIsNotRenamedIntoPlace() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        try Data("previous".utf8).write(to: target)
        let fileSystem = LinkingFileSystem(attack: .addLink(directory.appendingPathComponent("watcher")))

        #expect(throws: VaultFileSystemError.temporaryFileChanged) {
            try fileSystem.writeDurably(Data("new".utf8), to: target)
        }
        #expect(try Data(contentsOf: target) == Data("previous".utf8))
        #expect(!(try Self.contents(directory)).contains { $0.hasSuffix(".tmp") })
    }

    /// The temporary file's name swapped for a hard link to another file of the owner's between
    /// creation and write. The write goes to the file this process created, never to that one,
    /// and the swapped name is not renamed over the vault.
    @Test func aTemporaryFileSwappedForALinkToAnotherFileWritesNeitherTheOtherFileNorTheVault() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        try Data("previous".utf8).write(to: target)
        let victim = directory.appendingPathComponent("someone-elses-file")
        try Data("untouched".utf8).write(to: victim)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: victim.path)
        let fileSystem = LinkingFileSystem(attack: .replaceWithLink(to: victim))

        #expect(throws: VaultFileSystemError.temporaryFileChanged) {
            try fileSystem.writeDurably(Data("new".utf8), to: target)
        }
        #expect(try Data(contentsOf: victim) == Data("untouched".utf8))
        #expect(try Self.mode(victim) == 0o644)
        #expect(try Data(contentsOf: target) == Data("previous".utf8))
        let info = try #require(PosixVaultFileSystem().linkStatus(at: target))
        #expect(info.linkCount == 1)
    }

    /// exFAT, FAT and many network shares keep no Unix permissions and report a fixed mode
    /// (0700 on an exFAT volume here) whatever the file was created with. That must not be
    /// mistaken for a tampered file, or a vault on such a volume could never be saved.
    @Test func aVolumeWithoutPermissionsCanStillBeWrittenTo() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")

        try FixedModeFileSystem().writeDurably(Data("new".utf8), to: target)

        #expect(try Data(contentsOf: target) == Data("new".utf8))
    }

    /// The temporary file's name taken over by another file between the check and the rename:
    /// the rename then puts that file in place. The save fails loudly instead of reporting
    /// someone else's file as the vault.
    @Test func aTemporaryFileSwappedRightBeforeItsRenameFailsTheSaveLoudly() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")

        #expect(throws: VaultFileSystemError.replacedDuringRename("vault.package")) {
            try SwappingFileSystem().writeDurably(Data("new".utf8), to: target)
        }
    }

    // MARK: - Housekeeping

    /// Leftovers of interrupted writes go at unlock, but only once they are stale: a fresh one may
    /// be another PassStore's save in progress on the same folder.
    @Test func housekeepingRemovesOnlyStaleTemporaryFiles() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let stale = directory.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        let fresh = directory.appendingPathComponent(".vault.package.\(UUID().uuidString).tmp")
        try Data("left by a crash".utf8).write(to: stale)
        try Data("someone else's write in progress".utf8).write(to: fresh)
        try FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -3_600)], ofItemAtPath: stale.path)

        FileEncryptedVaultStore(baseDirectory: directory, managedDirectory: directory).tidyAfterOpening()

        #expect(!FileManager.default.fileExists(atPath: stale.path))
        #expect(FileManager.default.fileExists(atPath: fresh.path))
    }

    // MARK: - The primitives

    @Test func createFileRefusesAnExistingFileAndIgnoresTheUmask() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("file")
        let fileSystem = PosixVaultFileSystem()

        let file = try fileSystem.createFile(at: url, permissions: 0o600)
        fileSystem.close(file)
        #expect(try Self.mode(url) == 0o600)
        #expect(throws: (any Error).self) { _ = try fileSystem.createFile(at: url, permissions: 0o600) }
    }

    @Test func createFileRefusesASymbolicLink() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let victim = directory.appendingPathComponent("victim")
        let link = directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: victim)

        #expect(throws: (any Error).self) { _ = try PosixVaultFileSystem().createFile(at: link, permissions: 0o600) }
        #expect(!FileManager.default.fileExists(atPath: victim.path))
        #expect(PosixVaultFileSystem().linkStatus(at: link)?.kind == .symbolicLink)
    }

    @Test func exclusiveRenameRefusesAnExistingDestination() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let source = directory.appendingPathComponent("source")
        let destination = directory.appendingPathComponent("destination")
        try Data("source".utf8).write(to: source)
        try Data("existing".utf8).write(to: destination)
        let fileSystem = PosixVaultFileSystem()

        do {
            try fileSystem.renameExclusively(source, to: destination)
            Issue.record("The exclusive rename replaced an existing file")
        } catch let error as NSError {
            #expect(error.domain == NSPOSIXErrorDomain && error.code == Int(EEXIST))
        }
        #expect(try Data(contentsOf: destination) == Data("existing".utf8))

        try FileManager.default.removeItem(at: destination)
        try fileSystem.renameExclusively(source, to: destination)
        #expect(try Data(contentsOf: destination) == Data("source".utf8))
        #expect(!FileManager.default.fileExists(atPath: source.path))
    }

    @Test func filesAndFoldersCanBeFlushedAtEitherLevel() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileSystem = PosixVaultFileSystem()
        let file = try fileSystem.createFile(at: directory.appendingPathComponent("file"), permissions: 0o600)
        defer { fileSystem.close(file) }
        try fileSystem.write(Data("x".utf8), to: file)

        try fileSystem.synchronize(file, .barrier)
        try fileSystem.synchronize(file, .full)
        #expect(try fileSystem.synchronizeDirectory(at: directory, .barrier))
        #expect(try fileSystem.synchronizeDirectory(at: directory, .full))
    }

    // MARK: - Which flush errors fall back

    @Test func onlyAnUnsupportedFlushFallsBackToAWeakerOne() throws {
        for unsupported in [ENOTSUP, EINVAL, ENOTTY] {
            var tried: [Int32] = []
            let flushed = try PosixVaultFileSystem.flush(.barrier, control: { tried.append($0); return unsupported }, fsync: { 0 })
            #expect(flushed)
            #expect(tried == [F_BARRIERFSYNC, F_FULLFSYNC])
        }
        #expect(try !PosixVaultFileSystem.flush(.full, control: { _ in ENOTSUP }, fsync: { EINVAL }))
    }

    /// An I/O error or a full disk is the answer. `fsync` succeeding afterwards must not turn it
    /// into one — the file would then be renamed over the vault.
    @Test func aRealFlushErrorIsReportedAndNeverRetriedWithFsync() {
        for failure in [EIO, ENOSPC, EDQUOT, EROFS] {
            var fsyncCalled = false
            do {
                _ = try PosixVaultFileSystem.flush(.full, control: { _ in failure }, fsync: { fsyncCalled = true; return 0 })
                Issue.record("errno \(failure) was swallowed")
            } catch let error as NSError {
                #expect(error.domain == NSPOSIXErrorDomain && error.code == Int(failure))
            }
            #expect(!fsyncCalled)
        }
    }

    // MARK: - Through the store

    @Test func theStoreStillRefusesAnOversizedPackage() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let package = directory.appendingPathComponent("vault.package")
        FileManager.default.createFile(atPath: package.path, contents: nil)
        // Sparse: one byte over the limit without writing 256 MiB.
        let handle = try FileHandle(forWritingTo: package)
        try handle.truncate(atOffset: 256 * 1_024 * 1_024 + 1)
        try handle.close()

        #expect(throws: VaultCryptoError.vaultContentsTooLarge) {
            _ = try FileEncryptedVaultStore(baseDirectory: directory).loadMetadata()
        }
    }

    @Test func aSaveFlushesEveryFileAndTheFolderAndKeepsItOwnerOnly() throws {
        let parent = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: parent) }
        let directory = parent.appendingPathComponent("vault", isDirectory: true)
        let fileSystem = RecordingFileSystem()
        let store = FileEncryptedVaultStore(fileSystem: fileSystem, baseDirectory: directory, managedDirectory: directory)
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        let metadata = VaultMetadata(
            version: 1,
            wrappedVaultKey: try crypto.wrapVaultKey(crypto.generateVaultKey(), password: "a-master-password"),
            biometricUnlockEnabled: false,
            updatedAt: .now
        )
        let envelope = VaultEnvelope(version: 1, nonce: "", ciphertext: "", tag: "", createdAt: .now)

        try store.save(metadata: metadata, envelope: envelope)

        #expect(try Self.mode(directory) == 0o700)
        #expect(try Self.contents(directory) == ["vault.enc", "vault.meta", "vault.package"])
        for name in try Self.contents(directory) {
            #expect(try Self.mode(directory.appendingPathComponent(name)) == 0o600)
            #expect(fileSystem.calls.contains("synchronizeFile .\(name).*.tmp barrier"))
            #expect(fileSystem.calls.contains("rename .\(name).*.tmp → \(name)"))
        }
        // The new folder's own entry is flushed into its parent, so it survives a power cut too.
        #expect(fileSystem.calls.contains("synchronizeDirectory \(parent.lastPathComponent) full"))
        #expect(fileSystem.calls.last == "synchronizeDirectory vault full")
        #expect(fileSystem.calls.filter { $0.hasSuffix(" full") && $0.hasPrefix("synchronizeDirectory vault") }.count == 1)
    }
}

/// The real file system, recording the steps of a write and optionally failing a flush.
private class RecordingFileSystem: PosixVaultFileSystem, @unchecked Sendable {
    var calls: [String] = []
    var failFileFlush = false
    var failDirectoryFlush = false

    static func display(_ url: URL) -> String {
        let name = url.lastPathComponent
        guard name.hasSuffix(".tmp"), let range = name.range(
            of: #"\.[0-9A-F-]{36}\.tmp$"#,
            options: .regularExpression
        ) else { return name }
        return name.replacingCharacters(in: range, with: ".*.tmp")
    }

    override func createFile(at url: URL, permissions: mode_t) throws -> VaultFileHandle {
        calls.append("createFile \(Self.display(url))")
        return try super.createFile(at: url, permissions: permissions)
    }

    override func write(_ data: Data, to file: VaultFileHandle) throws {
        calls.append("write \(Self.display(file.url))")
        try super.write(data, to: file)
    }

    override func synchronize(_ file: VaultFileHandle, _ level: VaultSyncLevel) throws {
        calls.append("synchronizeFile \(Self.display(file.url)) \(level)")
        if failFileFlush { throw DurableWriteTestFailure.expected }
        try super.synchronize(file, level)
    }

    override func rename(_ source: URL, to destination: URL) throws {
        calls.append("rename \(Self.display(source)) → \(Self.display(destination))")
        try super.rename(source, to: destination)
    }

    override func synchronizeDirectory(at url: URL, _ level: VaultSyncLevel) throws -> Bool {
        calls.append("synchronizeDirectory \(Self.display(url)) \(level)")
        if failDirectoryFlush { throw DurableWriteTestFailure.expected }
        return try super.synchronizeDirectory(at: url, level)
    }

    override func removeItem(at url: URL) throws {
        calls.append("remove \(Self.display(url))")
        try super.removeItem(at: url)
    }
}

/// Plays someone else with write access to the folder, acting between the temporary file's
/// creation and the first write to it.
private final class LinkingFileSystem: PosixVaultFileSystem, @unchecked Sendable {
    enum Attack {
        case addLink(URL)
        case replaceWithLink(to: URL)
    }

    let attack: Attack
    init(attack: Attack) { self.attack = attack }

    override func write(_ data: Data, to file: VaultFileHandle) throws {
        switch attack {
        case let .addLink(other):
            _ = link(file.url.path, other.path)
        case let .replaceWithLink(victim):
            unlink(file.url.path)
            _ = link(victim.path, file.url.path)
        }
        try super.write(data, to: file)
    }
}

/// Reports every file as mode 0700, the way an exFAT volume does.
private final class FixedModeFileSystem: PosixVaultFileSystem, @unchecked Sendable {
    override func status(of file: VaultFileHandle) throws -> VaultFileStatus {
        let real = try super.status(of: file)
        return VaultFileStatus(identity: real.identity, kind: real.kind, permissions: 0o700, linkCount: real.linkCount, size: real.size, modified: real.modified)
    }
}

/// Replaces the temporary file with another one just before it is renamed into place.
private final class SwappingFileSystem: PosixVaultFileSystem, @unchecked Sendable {
    override func rename(_ source: URL, to destination: URL) throws {
        unlink(source.path)
        try Data("not what PassStore wrote".utf8).write(to: source)
        try super.rename(source, to: destination)
    }
}
