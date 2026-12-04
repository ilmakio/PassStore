import Darwin
import Foundation
import Testing
@testable import PassStore

private enum DurableWriteTestFailure: Error { case expected }

/// The real file system under the durable write: modes, atomic replacement, what happens when a
/// flush fails, and the order of the calls. Every test works in its own temporary folder.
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
    /// flushed (some network volumes) must not turn that into a reported failure.
    @Test func aFailedFlushOfTheFolderDoesNotFailTheWrite() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("vault.package")
        let fileSystem = RecordingFileSystem()
        fileSystem.failDirectoryFlush = true

        try fileSystem.writeDurably(Data("new".utf8), to: target)

        #expect(try Data(contentsOf: target) == Data("new".utf8))
        #expect(fileSystem.calls.last == "synchronizeDirectory \(directory.lastPathComponent)")
    }

    @Test func flushesTheFileBeforeTheRenameAndTheFolderAfterIt() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let fileSystem = RecordingFileSystem()

        try fileSystem.writeDurably(Data("new".utf8), to: directory.appendingPathComponent("vault.package"))

        #expect(fileSystem.calls == [
            "createFile .vault.package.*.tmp",
            "write .vault.package.*.tmp",
            "synchronizeFile .vault.package.*.tmp",
            "rename .vault.package.*.tmp → vault.package",
            "synchronizeDirectory \(directory.lastPathComponent)",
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
        #expect(fileSystem.calls.last == "synchronizeDirectory \(directory.lastPathComponent)")
    }

    // MARK: - The primitives

    @Test func createFileRefusesAnExistingFileAndIgnoresTheUmask() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("file")
        let fileSystem = PosixVaultFileSystem()

        try fileSystem.createFile(at: url, permissions: 0o600)
        #expect(try Self.mode(url) == 0o600)
        #expect(throws: (any Error).self) { try fileSystem.createFile(at: url, permissions: 0o600) }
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

    @Test func filesAndFoldersCanBeFlushed() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("file")
        try Data("x".utf8).write(to: url)
        let fileSystem = PosixVaultFileSystem()

        try fileSystem.synchronizeFile(at: url)
        try fileSystem.synchronizeDirectory(at: directory)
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
            #expect(fileSystem.calls.contains("synchronizeFile .\(name).*.tmp"))
            #expect(fileSystem.calls.contains("rename .\(name).*.tmp → \(name)"))
        }
        // The new folder's own entry is flushed into its parent, so it survives a power cut too.
        #expect(fileSystem.calls.contains("synchronizeDirectory \(parent.lastPathComponent)"))
        #expect(fileSystem.calls.last == "synchronizeDirectory vault")
    }
}

/// The real file system, recording the steps of a write and optionally failing a flush.
private final class RecordingFileSystem: PosixVaultFileSystem {
    var calls: [String] = []
    var failFileFlush = false
    var failDirectoryFlush = false

    private static func display(_ url: URL) -> String {
        let name = url.lastPathComponent
        guard name.hasSuffix(".tmp"), let range = name.range(
            of: #"\.[0-9A-F-]{36}\.tmp$"#,
            options: .regularExpression
        ) else { return name }
        return name.replacingCharacters(in: range, with: ".*.tmp")
    }

    override func createFile(at url: URL, permissions: mode_t) throws {
        calls.append("createFile \(Self.display(url))")
        try super.createFile(at: url, permissions: permissions)
    }

    override func write(_ data: Data, toFileAt url: URL) throws {
        calls.append("write \(Self.display(url))")
        try super.write(data, toFileAt: url)
    }

    override func synchronizeFile(at url: URL) throws {
        calls.append("synchronizeFile \(Self.display(url))")
        if failFileFlush { throw DurableWriteTestFailure.expected }
        try super.synchronizeFile(at: url)
    }

    override func rename(_ source: URL, to destination: URL) throws {
        calls.append("rename \(Self.display(source)) → \(Self.display(destination))")
        try super.rename(source, to: destination)
    }

    override func synchronizeDirectory(at url: URL) throws {
        calls.append("synchronizeDirectory \(Self.display(url))")
        if failDirectoryFlush { throw DurableWriteTestFailure.expected }
        try super.synchronizeDirectory(at: url)
    }

    override func removeItem(at url: URL) throws {
        calls.append("remove \(Self.display(url))")
        try super.removeItem(at: url)
    }
}
