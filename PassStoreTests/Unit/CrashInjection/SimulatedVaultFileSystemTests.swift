import Foundation
import Testing
@testable import PassStore

/// The crash model itself: if it forgave a missing flush, every matrix built on it would prove
/// nothing.
@MainActor
struct SimulatedVaultFileSystemTests {
    private static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault", isDirectory: true)
    private static let target = folder.appendingPathComponent("vault.package")
    private static let temporary = folder.appendingPathComponent(".vault.package.tmp")

    private static func seeded() -> SimulatedVaultFileSystem.Snapshot {
        let fileSystem = SimulatedVaultFileSystem()
        fileSystem.seed(Data("old".utf8), at: target)
        return fileSystem.snapshot
    }

    /// Writes without flushing the file before its rename — the bug the model has to catch.
    private static func unflushedReplace(_ fileSystem: SimulatedVaultFileSystem) throws {
        try fileSystem.createFile(at: temporary, permissions: 0o600)
        try fileSystem.write(Data("new".utf8), toFileAt: temporary)
        try fileSystem.rename(temporary, to: target)
        try fileSystem.synchronizeDirectory(at: folder)
    }

    @Test func aPowerCutLosesContentsThatWereNeverFlushed() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .powerLoss(afterStep: 3))
        try Self.unflushedReplace(fileSystem)
        let restarted = SimulatedVaultFileSystem(fileSystem.restartedState)
        // The name made it to disk, the contents did not.
        #expect(restarted.files(in: Self.folder)["vault.package"] == Data())
    }

    @Test func aPowerCutUndoesARenameThatWasNeverFlushed() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .powerLoss(afterStep: 3))
        try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        try fileSystem.write(Data("new".utf8), toFileAt: Self.temporary)
        try fileSystem.synchronizeFile(at: Self.temporary)
        try fileSystem.rename(Self.temporary, to: Self.target)
        let restarted = SimulatedVaultFileSystem(fileSystem.restartedState)
        #expect(restarted.files(in: Self.folder) == ["vault.package": Data("old".utf8)])
    }

    @Test func aProcessDeathKeepsWhatTheKernelAlreadyHad() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .processDeath(afterStep: 2))
        #expect(throws: SimulatedVaultFileSystem.Fault.processGone) { try Self.unflushedReplace(fileSystem) }
        let restarted = SimulatedVaultFileSystem(fileSystem.restartedState)
        #expect(restarted.files(in: Self.folder) == ["vault.package": Data("new".utf8)])
        // Still unflushed after the restart: a later power cut puts the old file back.
        let later = SimulatedVaultFileSystem(fileSystem.restartedState, interruption: .powerLoss(afterStep: 0))
        try later.setPermissions(0o600, at: Self.target)
        #expect(SimulatedVaultFileSystem(later.restartedState).files(in: Self.folder) == ["vault.package": Data("old".utf8)])
    }

    @Test func nothingHappensAfterTheProcessDies() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .processDeath(afterStep: 0))
        try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        #expect(throws: SimulatedVaultFileSystem.Fault.processGone) {
            try fileSystem.removeItem(at: Self.target)
        }
        #expect(fileSystem.steps.count == 1)
    }

    @Test func anInjectedFailureSkipsOnlyItsStep() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .failure(atStep: 0))
        #expect(throws: SimulatedVaultFileSystem.Fault.injected) {
            try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        }
        #expect(!fileSystem.fileExists(at: Self.temporary))
        try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        #expect(fileSystem.fileExists(at: Self.temporary))
    }

    @Test func aDirectoryCreatedButNeverFlushedIntoItsParentVanishes() throws {
        let fileSystem = SimulatedVaultFileSystem(nil, interruption: .powerLoss(afterStep: 5))
        let moved = URL(fileURLWithPath: "/passstore-simulated-volume/moved", isDirectory: true)
        try fileSystem.createDirectory(at: moved, permissions: 0o700)
        try fileSystem.writeDurably(Data("copy".utf8), to: moved.appendingPathComponent("vault.package"))
        let restarted = SimulatedVaultFileSystem(fileSystem.restartedState)
        #expect(!restarted.isDirectory(at: moved))
    }

    @Test func theSameOperationRecordsTheSameStepsEveryTime() throws {
        func record() throws -> [String] {
            let fileSystem = SimulatedVaultFileSystem(Self.seeded())
            try fileSystem.writeDurably(Data("new".utf8), to: Self.target)
            return fileSystem.steps.map(\.name)
        }
        let first = try record()
        #expect(first == [
            "createFile vault/.vault.package.*.tmp",
            "write vault/.vault.package.*.tmp",
            "synchronizeFile vault/.vault.package.*.tmp",
            "rename vault/.vault.package.*.tmp → vault/vault.package",
            "synchronizeDirectory passstore-simulated-volume/vault",
        ])
        #expect(try record() == first)
    }
}
