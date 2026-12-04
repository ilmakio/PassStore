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

    private static func packages(after fileSystem: SimulatedVaultFileSystem) -> Set<Data?> {
        Set(fileSystem.restartedStates.map { SimulatedVaultFileSystem($0).files(in: folder)["vault.package"] })
    }

    /// Writes without flushing the file before its rename — the bug the model has to catch.
    private static func unflushedReplace(_ fileSystem: SimulatedVaultFileSystem) throws {
        let file = try fileSystem.createFile(at: temporary, permissions: 0o600)
        try fileSystem.write(Data("new".utf8), to: file)
        fileSystem.close(file)
        try fileSystem.rename(temporary, to: target)
        try fileSystem.synchronizeDirectory(at: folder, .full)
    }

    @Test func aPowerCutLosesContentsThatWereNeverFlushed() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .powerLoss(afterStep: 3))
        try Self.unflushedReplace(fileSystem)
        // The name made it to disk, the contents did not.
        #expect(Self.packages(after: fileSystem) == [Data()])
    }

    @Test func aPowerCutCanUndoARenameThatWasNeverFlushed() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .powerLoss(afterStep: 3))
        // The process dies right after the rename, so the write never learns how it ended.
        try? fileSystem.writeDurably(Data("new".utf8), to: Self.target, synchronizingDirectory: false)
        // Contents flushed with a barrier, rename not yet flushed: either file, never a broken one.
        #expect(Self.packages(after: fileSystem) == [Data("old".utf8), Data("new".utf8)])
    }

    @Test func operationsAfterABarrierNeverReachTheDiskWithoutThoseBeforeIt() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .powerLoss(afterStep: 6))
        let first = try fileSystem.createFile(at: Self.folder.appendingPathComponent("first"), permissions: 0o600)
        try fileSystem.write(Data("1".utf8), to: first)
        try fileSystem.synchronize(first, .barrier)
        let second = try fileSystem.createFile(at: Self.folder.appendingPathComponent("second"), permissions: 0o600)
        try fileSystem.write(Data("2".utf8), to: second)
        try fileSystem.synchronize(second, .barrier)
        try fileSystem.removeItem(at: Self.target)
        for state in fileSystem.restartedStates {
            let files = SimulatedVaultFileSystem(state).files(in: Self.folder)
            if files["second"] == Data("2".utf8) { #expect(files["first"] == Data("1".utf8)) }
            if files["vault.package"] == nil { #expect(files["second"] == Data("2".utf8)) }
        }
        // And the model does produce the in-between states, not only the extremes.
        #expect(fileSystem.restartedStates.count > 2)
    }

    @Test func aProcessDeathKeepsWhatTheKernelAlreadyHad() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .processDeath(afterStep: 2))
        #expect(throws: SimulatedVaultFileSystem.Fault.processGone) { try Self.unflushedReplace(fileSystem) }
        let restarted = try #require(fileSystem.restartedStates.first)
        #expect(SimulatedVaultFileSystem(restarted).files(in: Self.folder) == ["vault.package": Data("new".utf8)])
        // Still not on the medium after the restart: a later power cut can take it back.
        let later = SimulatedVaultFileSystem(restarted, interruption: .powerLoss(afterStep: 0))
        try later.setPermissions(0o600, at: Self.target)
        #expect(Self.packages(after: later).contains(Data("old".utf8)))
    }

    @Test func nothingHappensAfterTheProcessDies() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .processDeath(afterStep: 0))
        _ = try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        #expect(throws: SimulatedVaultFileSystem.Fault.processGone) {
            try fileSystem.removeItem(at: Self.target)
        }
        #expect(fileSystem.steps.count == 1)
    }

    @Test func anInjectedFailureSkipsOnlyItsStep() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .failure(atStep: 0))
        #expect(throws: SimulatedVaultFileSystem.Fault.injected) {
            _ = try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        }
        #expect(!fileSystem.fileExists(at: Self.temporary))
        _ = try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        #expect(fileSystem.fileExists(at: Self.temporary))
    }

    @Test func aFullDiskRefusesNewDataButStillRenamesAndRemoves() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .diskFull(fromStep: 0))
        #expect(throws: (any Error).self) {
            _ = try fileSystem.createFile(at: Self.temporary, permissions: 0o600)
        }
        try fileSystem.removeItem(at: Self.target)
        #expect(fileSystem.files(in: Self.folder).isEmpty)
    }

    @Test func aDirectoryCreatedButNeverFlushedIntoItsParentCanVanish() throws {
        let fileSystem = SimulatedVaultFileSystem(nil, interruption: .powerLoss(afterStep: 4))
        let moved = URL(fileURLWithPath: "/passstore-simulated-volume/moved", isDirectory: true)
        try fileSystem.createDirectory(at: moved, permissions: 0o700)
        try? fileSystem.writeDurably(Data("copy".utf8), to: moved.appendingPathComponent("vault.package"), synchronizingDirectory: false)
        #expect(fileSystem.restartedStates.contains { !SimulatedVaultFileSystem($0).isDirectory(at: moved) })
    }

    @Test func readsAreStepsThatCanFail() throws {
        let fileSystem = SimulatedVaultFileSystem(Self.seeded(), interruption: .failure(atStep: 0))
        #expect(throws: SimulatedVaultFileSystem.Fault.injected) {
            _ = try fileSystem.readData(at: Self.target, upToCount: 10)
        }
        #expect(try fileSystem.readData(at: Self.target, upToCount: 10) == Data("old".utf8))
        let dying = SimulatedVaultFileSystem(Self.seeded(), interruption: .ioError(fromStep: 0))
        #expect(throws: (any Error).self) { _ = try dying.readData(at: Self.target, upToCount: 10) }
        #expect(throws: (any Error).self) { _ = try dying.contentsOfDirectory(at: Self.folder) }
        #expect(fileSystem.steps.map(\.kind) == [.read, .read])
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
