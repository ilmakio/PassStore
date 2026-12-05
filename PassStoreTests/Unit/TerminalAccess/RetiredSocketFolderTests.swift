import Darwin
import Foundation
import Testing
@testable import PassStore

/// The `Data/sock` folder a development build of the retired socket server left behind.
struct RetiredSocketFolderTests {
    /// A short private folder: a socket path must fit in `sun_path`.
    private func makeContainer() throws -> String {
        var template = Array(((NSTemporaryDirectory() as NSString).appendingPathComponent("pss-XXXXXX")).utf8CString)
        let made = template.withUnsafeMutableBufferPointer { mkdtemp($0.baseAddress!) }
        let path = String(cString: try #require(made))
        try FileManager.default.createDirectory(atPath: path + "/sock", withIntermediateDirectories: false)
        return path
    }

    private func bindSocket(at path: String) throws {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        try #require(descriptor >= 0)
        defer { close(descriptor) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        try #require(bytes.count < MemoryLayout.size(ofValue: address.sun_path))
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: bytes)
            buffer[bytes.count] = 0
        }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        try #require(result == 0)
    }

    @Test func aFolderOfOurSocketsIsRemoved() throws {
        let container = try makeContainer()
        defer { try? FileManager.default.removeItem(atPath: container) }
        try bindSocket(at: container + "/sock/cli.sock")
        try bindSocket(at: container + "/sock/ssh.sock")

        #expect(RetiredSocketFolder.remove(inContainerData: container))
        #expect(!FileManager.default.fileExists(atPath: container + "/sock"))
    }

    @Test func anEmptyFolderIsRemovedAndAMissingOneIsFine() throws {
        let container = try makeContainer()
        defer { try? FileManager.default.removeItem(atPath: container) }
        #expect(RetiredSocketFolder.remove(inContainerData: container))
        #expect(!FileManager.default.fileExists(atPath: container + "/sock"))
        #expect(RetiredSocketFolder.remove(inContainerData: container))
    }

    @Test func aFolderWithAnythingElseIsLeftAlone() throws {
        let container = try makeContainer()
        defer { try? FileManager.default.removeItem(atPath: container) }
        try bindSocket(at: container + "/sock/cli.sock")
        try Data("keep".utf8).write(to: URL(fileURLWithPath: container + "/sock/notes.txt"))

        #expect(!RetiredSocketFolder.remove(inContainerData: container))
        #expect(FileManager.default.fileExists(atPath: container + "/sock/cli.sock"))
        #expect(FileManager.default.fileExists(atPath: container + "/sock/notes.txt"))
    }

    @Test func aRegularFileNamedLikeASocketIsLeftAlone() throws {
        let container = try makeContainer()
        defer { try? FileManager.default.removeItem(atPath: container) }
        try Data("x".utf8).write(to: URL(fileURLWithPath: container + "/sock/cli.sock"))

        #expect(!RetiredSocketFolder.remove(inContainerData: container))
        #expect(FileManager.default.fileExists(atPath: container + "/sock/cli.sock"))
    }

    @Test func aSymlinkInPlaceOfTheFolderIsLeftAlone() throws {
        let container = try makeContainer()
        defer { try? FileManager.default.removeItem(atPath: container) }
        try FileManager.default.removeItem(atPath: container + "/sock")
        let target = container + "/elsewhere"
        try FileManager.default.createDirectory(atPath: target, withIntermediateDirectories: false)
        try FileManager.default.createSymbolicLink(atPath: container + "/sock", withDestinationPath: target)

        #expect(!RetiredSocketFolder.remove(inContainerData: container))
        #expect(FileManager.default.fileExists(atPath: target))
    }
}
