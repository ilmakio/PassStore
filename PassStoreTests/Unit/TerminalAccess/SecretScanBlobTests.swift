import Foundation
import Testing
@testable import PassStore

/// `scan --staged` hands the app the staged blobs, not a folder. They must be judged exactly as
/// the folder scan judges the same files.
struct SecretScanBlobTests {
    private static let files: [String: Data] = [
        "config/settings.py": Data("DEBUG = True\nKEY = \"example-api-key-not-real-0001\"\n".utf8),
        ".env.local": Data("TOKEN=example-api-key-not-real-0001\nOTHER=example-second-value-0002\n".utf8),
        "README.md": Data("Nothing to see.\n".utf8),
        // Binary: a NUL in the first block, so it is skipped even though it holds a value.
        "image.bin": Data([0, 1, 2]) + Data("example-api-key-not-real-0001".utf8),
        // Over the size cap: skipped by both.
        "big.log": Data(repeating: UInt8(ascii: "a"), count: SecretScanner.maximumFileBytes + 1)
    ]

    private static let needles = SecretScanner.needles(from: [
        SecretScanCandidate(itemID: UUID(), itemTitle: "Stripe", fieldKey: "apiKey", fieldLabel: "API Key",
                            value: "example-api-key-not-real-0001", isSensitive: true),
        SecretScanCandidate(itemID: UUID(), itemTitle: "Other", fieldKey: "token", fieldLabel: "Token",
                            value: "example-second-value-0002", isSensitive: true)
    ])

    private struct Comparable: Hashable {
        let path: String
        let line: Int
        let itemID: UUID
        let fieldKey: String
    }

    @Test func blobsGiveTheSameFindingsAsTheEquivalentFolder() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("passstore-blobs-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        for (path, data) in Self.files {
            let url = root.appendingPathComponent(path)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
        }

        let folder = SecretScanner.scan(root: root, needles: Self.needles)
        let blobs = SecretScanner.scan(
            blobs: Self.files.map { SecretScanBlob(path: $0.key, data: $0.value) },
            needles: Self.needles
        )

        let fromFolder = folder.findings.map { Comparable(path: $0.relativePath, line: $0.line, itemID: $0.itemID, fieldKey: $0.fieldKey) }
        let fromBlobs = blobs.findings.map { Comparable(path: $0.relativePath, line: $0.line, itemID: $0.itemID, fieldKey: $0.fieldKey) }
        #expect(fromBlobs == fromFolder)
        #expect(fromBlobs.count == 3)
        #expect(blobs.filesScanned == folder.filesScanned)
        #expect(Set(fromBlobs.map(\.path)) == [".env.local", "config/settings.py"])
    }

    @Test func blobsAreNeverOpenedAsPaths() {
        // A path that exists on disk is still only a label: its contents are the blob's.
        let report = SecretScanner.scan(
            blobs: [SecretScanBlob(path: "/etc/hosts", data: Data("clean\n".utf8))],
            needles: Self.needles
        )
        #expect(report.isClean)
        #expect(report.filesScanned == 1)
    }
}
