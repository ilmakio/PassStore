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

    // MARK: N6: work is bytes × secrets, reported and cancellable

    @Test func workIsCountedInBytesTimesSecretsNotLines() {
        let longLine = Data(repeating: UInt8(ascii: "a"), count: 1_000_000)
        let shortLines = Data(String(repeating: "abcdefghij\n", count: 1_000).utf8)
        // One line without breaks costs its full length, per secret.
        #expect(SecretScanner.workUnits(of: longLine, needleCount: 200) == 1_000_000 * 200)
        // Short lines cost at least the per-line minimum.
        #expect(SecretScanner.workUnits(of: shortLines, needleCount: 200) == 1_000 * SecretScanner.minimumLineCost * 200)
        // The default bound: eight 4 MiB blobs without line breaks against 200 secrets (the
        // reviewer's 112-second case) are far over it.
        let reviewerCase = 8 * SecretScanner.maximumFileBytes * 200
        #expect(reviewerCase > 4_000_000_000)
    }

    @Test func theScanReportsAllItsWorkToTheCounter() {
        let data = Data((String(repeating: "x", count: 300_000) + "\nKEY=example-api-key-not-real-0001\n").utf8)
        var reported = 0
        let report = SecretScanner.scan(
            blobs: [SecretScanBlob(path: "a", data: data)], needles: Self.needles,
            progress: { reported += $0; return true }
        )
        #expect(reported == SecretScanner.workUnits(of: data, needleCount: Self.needles.count))
        #expect(report.findings.count == 1)
    }

    /// Cancellation latency in work units, not seconds: once the counter says stop, the scan
    /// stops within one report (after one secret on a long line, or 64 KiB of short ones).
    @Test func aStopIsHonouredWithinOneReport() {
        let line = Data(repeating: UInt8(ascii: "a"), count: 2_000_000)
        let blobs = (0..<4).map { SecretScanBlob(path: "f\($0)", data: line) }
        let stopAfter = 3_000_000
        var reported = 0
        var largestReport = 0
        let report = SecretScanner.scan(blobs: blobs, needles: Self.needles, progress: { units in
            reported += units
            largestReport = max(largestReport, units)
            return reported < stopAfter
        })
        #expect(report.wasTruncated)
        #expect(reported - stopAfter < largestReport)
        #expect(largestReport <= max(65_536, line.count))
        #expect(reported < SecretScanner.workUnits(of: line, needleCount: Self.needles.count) * blobs.count)
    }

    /// Raw-byte matching: a line break inside a CRLF file splits the line as a person reads it.
    @Test func crlfFilesAreSplitIntoLines() {
        let data = Data("first\r\nKEY=example-api-key-not-real-0001\r\n".utf8)
        let report = SecretScanner.scan(blobs: [SecretScanBlob(path: "w.env", data: data)], needles: Self.needles)
        #expect(report.findings.map(\.line) == [2])
    }
}
