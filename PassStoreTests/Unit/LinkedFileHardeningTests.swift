import Foundation
import Testing
@testable import PassStore

/// Writing to a `.env` somebody keeps in a repository: the temporary copy has to stay covered by
/// their ignore rules, a folder import must not be steered through a symlink, and a write has to
/// leave the file's line breaks the way its owner wrote them.
struct LinkedFileHardeningTests {
    private func makeDirectory(_ label: String) throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("PassStore-\(label)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        // Resolved up front so paths compare equal to what the services report.
        return directory.resolvingSymlinksInPath()
    }

    private func field(_ key: String, _ value: String, order: Int = 0) -> FieldResolvedValue {
        FieldResolvedValue(
            id: UUID(), key: key, label: key, value: value, kind: .text,
            isSensitive: false, isCopyable: true, isMasked: false, sortOrder: order
        )
    }

    // MARK: - Temporary copy of an atomic write

    /// The copy is named so that any single-wildcard ignore pattern covering the original
    /// covers the copy too. Each pair is an original and a pattern a project typically uses for it.
    @Test func theTemporaryCopyMatchesTheIgnorePatternsOfTheOriginal() {
        let token = "0F5C6D2A-1B3E-4C7D-8E9F-A0B1C2D3E4F5"
        let cases: [(name: String, patterns: [String])] = [
            (".env", [".env*", "*.env"]),
            (".env.local", [".env*", ".env.*", "*.local", "*.env.local"]),
            ("prod.env", ["*.env", "prod.env*", "*.env*"]),
            ("config.env.local", ["*.local", "config.env*", "*.env.*"]),
            ("env", ["env*", "*env"])
        ]
        for (name, patterns) in cases {
            let temporary = LinkedFileService.temporaryFileName(for: name, token: token)
            #expect(temporary != name)
            #expect(temporary.contains(token))
            #expect(LinkedFileService.isTemporaryFileName(temporary, for: name))
            for pattern in patterns {
                #expect(fnmatch(pattern, name, 0) == 0, "\(pattern) should match \(name)")
                #expect(fnmatch(pattern, temporary, 0) == 0, "\(pattern) should match \(temporary)")
            }
        }
        // The old scheme, for comparison: `..env.passstore-….tmp` is matched by none of them.
        #expect(fnmatch(".env*", "..env.passstore-\(token).tmp", 0) != 0)
    }

    @Test func aNameTooLongToRepeatStillStartsWithTheOriginal() {
        let name = String(repeating: "a", count: 200) + ".env"
        let temporary = LinkedFileService.temporaryFileName(for: name, token: UUID().uuidString)
        #expect(temporary.utf8.count <= 255)
        #expect(temporary.hasPrefix(name + "."))
        #expect(LinkedFileService.isTemporaryFileName(temporary, for: name))
    }

    @Test func onlyThisTargetsTemporaryCopiesAreRecognised() {
        let token = UUID().uuidString
        #expect(LinkedFileService.isTemporaryFileName(".env.passstore-\(token).tmp..env", for: ".env"))
        // The name the previous version used.
        #expect(LinkedFileService.isTemporaryFileName("..env.passstore-\(token).tmp", for: ".env"))

        #expect(!LinkedFileService.isTemporaryFileName(".env", for: ".env"))
        #expect(!LinkedFileService.isTemporaryFileName(".env.production", for: ".env"))
        #expect(!LinkedFileService.isTemporaryFileName(".env.passstore-notes.tmp", for: ".env"))
        #expect(!LinkedFileService.isTemporaryFileName(
            ".env.local.passstore-\(token).tmp..env.local",
            for: ".env"
        ))
    }

    @Test func aWriteRemovesTemporaryCopiesAnEarlierWriteLeftBehind() throws {
        let directory = try makeDirectory("StaleTemp")
        defer { try? FileManager.default.removeItem(at: directory) }

        let target = directory.appendingPathComponent(".env")
        try "TOKEN=old\n".write(to: target, atomically: true, encoding: .utf8)

        let staleCurrent = directory.appendingPathComponent(
            LinkedFileService.temporaryFileName(for: ".env", token: UUID().uuidString)
        )
        let staleLegacy = directory.appendingPathComponent("..env.passstore-\(UUID().uuidString).tmp")
        let otherTarget = directory.appendingPathComponent(
            LinkedFileService.temporaryFileName(for: ".env.production", token: UUID().uuidString)
        )
        let lookalike = directory.appendingPathComponent(".env.passstore-keep.tmp")
        for url in [staleCurrent, staleLegacy, otherTarget, lookalike] {
            try "TOKEN=leftover\n".write(to: url, atomically: false, encoding: .utf8)
        }
        let linkedTemp = directory.appendingPathComponent(
            LinkedFileService.temporaryFileName(for: ".env", token: UUID().uuidString)
        )
        try FileManager.default.createSymbolicLink(at: linkedTemp, withDestinationURL: lookalike)

        let service = LinkedFileService()
        let link = try service.makeLink(to: target, parsedIntoFields: true)
        _ = try service.write("TOKEN=new\n", to: link)

        #expect(try String(contentsOf: target, encoding: .utf8) == "TOKEN=new\n")
        let remaining = Set(try FileManager.default.contentsOfDirectory(atPath: directory.path))
        #expect(!remaining.contains(staleCurrent.lastPathComponent))
        #expect(!remaining.contains(staleLegacy.lastPathComponent))
        // Another file's copy, a name that only looks similar, and a symlink are not ours to delete.
        #expect(remaining.contains(otherTarget.lastPathComponent))
        #expect(remaining.contains(lookalike.lastPathComponent))
        #expect(remaining.contains(linkedTemp.lastPathComponent))
        // And the write itself left nothing behind.
        #expect(remaining.filter { LinkedFileService.isTemporaryFileName($0, for: ".env") }
            == [linkedTemp.lastPathComponent])
    }

    // MARK: - Folder import and symlinks

    @Test func aFolderImportReadsAndBookmarksARealFile() throws {
        let root = try makeDirectory("PrepareReal")
        defer { try? FileManager.default.removeItem(at: root) }
        let nested = root.appendingPathComponent("apps/api", isDirectory: true)
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        try "TOKEN=real\n".write(to: nested.appendingPathComponent(".env"), atomically: true, encoding: .utf8)

        let prepared = try EnvFileDiscoveryService().prepare(
            relativePath: "apps/api/.env",
            inResolvedFolder: root,
            parsedIntoFields: true
        )
        #expect(prepared.contents == "TOKEN=real\n")
        #expect(prepared.fileName == ".env")
        #expect(prepared.fileLink.bookmark != nil)
    }

    @Test func aFileSwappedForASymlinkIsRefused() throws {
        let outside = try makeDirectory("PrepareOutside")
        defer { try? FileManager.default.removeItem(at: outside) }
        try "SECRET=elsewhere\n".write(to: outside.appendingPathComponent(".env"), atomically: true, encoding: .utf8)

        let root = try makeDirectory("PrepareFileLink")
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent(".env"),
            withDestinationURL: outside.appendingPathComponent(".env")
        )

        #expect(throws: LinkedFolderError.symbolicLink) {
            _ = try EnvFileDiscoveryService().prepare(
                relativePath: ".env",
                inResolvedFolder: root,
                parsedIntoFields: true
            )
        }
    }

    @Test func aFolderSwappedForASymlinkIsRefused() throws {
        let outside = try makeDirectory("PrepareOutsideDir")
        defer { try? FileManager.default.removeItem(at: outside) }
        try "SECRET=elsewhere\n".write(to: outside.appendingPathComponent(".env"), atomically: true, encoding: .utf8)

        let root = try makeDirectory("PrepareDirLink")
        defer { try? FileManager.default.removeItem(at: root) }
        let apps = root.appendingPathComponent("apps", isDirectory: true)
        try FileManager.default.createDirectory(at: apps, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: apps.appendingPathComponent("api"), withDestinationURL: outside)

        #expect(throws: LinkedFolderError.symbolicLink) {
            _ = try EnvFileDiscoveryService().prepare(
                relativePath: "apps/api/.env",
                inResolvedFolder: root,
                parsedIntoFields: true
            )
        }
    }

    /// The folder the owner picked may itself be a link — `~/code` on another volume — and
    /// that must keep working.
    @Test func theLinkedFolderItselfMayBeASymlink() throws {
        let real = try makeDirectory("PrepareRealRoot")
        defer { try? FileManager.default.removeItem(at: real) }
        try "TOKEN=real\n".write(to: real.appendingPathComponent(".env"), atomically: true, encoding: .utf8)

        let holder = try makeDirectory("PrepareRootLink")
        defer { try? FileManager.default.removeItem(at: holder) }
        let linkedRoot = holder.appendingPathComponent("code", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: linkedRoot, withDestinationURL: real)

        let prepared = try EnvFileDiscoveryService().prepare(
            relativePath: ".env",
            inResolvedFolder: linkedRoot,
            parsedIntoFields: true
        )
        #expect(prepared.contents == "TOKEN=real\n")
    }

    // MARK: - Line breaks

    @Test func physicalLinesRoundTripByteForByte() {
        let samples = [
            "", "A=1", "A=1\n", "A=1\r\nB=2\r\n", "A=1\rB=2", "A=1\r\n\r\nB=2\n\r",
            "A=caf\u{E9}\r\nB=\u{1F511}\n", "A=one\u{2028}two\u{0085}three\r\n"
        ]
        for sample in samples {
            #expect(EnvTextLines(sample).joined() == sample)
        }
        #expect(EnvTextLines("A=1\r\nB=2\r\n").lines == ["A=1", "B=2", ""])
        #expect(EnvTextLines("A=1\r\nB=2\r\n").preferredLineBreak == "\r\n")
        #expect(EnvTextLines("A=1\nB=2").preferredLineBreak == "\n")
        #expect(EnvTextLines("A=1").preferredLineBreak == "\n")
    }

    @Test func aCRLFFileReadsWithoutCarriageReturnsInItsValues() {
        let text = "PLAIN=v\r\nQUOTED=\"q\"\r\nCOMMENTED=c # note\r\nMULTI=\"line one\r\nline two\"\r\n"
        let parsed = EnvImportService().parse(text)
        let values = Dictionary(parsed.entries.map { ($0.key, $0.value) }, uniquingKeysWith: { first, _ in first })
        #expect(values["PLAIN"] == "v")
        #expect(values["QUOTED"] == "q")
        #expect(values["COMMENTED"] == "c")
        #expect(values["MULTI"] == "line one\nline two")

        let assignments = EnvImportService.assignments(in: text)
        #expect(assignments.map(\.key) == ["PLAIN", "QUOTED", "COMMENTED", "MULTI"])
        for assignment in assignments {
            #expect(assignment.currentValue == values[assignment.key])
        }
    }

    @Test func writingUnchangedValuesLeavesACRLFFileByteIdentical() {
        let original = "# Service\r\nexport PLAIN=v\r\nQUOTED=\"q\"\r\nCOMMENTED=c # note\r\n\r\nMULTI=\"line one\r\nline two\"\r\n"
        let fields = [
            field("PLAIN", "v", order: 0),
            field("QUOTED", "q", order: 1),
            field("COMMENTED", "c", order: 2),
            field("MULTI", "line one\nline two", order: 3)
        ]
        #expect(CopyFormatter.envFileByUpdating(original, with: fields) == original)
        #expect(EnvImportService.drift(between: original, and: fields, baseline: nil).isEmpty)
    }

    @Test func editingOneValueInACRLFFileChangesOnlyThatLine() {
        let original = "# Service\r\nPLAIN=v\r\nTOKEN=old\r\nMULTI=\"line one\r\nline two\"\r\nTAIL=t"
        let fields = [
            field("PLAIN", "v", order: 0),
            field("TOKEN", "new", order: 1),
            field("MULTI", "line one\nline 2", order: 2),
            field("TAIL", "t", order: 3)
        ]
        let updated = CopyFormatter.envFileByUpdating(original, with: fields)
        #expect(updated == "# Service\r\nPLAIN=v\r\nTOKEN=new\r\nMULTI=\"line one\r\nline 2\"\r\nTAIL=t")
    }

    @Test func aVariableAddedToACRLFFileUsesCRLF() {
        let original = "PLAIN=v\r\n"
        let updated = CopyFormatter.envFileByUpdating(original, with: [
            field("PLAIN", "v", order: 0),
            field("ADDED", "a", order: 1)
        ])
        #expect(updated == "PLAIN=v\r\nADDED=\"a\"\r\n")
    }

    @Test func anLFFileIsUnaffected() {
        let original = "PLAIN=v\nTOKEN=old\n"
        let updated = CopyFormatter.envFileByUpdating(original, with: [
            field("PLAIN", "v", order: 0),
            field("TOKEN", "new", order: 1)
        ])
        #expect(updated == "PLAIN=v\nTOKEN=new\n")
    }

    /// U+2028 and U+0085 are not line breaks to a dotenv reader or a shell, so they are not line
    /// breaks to the reader or to the writer either: both see the same variables, and the writer
    /// never appends a second copy of a key the drift view reported as present.
    @Test func unicodeSeparatorsAreReadTheSameByTheReaderAndTheWriter() {
        for separator in ["\u{2028}", "\u{0085}", "\u{2029}"] {
            let original = "A=one\(separator)B=two\nC=three\n"
            let parsedKeys = EnvImportService().parse(original).entries.map(\.key)
            let writerKeys = EnvImportService.assignments(in: original).map(\.key)
            #expect(parsedKeys == writerKeys)
            #expect(parsedKeys == ["A", "C"])

            let fields = [field("A", "one\(separator)B=two", order: 0), field("C", "three", order: 1)]
            #expect(EnvImportService.drift(between: original, and: fields, baseline: nil).isEmpty)
            #expect(CopyFormatter.envFileByUpdating(original, with: fields) == original)

            let edited = CopyFormatter.envFileByUpdating(original, with: [
                field("A", "one\(separator)B=two", order: 0),
                field("C", "changed", order: 1)
            ])
            #expect(edited == "A=one\(separator)B=two\nC=changed\n")
            #expect(EnvImportService().parse(edited).entries.count == 2)
        }
    }
}
