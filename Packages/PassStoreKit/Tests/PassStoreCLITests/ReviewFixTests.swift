import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Security
import Synchronization
import Testing

@Suite("git for scan --staged", .serialized, .timeLimit(.minutes(1)))
struct StagedGitTests {
    @Test func gitRunsWithTheOverridesAndAReducedEnvironment() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let log = root.path + "/log"
        let fake = try root.makeFile("git", contents: """
        #!/bin/sh
        for argument in "$@"; do printf '%s\\n' "$argument" >> '\(log)'; done
        echo '--' >> '\(log)'
        env | sort > '\(root.path)/env'
        case "$*" in *rev-parse*) echo '\(root.path)';; esac
        exit 0
        """)
        chmod(fake, 0o755)
        let staged = StagedFiles(git: fake, workingDirectory: root.path, environment: [
            "PATH": "/usr/bin:/bin", "HOME": root.path, "GIT_INDEX_FILE": "/repo/.git/index.lock",
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "/tmp/evil",
            "GIT_EXTERNAL_DIFF": "/tmp/evil", "NODE_OPTIONS": "--require /tmp/evil.js",
        ])
        #expect(try staged.topLevel() == root.path)
        #expect(try staged.entries(in: root.path).isEmpty)

        let invocations = try String(contentsOfFile: log, encoding: .utf8).components(separatedBy: "--\n").filter { !$0.isEmpty }
        #expect(invocations.count == 2)
        for invocation in invocations {
            let arguments = invocation.split(separator: "\n").map(String.init)
            #expect(Array(arguments.prefix(StagedFiles.globalOptions.count)) == StagedFiles.globalOptions)
        }
        #expect(StagedFiles.globalOptions.contains("core.fsmonitor=false"))
        #expect(StagedFiles.globalOptions.contains("core.hooksPath=/dev/null"))
        #expect(StagedFiles.globalOptions.contains("--no-optional-locks"))

        let environment = try String(contentsOfFile: root.path + "/env", encoding: .utf8)
        #expect(environment.contains("GIT_INDEX_FILE=/repo/.git/index.lock"))
        #expect(environment.contains("GIT_OPTIONAL_LOCKS=0"))
        #expect(!environment.contains("GIT_CONFIG_"))
        #expect(!environment.contains("GIT_EXTERNAL_DIFF"))
        #expect(!environment.contains("NODE_OPTIONS"))
    }

    @Test func aHangingGitIsKilled() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let fake = try root.makeFile("git", contents: "#!/bin/sh\nexec /bin/sleep 60\n")
        chmod(fake, 0o755)
        var staged = StagedFiles(git: fake, workingDirectory: root.path, environment: ["PATH": "/usr/bin:/bin"])
        staged.timeout = 2
        let pids = Mutex<[pid_t]>([])
        staged.spawned = { pid in pids.withLock { $0.append(pid) } }
        let started = Date()
        do {
            _ = try staged.topLevel()
            Issue.record("a hanging git was waited for")
        } catch {
            #expect(error.message.contains("did not finish within 2 seconds"))
        }
        // Far below the fake's 60 s, with room for a loaded machine.
        #expect(Date().timeIntervalSince(started) < 30)
        // The pid comes from the spawn itself, so the check always runs.
        let pid = try #require(pids.withLock { $0.first })
        #expect(kill(pid, 0) == -1 && errno == ESRCH, "git is still running")
    }

    /// F1: one deadline for every git command, not `timeout` each.
    @Test func gitStopsAtTheCheckDeadline() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let fake = try root.makeFile("git", contents: "#!/bin/sh\nexec /bin/sleep 60\n")
        chmod(fake, 0o755)
        var staged = StagedFiles(git: fake, workingDirectory: root.path, environment: ["PATH": "/usr/bin:/bin"])
        staged.deadline = ContinuousClock.now + .seconds(2)
        let started = Date()
        #expect(throws: CLIFailure.self) { _ = try staged.topLevel() }
        #expect(Date().timeIntervalSince(started) < 30)

        // Past the deadline, git is not started at all.
        var spawned = false
        staged.spawned = { _ in spawned = true }
        do {
            _ = try staged.topLevel()
            Issue.record("git ran past the deadline")
        } catch {
            #expect(error.message.contains("time ran out"))
        }
        #expect(!spawned)
    }
}

@Suite("One budget for scan --staged")
struct StagedDeadlineTests {
    @Test func theConnectionSharesTheCheckDeadline() {
        let base = ConnectionSettings(trust: nil, identity: BuildIdentity(version: "1", build: "1"))
        let deadline = ContinuousClock.now + .seconds(3)
        let relaxed = StagedScanPolicy.connection(strict: false, base: base, deadline: deadline)
        #expect(relaxed.settings.deadline == deadline)
        // Each wait (agent, handshake, reply) ends at the shared deadline at the latest.
        #expect(relaxed.settings.deadline(after: relaxed.settings.replyTimeout) == deadline)
        #expect(relaxed.settings.deadline(after: relaxed.settings.agentTimeout) == deadline)
        #expect(relaxed.settings.deadline(after: 1) < deadline)
        let strict = StagedScanPolicy.connection(strict: true, base: base, deadline: deadline)
        #expect(strict.settings.deadline == nil)
    }
}

@Suite("Reply payloads are wiped")
struct ReplyWipeTests {
    /// N1: the bytes are zeroed in the storage every copy of the event shares, not in a copy.
    @Test func theDecodedPayloadIsZeroedInSharedStorage() throws {
        let payload = try MessageCodec.encode(ServerMessage.value(ValueResult(itemID: UUID(), fieldKey: "password", value: "hunter2-secret")))
        let shared = payload  // Another holder of the same buffer, like the event queue's copy.
        let address = shared.withUnsafeBytes { $0.baseAddress }
        var wipedAddress: UnsafeRawPointer?
        let event = XPCMessageClient.Event.message(payload, endpoint: nil)
        let message = try Session.message(from: event, during: "a test", lastEvent: nil, afterWipe: { wipedAddress = $0.baseAddress })
        guard case let .value(value) = message else {
            Issue.record("not decoded")
            return
        }
        #expect(value.value == "hunter2-secret")
        #expect(wipedAddress == address)
        #expect(shared.allSatisfy { $0 == 0 })
    }
}

@Suite("run reads the program once", .serialized)
struct ExecutableSnapshotTests {
    @Test func theIdentityComesFromOneOpenFile() throws {
        let snapshot = try ExecutableSnapshot.take("/bin/ls")
        #expect(snapshot.file == FileIdentity.of("/bin/ls"))
        #expect(snapshot.identity.cdhash != nil)
        #expect(snapshot.identity.cdhash == Self.cdhashByPath("/bin/ls"))
        #expect(!snapshot.identity.isScript)

        let root = try TemporaryDirectory()
        defer { root.remove() }
        let script = try root.makeFile("tool", contents: "#!/bin/sh\nexit 0\n")
        let scripted = try ExecutableSnapshot.take(script)
        #expect(scripted.identity.isScript && scripted.identity.cdhash == nil)
    }

    /// Security review of #62, M3: a file rewritten in place with its modification time set
    /// back (`futimes`) still has a new identity: the change time cannot be set back.
    @Test func aRewriteWithTheModificationTimeSetBackIsNoticed() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let path = try root.makeFile("tool", contents: "#!/bin/sh\nexit 0\n")
        var before = stat()
        #expect(stat(path, &before) == 0)
        let original = try #require(FileIdentity.of(path))
        usleep(20_000)
        let descriptor = open(path, O_WRONLY)
        #expect(descriptor >= 0)
        let replacement = Array("#!/bin/sh\nexit 1\n".utf8)
        #expect(pwrite(descriptor, replacement, replacement.count, 0) == replacement.count)
        var times = [before.st_atimespec, before.st_mtimespec]
        #expect(futimens(descriptor, &times) == 0)
        close(descriptor)
        let after = try #require(FileIdentity.of(path))
        #expect(after.size == original.size && after.inode == original.inode)
        #expect(after.modified.tv_sec == original.modified.tv_sec && after.modified.tv_nsec == original.modified.tv_nsec)
        #expect(after != original)
        #expect(Exec.changed(ResolvedExecutable(path: path, identity: original)) != nil)
    }

    /// Security review of #62, M3: the cdhash is reported only for a signature that validates.
    /// A signed program with one byte changed in each architecture keeps its code directory
    /// (and the hash it claims) but is no longer valid: no cdhash.
    @Test func aTamperedSignedFileHasNoCdhash() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let path = root.path + "/tool"
        #expect(copyfile("/bin/ls", path, nil, copyfile_flags_t(COPYFILE_DATA)) == 0)
        chmod(path, 0o755)
        #expect(try ExecutableSnapshot.take(path).identity.cdhash != nil)
        #expect(Self.cdhashByPath(path) != nil)

        var bytes = try [UInt8](Data(contentsOf: URL(fileURLWithPath: path)))
        for (offset, size) in Self.slices(bytes) { bytes[offset + size / 2] ^= 0xFF }
        try Data(bytes).write(to: URL(fileURLWithPath: path))
        // Security still reads the hash the file claims...
        #expect(Self.cdhashByPath(path) != nil)
        // ...but `run` does not trust it.
        let tampered = try ExecutableSnapshot.take(path)
        #expect(tampered.identity.cdhash == nil)
        // The temporary folder is this user's: no window for that file.
        #expect(tampered.identity.writableByUser == true)
        #expect(!tampered.identity.canBeCoveredByWindow)
    }

    /// A system tool is out of this user's reach; a file in a temporary folder is not.
    @Test func writabilityCoversTheFileAndEveryFolderOnItsPath() throws {
        #expect(!ExecutableIdentity.isWritableByUser("/bin/ls"))
        #expect(!ExecutableIdentity.isWritableByUser("/usr/bin/true"))
        let snapshot = try ExecutableSnapshot.take("/bin/ls")
        #expect(snapshot.identity.writableByUser == false)
        #expect(snapshot.identity.canBeCoveredByWindow)

        let root = try TemporaryDirectory()
        defer { root.remove() }
        let nested = root.path + "/a/b"
        try FileManager.default.createDirectory(atPath: nested, withIntermediateDirectories: true)
        let path = try root.makeFile("a/b/tool", contents: "x")
        // Even with the file and its own folder read-only, a writable folder above it counts.
        chmod(path, 0o555)
        chmod(nested, 0o555)
        defer { chmod(nested, 0o755) }
        #expect(ExecutableIdentity.isWritableByUser(path))
        #expect(ExecutableIdentity.isWritableByUser(root.path + "/missing"))
    }

    /// The architectures of a Mach-O file: (offset, size) of each slice of a universal file,
    /// or the whole file.
    static func slices(_ bytes: [UInt8]) -> [(Int, Int)] {
        func big32(_ at: Int) -> Int { Int(bytes[at]) << 24 | Int(bytes[at + 1]) << 16 | Int(bytes[at + 2]) << 8 | Int(bytes[at + 3]) }
        guard bytes.count > 8, big32(0) == 0xCAFE_BABE else { return [(0, bytes.count)] }
        return (0..<big32(4)).map { index in
            let entry = 8 + index * 20
            return (big32(entry + 8), big32(entry + 12))
        }
    }

    /// The cdhash Security reports for the path itself.
    static func cdhashByPath(_ path: String) -> Data? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess else { return nil }
        return (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data
    }

    /// N2: a file swapped at the path while it is read is refused.
    @Test func aFileSwappedWhileReadIsRefused() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let path = root.path + "/tool"
        #expect(copyfile("/bin/ls", path, nil, copyfile_flags_t(COPYFILE_DATA)) == 0)
        chmod(path, 0o755)
        let other = try root.makeFile("other", contents: "#!/bin/sh\necho swapped\n")
        chmod(other, 0o755)
        do {
            _ = try ExecutableSnapshot.take(path, afterReading: { rename(other, path) })
            Issue.record("a swapped file was accepted")
        } catch {
            #expect(error.message.contains("changed while it was being read"))
        }
    }

    /// N2: a file rewritten in place (same inode) while it is read is refused too.
    @Test func aFileRewrittenWhileReadIsRefused() throws {
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let path = try root.makeFile("tool", contents: "#!/bin/sh\nexit 0\n")
        do {
            _ = try ExecutableSnapshot.take(path, afterReading: {
                let handle = FileHandle(forWritingAtPath: path)
                handle?.seekToEndOfFile()
                handle?.write(Data("echo more\n".utf8))
                try? handle?.close()
            })
            Issue.record("a rewritten file was accepted")
        } catch {
            #expect(error.message.contains("changed while it was being read"))
        }
    }
}

@Suite("Scan limits and output")
struct ScanReviewTests {
    @Test func theFileCountIsCapped() {
        var skips = ScanSkips()
        let candidates = (0...ScanLimits.maximumBlobCount).map { (path: "f\($0)", size: 0) }
        let selected = ScanUpload.select(candidates, skips: &skips)
        #expect(selected.count == ScanLimits.maximumBlobCount)
        #expect(skips.tooMany == 1)
        #expect(skips.warnings.contains { $0.contains("40000 files") })
    }

    @Test func pathsCountTowardTheTotalAsTheAppCountsThem() {
        // What the tool selects, the app's accumulator accepts.
        var skips = ScanSkips()
        let longPath = String(repeating: "p", count: 3000)
        let candidates = (0..<12_000).map { (path: "\(longPath)\($0)", size: 0) }
        let selected = ScanUpload.select(candidates, skips: &skips)
        #expect(!skips.overTotal.isEmpty)
        var accumulator = ScanUploadAccumulator()
        for path in selected {
            #expect(throws: Never.self) { try accumulator.add(ScanChunk(path: path, data: Data(), last: true)) }
        }
    }

    @Test func anonymousFindings() {
        let nilID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!
        let output = ScanOutput.render(ScanResult(findings: [
            ScanFinding(path: "config/app.env", line: 3, itemID: nilID, itemTitle: "a secret stored in PassStore", fieldKey: "", fieldLabel: ""),
            ScanFinding(path: "x\u{1B}[2J", line: 1, itemID: nilID, itemTitle: "", fieldKey: "", fieldLabel: ""),
        ]))
        #expect(output == "config/app.env:3: a secret stored in PassStore\nx\u{FFFD}[2J:1: a secret stored in PassStore\n")
    }
}

/// The descriptor numbers `/dev/fd` lists in a child, from `ls /dev/fd` output.
private func descriptorNumbers(_ listing: String) -> Set<Int> {
    Set(listing.split(whereSeparator: \.isWhitespace).compactMap { Int($0) })
}

@Suite("Children inherit no descriptors", .serialized, .timeLimit(.minutes(1)))
struct DescriptorInheritanceTests {
    /// A socket pair left inheritable on purpose, standing in for anything this process has
    /// open.
    /// At descriptor 200 and above, so they cannot be mistaken for what the child opens.
    static func leakedSockets() -> (Int32, Int32) {
        var pair: [Int32] = [-1, -1]
        socketpair(AF_UNIX, SOCK_STREAM, 0, &pair)
        let a = fcntl(pair[0], F_DUPFD, 200)
        let b = fcntl(pair[1], F_DUPFD, 200)
        close(pair[0])
        close(pair[1])
        _ = fcntl(a, F_SETFD, 0)
        _ = fcntl(b, F_SETFD, 0)
        return (a, b)
    }

    /// What `ls /dev/fd` lists in a child that inherited nothing: its three streams and the two
    /// descriptors ls itself opens to read the directory.
    static let baseline: Set<Int> = [0, 1, 2, 3, 4]

    @Test func aSpawnedChildSeesOnlyItsStandardStreams() throws {
        let (a, b) = Self.leakedSockets()
        defer { close(a); close(b) }
        let child = try ChildProcess.spawn("/bin/ls", arguments: ["/dev/fd"], environment: [:], captureOutput: true)
        let output = String(decoding: ChildProcess.readAll(try #require(child.output)), as: UTF8.self)
        close(child.output!)
        #expect(child.wait(timeout: 10).map(ChildProcess.exitCode) == 0)
        let numbers = descriptorNumbers(output)
        #expect(a >= 200 && b >= 200)
        #expect(numbers.isSubset(of: Self.baseline), "\(numbers)")
        #expect(!numbers.contains(Int(a)) && !numbers.contains(Int(b)))
    }

    @Test func gitSeesOnlyItsStandardStreams() throws {
        let (a, b) = Self.leakedSockets()
        defer { close(a); close(b) }
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let fake = try root.makeFile("git", contents: "#!/bin/sh\n/bin/ls /dev/fd > '\(root.path)/fds'\necho '\(root.path)'\n")
        chmod(fake, 0o755)
        #expect(try StagedFiles(git: fake, workingDirectory: root.path, environment: ["PATH": "/usr/bin:/bin"]).topLevel() == root.path)
        let numbers = descriptorNumbers(try String(contentsOfFile: root.path + "/fds", encoding: .utf8))
        #expect(numbers.isSubset(of: Self.baseline), "\(numbers)")
        #expect(!numbers.contains(Int(a)) && !numbers.contains(Int(b)))
    }
}

final class Locked<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value { lock.withLock { stored } }
    func set(_ value: Value) { lock.withLock { stored = value } }
}
