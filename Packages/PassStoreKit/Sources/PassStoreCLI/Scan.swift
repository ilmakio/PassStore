import Darwin
import Foundation
import PassStoreIPC

/// One file's content to upload.
public struct ScanInput: Hashable, Sendable {
    /// Repository-relative (staged) or as named on the command line (paths).
    public var path: String
    public var data: Data

    public init(path: String, data: Data) {
        self.path = path
        self.data = data
    }
}

/// What the tool left out, and why. Reported as warnings.
public struct ScanSkips: Hashable, Sendable {
    public var tooLarge: [String] = []
    public var binary: [String] = []
    /// Paths the protocol cannot carry (control characters, invalid UTF-8, too long).
    public var unnamable: Int = 0
    /// Files left out because the scan reached its total limit.
    public var overTotal: [String] = []
    /// Files left out because the scan reached `ScanLimits.maximumBlobCount`.
    public var tooMany: Int = 0

    public init() {}

    public var warnings: [String] {
        var lines: [String] = []
        if !tooLarge.isEmpty { lines.append("not checked, over 4 MiB: \(Self.list(tooLarge))") }
        if !overTotal.isEmpty { lines.append("not checked, over the 32 MiB limit for one scan: \(Self.list(overTotal))") }
        if tooMany > 0 { lines.append("not checked: \(tooMany) file(s) over the limit of \(ScanLimits.maximumBlobCount) files for one scan") }
        if unnamable > 0 { lines.append("not checked: \(unnamable) file(s) whose names contain control characters or are not UTF-8") }
        return lines
    }

    static func list(_ paths: [String]) -> String {
        let shown = paths.prefix(5).map { TerminalText.clean($0, limit: 200) }.joined(separator: ", ")
        return paths.count > 5 ? shown + " and \(paths.count - 5) more" : shown
    }
}

public enum ScanUpload {
    /// Bytes looked at for a NUL to call a file binary, as git and the app's scanner do.
    public static let binaryProbeLength = 8000

    public static func isBinary(_ data: Data) -> Bool {
        data.prefix(binaryProbeLength).contains(0)
    }

    /// Whether a path can travel in a `scanChunk` (the app rejects the whole upload otherwise).
    public static func isSendable(_ path: String) -> Bool {
        !path.isEmpty && path.utf8.count <= MessageValidator.maximumStringByteCount
            && !path.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    /// The messages for one scan: `scanBegin`, the chunks of every input (at most
    /// `ScanLimits.maximumChunkLength` bytes each, the last one of a file marked), `scanEnd`.
    public static func messages(_ begin: ScanBegin, inputs: [ScanInput]) -> [ClientMessage] {
        var messages: [ClientMessage] = [.scanBegin(begin)]
        for input in inputs {
            if input.data.isEmpty {
                messages.append(.scanChunk(ScanChunk(path: input.path, data: Data(), last: true)))
                continue
            }
            var offset = input.data.startIndex
            while offset < input.data.endIndex {
                let end = input.data.index(offset, offsetBy: ScanLimits.maximumChunkLength, limitedBy: input.data.endIndex) ?? input.data.endIndex
                messages.append(.scanChunk(ScanChunk(path: input.path, data: Data(input.data[offset..<end]), last: end == input.data.endIndex)))
                offset = end
            }
        }
        messages.append(.scanEnd(ScanEnd()))
        return messages
    }

    /// What a file costs toward `ScanLimits.maximumTotalLength`, as the app counts it: its data,
    /// plus its path and `ScanLimits.chunkOverhead` for every chunk it is sent in.
    public static func accountedLength(path: String, size: Int) -> Int {
        let chunks = max(1, (size + ScanLimits.maximumChunkLength - 1) / ScanLimits.maximumChunkLength)
        return size + chunks * (path.utf8.count + ScanLimits.chunkOverhead)
    }

    /// Applies the per-file, file-count and total limits to candidate files, in order.
    static func select(_ candidates: [(path: String, size: Int)], skips: inout ScanSkips) -> [String] {
        var selected: [String] = []
        var total = 0
        for candidate in candidates {
            guard isSendable(candidate.path) else {
                skips.unnamable += 1
                continue
            }
            if candidate.size > ScanLimits.maximumBlobLength {
                skips.tooLarge.append(candidate.path)
                continue
            }
            if selected.count == ScanLimits.maximumBlobCount {
                skips.tooMany += 1
                continue
            }
            let cost = accountedLength(path: candidate.path, size: candidate.size)
            if total + cost > ScanLimits.maximumTotalLength {
                skips.overTotal.append(candidate.path)
                continue
            }
            total += cost
            selected.append(candidate.path)
        }
        return selected
    }
}

// MARK: - Staged files

/// Reads what `git commit` would record: the index blobs of added, copied, modified and renamed
/// files (§4.9). The working tree is never read.
///
/// git runs with options that keep a repository from running commands of its own choosing
/// (`core.fsmonitor`, hooks), without optional locks, with an environment reduced to what
/// locates the repository and its index, and with a time limit.
public struct StagedFiles {
    public var git: String
    public var workingDirectory: String
    public var environment: [String: String]
    /// The longest any one git command may run; it is killed after that.
    public var timeout: TimeInterval = 120
    /// When set, no git command runs past it (killed then), whatever `timeout` says: one
    /// budget for all of them (`scan --staged`).
    public var deadline: ContinuousClock.Instant?
    /// Called with each git's pid once it started (a test seam).
    var spawned: (pid_t) -> Void = { _ in }

    public init(git: String, workingDirectory: String, environment: [String: String]) {
        self.git = git
        self.workingDirectory = workingDirectory
        self.environment = environment
    }

    /// Put before every git command.
    public static let globalOptions = [
        "--no-pager", "--no-optional-locks",
        "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.untrackedCache=false",
    ]

    /// Variables passed through to git: those that say which repository, index and objects to
    /// use (a pre-commit hook's `GIT_INDEX_FILE` matters), and the basics. Everything else,
    /// `GIT_CONFIG_*` and `GIT_EXTERNAL_DIFF` included, is dropped.
    public static let passedVariables: Set<String> = [
        "PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "USER", "LOGNAME",
        "GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CEILING_DIRECTORIES",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    ]

    public static func gitEnvironment(from environment: [String: String]) -> [String: String] {
        var result = environment.filter { passedVariables.contains($0.key) }
        result["GIT_OPTIONAL_LOCKS"] = "0"
        result["GIT_TERMINAL_PROMPT"] = "0"
        return result
    }

    /// The repository's top-level directory.
    public func topLevel() throws(CLIFailure) -> String {
        let result = try run(["rev-parse", "--show-toplevel"])
        guard result.status == 0, let top = String(data: result.output, encoding: .utf8)?.trimmingCharacters(in: .newlines), top.hasPrefix("/") else {
            throw .usage("Not inside a git repository.", verb: "scan")
        }
        return top
    }

    public struct Entry: Hashable {
        var path: String
        var blob: String
    }

    /// Staged regular files (not symlinks or submodules), with their index blob ids.
    public func entries(in top: String) throws(CLIFailure) -> [Entry] {
        let result = try run(["-C", top, "diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACMR"])
        guard result.status == 0 else { throw CLIFailure(.internalError, "git diff --cached failed.") }
        // Records: ":<old mode> <new mode> <old id> <new id> <status>" NUL "<path>" NUL.
        let fields = result.output.split(separator: 0, omittingEmptySubsequences: false)
        var entries: [Entry] = []
        var index = 0
        while index + 1 < fields.count {
            let header = String(decoding: fields[index], as: UTF8.self)
            let pathBytes = fields[index + 1]
            index += 2
            let parts = header.split(separator: " ")
            guard header.hasPrefix(":"), parts.count >= 5 else { continue }
            let mode = parts[1]
            guard mode == "100644" || mode == "100755" else { continue }
            guard let path = String(validating: Array(pathBytes), as: UTF8.self) else {
                entries.append(Entry(path: "", blob: String(parts[3])))
                continue
            }
            entries.append(Entry(path: path, blob: String(parts[3])))
        }
        return entries
    }

    /// The staged content of `entries`, within the limits.
    public func inputs(for entries: [Entry], top: String, skips: inout ScanSkips) throws(CLIFailure) -> [ScanInput] {
        guard !entries.isEmpty else { return [] }
        // Sizes first, so oversized blobs are never read.
        let check = try run(["-C", top, "cat-file", "--batch-check"], input: Data(entries.map { $0.blob + "\n" }.joined().utf8))
        guard check.status == 0 else { throw CLIFailure(.internalError, "git cat-file --batch-check failed.") }
        let sizeLines = String(decoding: check.output, as: UTF8.self).split(separator: "\n")
        guard sizeLines.count == entries.count else { throw CLIFailure(.internalError, "git cat-file returned an unexpected answer.") }
        var candidates: [(path: String, size: Int)] = []
        var blobByPath: [String: String] = [:]
        for (entry, line) in zip(entries, sizeLines) {
            let parts = line.split(separator: " ")
            guard parts.count == 3, parts[1] == "blob", let size = Int(parts[2]) else { continue }
            candidates.append((entry.path, size))
            blobByPath[entry.path] = entry.blob
        }
        let selected = ScanUpload.select(candidates, skips: &skips)
        guard !selected.isEmpty else { return [] }

        let batch = try run(["-C", top, "cat-file", "--batch"], input: Data(selected.compactMap { blobByPath[$0] }.map { $0 + "\n" }.joined().utf8))
        guard batch.status == 0 else { throw CLIFailure(.internalError, "git cat-file --batch failed.") }
        // Each object: "<id> blob <size>\n" <size bytes> "\n".
        var inputs: [ScanInput] = []
        let output = batch.output
        var offset = output.startIndex
        for path in selected {
            guard let newline = output[offset...].firstIndex(of: 0x0A) else { throw CLIFailure(.internalError, "git cat-file output ended early.") }
            let header = String(decoding: output[offset..<newline], as: UTF8.self).split(separator: " ")
            guard header.count == 3, let size = Int(header[2]) else { throw CLIFailure(.internalError, "git cat-file returned an unexpected header.") }
            let start = output.index(after: newline)
            guard output.distance(from: start, to: output.endIndex) >= size + 1 else { throw CLIFailure(.internalError, "git cat-file output ended early.") }
            let end = output.index(start, offsetBy: size)
            let data = Data(output[start..<end])
            offset = output.index(after: end)
            if ScanUpload.isBinary(data) {
                skips.binary.append(path)
                continue
            }
            inputs.append(ScanInput(path: path, data: data))
        }
        return inputs
    }

    struct Result {
        var status: Int32
        var output: Data
    }

    /// Runs git (see the type's notes) through `ChildProcess`, so it inherits only its standard
    /// streams. `input` is written from another thread so a large answer cannot deadlock the
    /// pipes. A git that runs longer than `timeout` is killed.
    func run(_ arguments: [String], input: Data? = nil) throws(CLIFailure) -> Result {
        let limit = effectiveTimeout()
        guard limit > 0 else {
            throw CLIFailure(.internalError, "git was not run: the check's time ran out.")
        }
        let child: ChildProcess
        do {
            child = try ChildProcess.spawn(
                git,
                arguments: Self.globalOptions + arguments,
                environment: Self.gitEnvironment(from: environment),
                workingDirectory: workingDirectory,
                input: input != nil,
                captureOutput: true
            )
        } catch {
            throw CLIFailure(.internalError, "git could not be started (\(String(cString: strerror(error.errno)))).")
        }
        spawned(child.pid)
        if let input, let writer = child.input {
            Thread.detachNewThread {
                ChildProcess.writeAll(input, to: writer)
                close(writer)
            }
        }
        let collected = OutputCollector()
        let finishedReading = DispatchSemaphore(value: 0)
        if let reader = child.output {
            Thread.detachNewThread {
                collected.set(ChildProcess.readAll(reader))
                close(reader)
                finishedReading.signal()
            }
        } else {
            finishedReading.signal()
        }
        guard let status = child.wait(timeout: limit) else {
            child.kill()
            throw CLIFailure(.internalError, "git did not finish within \(Int(limit.rounded(.up))) seconds; it was stopped.")
        }
        // A grandchild that inherited the pipe could keep it open; do not wait for it forever.
        _ = finishedReading.wait(timeout: .now() + 5)
        return Result(status: ChildProcess.exitCode(status) ?? -1, output: collected.data)
    }

    /// `timeout`, or the time left before `deadline` if that is shorter.
    func effectiveTimeout() -> TimeInterval {
        guard let deadline else { return timeout }
        let left = deadline - ContinuousClock.now
        let seconds = Double(left.components.seconds) + Double(left.components.attoseconds) / 1e18
        return min(timeout, max(0, seconds))
    }

    final class OutputCollector: @unchecked Sendable {
        private let lock = NSLock()
        private var value = Data()
        func set(_ data: Data) { lock.withLock { value = data } }
        var data: Data { lock.withLock { value } }
    }

    /// `git` from the PATH, else `/usr/bin/git`.
    public static func findGit(path: String?, workingDirectory: String) -> String? {
        if let found = try? ExecutableResolver.resolve("git", path: path, workingDirectory: workingDirectory) { return found }
        return ExecutableResolver.isExecutableFile("/usr/bin/git") ? "/usr/bin/git" : nil
    }
}

// MARK: - Named paths

public enum PathFiles {
    /// The regular files named by `paths`, directories walked (without following symbolic
    /// links, skipping `.git`), each once, within the limits.
    public static func inputs(_ paths: [String], workingDirectory: String, skips: inout ScanSkips) throws(CLIFailure) -> [ScanInput] {
        var files: [(display: String, absolute: String, size: Int)] = []
        var seen: Set<String> = []
        func add(_ display: String, _ absolute: String, _ size: Int) {
            guard seen.insert(absolute).inserted else { return }
            files.append((display, absolute, size))
        }
        for path in paths {
            let absolute = ExecutableResolver.absolutePath(path, relativeTo: workingDirectory)
            var status = stat()
            guard lstat(absolute, &status) == 0 else {
                throw .usage("\(TerminalText.clean(path, limit: 200)): no such file or folder.", verb: "scan")
            }
            switch status.st_mode & S_IFMT {
            case S_IFREG:
                add(path, absolute, Int(status.st_size))
            case S_IFDIR:
                for (relative, size) in walk(absolute) {
                    let display = (path.hasSuffix("/") ? path : path + "/") + relative
                    add(display, absolute + "/" + relative, size)
                }
            default:
                continue
            }
        }
        var bySize: [String: String] = [:]
        for file in files { bySize[file.display] = file.absolute }
        let selected = ScanUpload.select(files.map { ($0.display, $0.size) }, skips: &skips)
        var inputs: [ScanInput] = []
        for display in selected {
            guard let absolute = bySize[display], let data = FileManager.default.contents(atPath: absolute) else { continue }
            guard data.count <= ScanLimits.maximumBlobLength else {
                skips.tooLarge.append(display)
                continue
            }
            if ScanUpload.isBinary(data) {
                skips.binary.append(display)
                continue
            }
            inputs.append(ScanInput(path: display, data: data))
        }
        return inputs
    }

    /// Regular files under `directory`, relative and sorted.
    static func walk(_ directory: String) -> [(String, Int)] {
        var result: [(String, Int)] = []
        var stack = [""]
        while let relative = stack.popLast() {
            let current = relative.isEmpty ? directory : directory + "/" + relative
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: current) else { continue }
            for name in names.sorted() {
                let childRelative = relative.isEmpty ? name : relative + "/" + name
                var status = stat()
                guard lstat(directory + "/" + childRelative, &status) == 0 else { continue }
                switch status.st_mode & S_IFMT {
                case S_IFREG: result.append((childRelative, Int(status.st_size)))
                case S_IFDIR where name != ".git": stack.append(childRelative)
                default: continue
                }
            }
        }
        return result.sorted { $0.0 < $1.0 }
    }
}
