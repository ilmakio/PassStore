import Darwin
import Foundation
@testable import PassStoreCLI
import PassStoreIPC
import Testing

/// A fresh directory under /tmp, removed by `remove()`.
final class TemporaryDirectory {
    let path: String

    init(prefix: String = "/tmp/pscli.") throws {
        var template = Array((prefix + "XXXXXX").utf8CString)
        guard let created = mkdtemp(&template) else { throw POSIXError(.EIO) }
        // Resolve /tmp → /private/tmp so paths compare equal to realpath results.
        path = realpathString(String(cString: created))
    }

    @discardableResult
    func makeDirectory(_ relative: String) throws -> String {
        let full = path + "/" + relative
        try FileManager.default.createDirectory(atPath: full, withIntermediateDirectories: true)
        return full
    }

    @discardableResult
    func makeFile(_ relative: String, contents: String = "data") throws -> String {
        let full = path + "/" + relative
        try FileManager.default.createDirectory(atPath: (full as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try contents.write(toFile: full, atomically: false, encoding: .utf8)
        return full
    }

    @discardableResult
    func makeExecutable(_ relative: String) throws -> String {
        let full = try makeFile(relative, contents: "#!/bin/sh\nexit 0\n")
        chmod(full, 0o755)
        return full
    }

    func remove() {
        // Make everything writable again first, in case a test removed write permission.
        if let enumerator = FileManager.default.enumerator(atPath: path) {
            for case let relative as String in enumerator { chmod(path + "/" + relative, 0o755) }
        }
        chmod(path, 0o755)
        try? FileManager.default.removeItem(atPath: path)
    }
}

func realpathString(_ path: String) -> String {
    guard let resolved = realpath(path, nil) else { return path }
    defer { free(resolved) }
    return String(cString: resolved)
}

@Suite("install and uninstall", .serialized)
struct InstallerTests {
    /// A fake PassStore.app with the tool inside, a home with ~/.local/bin, and a stand-in for
    /// /usr/local/bin. Nothing outside the temporary directory is touched.
    struct Fixture {
        let root: TemporaryDirectory
        let tool: String
        let home: String
        let userBin: String
        let systemBin: String

        init(appFolder: String = "Applications") throws {
            root = try TemporaryDirectory()
            home = try root.makeDirectory("home")
            tool = try root.makeExecutable("home/\(appFolder)/PassStore.app/Contents/Helpers/passstore")
            userBin = home + "/.local/bin"
            systemBin = try root.makeDirectory("usr-local-bin")
        }

        func installer(path: String? = nil, systemBin: String? = nil) -> Installer {
            Installer(toolPath: tool, searchPath: path ?? "\(userBin):/usr/bin:/bin", homeDirectory: home, systemDirectory: systemBin ?? self.systemBin)
        }

        func link(in directory: String) -> String { directory + "/passstore" }

        func target(of link: String) -> String? { try? FileManager.default.destinationOfSymbolicLink(atPath: link) }
    }

    @Test func installsIntoLocalBinWhenOnPath() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let report = f.installer().install(into: nil)
        #expect(report.exitCode == .success)
        #expect(report.lines == ["Installed: \(f.userBin)/passstore → \(f.tool)"])
        #expect(report.warnings.isEmpty)
        #expect(f.target(of: f.link(in: f.userBin)) == f.tool)

        // Again: already installed, nothing changes.
        let again = f.installer().install(into: nil)
        #expect(again.exitCode == .success)
        #expect(again.lines.first?.hasPrefix("Already installed") == true)
    }

    @Test func fallsBackToTheSystemDirectoryWhenLocalBinIsNotOnPath() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let report = f.installer(path: "/usr/bin:\(f.systemBin)").install(into: nil)
        #expect(report.exitCode == .success)
        #expect(f.target(of: f.link(in: f.systemBin)) == f.tool)
        #expect(!FileManager.default.fileExists(atPath: f.userBin))
    }

    @Test func printsTheSudoCommandWhenNothingIsWritable() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        chmod(f.systemBin, 0o555)
        let report = f.installer(path: "/usr/bin").install(into: nil)
        #expect(report.exitCode == .denied)
        #expect(report.lines.contains("  sudo ln -s '\(f.tool)' '\(f.systemBin)/passstore'"))
        #expect(!report.lines.joined().contains("-sf"), "a printed command must never overwrite")
        #expect(f.target(of: f.link(in: f.systemBin)) == nil)

        // The same for an explicit directory that is not writable.
        let explicit = f.installer().install(into: f.systemBin)
        #expect(explicit.exitCode == .denied)
        #expect(explicit.lines.contains("  sudo ln -s '\(f.tool)' '\(f.systemBin)/passstore'"))

        // A missing system directory gets its own mkdir line.
        let missing = f.installer(path: "/usr/bin", systemBin: f.root.path + "/no-such-dir").install(into: nil)
        #expect(missing.exitCode == .denied)
        #expect(missing.lines.contains("  sudo mkdir -p '\(f.root.path)/no-such-dir'"))
        #expect(missing.lines.contains("  sudo ln -s '\(f.tool)' '\(f.root.path)/no-such-dir/passstore'"))
    }

    @Test func aForeignFileIsCheckedBeforeAnySudoCommandIsPrinted() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        try f.root.makeFile("usr-local-bin/passstore", contents: "someone else's")
        chmod(f.systemBin, 0o555)
        let report = f.installer(path: "/usr/bin").install(into: nil)
        #expect(report.exitCode == .denied)
        #expect(report.lines.isEmpty, "no command may be printed for a foreign file: \(report.lines)")
        #expect(report.warnings.last?.contains("is not a link to PassStore") == true)
    }

    @Test func aStaleLinkOfOursInANonWritableDirectoryGetsAnExplicitRemoval() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        symlink("/Volumes/Old/PassStore.app/Contents/Helpers/passstore", f.systemBin + "/passstore")
        chmod(f.systemBin, 0o555)
        let report = f.installer(path: "/usr/bin").install(into: nil)
        #expect(report.exitCode == .denied)
        #expect(report.lines.contains("  sudo rm '\(f.systemBin)/passstore'    # the old link to /Volumes/Old/PassStore.app/Contents/Helpers/passstore"))
        #expect(report.lines.contains("  sudo ln -s '\(f.tool)' '\(f.systemBin)/passstore'"))
    }

    @Test func aDiskImageIsRefusedUnlessForced() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let dmg = Installer(toolPath: "/Volumes/PassStore/PassStore.app/Contents/Helpers/passstore", searchPath: f.userBin, homeDirectory: f.home, systemDirectory: f.systemBin)
        let refused = dmg.install(into: nil)
        #expect(refused.exitCode == .usage)
        #expect(refused.warnings.first?.contains("mounted volume") == true)
        #expect(!FileManager.default.fileExists(atPath: f.userBin + "/passstore"))
        let forced = dmg.install(into: nil, force: true)
        #expect(forced.exitCode == .success)
        #expect(forced.warnings.contains { $0.contains("not in an Applications folder") })
    }

    @Test func neverReplacesAForeignFile() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let dir = try f.root.makeDirectory("bin")
        try f.root.makeFile("bin/passstore", contents: "someone else's")
        let report = f.installer().install(into: dir)
        #expect(report.exitCode == .denied)
        #expect(report.warnings.last?.contains("is not a link to PassStore") == true)
        #expect(try String(contentsOfFile: dir + "/passstore", encoding: .utf8) == "someone else's")

        // A link to something else is not ours either.
        let other = try f.root.makeDirectory("bin2")
        symlink("/usr/bin/true", other + "/passstore")
        let linked = f.installer().install(into: other)
        #expect(linked.exitCode == .denied)
        #expect(f.target(of: other + "/passstore") == "/usr/bin/true")
    }

    @Test func replacesALinkToAnotherPassStoreCopy() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let dir = try f.root.makeDirectory("bin")
        symlink("/Volumes/Old/PassStore.app/Contents/Helpers/passstore", dir + "/passstore")
        let report = f.installer().install(into: dir)
        #expect(report.exitCode == .success)
        #expect(f.target(of: dir + "/passstore") == f.tool)
        #expect(report.warnings.contains { $0.contains("is not on your PATH") })
    }

    @Test func refusesAToolOutsideAnAppBundleOrTranslocated() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        let loose = Installer(toolPath: "/usr/local/opt/passstore", searchPath: f.userBin, homeDirectory: f.home, systemDirectory: f.systemBin)
        #expect(loose.install(into: nil).exitCode == .usage)
        let translocated = Installer(toolPath: "/private/var/folders/x/AppTranslocation/ABC/d/PassStore.app/Contents/Helpers/passstore",
                                     searchPath: f.userBin, homeDirectory: f.home, systemDirectory: f.systemBin)
        #expect(translocated.install(into: nil).exitCode == .usage)
        #expect(f.installer().install(into: f.root.path + "/missing").exitCode == .usage)
    }

    @Test func warnsWhenTheAppIsNotInApplications() throws {
        let f = try Fixture(appFolder: "Downloads")
        defer { f.root.remove() }
        let report = f.installer().install(into: nil)
        #expect(report.exitCode == .success)
        #expect(report.warnings.contains { $0.contains("not in an Applications folder") })
    }

    @Test func uninstallRemovesOnlyPassStoreLinks() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        #expect(f.installer().install(into: nil).exitCode == .success)
        symlink("/Applications/PassStore.app/Contents/Helpers/passstore", f.systemBin + "/passstore")

        let report = f.installer().uninstall(from: nil)
        #expect(report.exitCode == .success)
        #expect(report.lines == ["Removed: \(f.userBin)/passstore", "Removed: \(f.systemBin)/passstore"])
        #expect(f.target(of: f.link(in: f.userBin)) == nil)

        // Foreign files are left alone, and an empty run says so.
        try f.root.makeFile("usr-local-bin/passstore", contents: "mine")
        let second = f.installer().uninstall(from: nil)
        #expect(second.exitCode == .success)
        #expect(second.warnings == ["passstore: \(f.systemBin)/passstore is not a link to PassStore; left alone."])
        #expect(second.lines.first?.hasPrefix("No passstore link to remove") == true)
        #expect(FileManager.default.fileExists(atPath: f.systemBin + "/passstore"))
    }

    @Test func uninstallPrintsSudoWhenNotWritable() throws {
        let f = try Fixture()
        defer { f.root.remove() }
        symlink(f.tool, f.systemBin + "/passstore")
        chmod(f.systemBin, 0o555)
        let report = f.installer().uninstall(from: f.systemBin)
        #expect(report.exitCode == .denied)
        #expect(report.lines.contains("  sudo rm '\(f.systemBin)/passstore'"))
        #expect(f.target(of: f.systemBin + "/passstore") == f.tool)
    }

    @Test func quoting() {
        #expect(Installer.quote("/Applications/It's Here.app") == #"'/Applications/It'\''s Here.app'"#)
        #expect(Installer.pointsIntoPassStore("/Applications/PassStore.app/Contents/Helpers/passstore"))
        #expect(Installer.pointsIntoPassStore("/Users/x/Applications/PassStore Beta.app/Contents/Helpers/passstore"))
        #expect(!Installer.pointsIntoPassStore("/usr/local/bin/passstore"))
        #expect(!Installer.pointsIntoPassStore("/Contents/Helpers/passstore"))
    }
}

private let goldenDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Golden")
private let recording = ProcessInfo.processInfo.environment["PASSSTOREKIT_RECORD_GOLDENS"] != nil

@Suite("Shell completions")
struct CompletionTests {
    @Test(arguments: Shell.allCases)
    func snapshot(_ shell: Shell) throws {
        let script = Completions.script(for: shell)
        let url = goldenDirectory.appendingPathComponent("completions.\(shell.rawValue)")
        if recording { try script.write(to: url, atomically: true, encoding: .utf8) }
        let golden = try String(contentsOf: url, encoding: .utf8)
        #expect(script == golden, "completions for \(shell.rawValue) changed; re-record with PASSSTOREKIT_RECORD_GOLDENS=1 and review the diff")
    }

    @Test(arguments: Shell.allCases)
    func syntax(_ shell: Shell) throws {
        let interpreter: String
        let arguments: [String]
        switch shell {
        case .zsh: (interpreter, arguments) = ("/bin/zsh", ["-n"])
        case .bash: (interpreter, arguments) = ("/bin/bash", ["-n"])
        case .fish:
            guard let fish = ["/opt/homebrew/bin/fish", "/usr/local/bin/fish"].first(where: FileManager.default.isExecutableFile(atPath:)) else {
                return // fish is not installed here; the snapshot still covers the script.
            }
            (interpreter, arguments) = (fish, ["--no-execute"])
        }
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let file = try root.makeFile("script", contents: Completions.script(for: shell))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: interpreter)
        process.arguments = arguments + [file]
        let errors = Pipe()
        process.standardError = errors
        process.standardOutput = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(process.terminationStatus == 0, "\(shell.rawValue): \(message)")
    }

    @Test func coversEveryVerbAndOption() {
        for shell in Shell.allCases {
            let script = Completions.script(for: shell)
            for verb in Verbs.all {
                #expect(script.contains(verb.name), "\(shell.rawValue) lacks \(verb.name)")
                for option in verb.options {
                    #expect(script.contains(shell == .fish ? "-l \(option.name)" : "--\(option.name)"), "\(shell.rawValue) lacks --\(option.name)")
                }
            }
        }
    }

    @Test func bashCompletesVerbsAndOptions() throws {
        // Load the script into a real bash and ask it.
        let root = try TemporaryDirectory()
        defer { root.remove() }
        let file = try root.makeFile("passstore.bash", contents: Completions.script(for: .bash))
        func complete(_ words: [String]) throws -> [String] {
            let quoted = words.map { "'\($0)'" }.joined(separator: " ")
            let program = "source '\(file)'; COMP_WORDS=(\(quoted)); COMP_CWORD=\(words.count - 1); _passstore; printf '%s\\n' \"${COMPREPLY[@]}\""
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/bash")
            process.arguments = ["--noprofile", "--norc", "-c", program]
            let output = Pipe()
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            return String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).split(separator: "\n").map(String.init)
        }
        #expect(try complete(["passstore", "ru"]) == ["run"])
        #expect(try complete(["passstore", "scan", "--st"]).sorted() == ["--staged", "--strict"])
        #expect(try complete(["passstore", "completions", "f"]) == ["fish"])
        #expect(try complete(["passstore", "help", "exit"]) == ["exit-codes"])
    }
}
