import Darwin
import Foundation
import PassStoreIPC

/// D7: `passstore install` and `uninstall` manage a symbolic link on the PATH that points to
/// the tool inside PassStore.app, so a Sparkle update of the app updates the command. Nothing
/// is ever run with privileges: when a directory is not writable, the `sudo` command is printed
/// for the person to run.
public struct Installer {
    /// The tool's real path, which links point to.
    public var toolPath: String
    /// `PATH`, to pick the default directory and to warn when the chosen one is not on it.
    public var searchPath: String?
    public var homeDirectory: String
    /// `/usr/local/bin`; replaceable for tests.
    public var systemDirectory: String

    public static let linkName = "passstore"

    public init(toolPath: String, searchPath: String?, homeDirectory: String, systemDirectory: String = "/usr/local/bin") {
        self.toolPath = toolPath
        self.searchPath = searchPath
        self.homeDirectory = homeDirectory
        self.systemDirectory = systemDirectory
    }

    public struct Report: Hashable, Sendable {
        public var exitCode: ExitCode
        /// For stdout.
        public var lines: [String]
        /// For stderr.
        public var warnings: [String]
    }

    var userDirectory: String { (homeDirectory.hasSuffix("/") ? String(homeDirectory.dropLast()) : homeDirectory) + "/.local/bin" }

    // MARK: Install

    public func install(into requested: String?) -> Report {
        guard let bundle = ToolLocation.appBundle(containingTool: toolPath) else {
            return Report(exitCode: .usage, lines: [], warnings: [
                "passstore: install links the passstore inside PassStore.app (…/PassStore.app/Contents/Helpers/passstore); this one is \(TerminalText.clean(toolPath, limit: 300)).",
            ])
        }
        if bundle.contains("/AppTranslocation/") {
            return Report(exitCode: .usage, lines: [], warnings: [
                "passstore: PassStore is running from a temporary, read-only location. Move PassStore.app to the Applications folder, open it once, then run install again.",
            ])
        }
        var warnings: [String] = []
        let applications = ["/Applications/", homeDirectory + "/Applications/"]
        if !applications.contains(where: { bundle.hasPrefix($0) }) {
            warnings.append("passstore: warning: PassStore.app is not in an Applications folder; the link breaks if you move it.")
        }

        let directory: String
        if let requested {
            directory = ExecutableResolver.absolutePath(requested, relativeTo: FileManager.default.currentDirectoryPath)
            guard isDirectory(directory) else {
                return Report(exitCode: .usage, lines: [], warnings: warnings + ["passstore: \(TerminalText.clean(directory, limit: 300)) is not a directory."])
            }
        } else if isOnPath(userDirectory) {
            directory = userDirectory
            if !isDirectory(directory) {
                do {
                    try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
                } catch {
                    return Report(exitCode: .denied, lines: [], warnings: warnings + ["passstore: could not create \(directory)."])
                }
            }
        } else if isDirectory(systemDirectory), access(systemDirectory, W_OK) == 0 {
            directory = systemDirectory
        } else {
            let link = systemDirectory + "/" + Self.linkName
            return Report(exitCode: .denied, lines: [
                "\(systemDirectory) is not writable and \(userDirectory) is not on your PATH. Run:",
                "  sudo mkdir -p \(Self.quote(systemDirectory)) && sudo ln -sf \(Self.quote(toolPath)) \(Self.quote(link))",
                "or add \(userDirectory) to your PATH and run install again.",
            ], warnings: warnings)
        }

        let link = (directory.hasSuffix("/") ? String(directory.dropLast()) : directory) + "/" + Self.linkName
        if !isOnPath(directory) {
            warnings.append("passstore: warning: \(directory) is not on your PATH.")
        }
        switch existing(at: link) {
        case .none:
            break
        case let .symlink(target):
            if target == toolPath || resolved(link) == toolPath {
                return Report(exitCode: .success, lines: ["Already installed: \(link) → \(toolPath)"], warnings: warnings)
            }
            guard Self.pointsIntoPassStore(target) else {
                return Report(exitCode: .denied, lines: [], warnings: warnings + [
                    "passstore: \(link) is a link to \(TerminalText.clean(target, limit: 300)), not to PassStore. It was left alone; remove it yourself or choose another directory with --dir.",
                ])
            }
        case .other:
            return Report(exitCode: .denied, lines: [], warnings: warnings + [
                "passstore: \(link) exists and is not a link to PassStore. It was left alone; remove it yourself or choose another directory with --dir.",
            ])
        }
        guard access(directory, W_OK) == 0 else {
            return Report(exitCode: .denied, lines: [
                "\(directory) is not writable. Run:",
                "  sudo ln -sf \(Self.quote(toolPath)) \(Self.quote(link))",
            ], warnings: warnings)
        }
        // A new link next to the old one, renamed over it: the command never disappears.
        let temporary = link + ".install-\(getpid())"
        unlink(temporary)
        guard symlink(toolPath, temporary) == 0 else {
            return Report(exitCode: .denied, lines: [], warnings: warnings + ["passstore: could not create \(link): \(String(cString: strerror(errno)))."])
        }
        guard rename(temporary, link) == 0 else {
            let error = errno
            unlink(temporary)
            return Report(exitCode: .denied, lines: [], warnings: warnings + ["passstore: could not create \(link): \(String(cString: strerror(error)))."])
        }
        return Report(exitCode: .success, lines: ["Installed: \(link) → \(toolPath)"], warnings: warnings)
    }

    // MARK: Uninstall

    public func uninstall(from requested: String?) -> Report {
        let directories: [String]
        if let requested {
            directories = [ExecutableResolver.absolutePath(requested, relativeTo: FileManager.default.currentDirectoryPath)]
        } else {
            directories = [userDirectory, systemDirectory]
        }
        var lines: [String] = []
        var warnings: [String] = []
        var exitCode = ExitCode.success
        var found = false
        for directory in directories {
            let link = (directory.hasSuffix("/") ? String(directory.dropLast()) : directory) + "/" + Self.linkName
            switch existing(at: link) {
            case .none:
                continue
            case .other:
                warnings.append("passstore: \(link) is not a link to PassStore; left alone.")
            case let .symlink(target):
                guard Self.pointsIntoPassStore(target) else {
                    warnings.append("passstore: \(link) links to \(TerminalText.clean(target, limit: 300)), not to PassStore; left alone.")
                    continue
                }
                found = true
                if access(directory, W_OK) == 0, unlink(link) == 0 {
                    lines.append("Removed: \(link)")
                } else {
                    exitCode = .denied
                    lines += ["\(directory) is not writable. Run:", "  sudo rm \(Self.quote(link))"]
                }
            }
        }
        if !found, exitCode == .success {
            lines.append("No passstore link to remove in \(directories.joined(separator: " or ")).")
        }
        return Report(exitCode: exitCode, lines: lines, warnings: warnings)
    }

    // MARK: Helpers

    enum Existing: Equatable {
        case none
        case symlink(String)
        case other
    }

    func existing(at path: String) -> Existing {
        var status = stat()
        guard lstat(path, &status) == 0 else { return .none }
        guard (status.st_mode & S_IFMT) == S_IFLNK else { return .other }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) + 1)
        let length = readlink(path, &buffer, buffer.count - 1)
        guard length >= 0 else { return .other }
        return .symlink(String(decoding: buffer.prefix(length).map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }

    func resolved(_ path: String) -> String? {
        guard let real = realpath(path, nil) else { return nil }
        defer { free(real) }
        return String(cString: real)
    }

    func isDirectory(_ path: String) -> Bool {
        var status = stat()
        return stat(path, &status) == 0 && (status.st_mode & S_IFMT) == S_IFDIR
    }

    func isOnPath(_ directory: String) -> Bool {
        let wanted = ExecutableResolver.standardize(directory)
        return (searchPath ?? "").split(separator: ":").contains { entry in
            let expanded = entry.hasPrefix("~/") ? homeDirectory + entry.dropFirst() : String(entry)
            return expanded.hasPrefix("/") && ExecutableResolver.standardize(expanded) == wanted
        }
    }

    /// A link `install` made, pointing into some PassStore.app (this one or another copy, even
    /// one since deleted).
    public static func pointsIntoPassStore(_ target: String) -> Bool {
        ToolLocation.appBundle(containingTool: target) != nil
    }

    /// Single-quoted for a POSIX shell.
    public static func quote(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
