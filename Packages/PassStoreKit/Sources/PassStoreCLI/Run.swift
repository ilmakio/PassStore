import Darwin
import Foundation
import PassStoreIPC

/// The file `run` will exec, found before PassStore is asked, so the approval names it.
public struct ResolvedExecutable: Hashable, Sendable {
    /// Absolute. Shown in the approval and exec'd as is.
    public var path: String
    /// Identity at resolution time, compared again just before `execve`.
    public var identity: FileIdentity
}

/// Enough of `stat` to notice that a file was replaced or rewritten.
public struct FileIdentity: Hashable, Sendable {
    public var device: Int32
    public var inode: UInt64
    public var size: Int64
    public var modified: timespec

    public static func == (lhs: FileIdentity, rhs: FileIdentity) -> Bool {
        lhs.device == rhs.device && lhs.inode == rhs.inode && lhs.size == rhs.size
            && lhs.modified.tv_sec == rhs.modified.tv_sec && lhs.modified.tv_nsec == rhs.modified.tv_nsec
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(device)
        hasher.combine(inode)
    }

    /// Follows symbolic links, like `execve`.
    public static func of(_ path: String) -> FileIdentity? {
        var status = stat()
        guard stat(path, &status) == 0 else { return nil }
        return FileIdentity(device: status.st_dev, inode: status.st_ino, size: status.st_size, modified: status.st_mtimespec)
    }
}

public enum ExecutableResolver {
    /// Resolves `command` the way `execvp` would, against the inherited `PATH`, to an absolute
    /// path of an executable regular file.
    ///
    /// - A name containing `/` is used as given (made absolute against `workingDirectory`).
    /// - Otherwise each `PATH` entry is tried in order; an empty or relative entry is relative to
    ///   `workingDirectory`. Without `PATH`, `/usr/bin:/bin` is searched.
    public static func resolve(
        _ command: String,
        path searchPath: String?,
        workingDirectory: String,
        isExecutable: (String) -> Bool = isExecutableFile
    ) throws(CLIFailure) -> String {
        guard !command.isEmpty else { throw .usage("The command name is empty.", verb: "run") }
        if command.contains("/") {
            let absolute = absolutePath(command, relativeTo: workingDirectory)
            guard isExecutable(absolute) else {
                throw .usage("\(TerminalText.clean(command, limit: 200)): not an executable file.", verb: "run")
            }
            return absolute
        }
        let entries = (searchPath ?? "/usr/bin:/bin").split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        for entry in entries {
            let directory = absolutePath(entry.isEmpty ? "." : entry, relativeTo: workingDirectory)
            let candidate = (directory.hasSuffix("/") ? directory : directory + "/") + command
            if isExecutable(candidate) { return standardize(candidate) }
        }
        throw .usage("\(TerminalText.clean(command, limit: 200)): command not found in PATH.", verb: "run")
    }

    public static func isExecutableFile(_ path: String) -> Bool {
        var status = stat()
        guard stat(path, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else { return false }
        return access(path, X_OK) == 0
    }

    static func absolutePath(_ path: String, relativeTo directory: String) -> String {
        standardize(path.hasPrefix("/") ? path : (directory.hasSuffix("/") ? directory : directory + "/") + path)
    }

    /// Removes `.` components and duplicate slashes; leaves `..` and symlinks alone (the path
    /// shown must still lead to the same file).
    static func standardize(_ path: String) -> String {
        let parts = path.split(separator: "/", omittingEmptySubsequences: true).filter { $0 != "." }
        return "/" + parts.joined(separator: "/")
    }
}

/// §4.3 and §4.6: the child's environment.
public enum RunEnvironment {
    /// The inherited environment with the vault's variables merged in.
    ///
    /// - Each name the app sends must be a valid variable name, sent once, and not reserved
    ///   unless `--allow-reserved` was given. The app enforces the same rules; a violation here
    ///   means the app and the tool disagree, and nothing runs.
    /// - Vault values replace inherited ones, unless `noOverride`: then an inherited value
    ///   stays. Inherited entries keep their order; new names follow in the app's order.
    public static func merge(
        inherited: [String],
        vault: [VariableValue],
        noOverride: Bool,
        allowReserved: Bool
    ) throws(CLIFailure) -> [String] {
        var seen: Set<String> = []
        for variable in vault {
            guard VariableName.isValid(variable.name) else {
                throw CLIFailure(.internalError, "PassStore sent an invalid variable name; nothing was run.")
            }
            guard seen.insert(variable.name).inserted else {
                throw CLIFailure(.internalError, "PassStore sent \(variable.name) twice; nothing was run.")
            }
            if !allowReserved, VariableName.isReserved(variable.name) {
                throw CLIFailure(.internalError, "PassStore sent the reserved name \(variable.name) without --allow-reserved; nothing was run.")
            }
            guard !variable.value.utf8.contains(0) else {
                throw CLIFailure(.internalError, "The value of \(variable.name) contains a NUL byte, which an environment cannot hold; nothing was run.")
            }
        }
        let values = Dictionary(vault.map { ($0.name, $0.value) }, uniquingKeysWith: { first, _ in first })
        var result: [String] = []
        var present: Set<String> = []
        for entry in inherited {
            guard let equals = entry.firstIndex(of: "="), let value = values[String(entry[..<equals])] else {
                result.append(entry)
                continue
            }
            let name = String(entry[..<equals])
            if noOverride {
                result.append(entry)
                present.insert(name)
            } else if present.insert(name).inserted {
                result.append(name + "=" + value)
            }
            // A later duplicate of a replaced name is dropped: some programs read the last one.
        }
        for variable in vault where !present.contains(variable.name) {
            result.append(variable.name + "=" + variable.value)
        }
        return result
    }

    /// This process's environment, as raw `NAME=value` entries in order.
    public static func current() -> [String] {
        var entries: [String] = []
        var pointer = environ
        while let entry = pointer.pointee {
            entries.append(String(cString: entry))
            pointer += 1
        }
        return entries
    }
}

public enum Exec {
    /// Replaces this process with `executable`. Returns only on failure.
    ///
    /// The file must still be the one resolved before the request (same device, inode, size
    /// and modification time), so the approved path cannot be swapped while the approval
    /// waits.
    public static func replaceProcess(
        with executable: ResolvedExecutable,
        arguments: [String],
        environment: [String]
    ) -> CLIFailure {
        guard FileIdentity.of(executable.path) == executable.identity else {
            return CLIFailure(.internalError, "\(TerminalText.clean(executable.path, limit: 200)) changed while waiting for the approval; it was not run.")
        }
        var argv = arguments.map { strdup($0) }
        argv.append(nil)
        var envp = environment.map { strdup($0) }
        envp.append(nil)
        execve(executable.path, argv, envp)
        let error = errno
        for pointer in envp {
            if let pointer {
                memset_s(pointer, strlen(pointer), 0, strlen(pointer))
                free(pointer)
            }
        }
        for pointer in argv { free(pointer) }
        return CLIFailure(.internalError, "Could not run \(TerminalText.clean(executable.path, limit: 200)): \(String(cString: strerror(error))).")
    }
}
