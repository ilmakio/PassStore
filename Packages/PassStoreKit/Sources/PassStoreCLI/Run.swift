import Darwin
import Foundation
import PassStoreIPC
import Security

/// The file `run` will exec, found before PassStore is asked, so the approval names it.
public struct ResolvedExecutable: Hashable, Sendable {
    /// Absolute. Shown in the approval and exec'd as is.
    public var path: String
    /// Identity at resolution time, compared again just before `execve`.
    public var identity: FileIdentity
}

/// Enough of `stat` to notice that a file was replaced or rewritten: which file (device,
/// inode), its size, its modification and status-change times, its mode, owner and flags.
///
/// The status-change time (`st_ctimespec`) is what makes an in-place rewrite visible: the
/// writer can set the modification time back (`futimes`), but nothing in user space can set
/// the change time (security review of #62, M3).
public struct FileIdentity: Hashable, Sendable {
    public var device: Int32
    public var inode: UInt64
    public var size: Int64
    public var modified: timespec
    public var changed: timespec
    public var mode: UInt16
    public var owner: uid_t
    public var flags: UInt32

    public static func == (lhs: FileIdentity, rhs: FileIdentity) -> Bool {
        lhs.device == rhs.device && lhs.inode == rhs.inode && lhs.size == rhs.size
            && lhs.modified.tv_sec == rhs.modified.tv_sec && lhs.modified.tv_nsec == rhs.modified.tv_nsec
            && lhs.changed.tv_sec == rhs.changed.tv_sec && lhs.changed.tv_nsec == rhs.changed.tv_nsec
            && lhs.mode == rhs.mode && lhs.owner == rhs.owner && lhs.flags == rhs.flags
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(device)
        hasher.combine(inode)
    }

    /// Follows symbolic links, like `execve`.
    public static func of(_ path: String) -> FileIdentity? {
        var status = stat()
        guard stat(path, &status) == 0 else { return nil }
        return FileIdentity(status)
    }

    init(device: Int32, inode: UInt64, size: Int64, modified: timespec, changed: timespec, mode: UInt16, owner: uid_t, flags: UInt32) {
        self.device = device
        self.inode = inode
        self.size = size
        self.modified = modified
        self.changed = changed
        self.mode = mode
        self.owner = owner
        self.flags = flags
    }

    init(_ status: stat) {
        self.init(
            device: status.st_dev, inode: status.st_ino, size: status.st_size,
            modified: status.st_mtimespec, changed: status.st_ctimespec,
            mode: status.st_mode, owner: status.st_uid, flags: status.st_flags
        )
    }
}

extension ExecutableIdentity {
    /// The identity `run` reports of the file at `path` (whose `stat` is `identity`): the same
    /// fields, the cdhash of a validly signed Mach-O, whether it is a `#!` script, and whether
    /// the person running the tool could write it or a folder on its path.
    ///
    /// Reads the path several times; `ExecutableSnapshot.take` reads it once.
    public static func of(_ path: String, identity: FileIdentity) -> ExecutableIdentity {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC)
        let writable = isWritableByUser(path)
        guard descriptor >= 0 else { return make(identity, cdhash: nil, isScript: false, writableByUser: writable) }
        defer { close(descriptor) }
        return make(identity, cdhash: cdhash(ofDescriptor: descriptor), isScript: startsWithShebang(descriptor), writableByUser: writable)
    }

    static func make(_ identity: FileIdentity, cdhash: Data?, isScript: Bool, writableByUser: Bool) -> ExecutableIdentity {
        ExecutableIdentity(
            device: UInt64(UInt32(bitPattern: identity.device)),
            inode: identity.inode,
            size: identity.size,
            modifiedSeconds: Int64(identity.modified.tv_sec),
            modifiedNanoseconds: Int64(identity.modified.tv_nsec),
            changedSeconds: Int64(identity.changed.tv_sec),
            changedNanoseconds: Int64(identity.changed.tv_nsec),
            mode: UInt32(identity.mode),
            owner: UInt32(identity.owner),
            flags: identity.flags,
            cdhash: cdhash,
            isScript: isScript,
            writableByUser: writableByUser
        )
    }

    /// The cdhash of the open file `descriptor`, read through `/dev/fd/N`: the same open file,
    /// whatever the path now names. Only for a file whose signature validates
    /// (`SecStaticCodeCheckValidity`: the code directory and every page hash match the file):
    /// the hash an unsigned or tampered file claims means nothing, so it gets none (security
    /// review of #62, M3).
    static func cdhash(ofDescriptor descriptor: Int32) -> Data? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: "/dev/fd/\(descriptor)") as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSDoNotValidateResources), nil) == errSecSuccess else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let hash = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
              hash.count == 20 || hash.count == 32
        else { return nil }
        return hash
    }

    /// Whether this user could change what `path` runs: write the file itself, or any folder
    /// on the way to it (as given, and after symbolic links), where the file or a folder could
    /// be renamed and replaced. Unknown (a path that does not resolve) counts as writable.
    public static func isWritableByUser(_ path: String) -> Bool {
        guard let resolved = realpath(path, nil) else { return true }
        let real = String(cString: resolved)
        free(resolved)
        for candidate in Set([path, real]) {
            if access(candidate, W_OK) == 0 { return true }
            var folder = candidate
            while folder != "/" {
                folder = (folder as NSString).deletingLastPathComponent
                if folder.isEmpty { folder = "/" }
                if access(folder, W_OK) == 0 { return true }
            }
        }
        return false
    }

    static func startsWithShebang(_ descriptor: Int32) -> Bool {
        var bytes: [UInt8] = [0, 0]
        return pread(descriptor, &bytes, 2, 0) == 2 && bytes == [0x23, 0x21]
    }
}

/// What `run` knows of the program before asking PassStore, read from one open file (N2).
///
/// The file is opened once (following symbolic links, like `execve`); its `stat`, its first two
/// bytes and its cdhash all come from that descriptor. The path is then looked up again, and the
/// snapshot is refused unless it still names the same file (`FileIdentity`: device, inode, size,
/// modification and change times, mode, owner, flags), so the approval cannot describe one file
/// while the path names another.
///
/// macOS has no `fexecve`: the path is exec'd, not the descriptor. Between the last check
/// (`Exec.changed`) and `execve` a writer of the file or of its directory can still swap it;
/// see the `run` help ("not a vault-grade boundary").
public struct ExecutableSnapshot: Sendable {
    public var file: FileIdentity
    public var identity: ExecutableIdentity

    /// `afterReading` runs after the descriptor was read and before the path is checked again
    /// (a test seam).
    public static func take(_ path: String, afterReading: () -> Void = {}) throws(CLIFailure) -> ExecutableSnapshot {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC)
        guard descriptor >= 0 else {
            throw CLIFailure.usage("\(TerminalText.clean(path, limit: 200)): cannot be read.", verb: "run")
        }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, (status.st_mode & S_IFMT) == S_IFREG else {
            throw CLIFailure.usage("\(TerminalText.clean(path, limit: 200)): not an executable file.", verb: "run")
        }
        let file = FileIdentity(status)
        let identity = ExecutableIdentity.make(
            file,
            cdhash: ExecutableIdentity.cdhash(ofDescriptor: descriptor),
            isScript: ExecutableIdentity.startsWithShebang(descriptor),
            writableByUser: ExecutableIdentity.isWritableByUser(path)
        )
        afterReading()
        // The descriptor's file must still be the one at the path, unchanged since `fstat`.
        var after = stat()
        guard fstat(descriptor, &after) == 0, FileIdentity(after) == file, FileIdentity.of(path) == file else {
            throw CLIFailure(.internalError, "\(TerminalText.clean(path, limit: 200)) changed while it was being read; it was not run.")
        }
        return ExecutableSnapshot(file: file, identity: identity)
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
    /// The inherited environment with the vault's variables merged in, after
    /// `RunVariablePolicy.check`.
    ///
    /// Vault values replace inherited ones, unless `noOverride`: then an inherited value stays.
    /// Inherited entries keep their order; new names follow in the app's order.
    public static func merge(
        inherited: [String],
        vault: [VariableValue],
        invocation: RunInvocation
    ) throws(CLIFailure) -> [String] {
        try RunVariablePolicy.check(vault, for: invocation)
        let noOverride = invocation.noOverride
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

/// Which variables `run` accepts from the app (§4.3, D12). The app enforces its own rules; the
/// tool, which builds the command's environment, checks the answer again and runs nothing if
/// it does not fit what was asked.
///
/// - Every name is a valid variable name, sent once, with a value an environment can hold.
/// - Every `--var NAME` comes back. Without `.env` items selected, nothing else does.
/// - A reserved name (`VariableName.isReserved`) is accepted only when the person named it
///   with `--var NAME=REF` and added `--allow-reserved`. A name that would come from a `.env`
///   item is never accepted when it is reserved, whatever the flags: what an item defines is
///   not the person's choice of name.
public enum RunVariablePolicy {
    public static func check(_ vault: [VariableValue], for invocation: RunInvocation) throws(CLIFailure) {
        let requested = invocation.explicitNames
        var seen: Set<String> = []
        for variable in vault {
            guard VariableName.isValid(variable.name) else {
                throw CLIFailure(.internalError, "PassStore sent an invalid variable name; nothing was run.")
            }
            guard seen.insert(variable.name).inserted else {
                throw CLIFailure(.internalError, "PassStore sent \(variable.name) twice; nothing was run.")
            }
            guard !variable.value.utf8.contains(0) else {
                throw CLIFailure(.internalError, "The value of \(variable.name) contains a NUL byte, which an environment cannot hold; nothing was run.")
            }
            if VariableName.isReserved(variable.name) {
                guard requested.contains(variable.name) else {
                    throw CLIFailure(
                        .denied,
                        "\(variable.name) would be set from a .env item, and it is a reserved name; nothing was run.",
                        details: ["To set it anyway, name it yourself: --var \(variable.name)=REF --allow-reserved."],
                        reason: .policy
                    )
                }
                guard invocation.allowReserved else {
                    throw CLIFailure(.denied, "\(variable.name) is a reserved name; add --allow-reserved to set it. Nothing was run.", reason: .policy)
                }
            }
        }
        let missing = requested.subtracting(seen)
        guard missing.isEmpty else {
            throw CLIFailure(.internalError, "PassStore did not send \(missing.sorted().joined(separator: ", ")), which --var asked for; nothing was run.")
        }
        if !invocation.selectsEnvItems {
            let extra = seen.subtracting(requested)
            guard extra.isEmpty else {
                throw CLIFailure(.internalError, "PassStore sent \(extra.sorted().joined(separator: ", ")), which nothing asked for; nothing was run.")
            }
        }
    }
}

public enum Exec {
    /// A failure if the file at `executable.path` is no longer the one resolved before the
    /// request (`FileIdentity`, which includes the change time a rewrite cannot set back).
    public static func changed(_ executable: ResolvedExecutable) -> CLIFailure? {
        guard FileIdentity.of(executable.path) != executable.identity else { return nil }
        return CLIFailure(.internalError, "\(TerminalText.clean(executable.path, limit: 200)) changed while waiting for the approval; it was not run.")
    }

    /// Replaces this process with `executable`. Returns only on failure.
    ///
    /// The file must still be the one resolved before the request (same `FileIdentity`), so
    /// the approved path cannot be swapped while the approval waits. A window remains between
    /// that check and `execve`, which takes a path (macOS has no `fexecve`): someone who can
    /// write the file or its directory can still swap it there, and can widen that gap at will
    /// by stopping the tool (`SIGSTOP`) right after the check. Approval windows are therefore
    /// offered only for files this user cannot change, or that are validly signed
    /// (`ExecutableIdentity.canBeCoveredByWindow`).
    public static func replaceProcess(
        with executable: ResolvedExecutable,
        arguments: [String],
        environment: [String]
    ) -> CLIFailure {
        if let changed = changed(executable) { return changed }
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
