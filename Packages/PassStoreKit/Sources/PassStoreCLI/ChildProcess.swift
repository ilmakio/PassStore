import Darwin
import Foundation

/// How the tool starts other programs (git, `open`): `posix_spawn` with
/// `POSIX_SPAWN_CLOEXEC_DEFAULT`, so the child receives exactly its three standard streams and
/// no other descriptor, whatever this process has open. In particular it can never inherit the
/// connection to PassStore: a child waiting on an inherited copy would be invisible to the
/// peer checks and could read an answer meant for the tool. Signal handlers and the signal mask
/// are reset to their defaults.
///
/// The connection itself is also opened close-on-exec, and closed before `run` replaces the
/// process with the command.
public struct ChildProcess {
    public let pid: pid_t
    /// The write end of the child's stdin, when `input` was requested. The caller closes it.
    public let input: Int32?
    /// The read end of the child's stdout, when `captureOutput` was requested. The caller
    /// closes it.
    public let output: Int32?

    public struct SpawnError: Error, Hashable, Sendable {
        public let errno: Int32
    }

    public static func spawn(
        _ path: String,
        arguments: [String],
        environment: [String: String],
        workingDirectory: String? = nil,
        input wantsInput: Bool = false,
        captureOutput: Bool = false
    ) throws(SpawnError) -> ChildProcess {
        var stdinPipe: [Int32] = [-1, -1]
        var stdoutPipe: [Int32] = [-1, -1]
        func closeAll() {
            for descriptor in stdinPipe + stdoutPipe where descriptor >= 0 { close(descriptor) }
        }
        if wantsInput {
            guard pipe(&stdinPipe) == 0 else { throw SpawnError(errno: errno) }
        }
        if captureOutput {
            guard pipe(&stdoutPipe) == 0 else {
                let error = errno
                closeAll()
                throw SpawnError(errno: error)
            }
        }
        for descriptor in stdinPipe + stdoutPipe where descriptor >= 0 {
            _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        }
        // A child that exits without reading its input must not kill this process with SIGPIPE.
        if wantsInput { _ = fcntl(stdinPipe[1], F_SETNOSIGPIPE, 1) }

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        if wantsInput {
            posix_spawn_file_actions_adddup2(&actions, stdinPipe[0], 0)
        } else {
            posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
        }
        if captureOutput {
            posix_spawn_file_actions_adddup2(&actions, stdoutPipe[1], 1)
        } else {
            posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0)
        }
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
        if let workingDirectory {
            posix_spawn_file_actions_addchdir(&actions, workingDirectory)
        }

        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK))
        var allSignals = sigset_t()
        sigfillset(&allSignals)
        posix_spawnattr_setsigdefault(&attributes, &allSignals)
        var noSignals = sigset_t()
        sigemptyset(&noSignals)
        posix_spawnattr_setsigmask(&attributes, &noSignals)

        let argv = ([path] + arguments).map { strdup($0) } + [nil]
        let envp = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer {
            for pointer in argv { free(pointer) }
            for pointer in envp { free(pointer) }
        }
        var pid: pid_t = 0
        let status = posix_spawn(&pid, path, &actions, &attributes, argv, envp)
        // The child's ends belong to the child now.
        if wantsInput { close(stdinPipe[0]) }
        if captureOutput { close(stdoutPipe[1]) }
        guard status == 0 else {
            if wantsInput { close(stdinPipe[1]) }
            if captureOutput { close(stdoutPipe[0]) }
            throw SpawnError(errno: status)
        }
        return ChildProcess(pid: pid, input: wantsInput ? stdinPipe[1] : nil, output: captureOutput ? stdoutPipe[0] : nil)
    }

    /// Waits for the child to exit, at most `timeout` seconds. Returns its wait status, or nil
    /// if it is still running.
    public func wait(timeout: TimeInterval) -> Int32? {
        let deadline = Date().addingTimeInterval(timeout)
        var status: Int32 = 0
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { return status }
            if result < 0, errno != EINTR { return status }
            if Date() >= deadline { return nil }
            usleep(5_000)
        }
    }

    /// Kills the child and reaps it.
    public func kill() {
        _ = Darwin.kill(pid, SIGKILL)
        var status: Int32 = 0
        while waitpid(pid, &status, 0) < 0, errno == EINTR {}
    }

    /// The exit code in a wait status, or nil if the child was killed by a signal.
    public static func exitCode(_ status: Int32) -> Int32? {
        status & 0x7F == 0 ? (status >> 8) & 0xFF : nil
    }

    /// Reads `descriptor` to its end.
    public static func readAll(_ descriptor: Int32) -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(descriptor, &buffer, buffer.count)
            if count > 0 {
                data.append(contentsOf: buffer[0..<count])
            } else if count < 0, errno == EINTR {
                continue
            } else {
                return data
            }
        }
    }

    /// Writes all of `data` to `descriptor`; stops quietly if the reader went away.
    public static func writeAll(_ data: Data, to descriptor: Int32) {
        data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(descriptor, base + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    return
                }
                offset += written
            }
        }
    }
}
