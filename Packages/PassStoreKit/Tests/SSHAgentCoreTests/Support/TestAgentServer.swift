import Darwin
import Foundation
import PassStoreIPC
import SSHAgentCore

/// Runs task jobs on a private serial dispatch queue: a GCD thread outside Swift's cooperative
/// pool, so work bound to it keeps running when every pool thread is blocked.
final class DispatchQueueTaskExecutor: TaskExecutor {
    private let queue: DispatchQueue

    init(label: String) {
        queue = DispatchQueue(label: label)
    }

    func enqueue(_ job: consuming ExecutorJob) {
        let job = UnownedJob(job)
        queue.async { job.runSynchronously(on: self.asUnownedTaskExecutor()) }
    }
}

/// A minimal agent socket server for end-to-end tests: one thread accepts, one thread per
/// connection reads, drives an `AgentConnection`, and writes the replies. `stop()` closes
/// everything.
///
/// Nothing on the I/O path uses Swift's cooperative pool: each connection's async dispatch runs
/// on its own `DispatchQueueTaskExecutor`. A loaded CI runner has only a few pool threads, and
/// CPU-bound tests or tests waiting on child processes can hold all of them; a server that
/// needed one could then not answer at all (the test waiting for the client holds one too).
///
/// It stands in for the in-app server, which is not part of this package.
final class TestAgentServer: @unchecked Sendable {
    let socketPath: UnixSocketPath
    private let dispatcher: AgentDispatcher
    private let listener: Int32
    private let state = NSLock()
    private var clients: [Int32] = []
    private var stopped = false
    private var nextID: UInt64 = 1
    private(set) var events: [AgentEvent] = []
    private let acceptThreadDone = DispatchSemaphore(value: 0)
    /// Only a backstop against a client that stops talking mid-conversation.
    static let idleTimeoutSeconds = 60

    init(path: String, dispatcher: AgentDispatcher) throws {
        socketPath = try UnixSocketPath(path)
        self.dispatcher = dispatcher
        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw POSIXError(.EIO) }
        var (address, length) = socketPath.sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, length) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(listener, 8) == 0 else {
            close(listener)
            throw POSIXError(.EADDRINUSE)
        }
        let thread = Thread { [self] in acceptLoop() }
        thread.start()
    }

    var recordedEvents: [AgentEvent] {
        state.lock()
        defer { state.unlock() }
        return events
    }

    func stop() {
        state.lock()
        let alreadyStopped = stopped
        stopped = true
        let open = clients
        state.unlock()
        guard !alreadyStopped else { return }
        for fd in open { shutdown(fd, SHUT_RDWR) }
        // `close` does not wake a thread blocked in `accept` on Darwin: connect once so the
        // accept loop sees `stopped` and exits, then close the listener.
        let waker = socket(AF_UNIX, SOCK_STREAM, 0)
        if waker >= 0 {
            var (address, length) = socketPath.sockaddr()
            _ = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(waker, $0, length) }
            }
        }
        _ = acceptThreadDone.wait(timeout: .now() + 10)
        if waker >= 0 { close(waker) }
        close(listener)
        unlink(socketPath.path)
    }

    private func acceptLoop() {
        defer { acceptThreadDone.signal() }
        while true {
            let client = accept(listener, nil, nil)
            if client < 0 {
                // A client that gave up before being accepted (ECONNABORTED) or a signal must
                // not stop the server; only `stop()` does.
                let error = errno
                state.lock()
                let done = stopped
                state.unlock()
                if done || !(error == EINTR || error == ECONNABORTED || error == EAGAIN) { return }
                continue
            }
            state.lock()
            if stopped {
                state.unlock()
                close(client)
                return
            }
            clients.append(client)
            let id = AgentConnectionID(nextID)
            nextID += 1
            state.unlock()
            var timeout = timeval(tv_sec: Self.idleTimeoutSeconds, tv_usec: 0)
            setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            var noSigPipe: Int32 = 1
            setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
            Thread { [self] in serve(client, id: id) }.start()
        }
    }

    private final class Box: @unchecked Sendable {
        var connection: AgentConnection
        var result = AgentReceiveResult()
        init(_ connection: AgentConnection) { self.connection = connection }
    }

    private func serve(_ fd: Int32, id: AgentConnectionID) {
        defer {
            close(fd)
            state.lock()
            clients.removeAll { $0 == fd }
            state.unlock()
        }
        let box = Box(AgentConnection(id: id, dispatcher: dispatcher))
        let executor = DispatchQueueTaskExecutor(label: "test-agent-server.connection-\(id.rawValue)")
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return }
            let chunk = Array(buffer[..<count])
            // Bridge the async `receive` onto this plain thread. The task prefers the
            // connection's own executor, so it starts and runs (including the key source and
            // approver it awaits) without a cooperative pool thread.
            let done = DispatchSemaphore(value: 0)
            Task(executorPreference: executor) {
                var connection = box.connection
                box.result = await connection.receive(chunk)
                box.connection = connection
                done.signal()
            }
            done.wait()
            let result = box.result
            state.lock()
            events += result.events
            state.unlock()
            var offset = 0
            while offset < result.replies.count {
                let written = result.replies[offset...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
                if written < 0, errno == EINTR { continue }
                guard written > 0 else { return }
                offset += written
            }
            if result.close != nil { return }
        }
    }
}
