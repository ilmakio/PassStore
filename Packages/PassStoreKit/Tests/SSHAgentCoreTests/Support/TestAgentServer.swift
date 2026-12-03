import Darwin
import Foundation
import PassStoreIPC
import SSHAgentCore

/// A minimal agent socket server for end-to-end tests: one thread accepts, one thread per
/// connection reads, drives an `AgentConnection`, and writes the replies. Reads time out, so a
/// stuck client cannot hang the test; `stop()` closes everything.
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
        stopped = true
        let open = clients
        state.unlock()
        for fd in open { shutdown(fd, SHUT_RDWR) }
        shutdown(listener, SHUT_RDWR)
        close(listener)
        _ = acceptThreadDone.wait(timeout: .now() + 5)
        unlink(socketPath.path)
    }

    private func acceptLoop() {
        defer { acceptThreadDone.signal() }
        while true {
            let client = accept(listener, nil, nil)
            if client < 0 {
                if errno == EINTR { continue }
                return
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
            var timeout = timeval(tv_sec: 15, tv_usec: 0)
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
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = read(fd, &buffer, buffer.count)
            guard count > 0 else { return }
            let chunk = Array(buffer[..<count])
            // Bridge the async `receive` onto this plain thread.
            let done = DispatchSemaphore(value: 0)
            Task {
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
                guard written > 0 else { return }
                offset += written
            }
            if result.close != nil { return }
        }
    }
}
