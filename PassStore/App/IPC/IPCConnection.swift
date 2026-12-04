import Darwin
import Foundation
import PassStoreIPC

nonisolated struct IPCConnectionID: Hashable, Sendable, CustomStringConvertible {
    let rawValue: UInt64
    var description: String { "#\(rawValue)" }
}

nonisolated enum IPCConnectionError: Error, Equatable, Sendable {
    /// No complete frame arrived in time.
    case timedOut
    /// The peer closed the connection (between frames, or inside one).
    case closed
    /// The peer sent something that is not a frame (zero length, oversized).
    case framing(FrameError)
    case system(errno: Int32)
}

/// One accepted `cli.sock` connection: framed reads with a deadline, serialized writes, and a
/// watch for the peer going away while a request waits for an approval.
///
/// Reads and writes run on the connection's own serial queue, so an event sent while a request
/// waits is never interleaved with another frame. Everything written is zeroed once it is on the
/// wire: a response can carry a value.
nonisolated final class IPCConnection: @unchecked Sendable {
    let id: IPCConnectionID
    let descriptor: Int32

    private let queue: DispatchQueue
    private let lock = NSLock()
    private var isClosed = false
    // Only touched on `queue`.
    private var decoder = FrameDecoder()
    private var pendingFrames: [[UInt8]] = []

    init(id: IPCConnectionID, descriptor: Int32) {
        self.id = id
        self.descriptor = descriptor
        self.queue = DispatchQueue(label: "app.makio.PassStore.ipc.connection.\(id.rawValue)")
    }

    // MARK: Reading

    /// The next frame's payload. Fails once `timeout` has passed without a complete frame.
    func readFrame(timeout: TimeInterval) async throws -> [UInt8] {
        let deadline = ContinuousClock.now + .milliseconds(Int64(max(0, timeout) * 1000))
        return try await withCheckedThrowingContinuation { continuation in
            queue.async {
                continuation.resume(with: Result { try self.readFrameBlocking(until: deadline) })
            }
        }
    }

    private func readFrameBlocking(until deadline: ContinuousClock.Instant) throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        defer { Self.wipe(&buffer) }
        while pendingFrames.isEmpty {
            let remaining = deadline - ContinuousClock.now
            let milliseconds = remaining.components.seconds * 1000 + remaining.components.attoseconds / 1_000_000_000_000_000
            guard milliseconds > 0 else { throw IPCConnectionError.timedOut }
            var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&poller, 1, Int32(clamping: milliseconds))
            if ready < 0 {
                if errno == EINTR { continue }
                throw IPCConnectionError.system(errno: errno)
            }
            guard ready > 0 else { throw IPCConnectionError.timedOut }
            let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                throw IPCConnectionError.closed
            }
            if count == 0 {
                do { try decoder.finish() } catch { throw IPCConnectionError.framing(error) }
                throw IPCConnectionError.closed
            }
            do {
                pendingFrames += try decoder.push(buffer[0..<count])
            } catch {
                throw IPCConnectionError.framing(error)
            }
        }
        return pendingFrames.removeFirst()
    }

    // MARK: Writing

    /// Writes `message` as one frame and waits until it is on the wire (or failed).
    @discardableResult
    func send(_ message: ServerMessage) async -> Bool {
        await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: self.writeBlocking(message)) }
        }
    }

    /// Queues `message` behind anything already being written.
    func sendWithoutWaiting(_ message: ServerMessage) {
        queue.async { _ = self.writeBlocking(message) }
    }

    private func writeBlocking(_ message: ServerMessage) -> Bool {
        guard !lock.withLock({ isClosed }) else { return false }
        guard var frame = try? MessageCodec.frame(message) else { return false }
        defer { Self.wipe(&frame) }
        var offset = 0
        while offset < frame.count {
            let written = frame.withUnsafeBytes { bytes in
                write(descriptor, bytes.baseAddress! + offset, bytes.count - offset)
            }
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += written
        }
        return true
    }

    // MARK: Hang-up

    /// Calls `onHangUp` once if the peer closes the connection, or sends anything more, before
    /// `stop()` is called. The tool sends nothing after its request, so either means the request
    /// is gone.
    func watchForHangUp(_ onHangUp: @escaping @Sendable () -> Void) -> HangUpWatch {
        HangUpWatch(descriptor: descriptor, onHangUp: onHangUp)
    }

    /// Whether bytes are already waiting to be read, without reading them.
    func hasPendingInput() -> Bool {
        var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        return poll(&poller, 1, 0) > 0 && poller.revents & Int16(POLLIN) != 0
    }

    /// Whether the peer is still there, without waiting: false once it has closed its end.
    func isPeerConnected() -> Bool {
        guard !lock.withLock({ isClosed }) else { return false }
        var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        guard poll(&poller, 1, 0) >= 0 else { return false }
        if poller.revents & Int16(POLLHUP | POLLERR | POLLNVAL) != 0 { return false }
        if poller.revents & Int16(POLLIN) != 0 {
            var byte: UInt8 = 0
            // 0: end of stream. More data after the request is a protocol violation, and the
            // hang-up watch cancels the request for it.
            return recv(descriptor, &byte, 1, MSG_PEEK | MSG_DONTWAIT) > 0
        }
        return true
    }

    // MARK: Closing

    /// Ends the connection in both directions. A read or a hang-up watch in progress returns at
    /// once. Safe to call from any thread, any number of times.
    func shutDown() {
        lock.withLock {
            guard !isClosed else { return }
            Darwin.shutdown(descriptor, SHUT_RDWR)
        }
    }

    /// Releases the descriptor once everything queued has been written.
    func close() {
        queue.async {
            let alreadyClosed = self.lock.withLock {
                defer { self.isClosed = true }
                return self.isClosed
            }
            guard !alreadyClosed else { return }
            for index in self.pendingFrames.indices { Self.wipe(&self.pendingFrames[index]) }
            self.pendingFrames = []
            Darwin.close(self.descriptor)
        }
    }

    static func wipe(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset_s(base, buffer.count, 0, buffer.count)
        }
    }
}

/// A thread blocked in `poll` on the connection and on a wake-up pipe. `stop()` wakes it and
/// waits for it, so the connection's descriptor is never closed under a running `poll`.
nonisolated final class HangUpWatch: @unchecked Sendable {
    private let wakeRead: Int32
    private let wakeWrite: Int32
    private let finished = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var isStopped = false

    fileprivate init(descriptor: Int32, onHangUp: @escaping @Sendable () -> Void) {
        var pipeDescriptors: [Int32] = [-1, -1]
        guard pipe(&pipeDescriptors) == 0 else {
            // Without a wake-up pipe the thread could never be stopped: watch nothing. The
            // request then runs to its own timeout instead of ending early.
            wakeRead = -1
            wakeWrite = -1
            finished.signal()
            return
        }
        wakeRead = pipeDescriptors[0]
        wakeWrite = pipeDescriptors[1]
        let wakeRead = self.wakeRead
        let thread = Thread { [finished] in
            defer { finished.signal() }
            var pollers = [
                pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0),
                pollfd(fd: wakeRead, events: Int16(POLLIN), revents: 0)
            ]
            while poll(&pollers, 2, -1) < 0, errno == EINTR {}
            let stopped = pollers[1].revents != 0
            if pollers[0].revents != 0, !stopped { onHangUp() }
        }
        thread.name = "app.makio.PassStore.ipc.hangup"
        thread.start()
    }

    func stop() {
        let first = lock.withLock {
            defer { isStopped = true }
            return !isStopped
        }
        guard first else { return }
        if wakeWrite >= 0 {
            var byte: UInt8 = 1
            _ = write(wakeWrite, &byte, 1)
        }
        finished.wait()
        if wakeRead >= 0 { Darwin.close(wakeRead) }
        if wakeWrite >= 0 { Darwin.close(wakeWrite) }
    }
}
