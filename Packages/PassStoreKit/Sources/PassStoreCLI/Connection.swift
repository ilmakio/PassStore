import Darwin
import Foundation
import PassStoreIPC

/// Where the app's `cli.sock` is: `~/Library/Containers/app.makio.PassStore/Data/sock/cli.sock`
/// (§1.2), under the user's real home directory, or a DEBUG-only development directory.
public struct SocketAddress: Hashable, Sendable {
    public var directory: String
    public var name: String

    public init(directory: String, name: String = SocketLocation.cliSocketName) {
        self.directory = directory
        self.name = name
    }

    public var path: String { directory + "/" + name }

    public static func app(homeDirectory: String) -> SocketAddress {
        var home = homeDirectory
        while home.count > 1, home.hasSuffix("/") { home.removeLast() }
        return SocketAddress(directory: home + "/Library/Containers/" + PassStoreSigningIdentifier.app + "/Data/" + SocketLocation.directoryName)
    }

    /// The real home directory from the user database. `$HOME` is not used: the app's container
    /// is under the real home whatever the shell says.
    public static func realHomeDirectory() -> String {
        if let entry = getpwuid(getuid()), let directory = entry.pointee.pw_dir {
            return String(cString: directory)
        }
        return NSHomeDirectory()
    }
}

/// Why a connection could not be opened.
public enum ConnectError: Error, Hashable, Sendable {
    /// No socket, or nobody listening on it: PassStore is not running or its terminal access is
    /// off.
    case notListening
    case permissionDenied
    case system(call: String, errno: Int32)
}

public enum ReceiveError: Error, Hashable, Sendable {
    case timedOut
    case closed
    case framing(FrameError)
    case malformed(MessageError)
    case system(errno: Int32)
}

/// One connected `cli.sock` socket: framed JSON messages, with deadlines on every read.
public final class SocketClient {
    public let descriptor: Int32
    private var decoder = FrameDecoder()
    private var pending: [[UInt8]] = []
    private var isClosed = false

    init(descriptor: Int32) {
        self.descriptor = descriptor
    }

    deinit {
        close()
    }

    /// Connects to `address`. A path too long for `sun_path` (a long user name) is reached
    /// through its directory instead: the process changes into it, connects to the short
    /// relative name, and changes back.
    public static func connect(to address: SocketAddress) throws(ConnectError) -> SocketClient {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw .system(call: "socket", errno: errno) }
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var on: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        let client = SocketClient(descriptor: descriptor)

        let result: Int32
        let savedErrno: Int32
        if let full = try? UnixSocketPath(address.path) {
            (result, savedErrno) = connect(descriptor, full)
        } else {
            guard let relative = try? RelativeSocketName(address.name) else { throw .system(call: "connect", errno: ENAMETOOLONG) }
            let here = open(".", O_RDONLY | O_CLOEXEC)
            guard here >= 0 else { throw .system(call: "open", errno: errno) }
            defer { Darwin.close(here) }
            guard chdir(address.directory) == 0 else {
                let error = errno
                throw error == ENOENT || error == ENOTDIR ? .notListening : (error == EACCES ? .permissionDenied : .system(call: "chdir", errno: error))
            }
            (result, savedErrno) = connect(descriptor, relative)
            guard fchdir(here) == 0 else { throw .system(call: "fchdir", errno: errno) }
        }
        guard result == 0 else {
            switch savedErrno {
            case ENOENT, ECONNREFUSED, ENOTDIR, ENOTSOCK: throw .notListening
            case EACCES, EPERM: throw .permissionDenied
            default: throw .system(call: "connect", errno: savedErrno)
            }
        }
        return client
    }

    private static func connect(_ descriptor: Int32, _ path: UnixSocketPath) -> (Int32, Int32) {
        var (address, length) = path.sockaddr()
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, length) }
        }
        return (result, errno)
    }

    private static func connect(_ descriptor: Int32, _ name: RelativeSocketName) -> (Int32, Int32) {
        var (address, length) = name.sockaddr()
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, length) }
        }
        return (result, errno)
    }

    /// The audit token of the process that listens on the other end.
    public func peerToken() throws -> PeerAuditToken {
        try PeerAuditToken.ofPeer(socket: descriptor)
    }

    public func send(_ message: ClientMessage) throws {
        var frame = try MessageCodec.frame(message)
        defer { Self.wipe(&frame) }
        var offset = 0
        while offset < frame.count {
            let written = frame.withUnsafeBytes { write(descriptor, $0.baseAddress! + offset, $0.count - offset) }
            if written < 0 {
                if errno == EINTR { continue }
                throw ReceiveError.system(errno: errno)
            }
            offset += written
        }
    }

    /// The next message, or an error once `deadline` passes.
    public func receive(until deadline: ContinuousClock.Instant) throws(ReceiveError) -> ServerMessage {
        var payload = try nextFrame(until: deadline)
        defer { Self.wipe(&payload) }
        do {
            return try MessageCodec.decodeServerMessage(payload)
        } catch {
            throw .malformed(error)
        }
    }

    private func nextFrame(until deadline: ContinuousClock.Instant) throws(ReceiveError) -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        defer { Self.wipe(&buffer) }
        while pending.isEmpty {
            let remaining = deadline - ContinuousClock.now
            let milliseconds = remaining.components.seconds * 1000 + remaining.components.attoseconds / 1_000_000_000_000_000
            guard milliseconds > 0 else { throw .timedOut }
            var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let ready = poll(&poller, 1, Int32(clamping: milliseconds))
            if ready < 0 {
                if errno == EINTR { continue }
                throw .system(errno: errno)
            }
            guard ready > 0 else { throw .timedOut }
            let count = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR || errno == EAGAIN { continue }
                throw .closed
            }
            if count == 0 {
                do { try decoder.finish() } catch { throw .framing(error) }
                throw .closed
            }
            do {
                pending += try decoder.push(buffer[0..<count])
            } catch {
                throw .framing(error)
            }
        }
        return pending.removeFirst()
    }

    public func close() {
        guard !isClosed else { return }
        isClosed = true
        for index in pending.indices { Self.wipe(&pending[index]) }
        pending = []
        Darwin.close(descriptor)
    }

    static func wipe(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset_s(base, buffer.count, 0, buffer.count)
        }
    }
}

/// A socket name relative to the current directory (`cli.sock`), for paths longer than
/// `sun_path`.
struct RelativeSocketName {
    let name: String

    init(_ name: String) throws {
        guard !name.isEmpty, !name.contains("/"), name.utf8.count <= UnixSocketPath.maximumByteCount, !name.utf8.contains(0) else {
            throw POSIXError(.ENAMETOOLONG)
        }
        self.name = name
    }

    func sockaddr() -> (address: sockaddr_un, length: socklen_t) {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(name.utf8)
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: bytes)
            buffer[bytes.count] = 0
        }
        let length = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + bytes.count + 1
        address.sun_len = UInt8(length)
        return (address, socklen_t(length))
    }
}
