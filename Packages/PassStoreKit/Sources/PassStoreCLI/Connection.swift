import Darwin
import Foundation
import PassStoreIPC

/// Where the app's `cli.sock` is: `~/Library/Containers/app.makio.PassStore/Data/sock/cli.sock`
/// (§1.2), under the user's real home directory, or a DEBUG-only development directory.
///
/// The path is split into a trusted `root` and the folders below it, because the tool checks
/// every folder below the root before it connects (`SocketAccess`).
public struct SocketAddress: Hashable, Sendable {
    /// The home folder, or the development directory.
    public var root: String
    /// Whether `root` itself may be a symbolic link (a home folder may; a development
    /// directory may not).
    public var rootMayBeSymbolicLink: Bool
    /// Folders below `root`, in order.
    public var components: [String]
    public var name: String

    public init(root: String, components: [String] = [], name: String = SocketLocation.cliSocketName, rootMayBeSymbolicLink: Bool = false) {
        var trimmed = root
        while trimmed.count > 1, trimmed.hasSuffix("/") { trimmed.removeLast() }
        self.root = trimmed
        self.components = components
        self.name = name
        self.rootMayBeSymbolicLink = rootMayBeSymbolicLink
    }

    public var directory: String { ([root] + components).joined(separator: "/") }
    public var path: String { directory + "/" + name }

    public static func app(homeDirectory: String) -> SocketAddress {
        SocketAddress(
            root: homeDirectory,
            components: ["Library", "Containers", PassStoreSigningIdentifier.app, "Data", SocketLocation.directoryName],
            rootMayBeSymbolicLink: true
        )
    }

    public static func development(directory: String) -> SocketAddress {
        SocketAddress(root: directory)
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

/// What the tool found on its way to the socket. `status` prints `lines`.
public struct SocketInspection {
    public var lines: [String] = []
    /// The open socket directory when every check passed. The caller closes it.
    public var directory: Int32?
    public var error: ConnectError?
}

/// The checks on the way to `cli.sock`: the socket is reached only through folders that belong
/// to the user, that no other user can write to, and that are not symbolic links (each folder
/// below the root is opened with `O_NOFOLLOW` relative to the previous one, so the checked
/// folder is the one used); the socket itself must be a socket that belongs to the user and
/// that no other user can write to. The connection is then made relative to the checked folder.
///
/// This keeps another local user, or a world-writable folder, from putting a listener where the
/// tool looks. It does not replace the check of who listens (`ServerTrust`, `PeerBinding`).
public enum SocketAccess {
    public static func inspect(_ address: SocketAddress, uid: uid_t = getuid()) -> SocketInspection {
        var inspection = SocketInspection()
        inspection.lines.append("Socket: \(address.path)")
        func refuse(_ problem: String) -> SocketInspection {
            inspection.lines.append("  refused: \(problem)")
            inspection.error = .unsafePath(problem)
            return inspection
        }
        func missing() -> SocketInspection {
            inspection.lines.append("  not there: PassStore is not listening")
            inspection.error = .notListening
            return inspection
        }

        var flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC
        if !address.rootMayBeSymbolicLink { flags |= O_NOFOLLOW }
        var current = open(address.root, flags)
        guard current >= 0 else {
            switch errno {
            case ENOENT: return missing()
            case ELOOP, ENOTDIR: return refuse("\(address.root) is a symbolic link or not a folder")
            default: return refuse("\(address.root) cannot be opened (\(String(cString: strerror(errno))))")
            }
        }
        var path = address.root
        if let problem = folderProblem(current, path: path, uid: uid) {
            close(current)
            return refuse(problem)
        }
        for component in address.components {
            let next = openat(current, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            let error = errno
            close(current)
            path += "/" + component
            guard next >= 0 else {
                switch error {
                case ENOENT: return missing()
                case ELOOP, ENOTDIR: return refuse("\(path) is a symbolic link or not a folder")
                default: return refuse("\(path) cannot be opened (\(String(cString: strerror(error))))")
                }
            }
            current = next
            if let problem = folderProblem(current, path: path, uid: uid) {
                close(current)
                return refuse(problem)
            }
        }
        inspection.lines.append("  folders from \(address.root): yours, not writable by other users, no symbolic links")

        var status = stat()
        guard fstatat(current, address.name, &status, AT_SYMLINK_NOFOLLOW) == 0 else {
            let error = errno
            close(current)
            return error == ENOENT ? missing() : refuse("\(address.path) cannot be read (\(String(cString: strerror(error))))")
        }
        let problem: String? = switch status.st_mode & S_IFMT {
        case S_IFLNK: "\(address.path) is a symbolic link"
        case S_IFSOCK where status.st_uid != uid: "\(address.path) belongs to user \(status.st_uid), not to you"
        case S_IFSOCK where status.st_mode & 0o022 != 0: "\(address.path) can be written by other users"
        case S_IFSOCK: nil
        default: "\(address.path) is not a socket"
        }
        if let problem {
            close(current)
            return refuse(problem)
        }
        inspection.lines.append("  \(address.name): a socket, yours, not writable by other users")
        inspection.directory = current
        return inspection
    }

    static func folderProblem(_ descriptor: Int32, path: String, uid: uid_t) -> String? {
        var status = stat()
        guard fstat(descriptor, &status) == 0 else { return "\(path) cannot be read" }
        if status.st_uid != uid { return "\(path) belongs to user \(status.st_uid), not to you" }
        if status.st_mode & 0o022 != 0 {
            return "\(path) can be written by other users (mode \(String(status.st_mode & 0o7777, radix: 8)))"
        }
        return nil
    }
}

/// Why a connection could not be opened.
public enum ConnectError: Error, Hashable, Sendable {
    /// No socket, or nobody listening on it: PassStore is not running or its terminal access is
    /// off.
    case notListening
    case permissionDenied
    /// A check on the way to the socket failed (`SocketAccess`).
    case unsafePath(String)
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

    /// Connects to `address` after `SocketAccess` has checked the way there, relative to the
    /// checked folder (so the path length never matters: the name is short).
    public static func connect(to address: SocketAddress) throws(ConnectError) -> SocketClient {
        let inspection = SocketAccess.inspect(address)
        guard let directory = inspection.directory else { throw inspection.error ?? .notListening }
        defer { Darwin.close(directory) }

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw .system(call: "socket", errno: errno) }
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var on: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        let client = SocketClient(descriptor: descriptor)

        guard let relative = try? RelativeSocketName(address.name) else { throw .system(call: "connect", errno: ENAMETOOLONG) }
        let here = open(".", O_RDONLY | O_CLOEXEC)
        guard here >= 0 else { throw .system(call: "open", errno: errno) }
        defer { Darwin.close(here) }
        guard fchdir(directory) == 0 else { throw .system(call: "fchdir", errno: errno) }
        let (result, savedErrno) = connect(descriptor, relative)
        guard fchdir(here) == 0 else { throw .system(call: "fchdir", errno: errno) }
        guard result == 0 else {
            switch savedErrno {
            case ENOENT, ECONNREFUSED, ENOTDIR, ENOTSOCK: throw .notListening
            case EACCES, EPERM: throw .permissionDenied
            default: throw .system(call: "connect", errno: savedErrno)
            }
        }
        return client
    }

    private static func connect(_ descriptor: Int32, _ name: RelativeSocketName) -> (Int32, Int32) {
        var (address, length) = name.sockaddr()
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(descriptor, $0, length) }
        }
        return (result, errno)
    }

    /// Whether the app has already sent something (an early answer), without waiting.
    public var hasPendingInput: Bool {
        if !pending.isEmpty { return true }
        var poller = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        return poll(&poller, 1, 0) > 0
    }

    /// The audit token of the process that listens on the other end.
    public func peerToken() throws -> PeerAuditToken {
        try PeerAuditToken.ofPeer(socket: descriptor)
    }

    /// Sends `message`, echoing the connection's `challenge` (protocol 2: every message from the
    /// tool carries it).
    public func send(_ message: ClientMessage, challenge: Data) throws {
        var frame = try MessageCodec.frame(message, challenge: challenge)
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
