import Darwin

/// A path that fits in `sockaddr_un.sun_path`, checked explicitly.
///
/// `sun_path` is `char[104]` on Darwin, so a path can be at most 103 bytes plus the terminating
/// NUL. Longer paths are truncated silently by code that copies them with `strncpy`-style
/// helpers, and the socket then lands somewhere else; this type refuses them instead.
///
/// The limit is in bytes, not characters: the bytes are exactly `path.utf8`, and `sockaddr()`
/// copies those same bytes. A precomposed "é" is 2 bytes and a decomposed one 3, so two paths
/// that compare equal as Swift strings can fall on different sides of the limit.
public struct UnixSocketPath: Hashable, Sendable {
    /// `sizeof(sun_path)`.
    public static let sunPathCapacity = MemoryLayout.size(ofValue: sockaddr_un().sun_path)
    /// The longest path that fits, leaving room for the terminating NUL.
    public static let maximumByteCount = sunPathCapacity - 1

    public let path: String

    public init(_ path: String) throws(UnixSocketPathError) {
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty else { throw .empty }
        guard !bytes.contains(0) else { throw .containsNUL }
        guard bytes.first == UInt8(ascii: "/") else { throw .notAbsolute }
        guard bytes.count <= Self.maximumByteCount else {
            throw .tooLong(byteCount: bytes.count, maximum: Self.maximumByteCount)
        }
        self.path = path
    }

    /// The path's length in bytes, without the terminating NUL.
    public var byteCount: Int { path.utf8.count }

    /// The address for `bind`/`connect`, and its length (`SUN_LEN`).
    public func sockaddr() -> (address: sockaddr_un, length: socklen_t) {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: bytes)
            buffer[bytes.count] = 0
        }
        let length = MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + bytes.count + 1
        address.sun_len = UInt8(length)
        return (address, socklen_t(length))
    }
}

public enum UnixSocketPathError: Error, Hashable, Sendable {
    case empty
    case containsNUL
    case notAbsolute
    case tooLong(byteCount: Int, maximum: Int)
}

extension UnixSocketPathError: CustomStringConvertible {
    public var description: String {
        switch self {
        case .empty: "The socket path is empty."
        case .containsNUL: "The socket path contains a NUL byte."
        case .notAbsolute: "The socket path is not absolute."
        case let .tooLong(byteCount, maximum):
            "The socket path is \(byteCount) bytes long; a UNIX socket path can be at most \(maximum) bytes."
        }
    }
}

/// Where the app's sockets live, relative to its sandbox container's `Data` directory.
public enum SocketLocation {
    /// `Data/sock`, created 0700.
    public static let directoryName = "sock"
    public static let cliSocketName = "cli.sock"
    public static let sshSocketName = "ssh.sock"

    /// `<containerData>/sock/<name>`, validated.
    public static func path(inContainerData containerData: String, socketName: String) throws(UnixSocketPathError) -> UnixSocketPath {
        var base = containerData
        while base.count > 1, base.hasSuffix("/") { base.removeLast() }
        return try UnixSocketPath(base + "/" + directoryName + "/" + socketName)
    }
}
