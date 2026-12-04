import Darwin
import Foundation

/// Writes one half of a key pair to a file the owner chose in a save panel.
///
/// A private key on disk is protected by its file permissions and nothing else, so it is created
/// owner-only (0600) — the mode ssh insists on before it will use a key — and an existing file
/// being replaced is put back to 0600 before a byte of the key is written into it. A public key
/// is meant to be handed out and gets the usual 0644.
nonisolated enum KeyFileWriter {
    static let privateKeyPermissions: mode_t = 0o600
    static let publicKeyPermissions: mode_t = 0o644

    enum WriteError: Error, Equatable, LocalizedError {
        case cannotOpen(Int32)
        case cannotSetPermissions(Int32)
        case cannotWrite(Int32)

        var errorDescription: String? {
            switch self {
            case .cannotOpen(let code): "The file could not be opened for writing (\(Self.describe(code)))."
            case .cannotSetPermissions(let code): "The file's permissions could not be set (\(Self.describe(code)))."
            case .cannotWrite(let code): "The key could not be written (\(Self.describe(code)))."
            }
        }

        private static func describe(_ code: Int32) -> String {
            String(cString: strerror(code))
        }
    }

    /// Writes `text`, ending it with a newline as key files conventionally are, with `permissions`.
    ///
    /// Refuses to follow a symbolic link at `url`: the owner picked a file, not whatever a link
    /// planted there might point at.
    static func write(_ text: String, to url: URL, permissions: mode_t) throws {
        var bytes = Array(text.utf8)
        if bytes.last != UInt8(ascii: "\n") { bytes.append(UInt8(ascii: "\n")) }
        defer { SensitiveBytes.zero(&bytes) }

        let descriptor = open(url.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, permissions)
        guard descriptor >= 0 else { throw WriteError.cannotOpen(errno) }
        defer { close(descriptor) }

        // `open` applies the mode only to a file it creates, and only after the umask. Replacing
        // an existing file would otherwise keep whatever mode that file had.
        guard fchmod(descriptor, permissions) == 0 else { throw WriteError.cannotSetPermissions(errno) }

        try bytes.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(descriptor, buffer.baseAddress! + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw WriteError.cannotWrite(errno)
                }
                offset += written
            }
        }
    }
}
