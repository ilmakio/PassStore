import CryptoKit
import Foundation

/// The digest `run` sends of the environment its child inherits (`RunRequest.environmentDigest`).
///
/// Canonical form: every `NAME=VALUE` entry exactly as in `environ` (raw bytes, no
/// normalisation), sorted bytewise ascending; each entry encoded as a big-endian `UInt32` byte
/// length followed by its bytes; SHA-256 of the concatenation; `"sha256:"` followed by 64
/// lower-case hex digits. Taken before the vault's variables are added: the window binds the
/// inherited environment, the vault's values are the same for every use of the window.
///
/// Why it matters: a window lets the same command run again without a prompt. Without the
/// environment, any process in the session could repeat that command with `NODE_OPTIONS`,
/// `BASH_ENV`, `PYTHONSTARTUP` or `MAKEFLAGS` of its choosing and be served silently.
public enum EnvironmentDigest {
    public static let prefix = "sha256:"

    public static func digest(of entries: [[UInt8]]) -> String {
        var hasher = SHA256()
        for entry in entries.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            var length = UInt32(truncatingIfNeeded: entry.count).bigEndian
            withUnsafeBytes(of: &length) { hasher.update(bufferPointer: $0) }
            hasher.update(data: entry)
        }
        return prefix + hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// `NAME=VALUE` strings, as UTF-8.
    public static func digest(of entries: [String]) -> String {
        digest(of: entries.map { Array($0.utf8) })
    }

    public static func isWellFormed(_ digest: String) -> Bool {
        guard digest.hasPrefix(prefix) else { return false }
        let hex = digest.dropFirst(prefix.count)
        return hex.count == 64 && hex.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
    }
}
