import Darwin
import Foundation

/// The kernel's audit token for a process: who it runs as, its pid, and its pid version.
///
/// A token names one *image* of one process. The pid version changes when the pid is reused
/// and also when the process calls `exec` (checked on macOS 27.2 with an unsandboxed command-line
/// experiment), so calls that take a token rather than a pid (`proc_pidpath_audittoken`,
/// `SecCodeCopyGuestWithAttributes` with `kSecGuestAttributeAudit`) fail instead of describing
/// a different program. Prefer those calls; anything keyed by pid alone must be bracketed by a
/// token check (see `PeerInspector`).
public struct PeerAuditToken: Hashable, Sendable {
    /// The eight words of `audit_token_t`, in order.
    public let words: [UInt32]

    public init(_ token: audit_token_t) {
        words = [token.val.0, token.val.1, token.val.2, token.val.3, token.val.4, token.val.5, token.val.6, token.val.7]
    }

    /// The `audit_token_t` these words form.
    public var auditToken: audit_token_t {
        audit_token_t(val: (words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7]))
    }

    public var pid: pid_t { audit_token_to_pid(auditToken) }
    /// Changes on pid reuse and on `exec`.
    public var pidVersion: Int32 { audit_token_to_pidversion(auditToken) }
    public var euid: uid_t { audit_token_to_euid(auditToken) }
    public var ruid: uid_t { audit_token_to_ruid(auditToken) }
    public var egid: gid_t { audit_token_to_egid(auditToken) }

    /// The token's bytes, as `kSecGuestAttributeAudit` expects them.
    public var data: Data {
        var token = auditToken
        return Data(bytes: &token, count: MemoryLayout<audit_token_t>.size)
    }

    /// Bytes in `data`.
    public static let byteCount = MemoryLayout<audit_token_t>.size

    /// The token whose `data` is `data` (in this machine's byte order), or nil unless it is
    /// exactly `byteCount` bytes. Bytes from another process are a claim, not a fact: hold the
    /// result to what the kernel or XPC reports before relying on it.
    public init?(data: Data) {
        guard data.count == Self.byteCount else { return nil }
        var token = audit_token_t()
        withUnsafeMutableBytes(of: &token) { _ = data.copyBytes(to: $0) }
        self.init(token)
    }

    /// The token the kernel recorded for the peer of a connected `AF_UNIX` socket when it
    /// connected (`LOCAL_PEERTOKEN`).
    public static func ofPeer(socket descriptor: Int32) throws(PeerTokenError) -> PeerAuditToken {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0 else {
            throw .systemError(errno: errno)
        }
        guard length == socklen_t(MemoryLayout<audit_token_t>.size) else { throw .unexpectedLength(Int(length)) }
        return PeerAuditToken(token)
    }

    /// This process's own token.
    public static func current() throws(PeerTokenError) -> PeerAuditToken {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        guard result == KERN_SUCCESS else { throw .kernelError(result) }
        return PeerAuditToken(token)
    }

    /// A token built from its fields, for fakes and tests. The layout is libbsm's
    /// (`val[1]` euid, `val[5]` pid, `val[7]` pid version), which the tests check against real
    /// tokens. No API accepts a made-up token as a real process: token-keyed calls fail.
    public static func synthetic(pid: pid_t, pidVersion: Int32, euid: uid_t) -> PeerAuditToken {
        PeerAuditToken(audit_token_t(val: (euid, euid, 0, euid, 0, UInt32(bitPattern: pid), 0, UInt32(bitPattern: pidVersion))))
    }
}

public enum PeerTokenError: Error, Hashable, Sendable {
    case systemError(errno: Int32)
    case kernelError(kern_return_t)
    case unexpectedLength(Int)
}
