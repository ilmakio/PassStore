import Darwin
import Foundation

/// Binds a connection to the exact process image that was inspected when it connected, and
/// checks again later that it is still that image talking.
///
/// ## Why a check at connect is not enough
///
/// `LOCAL_PEERTOKEN` is not a snapshot taken at `connect()`. The kernel reports the process that
/// most recently used the peer socket — sent on it, or entered a receive on it (the connecting
/// process until then) — in the image it runs *now*. Observed on macOS 27.2 with a client that
/// connects, forks (the child keeps the descriptor), and `exec`s `/bin/sleep` in the parent:
///
/// | moment | `LOCAL_PEERTOKEN` | `LOCAL_PEERPID`, `LOCAL_PEEREPID` |
/// |---|---|---|
/// | after connect and fork | parent, old image | parent |
/// | after the parent's `exec` | parent pid, **new pid version**, new image | parent (unchanged) |
/// | after the child writes, or blocks in a read | **child** | child |
///
/// So an impostor can connect, fork, and `exec` a genuinely signed program in the parent: a
/// check that runs then sees the signed program and passes, while the child does the talking.
/// The audit token is the authoritative option: the pid options follow the writer too, but
/// carry no pid version, so an `exec` in place is invisible to them.
///
/// ## Which calls make the token name a process (measured, macOS 27.2)
///
/// A forked child shares a connected `AF_UNIX` socket with the connecting parent, does one
/// call, and the other end reads `LOCAL_PEERTOKEN` (a C program for every row; Perl children
/// in `PeerTokenTableTests` for every row Perl can reach):
///
/// | call by the child | token names |
/// |---|---|
/// | nothing (just `connect` by the parent) | the connector |
/// | `write`, `send`, `write` of 0 bytes | the child |
/// | `read`/`recv` with data waiting, `recv(MSG_PEEK)`, `read` of 0 bytes | the child |
/// | `recv` with no data (`EAGAIN`) | the child |
/// | blocked in `read` | the child |
/// | blocked in `poll` or `kevent` (`kqueue`) | the child |
/// | blocked in `select` | **the connector**: not detected |
/// | `ioctl(FIONREAD)`, `getsockopt`, `setsockopt`, `shutdown` | the connector |
/// | `exec` by the last user | that pid, **new pid version** |
///
/// So no call other than I/O and readiness waits re-credits the socket: the non-I/O calls
/// above leave the token alone, and a `select()` waiter is the one way to wait unseen.

/// ## What `reverify` proves
///
/// That the last process to use the connection (or the connector, if nobody has since) is the
/// very image captured by `capture` — same pid *and* pid version, so neither a process that
/// `exec`'d nor a later process that reused the pid — and that this image satisfies the code
/// requirement now. Call it after each message you act on (once it has been read) and
/// immediately before releasing anything in answer: another process already blocked in
/// `read`/`recv`, `poll` or `kevent` on a shared descriptor is caught by the second call.
///
/// ## What it does not prove
///
/// - **Who reads afterwards.** A process holding a copy of the descriptor that waits in
///   `select` does not change what the kernel reports (one waiting in `poll` or `kqueue`
///   does), and nor does one that starts reading only after the check: either can read what
///   is written. Only the inspected
///   program's own discipline (never letting a child inherit the descriptor: `FD_CLOEXEC`,
///   `POSIX_SPAWN_CLOEXEC_DEFAULT`, no fork with it open) keeps responses to it.
/// - **Bytes written before an `exec`.** The kernel credits them to the new image. A protocol
///   in which the inspected side writes first can therefore be passed by writing, then
///   `exec`ing a signed program: the `cli.sock` protocol has the app speak first with a fresh
///   challenge every message must echo (`ServerChallenge`).
/// - **That every byte came from that image.** If another holder of the descriptor writes and
///   the inspected image then uses the socket again, the token names the inspected image
///   again. The inspected program would have to cooperate, so treat any byte beyond what the
///   protocol expects as fatal and re-verify after every message you act on.
/// - **Anything about pid reuse it cannot observe.** A recycled pid has a new pid version, so it
///   fails the comparison; this is the kernel's guarantee, not something tested here.
public struct PeerBinding: Hashable, Sendable {
    /// The token captured when the connection was accepted (or made).
    public let token: PeerAuditToken

    public init(token: PeerAuditToken) {
        self.token = token
    }

    /// The peer's token now. Call right after `accept` (or `connect`), before reading anything.
    public static func capture(socket descriptor: Int32) throws(PeerTokenError) -> PeerBinding {
        PeerBinding(token: try PeerAuditToken.ofPeer(socket: descriptor))
    }

    /// Re-reads `LOCAL_PEERTOKEN` on the same descriptor, requires it to be byte-identical to
    /// the captured token, then holds it to `requirement` again (the image may have stopped
    /// satisfying it, or gone).
    public func reverify(socket descriptor: Int32, requirement: (PeerAuditToken) -> PeerRequirementResult) -> PeerBindingResult {
        let current: PeerAuditToken
        do {
            current = try PeerAuditToken.ofPeer(socket: descriptor)
        } catch {
            return .tokenUnavailable(error)
        }
        guard current == token else { return .changed(current: current) }
        switch requirement(current) {
        case .satisfied: return .intact
        case let .rejected(rejection): return .requirementNotSatisfied(rejection)
        }
    }

    /// `reverify` against a `PeerCodeRequirement`, through `CodeSigning.check`.
    public func reverify(socket descriptor: Int32, satisfies requirement: PeerCodeRequirement, expectedUID: uid_t = getuid()) -> PeerBindingResult {
        reverify(socket: descriptor) { CodeSigning.check($0, satisfies: requirement, expectedUID: expectedUID) }
    }
}

public enum PeerBindingResult: Hashable, Sendable {
    /// The captured image is still the one talking, and still satisfies the requirement.
    case intact
    /// The token could not be read (the connection is gone).
    case tokenUnavailable(PeerTokenError)
    /// Another process used the socket last, or the captured process `exec`'d (new pid version).
    case changed(current: PeerAuditToken)
    /// Same token, but the requirement no longer holds (typically: the process exited).
    case requirementNotSatisfied(PeerRejection)

    public var isIntact: Bool { self == .intact }
}
