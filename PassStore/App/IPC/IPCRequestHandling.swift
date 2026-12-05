import Foundation
import PassStoreIPC
import PassStorePolicy
import PassStoreRefs

/// Names one connection of the terminal server (`XPCTerminalServer`) or one SSH client
/// (`SSHAgentRelay`) towards `VaultAccessService`.
nonisolated struct IPCConnectionID: Hashable, Sendable, CustomStringConvertible {
    let rawValue: UInt64
    var description: String { "#\(rawValue)" }
}

// MARK: - What the server hands to the app

/// A complete, validated request from the `passstore` tool.
nonisolated enum IPCRequest: Sendable {
    case status
    case list(ListRequest)
    case get(ValueRequest)
    case copy(ValueRequest)
    case run(RunRequest)
    /// `scanBegin`, then every blob of the upload, reassembled and bounded by `ScanLimits`.
    case scan(ScanBegin, [ScanBlob])
}

nonisolated struct IPCRequestContext: Sendable {
    let connection: IPCConnectionID
    /// The requester, described once when its connection was admitted.
    let peer: PeerDescription
    /// Sends a progress event (`awaitingApproval`, `awaitingUnlock`) ahead of the result.
    let sendEvent: @Sendable (EventKind) -> Void
    /// Whether the tool is still there, checked without waiting. A request is served only to a
    /// requester that is still connected after its approval.
    var isConnected: @Sendable () -> Bool = { true }
    /// Whether the process using the connection is still the one described and shown in the
    /// prompt. Checked immediately before anything is released.
    var checkPeerBinding: @Sendable () -> PeerBindingCheck = { .intact }
}

/// The outcome of re-verifying a connection's peer.
nonisolated enum PeerBindingCheck: Sendable {
    case intact
    /// The connection is closed or the inspected process no longer runs that image: an
    /// ordinary hang-up, exit or `exec`. Nothing is answered. A message from another process
    /// is not reported here: the server catches it as it arrives and reports it through
    /// `IPCRequestHandling.peerBindingBroken`.
    case peerGone
}

/// The `reason`s `IPCRequestHandling.connectionRefused` is given when a connection is over a cap.
nonisolated enum IPCRefusalReason {
    /// The requester's own session holds its share already.
    static let overSessionCap = "overConnectionCap"
    /// Other sessions of the requester's app hold the app's share. Any same-user process can
    /// open sessions under the same app (a hidden `tmux` window), so this says nothing about
    /// the requester and must never count against its session.
    static let overApplicationCap = "overApplicationCap"
    /// Every connection slot of the server is taken, by whoever.
    static let overServerCap = "overServerCap"

    /// Whether a refusal for `reason` may count against the observed requester's session.
    static func countsAgainstSession(_ reason: String) -> Bool {
        reason != overApplicationCap && reason != overServerCap
    }
}

/// Answers requests. Implemented by `VaultAccessService`, on the main actor.
@MainActor
protocol IPCRequestHandling: AnyObject {
    func handle(_ request: IPCRequest, context: IPCRequestContext) async -> ServerMessage
    /// Called once `scanBegin` has arrived and before any of the upload is read: an answer here
    /// (a denial that needs no vault, or a locked vault's fail-open reply) is sent at once and
    /// the upload is never accepted.
    func preflightScan(_ begin: ScanBegin, context: IPCRequestContext) -> ServerMessage?
    /// The connection went away (the tool exited, or every connection was closed on lock or
    /// sleep) while its request was being handled. The pending `handle` call must return soon.
    func cancel(_ connection: IPCConnectionID)
    /// The connection is closed; nothing more will be asked about it.
    func connectionFinished(_ connection: IPCConnectionID)
    /// A connection refused before its request: its `hello` reported a token that is not the
    /// sender's, or the requester was over a connection cap.
    /// Logged, and counted against the observed requester's session unless `reason` says the
    /// refusal is about connections other sessions hold (`IPCRefusalReason.countsAgainstSession`).
    /// `observed` is the peer as described then.
    func connectionRefused(_ connection: IPCConnectionID, observed: PeerDescription?, reason: String)
    /// The process using the connection is no longer the one described at `hello` (another pid
    /// or user sent a later message: `XPCTerminalRefusal.requesterChanged`). The connection is
    /// being closed without an answer; cancel what it asked, record it and count it as a denial.
    /// Comes before `connectionFinished` for that connection.
    /// `inspected` is the requester as shown (nil before it was described), `verb` what it had
    /// asked for (nil before the request).
    func peerBindingBroken(_ connection: IPCConnectionID, inspected: PeerDescription?, current: PeerDescription?, verb: AccessVerb?)
}

/// The error a request is answered with instead of being served (`VaultAccessService`).
nonisolated struct IPCRejection: Error {
    let message: ServerMessage
    init(_ response: ErrorResponse) { message = .error(response) }
}

/// How the server learns about the requester. Real: `PeerInspector`.
nonisolated protocol IPCPeerDescribing: Sendable {
    func describe(_ token: PeerAuditToken) -> PeerDescription
}

extension PeerInspector: IPCPeerDescribing {}
