import Darwin
import Dispatch
import Foundation
import PassStoreAgentCore
import PassStoreIPC
import Synchronization

/// Whom the tool holds to which code requirement (X7): PassStore Agent and PassStore, each by
/// its signing identifier and this tool's own team. A tool signed with a Developer ID
/// certificate also requires a Developer ID signature, the hardened runtime and no
/// `get-task-allow` of both (`XPCPeerCodeRequirement`). An unsigned or ad-hoc tool has no team
/// to expect and connects to nothing: no argument, environment variable or setting changes
/// that.
public struct PeerTrust: Hashable, Sendable {
    public var agent: XPCPeerCodeRequirement
    public var app: XPCPeerCodeRequirement

    public init(agent: XPCPeerCodeRequirement, app: XPCPeerCodeRequirement) {
        self.agent = agent
        self.app = app
    }

    /// The requirements derived from `ownIdentity`, or nil when this tool is not signed by a
    /// developer team.
    public static func resolve(ownIdentity: Observed<CodeIdentity>) -> PeerTrust? {
        guard case let .success(agent) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.agent, ownIdentity: ownIdentity, developmentPin: nil
        ), case let .success(app) = PeerRequirementPolicy.requirement(
            forPeer: PassStoreSigningIdentifier.app, ownIdentity: ownIdentity, developmentPin: nil
        ), let agentRequirement = try? XPCPeerCodeRequirement(agent), let appRequirement = try? XPCPeerCodeRequirement(app)
        else { return nil }
        return PeerTrust(agent: agentRequirement, app: appRequirement)
    }

    /// Why an unsigned tool connects to nothing.
    public static let unavailable = CLIFailure(
        .appUnavailable,
        "This passstore is not signed by a developer team, so it cannot check that it is talking to PassStore. It needs a signed build.",
        details: ["Use the passstore inside a signed PassStore.app (run its \"install\" command)."]
    )

    /// One line for `status`.
    public var summary: String {
        switch app.code {
        case let .teamAndIdentifier(team, _):
            app.requiresDistributionSigning
                ? "PassStore Agent and PassStore must be signed with Developer ID by team \(team), hardened, not debuggable"
                : "PassStore Agent and PassStore must be signed by team \(team)"
        case .developmentCDHash:
            "PassStore Agent and PassStore are pinned by cdhash (tests only)"
        }
    }

    /// `summary` for a resolved trust, or the reason there is none.
    public static func summary(_ trust: PeerTrust?) -> String {
        trust?.summary ?? "cannot be checked: this passstore is not signed"
    }
}

/// Everything a connection needs to know.
public struct ConnectionSettings: Sendable {
    /// PassStore Agent's tool service: the Mach service `….agent.cli` in this login session.
    /// Tests use an anonymous listener's endpoint.
    public var agent: XPCMessageClient.Target
    /// nil: this tool is not signed, and connects to nothing.
    public var trust: PeerTrust?
    public var identity: BuildIdentity
    /// From the request for the app's endpoint to the agent's final answer. The agent itself
    /// gives up on an app that does not come up after ten seconds.
    public var agentTimeout: TimeInterval = 20
    /// From the tool's `hello` to the app's.
    public var handshakeTimeout: TimeInterval = 10
    /// From the request to its result. The app waits up to two minutes for an unlock and two
    /// for an approval, so this is longer than both.
    public var replyTimeout: TimeInterval = 300
    /// When set, no wait of this connection (agent, handshake, reply) goes past it, whatever the
    /// timeouts above say: one budget for the whole exchange (`scan --staged`).
    public var deadline: ContinuousClock.Instant?

    /// `seconds` from now, or `deadline` if that comes first.
    func deadline(after seconds: TimeInterval) -> ContinuousClock.Instant {
        let own = ContinuousClock.now + .milliseconds(Int64(seconds * 1000))
        guard let deadline else { return own }
        return min(own, deadline)
    }

    public init(agent: XPCMessageClient.Target = .machService(PassStoreAgentNames.toolService), trust: PeerTrust?, identity: BuildIdentity) {
        self.agent = agent
        self.trust = trust
        self.identity = identity
    }
}

/// The events of one `XPCMessageClient`, read synchronously with a deadline: the tool is a
/// plain blocking program, and XPC delivers on its own queue.
final class BlockingEvents: @unchecked Sendable {
    private let pending = Mutex<[XPCMessageClient.Event]>([])
    private let available = DispatchSemaphore(value: 0)

    init(_ client: XPCMessageClient) {
        let stream = client.events
        // Ends with the stream, which ends when the client closes.
        Task.detached { [self] in
            for await event in stream { push(event) }
        }
    }

    private func push(_ event: XPCMessageClient.Event) {
        pending.withLock { $0.append(event) }
        available.signal()
    }

    /// Whether an event has arrived and not been read yet.
    var hasPending: Bool { pending.withLock { !$0.isEmpty } }

    /// The next event, or nil once `deadline` has passed without one.
    func next(until deadline: ContinuousClock.Instant) -> XPCMessageClient.Event? {
        let remaining = deadline - ContinuousClock.now
        let nanoseconds = max(0, remaining.components.seconds) * 1_000_000_000 + max(0, remaining.components.attoseconds / 1_000_000_000)
        guard available.wait(timeout: .now() + .nanoseconds(Int(clamping: nanoseconds))) == .success else { return nil }
        return pending.withLock { $0.isEmpty ? nil : $0.removeFirst() }
    }
}

/// Asks PassStore Agent for the app's endpoint (§2.3 steps 2–3).
///
/// One exchange on `….agent.cli`: `endpoint` (or `endpoint` with `launch: false`), then
/// `appStarting` while the agent opens the app, then the endpoint or why there is none. The
/// agent is held to `PeerTrust.agent` on every message; nothing but this request reaches
/// whatever answers the name.
///
/// **One retry (F3).** An agent left running across an update steps aside when the new app
/// registers (`otherBuild`), so its connection ends after `appStarting`. The tool then asks
/// once more: launchd starts the agent of the installed build for the new lookup.
enum AgentLookup {
    enum Attempt {
        case endpoint(XPCListenerEndpoint)
        /// The connection ended after `appStarting`.
        case agentLeftWhileStarting
    }

    static func endpoint(
        _ settings: ConnectionSettings,
        trust: PeerTrust,
        launch: Bool,
        onProgress: (String) -> Void
    ) throws(CLIFailure) -> XPCListenerEndpoint {
        switch try attempt(settings, trust: trust, launch: launch, onProgress: onProgress) {
        case let .endpoint(endpoint):
            return endpoint
        case .agentLeftWhileStarting:
            switch try attempt(settings, trust: trust, launch: launch, onProgress: onProgress) {
            case let .endpoint(endpoint):
                return endpoint
            case .agentLeftWhileStarting:
                throw CLIFailure(
                    .appUnavailable,
                    "PassStore Agent stopped twice while PassStore was starting.",
                    details: ["PassStore may have just been updated. Run the command again."]
                )
            }
        }
    }

    static func attempt(
        _ settings: ConnectionSettings,
        trust: PeerTrust,
        launch: Bool,
        onProgress: (String) -> Void
    ) throws(CLIFailure) -> Attempt {
        let client: XPCMessageClient
        do {
            client = try XPCMessageClient(
                target: settings.agent,
                serverRequirement: trust.agent,
                sendPolicy: .singleExchange,
                maximumMessageBytes: AgentProtocol.maximumMessageBytes,
                maximumPendingMessages: 4,
                acceptsEndpoints: true,
                label: "app.makio.PassStore.cli.agent"
            )
        } catch {
            throw CLIFailure(.internalError, "Could not prepare a connection to PassStore Agent (\(error)).")
        }
        defer { client.cancel() }
        let events = BlockingEvents(client)
        do {
            try client.send(AgentCodec.encode(launch ? AgentToolRequest.endpoint : .endpointIfRunning))
        } catch .closed {
            // XPC already reported the connection's end (no such service): read why below.
        } catch {
            throw CLIFailure(.internalError, "Could not ask PassStore Agent for PassStore (\(error)).")
        }
        let deadline = settings.deadline(after: settings.agentTimeout)
        var starting = false
        while true {
            guard let event = events.next(until: deadline) else {
                throw CLIFailure(.appUnavailable, "Timed out: PassStore Agent did not answer.", reason: .timeout)
            }
            switch event {
            case let .message(payload, endpoint):
                let reply: AgentToolReply
                do {
                    reply = try AgentCodec.decodeToolReply(payload)
                } catch {
                    throw CLIFailure(.internalError, "PassStore Agent sent a reply this passstore cannot read.")
                }
                switch reply {
                case .appStarting:
                    starting = true
                    onProgress("Opening PassStore…")
                case .endpoint:
                    guard let endpoint else {
                        throw CLIFailure(.internalError, "PassStore Agent answered without PassStore's endpoint.")
                    }
                    return .endpoint(endpoint)
                case let .appUnavailable(reason):
                    throw failure(for: reason)
                case let .unsupportedProtocol(agentProtocol):
                    throw CLIFailure(
                        .appUnavailable,
                        "PassStore Agent speaks protocol \(agentProtocol); this passstore speaks \(AgentProtocol.version).",
                        details: ["Use the passstore inside the installed PassStore.app (run its \"install\" command again)."]
                    )
                }
            case let .closed(closure):
                switch closure {
                case .peerGone where starting:
                    return .agentLeftWhileStarting
                case .peerGone:
                    throw notAvailable
                case .requirementNotSatisfied, .runtimeNotHardened, .wrongUser:
                    throw impostor
                case .invalidMessage, .tooManyPendingMessages:
                    throw CLIFailure(.internalError, "PassStore Agent sent a malformed reply.")
                case .cancelledLocally:
                    throw CLIFailure(.internalError, "The connection to PassStore Agent was closed.")
                }
            }
        }
    }

    /// The Mach service did not answer at all: the agent is not registered with launchd, so
    /// neither terminal access nor the SSH agent is on, or this is not the Mac's graphical
    /// login session. With the SSH agent on, its plist declares `….agent.cli` too, and terminal
    /// access off arrives as `appUnavailable(terminalAccessOff)` instead.
    static let notAvailable = CLIFailure(
        .appUnavailable,
        "PassStore's terminal access is not available.",
        details: [
            "Turn on terminal access in PassStore's settings, then run the command again.",
            "It works only in the Mac's own login session (Terminal, or tmux started there), not over ssh.",
        ]
    )

    /// Something that is not PassStore Agent answers its name. It was sent only the request
    /// for PassStore's endpoint (no reference, no value) and nothing it sent was used.
    static let impostor = CLIFailure(
        .appUnavailable,
        "Another program is answering for PassStore Agent. It was asked only where PassStore is; nothing else was sent to it.",
        details: ["Look for login items or launch agents you do not recognise, then reopen PassStore."]
    )

    static func failure(for reason: AgentAppUnavailable) -> CLIFailure {
        switch reason {
        case .notRunning:
            CLIFailure(.appUnavailable, "PassStore is not running.", details: ["Open PassStore, then run the command again."])
        case .timedOut:
            CLIFailure(
                .appUnavailable,
                "PassStore did not start serving the terminal within 10 seconds.",
                details: ["Open PassStore, unlock it if it asks, then run the command again."],
                reason: .timeout
            )
        case .launchFailed:
            CLIFailure(.appUnavailable, "PassStore Agent could not open PassStore.", details: ["Open PassStore yourself, then run the command again."])
        case .busy:
            CLIFailure(.appUnavailable, "Too many passstore commands are waiting for PassStore to start. Try again in a moment.")
        case .terminalAccessOff:
            CLIFailure(
                .appUnavailable,
                "PassStore is open but terminal access is off.",
                details: ["Turn on terminal access in PassStore's settings, then run the command again."]
            )
        }
    }
}

/// An open connection to PassStore after a successful handshake (§2.3 steps 3–4).
///
/// The app's endpoint comes from the agent, but the agent is not trusted with it: XPC holds
/// every message from the endpoint's server to `PeerTrust.app`, and a message that fails it
/// never reaches this type. The tool sends its `hello` (versions and its own audit token, no
/// secret), and sends its request only after the app's `hello` has arrived, which proves the
/// app (`XPCMessageClient`'s send order). An endpoint connection is never re-established by
/// XPC, so every later message comes from the process that proved itself.
public final class Session {
    let client: XPCMessageClient
    let events: BlockingEvents
    public let serverHello: ServerHello
    public let settings: ConnectionSettings

    private init(client: XPCMessageClient, events: BlockingEvents, serverHello: ServerHello, settings: ConnectionSettings) {
        self.client = client
        self.events = events
        self.serverHello = serverHello
        self.settings = settings
    }

    deinit {
        client.cancel()
    }

    /// Finds the app through the agent (`launch: false`: never opens it), connects, and runs the
    /// version handshake. A build mismatch inside the protocol range is reported through
    /// `onWarning`; progress (the app being opened) through `onProgress`.
    public static func open(
        _ settings: ConnectionSettings,
        launch: Bool,
        onWarning: (String) -> Void,
        onProgress: (String) -> Void = { _ in }
    ) throws(CLIFailure) -> Session {
        guard let trust = settings.trust else { throw PeerTrust.unavailable }
        let endpoint = try AgentLookup.endpoint(settings, trust: trust, launch: launch, onProgress: onProgress)

        let client: XPCMessageClient
        do {
            client = try XPCMessageClient(
                target: .endpoint(endpoint),
                serverRequirement: trust.app,
                sendPolicy: .session,
                label: "app.makio.PassStore.cli.app"
            )
        } catch {
            throw CLIFailure(.internalError, "Could not prepare a connection to PassStore (\(error)).")
        }
        let events = BlockingEvents(client)
        var keep = false
        defer { if !keep { client.cancel() } }

        let hello: ClientHello
        let payload: [UInt8]
        do {
            hello = try ClientHello.xpc(cliVersion: settings.identity.version, cliBuild: settings.identity.build)
            payload = try MessageCodec.encode(.hello(hello))
        } catch {
            throw CLIFailure(.internalError, "Could not prepare the version handshake (\(error)).")
        }
        do {
            try client.send(payload)
        } catch .closed {
            // XPC already reported the connection's end: read why below.
        } catch {
            throw CLIFailure(.internalError, "Could not send the version handshake (\(error)).")
        }
        let deadline = settings.deadline(after: settings.handshakeTimeout)
        guard let event = events.next(until: deadline) else {
            throw CLIFailure(.appUnavailable, "Timed out: PassStore did not answer during the version handshake.", reason: .timeout)
        }
        switch try message(from: consume event, during: "the version handshake", lastEvent: nil) {
        case let .hello(serverHello):
            switch Handshake.evaluate(serverHello, for: hello) {
            case let .incompatible(mismatch):
                throw CLIFailure(mismatch.exitCode, mismatch.message)
            case let .compatible(_, _, warning):
                // A different build inside the protocol range is only a warning (§4.7).
                if let warning { onWarning(TerminalText.clean(warning.message, limit: 300).replacingOccurrences(of: "warning: ", with: "")) }
                keep = true
                return Session(client: client, events: events, serverHello: serverHello, settings: settings)
            }
        case let .error(response):
            throw CLIFailure.from(response)
        case .unknown:
            throw CLIFailure(.appUnavailable, "PassStore answered with a message this passstore does not know. Use the passstore inside the running PassStore.app.")
        default:
            throw CLIFailure(.internalError, "PassStore answered the handshake out of order.")
        }
    }

    /// Sends `messages` (a request, or a scan upload) and returns the result. Events go to
    /// `onEvent`, which may end the wait by throwing. An `error` result becomes a `CLIFailure`.
    ///
    /// The app may answer before an upload is complete (a refusal that needs no vault, or a
    /// locked vault): the tool stops sending as soon as anything arrives.
    public func request(
        _ messages: [ClientMessage],
        onEvent: (EventKind) throws(CLIFailure) -> Void
    ) throws(CLIFailure) -> ServerMessage {
        var sendFailed = false
        for (index, message) in messages.enumerated() {
            if index > 0, events.hasPending { break }
            do {
                var bytes = try MessageCodec.encode(message)
                defer { Self.wipe(&bytes) }
                try client.send(bytes)
            } catch {
                sendFailed = true
                break
            }
        }
        let timeout = sendFailed ? min(settings.handshakeTimeout, 5) : settings.replyTimeout
        let deadline = settings.deadline(after: timeout)
        var lastEvent: EventKind?
        while true {
            guard let event = events.next(until: deadline) else {
                throw Self.timedOut(lastEvent: lastEvent)
            }
            switch try Self.message(from: consume event, during: "the request", lastEvent: lastEvent) {
            case let .event(value):
                lastEvent = value.kind
                try onEvent(value.kind)
            case let .error(response):
                throw CLIFailure.from(response)
            case .unknown:
                throw CLIFailure(.appUnavailable, "PassStore answered with a message this passstore does not know. Use the passstore inside the running PassStore.app.")
            case .hello, .challenge:
                throw CLIFailure(.internalError, "PassStore sent a second handshake.")
            case let result:
                return result
            }
        }
    }

    public func close() {
        client.cancel()
    }

    // MARK: Events

    /// The message an event carries, or the failure it means.
    ///
    /// The payload's bytes (a decrypted value, for `get`) are zeroed once decoded, in the
    /// array's own storage: `wipeStorage` writes through the existing buffer instead of
    /// `withUnsafeMutableBytes`, which would copy a buffer this event shares with its other
    /// copies (the caller's, the queue's) and zero only the copy. What this cannot reach: the
    /// XPC message the bytes were copied from (libxpc's buffer, released with the message) and
    /// the strings the decoded message holds. `afterWipe` sees the zeroed storage (a test seam).
    static func message(
        from event: consuming XPCMessageClient.Event,
        during phase: String,
        lastEvent: EventKind?,
        afterWipe: (UnsafeRawBufferPointer) -> Void = { _ in }
    ) throws(CLIFailure) -> ServerMessage {
        switch consume event {
        case let .message(payload, _):
            defer { wipeStorage(of: payload, afterWipe: afterWipe) }
            do {
                return try MessageCodec.decodeServerMessage(payload)
            } catch {
                throw CLIFailure(.internalError, "PassStore sent a reply this passstore cannot read during \(phase).")
            }
        case let .closed(closure):
            throw failure(for: closure, during: phase, lastEvent: lastEvent)
        }
    }

    static func failure(for closure: XPCPeerClosure, during phase: String, lastEvent: EventKind?) -> CLIFailure {
        switch closure {
        case .peerGone:
            return CLIFailure(.appUnavailable, "PassStore closed the connection during \(phase).")
        case .requirementNotSatisfied, .runtimeNotHardened, .wrongUser:
            // Only this tool's version and audit token can have reached it: the request waits
            // for a verified hello.
            return CLIFailure(
                .appUnavailable,
                "The process behind PassStore's endpoint is not PassStore. Nothing it sent was used, and it was sent only this passstore's version.",
                details: ["Another program may be posing as PassStore. Quit it, reopen PassStore, and try again."]
            )
        case let .invalidMessage(.payloadTooLarge(length, limit)):
            return CLIFailure(.internalError, "PassStore sent a reply of \(length) bytes; the limit is \(limit). Nothing was used.")
        case .invalidMessage, .tooManyPendingMessages:
            return CLIFailure(.internalError, "PassStore sent a malformed reply during \(phase).")
        case .cancelledLocally:
            return CLIFailure(.internalError, "The connection to PassStore was closed during \(phase).")
        }
    }

    static func timedOut(lastEvent: EventKind?) -> CLIFailure {
        switch lastEvent {
        case EventKind.awaitingUnlock?:
            CLIFailure(.lockedTimeout, "Timed out: PassStore stayed locked.", details: ["Unlock PassStore, then run the command again."])
        case EventKind.awaitingApproval?:
            CLIFailure(.denied, "Timed out: the request was not approved in PassStore.", reason: .timeout)
        default:
            CLIFailure(.appUnavailable, "Timed out: PassStore did not answer during the request.", reason: .timeout)
        }
    }

    /// Zeroes the storage `bytes` already has, shared or not: every copy of the array sees
    /// zeros afterwards. Only for arrays nothing reads again.
    static func wipeStorage(of bytes: borrowing [UInt8], afterWipe: (UnsafeRawBufferPointer) -> Void = { _ in }) {
        bytes.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            memset_s(UnsafeMutableRawPointer(mutating: base), buffer.count, 0, buffer.count)
            afterWipe(buffer)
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
