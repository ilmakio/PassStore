import Darwin
import Foundation
import PassStoreIPC
import Security

/// Everything a connection needs to know.
public struct ConnectionSettings: Sendable {
    public var address: SocketAddress
    public var trust: ServerTrust
    public var identity: BuildIdentity
    /// From `connect()` to the app's `hello`.
    public var handshakeTimeout: TimeInterval = 10
    /// From the request to its result. The app waits up to two minutes for an unlock and two
    /// for an approval, so this is longer than both.
    public var replyTimeout: TimeInterval = 300

    public init(address: SocketAddress, trust: ServerTrust, identity: BuildIdentity) {
        self.address = address
        self.trust = trust
        self.identity = identity
    }
}

/// An open connection to PassStore after a successful handshake, bound to the process that was
/// checked when it connected.
///
/// ## Who is answering
///
/// The kernel's audit token for the other end names whoever used that socket last, in the image
/// it runs now, not the process that listened. A listener can therefore pass a check made once
/// (fork a child that keeps the socket, `exec` a genuinely signed program in the parent) and let
/// the child answer. So the token is captured at connect (`PeerBinding`) and re-checked after
/// **every** frame received, before anything in it is used: it must be byte-identical (same pid
/// and pid version) and still satisfy `ServerTrust`.
///
/// The app closes the connection right after its last frame, and a closed socket has no token
/// any more. After the final frame (a result or an error), "the app has already closed" is
/// therefore accepted, never after `hello` or an event, when the app always keeps the connection
/// open. By then the `hello` reply has proven that the checked image itself is talking; only a
/// process the app shares its descriptor with could write the final frame instead, and the app
/// opens its connections close-on-exec and never forks with them.
public final class Session {
    public let client: SocketClient
    public let serverHello: ServerHello
    public let settings: ConnectionSettings
    let binding: PeerBinding
    /// The app's challenge, echoed in every message (protocol 2).
    let challenge: Data

    init(client: SocketClient, serverHello: ServerHello, settings: ConnectionSettings, binding: PeerBinding, challenge: Data) {
        self.client = client
        self.serverHello = serverHello
        self.settings = settings
        self.binding = binding
        self.challenge = challenge
    }

    /// Opens a connection: the checked way to the socket, connect, check that the listener is
    /// PassStore, wait for its challenge (protocol 2: the app speaks first and the tool writes
    /// nothing before), then the version handshake. A build mismatch inside the protocol range is
    /// reported through `onWarning`.
    public static func open(
        _ settings: ConnectionSettings,
        onWarning: (String) -> Void
    ) throws(CLIFailure) -> Session {
        let trust = settings.trust
        guard trust.requirement != nil else {
            if case let .unverifiable(message) = trust { throw CLIFailure(.appUnavailable, message) }
            throw CLIFailure(.internalError, "No server requirement.")
        }
        if case .development = trust { onWarning(ServerTrust.developmentWarning) }

        let client: SocketClient
        do {
            client = try SocketClient.connect(to: settings.address)
        } catch {
            throw failure(for: error)
        }

        // The other end must be PassStore, checked through the kernel's token before a byte is
        // sent, and bound so that later checks can tell whether someone else took over.
        let binding: PeerBinding
        do {
            binding = try PeerBinding.capture(socket: client.descriptor)
        } catch {
            throw CLIFailure(.appUnavailable, "Could not identify the process on PassStore's socket.")
        }
        if case let .rejected(rejection) = trust.check(binding.token) {
            throw CLIFailure(.appUnavailable, "The process listening on PassStore's socket is not PassStore (\(describe(rejection))). Nothing was sent to it.")
        }

        // The app speaks first. Nothing is written before its challenge has been read and the
        // binding re-checked: whoever wrote it must be the process checked above.
        let handshakeDeadline = ContinuousClock.now + .milliseconds(Int64(settings.handshakeTimeout * 1000))
        let first: ServerMessage
        do {
            first = try client.receive(until: handshakeDeadline)
        } catch {
            throw failure(for: error, during: "the version handshake", lastEvent: nil)
        }
        let challenge: Data
        switch first {
        case let .challenge(value):
            try binding.require(client, trust: trust, final: false)
            challenge = value.nonce
        case let .error(response):
            // Refused at connect (for example, this tool's signature): a final frame.
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure.from(response)
        case .hello:
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure(.appUnavailable, "This PassStore speaks an older protocol (it did not send a challenge). Update PassStore.")
        default:
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure(.appUnavailable, "PassStore did not start the connection with a challenge. Use the passstore inside the running PassStore.app.")
        }

        // A fresh nonce of the tool's own, which the app's hello must echo. The challenge proves
        // to the app that the tool read it; the nonce proves to the tool that the app's answers
        // were written after the tool's hello, not in advance by a listener that then exec'd a
        // signed program (the kernel would credit it with those bytes).
        let nonce = Self.freshNonce()
        let hello = ClientHello(cliVersion: settings.identity.version, cliBuild: settings.identity.build, nonce: nonce)
        // If the send fails, the app may already have refused this tool and closed: read why.
        let sent = (try? client.send(.hello(hello), challenge: challenge)) != nil
        let deadline = ContinuousClock.now + .milliseconds(Int64((sent ? settings.handshakeTimeout : 2) * 1000))
        let reply: ServerMessage
        do {
            reply = try client.receive(until: deadline)
        } catch {
            throw failure(for: error, during: "the version handshake", lastEvent: nil)
        }
        switch reply {
        case let .hello(serverHello):
            let outcome = Handshake.evaluate(serverHello, for: hello)
            switch binding.verify(client, trust: trust, final: false) {
            case .intact:
                break
            case .closed:
                // The app answers an incompatible tool with hello, an error, and a close. The
                // versions are only shown; nothing else is used.
                if case let .incompatible(mismatch) = outcome { throw CLIFailure(mismatch.exitCode, mismatch.message) }
                throw peerChanged("the connection closed before its first answer could be checked")
            case let .broken(reason):
                throw peerChanged(reason)
            }
            guard serverHello.nonce == nonce else {
                throw peerChanged("its hello does not answer this connection's nonce")
            }
            switch outcome {
            case let .incompatible(mismatch):
                throw CLIFailure(mismatch.exitCode, mismatch.message)
            case let .compatible(_, _, warning):
                if let warning { onWarning(TerminalText.clean(warning.message, limit: 300).replacingOccurrences(of: "warning: ", with: "")) }
                return Session(client: client, serverHello: serverHello, settings: settings, binding: binding, challenge: challenge)
            }
        case let .error(response):
            // The app refused this tool before the handshake: a final frame.
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure.from(response)
        case .unknown:
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure(.appUnavailable, "PassStore answered with a message this passstore does not know. Use the passstore inside the running PassStore.app.")
        default:
            try binding.require(client, trust: trust, final: true)
            throw CLIFailure(.internalError, "PassStore answered the handshake out of order.")
        }
    }

    /// Sends `messages` (a request, or a scan upload) and returns the result. Events go to
    /// `onEvent`, which may end the wait by throwing. An `error` result becomes a `CLIFailure`.
    ///
    /// The app may answer before an upload is complete (a refusal that needs no vault, or a
    /// locked vault): the tool stops sending as soon as anything arrives, and still reads the
    /// answer when a write fails because the app has already closed.
    public func request(
        _ messages: [ClientMessage],
        onEvent: (EventKind) throws(CLIFailure) -> Void
    ) throws(CLIFailure) -> ServerMessage {
        var sendFailed = false
        for (index, message) in messages.enumerated() {
            if index > 0, client.hasPendingInput { break }
            do {
                try client.send(message, challenge: challenge)
            } catch {
                sendFailed = true
                break
            }
        }
        let timeout = sendFailed ? min(settings.handshakeTimeout, 5) : settings.replyTimeout
        let deadline = ContinuousClock.now + .milliseconds(Int64(timeout * 1000))
        var lastEvent: EventKind?
        while true {
            let message: ServerMessage
            do {
                message = try client.receive(until: deadline)
            } catch {
                throw Self.failure(for: error, during: "the request", lastEvent: lastEvent)
            }
            if case .event = message {
                try binding.require(client, trust: settings.trust, final: false)
            } else {
                try binding.require(client, trust: settings.trust, final: true)
            }
            switch message {
            case let .event(event):
                lastEvent = event.kind
                try onEvent(event.kind)
            case let .error(response):
                throw CLIFailure.from(response)
            case .unknown:
                throw CLIFailure(.appUnavailable, "PassStore answered with a message this passstore does not know. Use the passstore inside the running PassStore.app.")
            case .hello, .challenge:
                throw CLIFailure(.internalError, "PassStore sent a second handshake.")
            default:
                return message
            }
        }
    }

    public func close() {
        client.close()
    }

    /// 32 random bytes.
    static func freshNonce() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(status == errSecSuccess, "no random bytes")
        return Data(bytes)
    }

    // MARK: Failures

    /// Nothing listens on the socket.
    public static let notListening = CLIFailure(.appUnavailable, "PassStore is not running, or its terminal access is off.")

    static func peerChanged(_ reason: String) -> CLIFailure {
        CLIFailure(
            .appUnavailable,
            "The process answering on PassStore's socket is not the process that was checked (\(reason)). Nothing it sent was used.",
            details: ["Another program may be posing as PassStore. Quit it, reopen PassStore, and try again."]
        )
    }

    static func failure(for error: ConnectError) -> CLIFailure {
        switch error {
        case .notListening:
            notListening
        case .permissionDenied:
            CLIFailure(.appUnavailable, "Permission denied on PassStore's socket.")
        case let .unsafePath(problem):
            CLIFailure(.appUnavailable, "Refusing to connect: \(problem).", details: ["The socket must be reached only through your own folders. Run 'passstore status' for the checks."])
        case let .system(call, value):
            CLIFailure(.appUnavailable, "Could not connect to PassStore (\(call): \(String(cString: strerror(value)))).")
        }
    }

    static func failure(for error: ReceiveError, during phase: String, lastEvent: EventKind?) -> CLIFailure {
        switch error {
        case .timedOut:
            switch lastEvent {
            case EventKind.awaitingUnlock?:
                return CLIFailure(.lockedTimeout, "Timed out: PassStore stayed locked.", details: ["Unlock PassStore, then run the command again."])
            case EventKind.awaitingApproval?:
                return CLIFailure(.denied, "Timed out: the request was not approved in PassStore.", reason: .timeout)
            default:
                return CLIFailure(.appUnavailable, "Timed out: PassStore did not answer during \(phase).", reason: .timeout)
            }
        case .closed:
            return CLIFailure(.appUnavailable, "PassStore closed the connection during \(phase).")
        case let .framing(.frameTooLarge(length, limit)):
            return CLIFailure(.internalError, "PassStore sent a reply of \(length) bytes; the limit is \(limit). Nothing was used.")
        case .framing:
            return CLIFailure(.internalError, "PassStore sent a malformed reply during \(phase).")
        case .malformed:
            return CLIFailure(.internalError, "PassStore sent a reply this passstore cannot read during \(phase).")
        case let .system(value):
            return CLIFailure(.appUnavailable, "Connection to PassStore failed: \(String(cString: strerror(value))).")
        }
    }

    static func describe(_ rejection: PeerRejection) -> String {
        switch rejection {
        case let .wrongUser(euid): "it runs as user \(euid)"
        case .processGone: "it exited"
        case .codeUnavailable: "its code signature could not be read"
        case .invalidRequirement: "the expected signature could not be expressed"
        case .requirementNotSatisfied: "its code signature does not match"
        }
    }
}

/// The outcome of re-checking the binding after a frame.
enum BindingCheck: Equatable {
    case intact
    /// The app closed the connection; acceptable only after a final frame.
    case closed
    case broken(String)
}

extension PeerBinding {
    func verify(_ client: SocketClient, trust: ServerTrust, final: Bool) -> BindingCheck {
        switch reverify(socket: client.descriptor, requirement: trust.check) {
        case .intact:
            return .intact
        case .tokenUnavailable(.systemError(errno: ENOTCONN)):
            return .closed
        case .tokenUnavailable:
            return .broken("its identity could not be read again")
        case let .changed(current):
            return .broken(current.pid == token.pid
                ? "process \(current.pid) is now running another program"
                : "process \(current.pid) is using the socket, not \(token.pid)")
        case let .requirementNotSatisfied(rejection):
            return .broken(Session.describe(rejection))
        }
    }

    /// Throws unless the binding is intact, or (`final` only) the app has closed.
    func require(_ client: SocketClient, trust: ServerTrust, final: Bool) throws(CLIFailure) {
        switch verify(client, trust: trust, final: final) {
        case .intact: return
        case .closed where final: return
        case .closed: throw Session.peerChanged("the connection closed before the answer could be checked")
        case let .broken(reason): throw Session.peerChanged(reason)
        }
    }
}
