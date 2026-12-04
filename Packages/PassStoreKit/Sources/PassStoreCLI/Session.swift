import Darwin
import Foundation
import PassStoreIPC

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

/// An open, verified connection after a successful handshake.
public final class Session {
    public let client: SocketClient
    public let serverHello: ServerHello
    public let settings: ConnectionSettings

    init(client: SocketClient, serverHello: ServerHello, settings: ConnectionSettings) {
        self.client = client
        self.serverHello = serverHello
        self.settings = settings
    }

    /// Opens a connection: connect, check that the listener is PassStore, then the version
    /// handshake. A build mismatch inside the protocol range is reported through `onWarning`.
    public static func open(
        _ settings: ConnectionSettings,
        onWarning: (String) -> Void
    ) throws(CLIFailure) -> Session {
        let trust = settings.trust
        guard let requirement = trust.requirement else {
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

        // The other end must be PassStore, checked through the kernel's token for the listener
        // before a byte is sent.
        let token: PeerAuditToken
        do {
            token = try client.peerToken()
        } catch {
            throw CLIFailure(.appUnavailable, "Could not identify the process on PassStore's socket.")
        }
        switch CodeSigning.check(token, satisfies: requirement) {
        case .satisfied:
            break
        case let .rejected(rejection):
            throw CLIFailure(.appUnavailable, "The process listening on PassStore's socket is not PassStore (\(describe(rejection))). Nothing was sent to it.")
        }

        let hello = ClientHello(cliVersion: settings.identity.version, cliBuild: settings.identity.build)
        // If the send fails, the app may already have refused this tool and closed: read why.
        let sent = (try? client.send(.hello(hello))) != nil
        let deadline = ContinuousClock.now + .milliseconds(Int64((sent ? settings.handshakeTimeout : 2) * 1000))
        let reply: ServerMessage
        do {
            reply = try client.receive(until: deadline)
        } catch {
            throw failure(for: error, during: "the version handshake", lastEvent: nil)
        }
        switch reply {
        case let .hello(serverHello):
            switch Handshake.evaluate(serverHello, for: hello) {
            case let .incompatible(mismatch):
                throw CLIFailure(mismatch.exitCode, mismatch.message)
            case let .compatible(_, _, warning):
                if let warning { onWarning(TerminalText.clean(warning.message, limit: 300).replacingOccurrences(of: "warning: ", with: "")) }
                return Session(client: client, serverHello: serverHello, settings: settings)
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
    /// `onEvent`. An `error` result becomes a `CLIFailure`.
    public func request(
        _ messages: [ClientMessage],
        onEvent: (EventKind) -> Void
    ) throws(CLIFailure) -> ServerMessage {
        var sendFailed = false
        for message in messages {
            do {
                try client.send(message)
            } catch {
                // The app may have answered and closed (for example, an upload over its
                // limits). Read what it said.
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
            switch message {
            case let .event(event):
                lastEvent = event.kind
                onEvent(event.kind)
            case let .error(response):
                throw CLIFailure.from(response)
            case .unknown:
                throw CLIFailure(.appUnavailable, "PassStore answered with a message this passstore does not know. Use the passstore inside the running PassStore.app.")
            case .hello:
                throw CLIFailure(.internalError, "PassStore sent a second handshake.")
            default:
                return message
            }
        }
    }

    public func close() {
        client.close()
    }

    // MARK: Failures

    /// Nothing listens on the socket.
    public static let notListening = CLIFailure(.appUnavailable, "PassStore is not running, or its terminal access is off.")

    static func failure(for error: ConnectError) -> CLIFailure {
        switch error {
        case .notListening:
            notListening
        case .permissionDenied:
            CLIFailure(.appUnavailable, "Permission denied on PassStore's socket.")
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
                return CLIFailure(.denied, "Timed out: the request was not approved in PassStore.")
            default:
                return CLIFailure(.appUnavailable, "Timed out: PassStore did not answer during \(phase).")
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
