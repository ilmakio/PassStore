/// Protocol versions of the `cli.sock` protocol.
///
/// - 1: the tool spoke first (`hello`, then the request).
/// - 2: the app speaks first. Right after `accept` it sends `challenge` (a fresh random nonce);
///   the tool must not write before it has read it, and its `hello` and every message after
///   carry that nonce in a top-level `challenge` field. See `ServerChallenge` for why.
public enum ProtocolVersion {
    /// The version this build of the tool speaks.
    public static let current = 2
    /// The versions this build of the app serves.
    public static let supported: ClosedRange<Int> = 2...2
}

/// Optional features the app advertises in its `hello` (`ServerHello.capabilities`).
public enum ServerCapability {
    /// The app echoes `ClientHello.nonce` in `ServerHello.nonce`, so the tool can tell that the
    /// reply was written in answer to its own `hello` (not prepared in advance by a listener
    /// that then `exec`'d a signed program). The tool may require it.
    public static let helloNonce = "helloNonce"
}

/// A build's version strings, as shown to the user.
public struct BuildIdentity: Hashable, Sendable {
    /// Marketing version, e.g. `2.0.0`.
    public var version: String
    /// Build number.
    public var build: String

    public init(version: String, build: String) {
        self.version = version
        self.build = build
    }
}

/// Why the two sides cannot talk. Always exit code 7.
public enum VersionMismatch: Hashable, Sendable {
    /// The tool speaks a version above the running app's range: the usual case while an
    /// updated bundle is on disk and the old app is still running.
    case cliNewerThanApp(cliProto: Int, appRange: ClosedRange<Int>)
    /// The tool speaks a version below the app's range: a stale copy of the tool.
    case cliOlderThanApp(cliProto: Int, appRange: ClosedRange<Int>)
    /// The app's `hello` is self-contradictory (an empty range, or a chosen version that is not
    /// the tool's even though the tool's is in range).
    case malformedReply

    public var exitCode: ExitCode { .appUnavailable }

    /// The line the tool prints on stderr.
    public var message: String {
        switch self {
        case let .cliNewerThanApp(cliProto, appRange):
            "PassStore was updated; reopen it. (passstore speaks protocol \(cliProto); the running PassStore speaks \(Self.describe(appRange)).)"
        case let .cliOlderThanApp(cliProto, appRange):
            "This passstore is older than the running PassStore. Use the passstore inside the current PassStore.app (run its \"install\" command again). (passstore speaks protocol \(cliProto); PassStore speaks \(Self.describe(appRange)).)"
        case .malformedReply:
            "PassStore sent an unexpected reply to the version handshake. Reopen PassStore and try again."
        }
    }

    private static func describe(_ range: ClosedRange<Int>) -> String {
        range.lowerBound == range.upperBound ? "\(range.lowerBound)" : "\(range.lowerBound)–\(range.upperBound)"
    }
}

/// Builds differ but the protocol matches: only a warning.
public struct BuildMismatchWarning: Hashable, Sendable {
    public var cli: BuildIdentity
    public var app: BuildIdentity

    public var message: String {
        "warning: passstore \(cli.version) (\(cli.build)) and PassStore \(app.version) (\(app.build)) are different builds. Reopen PassStore after an update."
    }
}

/// The app's decision about a `ClientHello`.
public enum ServerHandshakeDecision: Hashable, Sendable {
    /// Send `reply` and carry on with protocol `reply.proto`.
    case accept(ServerHello)
    /// Send `reply`, then `error`, then close. Replying first lets the tool tell the user which
    /// side is out of date.
    case reject(ServerHello, ErrorResponse)
}

/// The tool's verdict on the app's `ServerHello`.
public enum ClientHandshakeOutcome: Hashable, Sendable {
    case compatible(proto: Int, capabilities: Set<String>, warning: BuildMismatchWarning?)
    case incompatible(VersionMismatch)
}

/// The version negotiation, as pure functions both sides call.
///
/// The tool speaks exactly one version, `ClientHello.proto`. The app serves a range and accepts
/// the tool's version if it is inside it. Version strings never decide compatibility; when they
/// differ inside the range the tool prints a warning and carries on.
public enum Handshake {
    /// App side.
    public static func respond(
        to hello: ClientHello,
        app: BuildIdentity,
        supported: ClosedRange<Int> = ProtocolVersion.supported,
        capabilities: [String] = []
    ) -> ServerHandshakeDecision {
        let accepted = supported.contains(hello.proto)
        let reply = ServerHello(
            proto: accepted ? hello.proto : supported.upperBound,
            appVersion: app.version,
            appBuild: app.build,
            minProto: supported.lowerBound,
            maxProto: supported.upperBound,
            capabilities: accepted ? capabilities.sorted() : [],
            nonce: hello.nonce
        )
        guard !accepted else { return .accept(reply) }
        let mismatch: VersionMismatch = hello.proto > supported.upperBound
            ? .cliNewerThanApp(cliProto: hello.proto, appRange: supported)
            : .cliOlderThanApp(cliProto: hello.proto, appRange: supported)
        return .reject(reply, ErrorResponse(code: .incompatibleVersion, message: mismatch.message))
    }

    /// Tool side.
    public static func evaluate(_ reply: ServerHello, for hello: ClientHello) -> ClientHandshakeOutcome {
        guard reply.minProto >= 1, reply.minProto <= reply.maxProto else { return .incompatible(.malformedReply) }
        let range = reply.minProto...reply.maxProto
        if hello.proto > range.upperBound {
            return .incompatible(.cliNewerThanApp(cliProto: hello.proto, appRange: range))
        }
        if hello.proto < range.lowerBound {
            return .incompatible(.cliOlderThanApp(cliProto: hello.proto, appRange: range))
        }
        guard reply.proto == hello.proto else { return .incompatible(.malformedReply) }

        let cli = BuildIdentity(version: hello.cliVersion, build: hello.cliBuild)
        let app = BuildIdentity(version: reply.appVersion, build: reply.appBuild)
        let warning = cli == app ? nil : BuildMismatchWarning(cli: cli, app: app)
        return .compatible(proto: reply.proto, capabilities: Set(reply.capabilities), warning: warning)
    }
}
