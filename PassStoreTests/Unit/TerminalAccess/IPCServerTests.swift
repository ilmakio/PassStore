import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// The `cli.sock` listener against a real socket in a temporary directory, with a client that
/// speaks the real frames.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct IPCServerTests {
    private let app = BuildIdentity(version: "2.0.0", build: "1")

    private func makeServer(
        in directory: TemporarySocketDirectory,
        handler: ScriptedHandler,
        verifier: any IPCPeerVerifying = AcceptingVerifier(),
        describer: any IPCPeerDescribing = FixedDescriber(),
        configure: (inout IPCServer.Configuration) -> Void = { _ in }
    ) throws -> IPCServer {
        var configuration = IPCServer.Configuration(socketPath: try directory.socketPath, app: app)
        configure(&configuration)
        return IPCServer(configuration: configuration, verifier: verifier, describer: describer, handler: handler)
    }

    // MARK: Socket

    @Test func theSocketIsPrivateAndGoesAwayOnStop() throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(in: directory, handler: handler)
        try server.start()

        let path = try directory.socketPath.path
        var status = stat()
        #expect(lstat((path as NSString).deletingLastPathComponent, &status) == 0)
        #expect(status.st_mode & 0o777 == 0o700)
        #expect(lstat(path, &status) == 0)
        #expect(status.st_mode & S_IFMT == S_IFSOCK)
        #expect(status.st_mode & 0o777 == 0o600)
        #expect(status.st_uid == getuid())

        server.stop()
        #expect(lstat(path, &status) != 0)
    }

    @Test func aGroupReadableSocketFolderIsTightened() throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let folder = (try directory.socketPath.path as NSString).deletingLastPathComponent
        #expect(mkdir(folder, 0o755) == 0)
        let server = try makeServer(in: directory, handler: ScriptedHandler())
        try server.start()
        defer { server.stop() }
        var status = stat()
        #expect(lstat(folder, &status) == 0)
        #expect(status.st_mode & 0o777 == 0o700)
    }

    @Test func aStaleSocketIsReplaced() throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let path = try directory.socketPath
        try IPCServer.prepareDirectory((path.path as NSString).deletingLastPathComponent)
        // Bound and closed without unlinking: what a crash leaves behind.
        let stale = socket(AF_UNIX, SOCK_STREAM, 0)
        var (address, length) = path.sockaddr()
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(stale, $0, length) }
        }
        #expect(bound == 0)
        close(stale)

        let server = try makeServer(in: directory, handler: ScriptedHandler())
        try server.start()
        defer { server.stop() }
        #expect(IPCServer.isAnswering(path.path))
    }

    @Test func aLiveServerIsLeftAlone() throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let first = try makeServer(in: directory, handler: ScriptedHandler())
        try first.start()
        defer { first.stop() }

        let second = try makeServer(in: directory, handler: ScriptedHandler())
        #expect(throws: IPCServerError.anotherServerIsRunning) { try second.start() }
        // Stopping the one that backed off must not remove the other's socket.
        second.stop()
        #expect(IPCServer.isAnswering(try directory.socketPath.path))
    }

    @Test func somethingElseAtThePathIsNotRemoved() throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let path = try directory.socketPath.path
        try IPCServer.prepareDirectory((path as NSString).deletingLastPathComponent)
        #expect(FileManager.default.createFile(atPath: path, contents: Data("keep".utf8)))

        let server = try makeServer(in: directory, handler: ScriptedHandler())
        #expect(throws: IPCServerError.pathOccupied) { try server.start() }
        #expect(FileManager.default.contents(atPath: path) == Data("keep".utf8))
    }

    // MARK: Handshake and requests

    @Test func handshakeThenOneRequestThenClose() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.response = .status(StatusResult(isLocked: true))
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.status(StatusRequest()))
        let messages = await client.receiveAll()

        guard case let .hello(reply)? = messages.first else {
            Issue.record("no hello reply: \(messages)")
            return
        }
        #expect(reply.proto == ProtocolVersion.current)
        #expect(reply.minProto == ProtocolVersion.supported.lowerBound)
        #expect(reply.maxProto == ProtocolVersion.supported.upperBound)
        #expect(reply.appVersion == "2.0.0")
        #expect(messages.dropFirst().first == .status(StatusResult(isLocked: true)))
        #expect(messages.count == 2)
        #expect(handler.requests.count == 1)
    }

    @Test func aNewerToolIsToldTheAppIsOlder() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello(proto: ProtocolVersion.supported.upperBound + 1)
        let messages = await client.receiveAll()

        #expect(messages.count == 2)
        guard case let .hello(reply)? = messages.first, case let .error(error)? = messages.last else {
            Issue.record("unexpected reply: \(messages)")
            return
        }
        #expect(reply.maxProto == ProtocolVersion.supported.upperBound)
        #expect(error.code == .incompatibleVersion)
        #expect(error.exitCode == .appUnavailable)
        #expect(handler.requests.isEmpty)
    }

    @Test func aRequestBeforeHelloIsRefused() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.readChallenge()
        try client.send(.status(StatusRequest()))
        let messages = await client.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected an error: \(messages)")
            return
        }
        #expect(error.code == .malformedRequest)
        #expect(handler.requests.isEmpty)
    }

    @Test func aScanUploadIsReassembled() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.response = .scan(ScanResult(findings: []))
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.scanBegin(ScanBegin(mode: .staged, repositoryPath: "/Users/example/code/api")))
        try client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("first ".utf8), last: false)))
        try client.send(.scanChunk(ScanChunk(path: "a.txt", data: Data("half".utf8), last: true)))
        try client.send(.scanChunk(ScanChunk(path: "b.txt", data: Data("other".utf8), last: true)))
        try client.send(.scanEnd(ScanEnd()))
        let messages = await client.receiveAll()

        #expect(messages.last == .scan(ScanResult(findings: [])))
        guard case let .scan(begin, blobs)? = handler.requests.first else {
            Issue.record("no scan request")
            return
        }
        #expect(begin.repositoryPath == "/Users/example/code/api")
        #expect(blobs == [ScanBlob(path: "a.txt", data: Data("first half".utf8)), ScanBlob(path: "b.txt", data: Data("other".utf8))])
    }

    // MARK: Who may connect

    /// An unsigned build has no team to require, so it accepts nobody unless a development pin
    /// names the one binary it may talk to.
    @Test func anUnsignedBuildNeedsAnExplicitPin() throws {
        let adHoc = CodeIdentity(
            signingIdentifier: "app.makio.PassStore", teamIdentifier: nil, validityError: nil,
            anchor: .adHoc, isPlatformBinary: false, isHardenedRuntime: false, cdhash: Data(repeating: 1, count: 20)
        )
        let container = "/Users/example/Library/Containers/app.makio.PassStore/Data"
        let refused = TerminalAccessSetupResolver.resolve(
            ownIdentity: .observed(adHoc), developmentPin: nil, sandboxContainerData: container, developmentSocketDirectory: nil
        )
        #expect(refused.failureValue == .needsSignedBuild)

        let pin = try DevelopmentPin(cdhash: Data(repeating: 7, count: 20))
        let pinned = TerminalAccessSetupResolver.resolve(
            ownIdentity: .observed(adHoc), developmentPin: pin, sandboxContainerData: container, developmentSocketDirectory: nil
        )
        #expect(pinned.successValue?.requirement == .developmentCDHash(pin.cdhash))
        #expect(pinned.successValue?.socketPath.path == container + "/sock/cli.sock")

        // A team-signed build holds the tool to its team, whatever a pin says.
        var signed = adHoc
        signed.anchor = .developerTeam
        signed.teamIdentifier = "ABCDE12345"
        let team = TerminalAccessSetupResolver.resolve(
            ownIdentity: .observed(signed), developmentPin: pin, sandboxContainerData: container, developmentSocketDirectory: nil
        )
        #expect(team.successValue?.requirement == .teamAndIdentifier(teamIdentifier: "ABCDE12345", signingIdentifier: PassStoreSigningIdentifier.cli))

        // Outside the sandbox there is no container to put the socket in.
        let unsandboxed = TerminalAccessSetupResolver.resolve(
            ownIdentity: .observed(signed), developmentPin: nil, sandboxContainerData: nil, developmentSocketDirectory: nil
        )
        #expect(unsandboxed.failureValue == .needsSandboxContainer)
    }

    @Test func aPeerThatIsNotThePinnedBuildIsRefusedBeforeAnythingIsRead() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let verifier = CodeRequirementPeerVerifier(requirement: .developmentCDHash(Data(repeating: 0xA5, count: 20)))
        let server = try makeServer(in: directory, handler: handler, verifier: verifier)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        let messages = await client.receiveAll()
        guard case let .error(error)? = messages.first else {
            Issue.record("expected a refusal: \(messages)")
            return
        }
        #expect(error.code == .unavailable)
        #expect(messages.count == 1)
        #expect(handler.requests.isEmpty)
    }

    /// The development pin of this very process: the connecting peer is this test host, so a
    /// pin of its own cdhash is satisfied by the real code-signing check.
    @Test func thePinnedBuildIsAccepted() async throws {
        let ownHash = try #require(CodeSigning.ownIdentity().value?.cdhash)
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let verifier = CodeRequirementPeerVerifier(requirement: .developmentCDHash(ownHash))
        let server = try makeServer(in: directory, handler: handler, verifier: verifier)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.status(StatusRequest()))
        let messages = await client.receiveAll()
        #expect(messages.count == 2)
        #expect(handler.requests.count == 1)
    }

    // MARK: Limits and timeouts

    @Test func connectionsBeyondTheLimitAreClosedAtOnce() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(in: directory, handler: handler) { $0.maximumConnections = 2 }
        try server.start()
        defer { server.stop() }

        var held: [TestIPCClient] = []
        for _ in 0..<2 {
            let client = try TestIPCClient(path: try directory.socketPath)
            try client.hello()
            try client.send(.status(StatusRequest()))
            guard case .message(.hello) = await client.receive(),
                  case .message(.event(Event(kind: .awaitingApproval))) = await client.receive()
            else {
                Issue.record("held client did not get through")
                return
            }
            held.append(client)
        }

        let third = try TestIPCClient(path: try directory.socketPath)
        try? third.hello()
        #expect(await third.receive() == .closed)
        #expect(server.connectionCount == 2)
        // S2: the server's slots are taken by others; reported, never counted against the third.
        #expect(await eventuallyAcrossThreads { handler.refusals.count == 1 })
        #expect(handler.refusals.map(\.reason) == [IPCRefusalReason.overServerCap])

        handler.releaseAll()
        for client in held {
            #expect(await client.receiveAll().last == .status(StatusResult(isLocked: false)))
        }
    }

    @Test func aSilentClientIsDisconnected() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(in: directory, handler: handler) { $0.handshakeTimeout = 0.05 }
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        let messages = await client.receiveAll()
        guard case .challenge? = messages.first, case let .error(error)? = messages.last else {
            Issue.record("expected the challenge, then an error: \(messages)")
            return
        }
        #expect(error.code == .malformedRequest)
        #expect(handler.requests.isEmpty)
    }

    @Test func aClientThatStopsMidRequestIsDisconnected() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = try makeServer(in: directory, handler: handler) { $0.idleTimeout = 0.05 }
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.scanBegin(ScanBegin(mode: .paths)))
        let messages = await client.receiveAll()
        #expect(messages.count == 2)
        guard case let .error(error)? = messages.last else {
            Issue.record("expected an error: \(messages)")
            return
        }
        #expect(error.code == .malformedRequest)
        #expect(handler.requests.isEmpty)
    }

    /// Checking and describing the requester can wait on other processes and on the main
    /// thread, so it never runs on Swift's cooperative pool, and neither does the wait for the
    /// hang-up watch. Blocking waits there once stopped whole CI runs.
    @Test func theRequesterIsCheckedAndDescribedOffTheCooperativePool() async throws {
        // The probe tells a pool thread from another one.
        #expect(await Task.detached { isOnCooperativePool() }.value)
        #expect(!isOnCooperativePool())

        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let checks = PoolRecordingPeerChecks()
        let watchStops = PoolRecordingPeerChecks()
        let server = try makeServer(in: directory, handler: handler, verifier: checks, describer: checks) {
            $0.afterHangUpWatchStopped = { watchStops.record() }
        }
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.status(StatusRequest()))
        #expect(await client.receiveAll().last == .status(StatusResult(isLocked: false)))
        // The check at capture, the description, and the checks before and after handling.
        #expect(checks.callCount >= 4)
        #expect(checks.callsOnCooperativePool == 0)
        // The wait for the hang-up watch's thread.
        #expect(watchStops.callCount == 1)
        #expect(watchStops.callsOnCooperativePool == 0)
    }

    // MARK: Tear-down

    @Test func closingAllConnectionsCancelsWaitingRequests() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        let client = try TestIPCClient(path: try directory.socketPath)
        try client.hello()
        try client.send(.get(ValueRequest(reference: WireReference(item: "Item"))))
        _ = await client.receive()
        #expect(await client.receive() == .message(.event(Event(kind: .awaitingApproval))))

        server.closeAllConnections()
        #expect(await client.receive() == .closed)
        #expect(await eventuallyAcrossThreads { handler.cancelled.count == 1 })
        #expect(handler.heldCount == 0)
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
    }

    @Test func aToolThatExitsCancelsItsRequest() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        handler.holdsRequests = true
        let server = try makeServer(in: directory, handler: handler)
        try server.start()
        defer { server.stop() }

        var client: TestIPCClient? = try TestIPCClient(path: try directory.socketPath)
        try client?.hello()
        try client?.send(.get(ValueRequest(reference: WireReference(item: "Item"))))
        _ = await client?.receive()
        _ = await client?.receive()
        client = nil

        #expect(await eventuallyAcrossThreads { handler.cancelled.count == 1 })
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
    }
}

extension Result {
    var successValue: Success? {
        if case let .success(value) = self { return value }
        return nil
    }

    var failureValue: Failure? {
        if case let .failure(error) = self { return error }
        return nil
    }
}
