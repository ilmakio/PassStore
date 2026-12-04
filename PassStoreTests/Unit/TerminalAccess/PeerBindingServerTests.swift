import Darwin
import Foundation
import PassStoreIPC
import PassStorePolicy
import Testing
@testable import PassStore

/// A connection is answered only while the process using it is the one inspected at connect.
/// Real processes: a `perl` client that forks and `exec`s `/bin/sleep` (Apple-signed, standing
/// in for the genuinely signed tool) while its child does the talking.
@MainActor
@Suite(.serialized, .timeLimit(.minutes(1)))
struct PeerBindingServerTests {
    static let hello = ClientMessage.hello(ClientHello(cliVersion: "2.0.0", cliBuild: "1"))
    static let get = ClientMessage.get(ValueRequest(reference: WireReference(workspace: "api", environment: "Prod", item: "Stripe", field: "apiKey")))

    /// The check at connect passes (it sees Apple-signed code either way); the hello comes from
    /// the child, so it is refused before anything else happens.
    @Test func aForkedChildTalkingForAnExecdParentIsRefusedAtHello() async throws {
        let directory = try TemporarySocketDirectory()
        defer { directory.remove() }
        let handler = ScriptedHandler()
        let server = IPCServer(
            configuration: IPCServer.Configuration(socketPath: try directory.socketPath, app: BuildIdentity(version: "2.0.0", build: "1")),
            verifier: AppleSignedVerifier(),
            describer: PeerInspector(),
            handler: handler
        )
        try server.start()
        defer { server.stop() }

        let client = try PerlClient(script: PerlClient.forkThenExecParent, socket: try directory.socketPath, frames: [Self.hello, .status(StatusRequest())])
        #expect(await eventuallyAcrossThreads { handler.brokenBindings.count == 1 })
        let broken = try #require(handler.brokenBindings.first)
        #expect(broken.inspected == nil)
        #expect(broken.verb == nil)
        // The process that wrote the hello is the child, not the exec'd parent.
        #expect(broken.current.map { $0.pid != client.process.processIdentifier } == true)
        #expect(broken.current?.executablePath.value == "/usr/bin/perl")
        #expect(handler.requests.isEmpty)
        #expect(await eventuallyAcrossThreads { server.connectionCount == 0 })
    }

    /// The hello came from the inspected process, the request from a forked child: refused
    /// before any prompt, logged, counted against the session, and nothing is answered.
    @Test func aRequestFromAnotherProcessIsRefusedLoggedAndCounted() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        let service = fixture.service
        service.presenter.autoAnswer = .allowOnce

        for attempt in 1...3 {
            let output = fixture.directory.path + "/received-\(attempt)"
            let client = try PerlClient(
                script: PerlClient.helloFromParentRequestFromChild,
                socket: try fixture.directory.socketPath,
                frames: [Self.hello, Self.get],
                output: output
            )
            #expect(await eventuallyAcrossThreads {
                service.auditLog.entries.filter { $0.reason == VaultAccessService.peerChangedReason }.count == attempt
            })
            #expect(await eventuallyAcrossThreads { FileManager.default.fileExists(atPath: output) })
            let received = (try? Data(contentsOf: URL(fileURLWithPath: output))) ?? Data()
            #expect(!String(decoding: received, as: UTF8.self).contains(VaultAccessServiceTests.apiKey))
            #expect(received.isEmpty, "the impostor got an answer")
            _ = client
        }
        #expect(service.presenter.shownCount == 0)
        let entry = try #require(service.auditLog.entries.last)
        #expect(entry.verb == .get)
        #expect(entry.outcome == .denied)

        // Three refusals: the terminal the requests were attributed to is now blocked.
        let honest = try fixture.client()
        try honest.send(Self.get)
        let messages = await honest.receiveAll()
        guard case let .error(error)? = messages.last else {
            Issue.record("expected the session to be blocked: \(messages)")
            return
        }
        #expect(error.reason == .rateLimited)
    }

    /// An ordinary client is unaffected by the re-verification at every step.
    @Test func anOrdinaryClientIsServed() async throws {
        let fixture = try TerminalAccessIntegrationTests.Fixture()
        fixture.service.presenter.autoAnswer = .allowOnce
        let client = try fixture.client()
        try client.send(Self.get)
        let messages = await client.receiveAll()
        #expect(messages.last == .value(ValueResult(itemID: fixture.service.stripeID, fieldKey: "apiKey", value: VaultAccessServiceTests.apiKey)))
        #expect(!fixture.service.auditLog.entries.contains { $0.reason == VaultAccessService.peerChangedReason })
    }
}
