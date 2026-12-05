import Foundation
import PassStoreIPC
import Testing

private let app = BuildIdentity(version: "2.1.0", build: "210")

private func hello(_ proto: Int, version: String = "2.1.0", build: String = "210") -> ClientHello {
    ClientHello(proto: proto, cliVersion: version, cliBuild: build)
}

struct MatrixCase: CustomTestStringConvertible, Sendable {
    let cliProto: Int
    let appRange: ClosedRange<Int>
    enum Expected: Sendable { case compatible, cliNewer, cliOlder }
    let expected: Expected
    var testDescription: String { "cli \(cliProto) vs app \(appRange)" }
}

private let matrix: [MatrixCase] = {
    let ranges: [ClosedRange<Int>] = [1...1, 1...2, 2...2, 2...3, 3...5]
    return (1...6).flatMap { proto in
        ranges.map { range in
            let expected: MatrixCase.Expected = range.contains(proto) ? .compatible : (proto > range.upperBound ? .cliNewer : .cliOlder)
            return MatrixCase(cliProto: proto, appRange: range, expected: expected)
        }
    }
}()

@Suite("Handshake")
struct HandshakeTests {
    /// Both sides agree on every combination, including after the reply crosses the wire.
    @Test(arguments: matrix)
    func versionMatrix(_ testCase: MatrixCase) throws {
        let clientHello = hello(testCase.cliProto)
        let decision = Handshake.respond(to: clientHello, app: app, supported: testCase.appRange, capabilities: ["b", "a"])

        let reply: ServerHello
        switch (decision, testCase.expected) {
        case let (.accept(sent), .compatible):
            #expect(sent.proto == testCase.cliProto)
            #expect(sent.capabilities == ["a", "b"])
            reply = sent
        case let (.reject(sent, error), .cliNewer), let (.reject(sent, error), .cliOlder):
            #expect(sent.proto == testCase.appRange.upperBound)
            #expect(sent.capabilities.isEmpty)
            #expect(error.code == .incompatibleVersion)
            #expect(error.exitCode == .appUnavailable)
            reply = sent
        default:
            Issue.record("unexpected decision \(decision)")
            return
        }
        #expect(reply.minProto == testCase.appRange.lowerBound && reply.maxProto == testCase.appRange.upperBound)

        guard case let .hello(received) = try MessageCodec.decodeServerMessage(MessageCodec.encode(ServerMessage.hello(reply))) else {
            Issue.record("hello did not round-trip")
            return
        }
        let outcome = Handshake.evaluate(received, for: clientHello)
        switch (outcome, testCase.expected) {
        case let (.compatible(proto, capabilities, warning), .compatible):
            #expect(proto == testCase.cliProto)
            #expect(capabilities == ["a", "b"])
            #expect(warning == nil)
        case let (.incompatible(.cliNewerThanApp(cli, range)), .cliNewer):
            #expect(cli == testCase.cliProto && range == testCase.appRange)
        case let (.incompatible(.cliOlderThanApp(cli, range)), .cliOlder):
            #expect(cli == testCase.cliProto && range == testCase.appRange)
        default:
            Issue.record("unexpected outcome \(outcome)")
        }
    }

    @Test func messagesSayWhichSideIsOutOfDate() {
        let newer = VersionMismatch.cliNewerThanApp(cliProto: 2, appRange: 1...1)
        #expect(newer.message.hasPrefix("PassStore was updated; reopen it."))
        #expect(newer.exitCode == .appUnavailable)
        let older = VersionMismatch.cliOlderThanApp(cliProto: 1, appRange: 2...3)
        #expect(older.message.contains("older than the running PassStore"))
        #expect(older.message.contains("2–3"))
        #expect(VersionMismatch.malformedReply.exitCode == .appUnavailable)
    }

    @Test func rejectionCarriesTheSameMessageTheToolWouldPrint() {
        guard case let .reject(_, error) = Handshake.respond(to: hello(2), app: app, supported: 1...1) else {
            Issue.record("expected a rejection")
            return
        }
        #expect(error.message == VersionMismatch.cliNewerThanApp(cliProto: 2, appRange: 1...1).message)
    }

    @Test func buildMismatchInsideTheRangeIsOnlyAWarning() {
        let reply = ServerHello(proto: 1, appVersion: "2.1.0", appBuild: "211", minProto: 1, maxProto: 1)
        let outcome = Handshake.evaluate(reply, for: hello(1, build: "210"))
        guard case let .compatible(proto, _, warning?) = outcome else {
            Issue.record("expected a warning, got \(outcome)")
            return
        }
        #expect(proto == 1)
        #expect(warning.cli == BuildIdentity(version: "2.1.0", build: "210"))
        #expect(warning.app == BuildIdentity(version: "2.1.0", build: "211"))
        #expect(warning.message.hasPrefix("warning: "))

        let versionOnly = Handshake.evaluate(reply, for: hello(1, version: "2.0.9", build: "211"))
        guard case .compatible(_, _, _?) = versionOnly else {
            Issue.record("a version difference must warn too")
            return
        }
    }

    @Test(arguments: [
        ServerHello(proto: 1, appVersion: "x", appBuild: "1", minProto: 2, maxProto: 1),
        ServerHello(proto: 0, appVersion: "x", appBuild: "1", minProto: 0, maxProto: 1),
        ServerHello(proto: 2, appVersion: "x", appBuild: "1", minProto: 1, maxProto: 2),
    ])
    func selfContradictoryRepliesAreRejected(_ reply: ServerHello) {
        #expect(Handshake.evaluate(reply, for: hello(1)) == .incompatible(.malformedReply))
    }

    @Test func thisBuildIsCompatibleWithItself() {
        let clientHello = ClientHello(cliVersion: "2.0.0", cliBuild: "200")
        #expect(clientHello.proto == ProtocolVersion.current)
        guard case let .accept(reply) = Handshake.respond(to: clientHello, app: BuildIdentity(version: "2.0.0", build: "200")) else {
            Issue.record("this build must accept its own tool")
            return
        }
        #expect(Handshake.evaluate(reply, for: clientHello) == .compatible(proto: ProtocolVersion.current, capabilities: [], warning: nil))
    }
}

/// Protocol 3: the tool reports its own audit token; the app holds it to what XPC reports for
/// the message that carried it.
@Suite("Self-reported token")
struct SelfReportedTokenTests {
    let uid: uid_t = 501
    var token: PeerAuditToken { .synthetic(pid: 4242, pidVersion: 77, euid: uid) }

    @Test func aTokenNamingTheSenderIsAccepted() {
        let result = SelfReportedToken.accept(token.data, from: MessageSender(pid: 4242, euid: uid), expectedUID: uid)
        #expect(result == .success(token))
    }

    @Test func aTokenOfAnotherProcessIsRefused() {
        let result = SelfReportedToken.accept(token.data, from: MessageSender(pid: 4243, euid: uid), expectedUID: uid)
        #expect(result == .failure(.pidMismatch))
    }

    @Test func anotherUserIsRefusedWhicheverSideSaysSo() {
        let foreign = PeerAuditToken.synthetic(pid: 4242, pidVersion: 77, euid: 0)
        #expect(SelfReportedToken.accept(foreign.data, from: MessageSender(pid: 4242, euid: uid), expectedUID: uid) == .failure(.userMismatch))
        #expect(SelfReportedToken.accept(token.data, from: MessageSender(pid: 4242, euid: 0), expectedUID: uid) == .failure(.userMismatch))
    }

    @Test func aMissingOrShortTokenIsRefused() {
        #expect(SelfReportedToken.accept(nil, from: MessageSender(pid: 4242, euid: uid), expectedUID: uid) == .failure(.missing))
        #expect(SelfReportedToken.accept(Data(count: 31), from: MessageSender(pid: 4242, euid: uid), expectedUID: uid) == .failure(.missing))
    }

    @Test func laterMessagesAreHeldToTheAcceptedToken() {
        #expect(SelfReportedToken.isSameRequester(MessageSender(pid: 4242, euid: uid), as: token, expectedUID: uid))
        #expect(!SelfReportedToken.isSameRequester(MessageSender(pid: 4243, euid: uid), as: token, expectedUID: uid))
        #expect(!SelfReportedToken.isSameRequester(MessageSender(pid: 4242, euid: 0), as: token, expectedUID: uid))
    }

    @Test func theTokenRoundTripsThroughItsBytes() throws {
        let own = try PeerAuditToken.current()
        #expect(PeerAuditToken(data: own.data) == own)
        #expect(PeerAuditToken(data: Data(count: 33)) == nil)
        let hello = try ClientHello.xpc(cliVersion: "2.0", cliBuild: "1")
        #expect(hello.proto == ProtocolVersion.current)
        #expect(hello.auditToken == own.data)
        #expect(ProtocolVersion.supported.contains(hello.proto))
        // The retired socket protocols are not served.
        #expect(!ProtocolVersion.supported.contains(2))
    }
}
