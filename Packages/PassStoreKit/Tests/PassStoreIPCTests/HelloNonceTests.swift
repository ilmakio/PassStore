import Foundation
import PassStoreIPC
import Testing

@Suite("hello nonce")
struct HelloNonceTests {
    static let nonce = Data((0..<32).map { UInt8($0) })

    @Test func theAppEchoesTheToolsNonce() {
        let hello = ClientHello(cliVersion: "2.0.0", cliBuild: "1", nonce: Self.nonce)
        guard case let .accept(reply) = Handshake.respond(to: hello, app: BuildIdentity(version: "2.0.0", build: "1")) else {
            Issue.record("rejected")
            return
        }
        #expect(reply.nonce == Self.nonce)
        // Also when the versions do not match: the tool can still tell the reply is fresh.
        guard case let .reject(rejected, _) = Handshake.respond(to: ClientHello(proto: 9, cliVersion: "9", cliBuild: "9", nonce: Self.nonce),
                                                                app: BuildIdentity(version: "2.0.0", build: "1")) else {
            Issue.record("accepted")
            return
        }
        #expect(rejected.nonce == Self.nonce)
    }

    @Test func theFieldIsOptionalAndRoundTrips() throws {
        let with = ClientMessage.hello(ClientHello(cliVersion: "2.0.0", cliBuild: "1", nonce: Self.nonce))
        #expect(try MessageCodec.decodeClientMessage(MessageCodec.encode(with)) == with)
        let without = ClientMessage.hello(ClientHello(cliVersion: "2.0.0", cliBuild: "1"))
        #expect(!String(decoding: try MessageCodec.encode(without), as: UTF8.self).contains("nonce"))
        let reply = ServerMessage.hello(ServerHello(proto: 1, appVersion: "2", appBuild: "1", minProto: 1, maxProto: 1, nonce: Self.nonce))
        #expect(try MessageCodec.decodeServerMessage(MessageCodec.encode(reply)) == reply)
        // An app that predates the field decodes a hello carrying it.
        let json = #"{"cliBuild":"1","cliVersion":"2.0.0","nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","proto":2,"type":"hello"}"#
        #expect(try MessageCodec.decodeClientMessage(Array(json.utf8)) == with)
    }

    @Test func validationBoundsTheNonce() {
        for count in [0, 15, 65, 1000] {
            #expect(throws: MessageError.invalidField("nonce")) {
                try MessageValidator.validate(.hello(ClientHello(cliVersion: "2", cliBuild: "1", nonce: Data(count: count))))
            }
        }
        for count in [16, 32, 64] {
            #expect(throws: Never.self) {
                try MessageValidator.validate(.hello(ClientHello(cliVersion: "2", cliBuild: "1", nonce: Data(count: count))))
            }
        }
    }
}
