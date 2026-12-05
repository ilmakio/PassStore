import Foundation
@testable import PassStoreAgentCore
import Testing

@Suite("Agent protocol")
struct AgentProtocolTests {
    private func json(_ text: String) -> [UInt8] { Array(text.utf8) }

    @Test func requestsHaveAFixedShape() throws {
        #expect(String(decoding: AgentCodec.encode(AgentAppRequest.register(build: "16")), as: UTF8.self)
            == #"{"build":"16","protocol":1,"type":"register"}"#)
        #expect(String(decoding: AgentCodec.encode(AgentToolRequest.endpoint), as: UTF8.self)
            == #"{"protocol":1,"type":"endpoint"}"#)
        #expect(try AgentCodec.decodeAppRequest(AgentCodec.encode(AgentAppRequest.register(build: "2.0-1"))) == .register(build: "2.0-1"))
        #expect(try AgentCodec.decodeToolRequest(AgentCodec.encode(AgentToolRequest.endpoint)) == .endpoint)
    }

    @Test func repliesRoundTrip() throws {
        for reply in [AgentAppReply.registered] + AgentRegistrationRefusal.allCases.map(AgentAppReply.refused) {
            #expect(try AgentCodec.decodeAppReply(AgentCodec.encode(reply)) == reply)
        }
        let toolReplies: [AgentToolReply] = [.appStarting, .endpoint, .unsupportedProtocol(agentProtocol: 1)]
            + AgentAppUnavailable.allCases.map(AgentToolReply.appUnavailable)
        for reply in toolReplies {
            #expect(try AgentCodec.decodeToolReply(AgentCodec.encode(reply)) == reply)
        }
        #expect(!AgentToolReply.appStarting.isFinal)
        #expect(AgentToolReply.endpoint.isFinal)
    }

    /// Another protocol version is recognised whatever else the request carries, so a newer
    /// tool or app is always told why.
    @Test func anotherProtocolIsReportedNotRefused() throws {
        #expect(try AgentCodec.decodeAppRequest(json(#"{"type":"register","protocol":2,"build":"9","new":true}"#)) == .otherProtocol(2))
        #expect(try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":7,"extra":[1]}"#)) == .otherProtocol(7))
        #expect(try AgentCodec.decodeToolRequest(AgentCodec.encode(AgentToolRequest.otherProtocol(3))) == .otherProtocol(3))
    }

    @Test func ourProtocolIsDecodedStrictly() {
        #expect(throws: AgentMessageError.invalidField("extra")) {
            try AgentCodec.decodeAppRequest(json(#"{"type":"register","protocol":1,"build":"16","extra":1}"#))
        }
        #expect(throws: AgentMessageError.invalidField("build")) {
            try AgentCodec.decodeAppRequest(json(#"{"type":"register","protocol":1}"#))
        }
        #expect(throws: AgentMessageError.invalidField("endpoint")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1,"endpoint":"x"}"#))
        }
        #expect(throws: AgentMessageError.invalidField("protocol")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":true}"#))
        }
        #expect(throws: AgentMessageError.invalidField("protocol")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1.5}"#))
        }
        #expect(throws: AgentMessageError.invalidField("protocol")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint"}"#))
        }
        #expect(throws: AgentMessageError.unknownType) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"register","protocol":1,"build":"1"}"#))
        }
        #expect(throws: AgentMessageError.notJSONObject) { try AgentCodec.decodeToolRequest(json("[1]")) }
        #expect(throws: AgentMessageError.notJSONObject) { try AgentCodec.decodeToolRequest(json("{}")) }
        #expect(throws: AgentMessageError.notJSONObject) {
            try AgentCodec.decodeToolRequest([UInt8](repeating: 0x20, count: AgentProtocol.maximumMessageBytes + 1))
        }
        #expect(throws: AgentMessageError.invalidField("reason")) {
            try AgentCodec.decodeToolReply(json(#"{"type":"appUnavailable","reason":"other"}"#))
        }
        #expect(throws: AgentMessageError.invalidField("path")) {
            try AgentCodec.decodeAppReply(json(#"{"type":"registered","path":"/x"}"#))
        }
    }

    @Test(arguments: ["", "1 2", "16\n", "../16", String(repeating: "9", count: 33), "١٦"])
    func badBuildsAreRefused(_ build: String) {
        #expect(!AgentProtocol.isValidBuild(build))
        #expect(throws: AgentMessageError.invalidField("build")) {
            try AgentCodec.decodeAppRequest(Array(try JSONSerialization.data(withJSONObject: ["type": "register", "protocol": 1, "build": build])))
        }
    }

    @Test func namesDeriveFromTheBundleIdentifier() {
        #expect(PassStoreAgentNames.label == "app.makio.PassStore.agent")
        #expect(PassStoreAgentNames.plistName == "app.makio.PassStore.agent.plist")
        #expect(PassStoreAgentNames.appService == "app.makio.PassStore.agent.app")
        #expect(PassStoreAgentNames.toolService == "app.makio.PassStore.agent.cli")
        #expect(PassStoreAgentNames.bundleProgram == "Contents/Helpers/PassStoreAgent")
    }
}
