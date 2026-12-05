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
        #expect(String(decoding: AgentCodec.encode(AgentToolRequest.endpointIfRunning), as: UTF8.self)
            == #"{"launch":false,"protocol":1,"type":"endpoint"}"#)
        #expect(try AgentCodec.decodeToolRequest(AgentCodec.encode(AgentToolRequest.endpointIfRunning)) == .endpointIfRunning)
    }

    /// `launch` is optional, a JSON boolean, and only ever `false` (absent means opening the app
    /// is allowed): one request, one spelling.
    @Test func launchIsAnOptionalFalse() {
        #expect(throws: AgentMessageError.invalidField("launch")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1,"launch":true}"#))
        }
        #expect(throws: AgentMessageError.invalidField("launch")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1,"launch":0}"#))
        }
        #expect(throws: AgentMessageError.invalidField("launch")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1,"launch":"false"}"#))
        }
        #expect(throws: AgentMessageError.invalidField("extra")) {
            try AgentCodec.decodeToolRequest(json(#"{"type":"endpoint","protocol":1,"launch":false,"extra":1}"#))
        }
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
        #expect(PassStoreAgentNames.sshLabel == "app.makio.PassStore.agent.ssh")
        #expect(PassStoreAgentNames.sshPlistName == "app.makio.PassStore.agent.ssh.plist")
        #expect(PassStoreAgentNames.sshAgentArgument == "--ssh-agent")
        #expect(PassStoreAgentNames.socketDirectoryName + "/" + PassStoreAgentNames.socketName == ".passstore/agent.sock")
    }

    // MARK: The link

    @Test func linkMessagesRoundTrip() throws {
        let frame: [UInt8] = [0, 0, 0, 1, 11]
        let fromApp: [AgentLinkAppMessage] = [
            .hello, .attach(terminal: true), .attach(terminal: false),
            .sshReply(connection: 7, bytes: [0, 0, 0, 1, 5]), .sshClose(connection: AgentLinkProtocol.maximumConnectionID),
        ]
        for message in fromApp {
            #expect(try AgentLinkCodec.decodeAppMessage(AgentLinkCodec.encode(message)) == message)
        }
        let fromAgent: [AgentLinkAgentMessage] = [
            .ready, .attached, .sshOpened(connection: 1, auditToken: Array(repeating: 9, count: 32)),
            .sshData(connection: 2, frame: frame), .sshClosed(connection: 3), .sshSocketReplaced,
        ]
        for message in fromAgent {
            #expect(try AgentLinkCodec.decodeAgentMessage(AgentLinkCodec.encode(message)) == message)
        }
        #expect(String(decoding: AgentLinkCodec.encode(AgentLinkAppMessage.attach(terminal: true)), as: UTF8.self)
            == #"{"terminal":true,"type":"attach"}"#)
        #expect(String(decoding: AgentLinkCodec.encode(AgentLinkAgentMessage.sshData(connection: 2, frame: frame)), as: UTF8.self)
            == #"{"connection":2,"frame":"AAAAAQs=","type":"sshData"}"#)
    }

    @Test func linkMessagesAreDecodedStrictly() {
        #expect(throws: AgentMessageError.invalidField("endpoint")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"hello","endpoint":1}"#))
        }
        #expect(throws: AgentMessageError.invalidField("terminal")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"attach","terminal":1}"#))
        }
        #expect(throws: AgentMessageError.invalidField("connection")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"sshClose","connection":0}"#))
        }
        #expect(throws: AgentMessageError.invalidField("connection")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"sshClose","connection":-1}"#))
        }
        #expect(throws: AgentMessageError.invalidField("connection")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"sshClose","connection":4503599627370497}"#))
        }
        #expect(throws: AgentMessageError.invalidField("connection")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"sshClose","connection":1.5}"#))
        }
        #expect(throws: AgentMessageError.invalidField("bytes")) {
            try AgentLinkCodec.decodeAppMessage(json(#"{"type":"sshReply","connection":1,"bytes":"not base64!"}"#))
        }
        // A frame must hold at least a length and one byte.
        #expect(throws: AgentMessageError.invalidField("frame")) {
            try AgentLinkCodec.decodeAgentMessage(json(#"{"type":"sshData","connection":1,"frame":"AAAAAA=="}"#))
        }
        #expect(throws: AgentMessageError.invalidField("auditToken")) {
            try AgentLinkCodec.decodeAgentMessage(json(#"{"type":"sshOpened","connection":1,"auditToken":""}"#))
        }
        let tooLarge = Data(repeating: 1, count: AgentLinkProtocol.maximumFrameBytes + 1).base64EncodedString()
        #expect(throws: AgentMessageError.invalidField("frame")) {
            try AgentLinkCodec.decodeAgentMessage(json(#"{"type":"sshData","connection":1,"frame":"\#(tooLarge)"}"#))
        }
        // What one side sends, the other refuses.
        #expect(throws: AgentMessageError.unknownType) { try AgentLinkCodec.decodeAgentMessage(AgentLinkCodec.encode(AgentLinkAppMessage.hello)) }
        #expect(throws: AgentMessageError.unknownType) { try AgentLinkCodec.decodeAppMessage(AgentLinkCodec.encode(AgentLinkAgentMessage.ready)) }
    }
}
