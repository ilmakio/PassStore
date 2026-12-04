import Foundation
import PassStoreIPC
import PassStoreRefs
import Testing

let sampleID = UUID(uuidString: "3F2504E0-4F89-11D3-9A0C-0305E82C3301")!

/// One sample of every message. Their encodings are checked in under `Golden/`.
///
/// To re-record after an intentional wire change, run the tests with
/// `PASSSTOREKIT_RECORD_GOLDENS=1` and review the diff: a changed golden is a protocol change.
enum Samples {
    static let client: [(String, ClientMessage)] = [
        ("hello", .hello(ClientHello(proto: 2, cliVersion: "2.0.0", cliBuild: "200"))),
        ("hello-nonce", .hello(ClientHello(proto: 2, cliVersion: "2.0.0", cliBuild: "200", nonce: Data((0..<32).map { UInt8($0 * 3) })))),
        ("hello-xpc", .hello(ClientHello(proto: 3, cliVersion: "2.0.0", cliBuild: "200", auditToken: PeerAuditToken.synthetic(pid: 4242, pidVersion: 77, euid: 501).data))),
        ("status", .status(StatusRequest())),
        ("list", .list(ListRequest(workspace: "Work", environment: "Prod", includeArchived: true))),
        ("list-no-workspace", .list(ListRequest(noWorkspace: true))),
        ("get", .get(ValueRequest(reference: WireReference(workspace: "Work", environment: "Prod", item: "Stripe", field: "secretKey")))),
        ("get-id", .get(ValueRequest(reference: WireReference(id: sampleID, field: "totp"), includeArchived: true))),
        ("copy", .copy(ValueRequest(reference: WireReference(noWorkspace: true, item: "GitHub / personal")))),
        ("run", .run(RunRequest(
            workspace: "Work",
            environment: "Prod",
            items: ["api .env"],
            variables: [VariableRequest(name: "STRIPE_KEY", reference: WireReference(id: sampleID, field: "secretKey"))],
            executablePath: "/opt/homebrew/bin/npm",
            arguments: ["npm", "start"],
            workingDirectory: "/private/tmp/example/api",
            allowReserved: false
        ))),
        ("scan-begin", .scanBegin(ScanBegin(mode: .staged, repositoryPath: "/private/tmp/example/repo"))),
        ("scan-chunk", .scanChunk(ScanChunk(path: "config/app.env", data: Data("KEY=example\n".utf8), last: true))),
        ("scan-end", .scanEnd(ScanEnd())),
    ]

    static let server: [(String, ServerMessage)] = [
        ("challenge", .challenge(ServerChallenge(nonce: Data((0..<32).map { UInt8($0) })))),
        ("hello", .hello(ServerHello(proto: 2, appVersion: "2.0.0", appBuild: "200", minProto: 2, maxProto: 2))),
        ("hello-nonce", .hello(ServerHello(proto: 2, appVersion: "2.0.0", appBuild: "200", minProto: 2, maxProto: 2,
                                           capabilities: [ServerCapability.helloNonce], nonce: Data((0..<32).map { UInt8($0 * 3) })))),
        ("event", .event(Event(kind: .awaitingApproval))),
        ("status", .status(StatusResult(isLocked: false))),
        ("list", .list(ListResult(items: [
            ItemSummary(
                id: sampleID,
                title: "Café 🚀",
                workspace: "Work",
                environment: "Prod",
                isArchived: false,
                fields: [
                    FieldSummary(key: "password", label: "Password", isSensitive: true, isOneTimeCode: false),
                    FieldSummary(key: "totp", label: "One-time code", isSensitive: true, isOneTimeCode: true),
                ]
            ),
        ]))),
        ("value", .value(ValueResult(itemID: sampleID, fieldKey: "secretKey", value: "example-value"))),
        ("copied", .copied(CopyResult(itemID: sampleID, fieldKey: "secretKey", clearAfterSeconds: 30))),
        ("run", .run(RunResult(variables: [VariableValue(name: "STRIPE_KEY", value: "example-value")]))),
        ("scan", .scan(ScanResult(findings: [
            ScanFinding(path: "config/app.env", line: 3, itemID: sampleID, itemTitle: "Stripe", fieldKey: "secretKey", fieldLabel: "Secret key"),
        ]))),
        ("error-ambiguous", .error(ErrorResponse(
            code: .ambiguous,
            message: "The reference matches 2 items; use one of the ps://id/ references.",
            candidates: ["ps://id/3F2504E0-4F89-11D3-9A0C-0305E82C3301", "ps://id/00000000-0000-0000-0000-000000000002"]
        ))),
        ("error-denied", .error(ErrorResponse(code: .denied, message: "Denied in PassStore.", reason: .user))),
    ]
}

private let goldenDirectory = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Golden")
private let recording = ProcessInfo.processInfo.environment["PASSSTOREKIT_RECORD_GOLDENS"] != nil

private func checkGolden(_ name: String, _ bytes: [UInt8]) throws -> [UInt8] {
    let url = goldenDirectory.appendingPathComponent(name + ".json")
    if recording {
        try Data(bytes).write(to: url)
    }
    let golden = try [UInt8](Data(contentsOf: url))
    #expect(bytes == golden, "\(name): encoding changed:\n\(String(decoding: bytes, as: UTF8.self))")
    return golden
}

private func client(_ json: String) throws(MessageError) -> ClientMessage {
    try MessageCodec.decodeClientMessage(Array(json.utf8))
}

private func server(_ json: String) throws(MessageError) -> ServerMessage {
    try MessageCodec.decodeServerMessage(Array(json.utf8))
}

@Suite("Message golden encodings")
struct GoldenMessageTests {
    @Test(arguments: Samples.client.map(\.0))
    func clientMessage(_ name: String) throws {
        let message = try #require(Samples.client.first { $0.0 == name }?.1)
        let golden = try checkGolden("client-" + name, try MessageCodec.encode(message))
        #expect(try MessageCodec.decodeClientMessage(golden) == message)
        try MessageValidator.validate(message)
    }

    @Test(arguments: Samples.server.map(\.0))
    func serverMessage(_ name: String) throws {
        let message = try #require(Samples.server.first { $0.0 == name }?.1)
        let golden = try checkGolden("server-" + name, try MessageCodec.encode(message))
        #expect(try MessageCodec.decodeServerMessage(golden) == message)
    }

    @Test func encodingIsDeterministic() throws {
        for (_, message) in Samples.client {
            #expect(try MessageCodec.encode(message) == MessageCodec.encode(message))
        }
        for (_, message) in Samples.server {
            #expect(try MessageCodec.encode(message) == MessageCodec.encode(message))
        }
    }

    @Test func framesCarryTheEncodedPayload() throws {
        let message = ClientMessage.status(StatusRequest())
        let payload = try MessageCodec.encode(message)
        #expect(payload == Array(#"{"type":"status"}"#.utf8))
        #expect(try MessageCodec.frame(message) == FrameEncoder.frame(payload))
    }

    @Test func oversizeMessagesAreRefusedNotTruncated() {
        let huge = String(repeating: "a", count: FrameLimits.cliMaximumPayloadLength)
        let message = ClientMessage.run(RunRequest(executablePath: "/bin/echo", arguments: ["echo", huge], workingDirectory: "/"))
        #expect {
            try MessageCodec.frame(message)
        } throws: { error in
            guard case .frame(.frameTooLarge) = error as? MessageError else { return false }
            return true
        }
    }

    @Test func unknownMessagesAreNeverEncoded() {
        #expect(throws: MessageError.cannotEncodeUnknownType) { try MessageCodec.encode(ClientMessage.unknown(type: "x")) }
        #expect(throws: MessageError.cannotEncodeUnknownType) { try MessageCodec.encode(ServerMessage.unknown(type: "x")) }
    }
}

@Suite("Message forward compatibility")
struct ForwardCompatibilityTests {
    @Test func unknownFieldsAreIgnoredAtEveryLevel() throws {
        let message = try client(#"{"type":"get","future":{"a":[1,2]},"reference":{"item":"x","future":true},"includeArchived":false}"#)
        #expect(message == .get(ValueRequest(reference: WireReference(item: "x"), includeArchived: false)))
        let hello = try server(#"{"type":"hello","proto":1,"appVersion":"2.1","appBuild":"210","minProto":1,"maxProto":2,"capabilities":["x"],"future":"y"}"#)
        #expect(hello == .hello(ServerHello(proto: 1, appVersion: "2.1", appBuild: "210", minProto: 1, maxProto: 2, capabilities: ["x"])))
    }

    @Test func unknownTypesDecodeAsUnknown() throws {
        #expect(try client(#"{"type":"teleport","to":"mars"}"#) == .unknown(type: "teleport"))
        #expect(try server(#"{"type":"confetti"}"#) == .unknown(type: "confetti"))
        // A type known in one direction is unknown in the other.
        #expect(try server(#"{"type":"get","reference":{"item":"x"}}"#) == .unknown(type: "get"))
        #expect(try client(#"{"type":"value"}"#) == .unknown(type: "value"))
    }

    @Test func unknownVocabularyIsKeptNotRejected() throws {
        let event = try server(#"{"type":"event","kind":"awaitingSomethingNew"}"#)
        #expect(event == .event(Event(kind: "awaitingSomethingNew")))

        guard case let .error(error) = try server(#"{"type":"error","code":"quotaExceeded","message":"m","reason":"cosmicRays"}"#) else {
            Issue.record("not an error")
            return
        }
        #expect(error.code == "quotaExceeded")
        #expect(error.reason == "cosmicRays")
        #expect(error.exitCode == .internalError)
    }

    @Test func absentOptionalFieldsTakeTheirDefaults() throws {
        #expect(try client(#"{"type":"list"}"#) == .list(ListRequest()))
        #expect(try client(#"{"type":"get","reference":{"id":"3F2504E0-4F89-11D3-9A0C-0305E82C3301"}}"#)
            == .get(ValueRequest(reference: WireReference(id: sampleID))))
        // An app from before capabilities existed.
        #expect(try server(#"{"type":"hello","proto":1,"appVersion":"2.0","appBuild":"1","minProto":1,"maxProto":1}"#)
            == .hello(ServerHello(proto: 1, appVersion: "2.0", appBuild: "1", minProto: 1, maxProto: 1, capabilities: [])))
        #expect(try server(#"{"type":"error","code":"notFound","message":"m"}"#)
            == .error(ErrorResponse(code: .notFound, message: "m")))
    }

    @Test func malformedPayloadsAreRejectedPrecisely() {
        #expect(throws: MessageError.notJSONObject) { try client("not json") }
        #expect(throws: MessageError.notJSONObject) { try client("[1,2]") }
        #expect(throws: MessageError.notJSONObject) { try client(#""status""#) }
        #expect(throws: MessageError.notJSONObject) { try MessageCodec.decodeClientMessage([0xFF, 0xFE]) }
        #expect(throws: MessageError.missingType) { try client(#"{"kind":"status"}"#) }
        #expect(throws: MessageError.missingType) { try client(#"{"type":5}"#) }
        #expect(throws: MessageError.missingField("executablePath")) { try client(#"{"type":"run"}"#) }
        #expect(throws: MessageError.missingField("reference")) { try client(#"{"type":"get"}"#) }
        #expect(throws: MessageError.invalidField("isLocked")) { try server(#"{"type":"status","isLocked":"no"}"#) }
        #expect(throws: MessageError.invalidField("data")) { try client(#"{"type":"scanChunk","path":"a","data":"!!","last":true}"#) }
        #expect(throws: MessageError.invalidField("items.[0].id")) { try server(#"{"type":"list","items":[{"id":"nope"}]}"#) }
    }

    @Test func errorsNeverEchoPayloadContent() {
        let payload = #"{"type":"value","itemID":"not-a-uuid","fieldKey":"k","value":"hunter2"}"#
        do {
            _ = try server(payload)
            Issue.record("expected an error")
        } catch {
            #expect(error == .invalidField("itemID"))
            #expect(!String(describing: error).contains("hunter2"))
        }
    }
}

@Suite("Message validation")
struct MessageValidationTests {
    private func rejects(_ message: ClientMessage, _ expected: MessageError, sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(throws: expected, sourceLocation: sourceLocation) { try MessageValidator.validate(message) }
    }

    private func run(
        executablePath: String = "/bin/echo",
        arguments: [String] = ["echo"],
        workingDirectory: String = "/",
        variables: [VariableRequest]? = nil,
        items: [String]? = nil
    ) -> ClientMessage {
        .run(RunRequest(items: items, variables: variables, executablePath: executablePath, arguments: arguments, workingDirectory: workingDirectory))
    }

    @Test func wireReferencesRoundTrip() throws {
        let references: [ItemReference] = [
            .path(workspace: .any, environment: .any, item: "x"),
            .path(workspace: .none, environment: .named("Prod"), item: "x", field: "f"),
            .path(workspace: .named("Work"), environment: .any, item: "a/b"),
            .id(sampleID),
            .id(sampleID, field: "totp"),
        ]
        for reference in references {
            #expect(try WireReference(reference).itemReference() == reference)
        }
    }

    @Test func wireReferencesAreRevalidated() {
        let id = WireReference(id: sampleID, item: "x")
        rejects(.get(ValueRequest(reference: id)), .invalidField("reference"))
        rejects(.get(ValueRequest(reference: WireReference(workspace: "Work"))), .missingField("reference.item"))
        rejects(.get(ValueRequest(reference: WireReference(item: "a\u{1B}b"))), .invalidReference(.controlCharacter(.item)))
        rejects(.get(ValueRequest(reference: WireReference(item: " "))), .invalidReference(.blankSegment(.item)))
        rejects(.copy(ValueRequest(reference: WireReference(workspace: "W", noWorkspace: true, item: "x"))), .invalidField("reference.workspace"))
        rejects(.get(ValueRequest(reference: WireReference(id: sampleID, field: ""))), .invalidReference(.emptySegment(.field)))
        rejects(.list(ListRequest(environment: "")), .invalidReference(.emptySegment(.environment)))
    }

    @Test func runRequestsAreChecked() {
        rejects(run(executablePath: "npm"), .invalidField("executablePath"))
        rejects(run(workingDirectory: "code/api"), .invalidField("workingDirectory"))
        rejects(run(arguments: []), .invalidField("arguments"))
        rejects(run(arguments: ["echo", "a\0b"]), .invalidField("arguments.[1]"))
        rejects(run(variables: [VariableRequest(name: "A=B", reference: WireReference(item: "x"))]), .invalidField("variables.[0].name"))
        rejects(run(variables: [VariableRequest(name: "", reference: WireReference(item: "x"))]), .invalidField("variables.[0].name"))
        rejects(run(variables: [VariableRequest(name: "A", reference: WireReference())]), .missingField("reference.item"))
        rejects(run(items: ["ok", ""]), .invalidField("items.[1]"))
    }

    @Test func handshakeAndScanAreChecked() {
        rejects(.hello(ClientHello(cliVersion: "", cliBuild: "1")), .invalidField("cliVersion"))
        rejects(.hello(ClientHello(cliVersion: "2.0\n", cliBuild: "1")), .invalidField("cliVersion"))
        rejects(.hello(ClientHello(cliVersion: "2.0", cliBuild: String(repeating: "9", count: 65))), .invalidField("cliBuild"))
        rejects(.hello(ClientHello(proto: 3, cliVersion: "2.0", cliBuild: "1", auditToken: Data(count: 31))), .invalidField("auditToken"))
        rejects(.hello(ClientHello(proto: 3, cliVersion: "2.0", cliBuild: "1", auditToken: Data(count: 33))), .invalidField("auditToken"))
        rejects(.scanBegin(ScanBegin(mode: .staged)), .missingField("repositoryPath"))
        rejects(.scanBegin(ScanBegin(mode: "everything")), .invalidField("mode"))
        rejects(.scanBegin(ScanBegin(mode: .paths, repositoryPath: "relative")), .invalidField("repositoryPath"))
        rejects(.scanChunk(ScanChunk(path: "", data: Data([1]), last: true)), .invalidField("path"))
        rejects(
            .scanChunk(ScanChunk(path: "a", data: Data(count: ScanLimits.maximumChunkLength + 1), last: true)),
            .invalidField("data")
        )
    }

    @Test func aMaximumChunkFitsInAFrame() throws {
        let path = String(repeating: "p", count: MessageValidator.maximumStringByteCount)
        let chunk = ClientMessage.scanChunk(ScanChunk(path: path, data: Data(count: ScanLimits.maximumChunkLength), last: false))
        try MessageValidator.validate(chunk)
        _ = try MessageCodec.frame(chunk)
    }
}


/// Protocol 2: every message from the tool echoes the connection's challenge.
@Suite("Challenge envelope")
struct ChallengeEnvelopeTests {
    static let nonce = Data((0..<32).map { UInt8(255 - $0) })

    @Test func helloAndRequestsCarryTheChallenge() throws {
        for (name, message) in Samples.client {
            let bytes = try MessageCodec.encode(message, challenge: Self.nonce)
            if name == "hello" || name == "get" {
                _ = try checkGolden("client-\(name)-challenge", bytes)
            }
            let decoded = try MessageCodec.decodeClientMessageWithChallenge(bytes)
            #expect(decoded.message == message, "\(name)")
            #expect(decoded.challenge == Self.nonce, "\(name)")
        }
        // Without one, the challenge is absent.
        let plain = try MessageCodec.decodeClientMessageWithChallenge(MessageCodec.encode(Samples.client[0].1))
        #expect(plain.challenge == nil)
    }

    @Test func challengesMatchOnlyExactly() throws {
        let challenge = try #require(ServerChallenge.random())
        #expect(challenge.nonce.count == 32)
        #expect(challenge.matches(challenge.nonce))
        var other = challenge.nonce
        other[31] ^= 1
        #expect(!challenge.matches(other))
        #expect(!challenge.matches(challenge.nonce.prefix(31)))
        #expect(!challenge.matches(nil))
        #expect(try #require(ServerChallenge.random()) != challenge)
    }
}
