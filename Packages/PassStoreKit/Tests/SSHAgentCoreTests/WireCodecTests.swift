import PassStoreIPC
@testable import SSHAgentCore
import Testing

@Suite("SSH wire encodings")
struct WireCodecTests {
    /// RFC 4251 §5 `mpint` examples (the non-negative ones), plus the sign-byte cases.
    @Test(arguments: [
        ([UInt8](), [0, 0, 0, 0]),
        ([0x09, 0xA3, 0x78, 0xF9, 0xB2, 0xE3, 0x32, 0xA7], [0, 0, 0, 8, 0x09, 0xA3, 0x78, 0xF9, 0xB2, 0xE3, 0x32, 0xA7]),
        ([0x80], [0, 0, 0, 2, 0x00, 0x80]),
        ([0x00, 0x00, 0x7F], [0, 0, 0, 1, 0x7F]),
    ] as [([UInt8], [UInt8])])
    func mpintEncoding(_ magnitude: [UInt8], _ encoded: [UInt8]) throws {
        #expect(SSHWireWriter.build { $0.writeMPInt(unsigned: magnitude) } == encoded)
        var reader = SSHWireReader(encoded)
        #expect(Array(try reader.readMPInt()) == Array(magnitude.drop { $0 == 0 }))
        try reader.expectEnd()
    }

    @Test(arguments: [
        [0, 0, 0, 2, 0xED, 0xCC],       // -1234: negative
        [0, 0, 0, 1, 0x80],             // negative
        [0, 0, 0, 2, 0x00, 0x7F],       // redundant leading zero
        [0, 0, 0, 1, 0x00],             // zero must be empty
    ] as [[UInt8]])
    func mpintRejections(_ encoded: [UInt8]) {
        var reader = SSHWireReader(encoded)
        #expect(throws: SSHWireError.invalidMPInt) { try reader.readMPInt() }
    }

    @Test func scalarRoundTrips() throws {
        let bytes = SSHWireWriter.build {
            $0.writeByte(0xAB)
            $0.writeBool(true)
            $0.writeUInt32(0xDEAD_BEEF)
            $0.writeString("ssh-ed25519")
            $0.writeString([UInt8]())
        }
        #expect(bytes == [0xAB, 1, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 11] + Array("ssh-ed25519".utf8) + [0, 0, 0, 0])
        var reader = SSHWireReader(bytes)
        #expect(try reader.readByte() == 0xAB)
        #expect(try reader.readBool())
        #expect(try reader.readUInt32() == 0xDEAD_BEEF)
        #expect(try reader.readText() == "ssh-ed25519")
        #expect(try reader.readString().isEmpty)
        try reader.expectEnd()
    }

    @Test func everyTruncationIsDetected() throws {
        let bytes = SSHWireWriter.build {
            $0.writeString("name")
            $0.writeUInt32(7)
            $0.writeMPInt(unsigned: [0x80, 1])
        }
        for length in 0..<bytes.count {
            var reader = SSHWireReader(Array(bytes[..<length]))
            #expect(throws: SSHWireError.truncated, "prefix \(length)") {
                _ = try reader.readText()
                _ = try reader.readUInt32()
                _ = try reader.readMPInt()
            }
        }
    }

    @Test func trailingDataIsReported() {
        let reader = SSHWireReader([1, 2, 3])
        #expect(throws: SSHWireError.trailingData(byteCount: 3)) { try reader.expectEnd() }
    }

    @Test func hostileLengthDoesNotAllocate() {
        var reader = SSHWireReader([0xFF, 0xFF, 0xFF, 0xFF, 1])
        #expect(throws: SSHWireError.truncated) { try reader.readString() }
        var limited = SSHWireReader([0, 0, 1, 0] + [UInt8](repeating: 0x41, count: 256))
        #expect(throws: SSHWireError.fieldTooLong(length: 256, limit: 255)) { try limited.readString(maximumLength: 255) }
    }

    @Test(arguments: [
        [0x61, 0x00, 0x62],              // NUL
        [0xC3, 0x28],                    // invalid UTF-8
        [0x61, 0x1B, 0x5B, 0x32, 0x4A],  // ESC (terminal control sequence)
        [0xC2, 0x85],                    // C1 control (NEL)
    ] as [[UInt8]])
    func textRejections(_ text: [UInt8]) {
        var reader = SSHWireReader(Wire.string(text))
        #expect(throws: SSHWireError.invalidText) { try reader.readText() }
    }

    @Test func textAcceptsUnicode() throws {
        var reader = SSHWireReader(Wire.string(Array("utente-è-ü".utf8)))
        #expect(try reader.readText() == "utente-è-ü")
    }
}

@Suite("Agent messages")
struct AgentMessageTests {
    @Test func messageNumbersArePinned() {
        let expected: [AgentMessageType: UInt8] = [
            .failure: 5, .success: 6, .requestIdentities: 11, .identitiesAnswer: 12, .signRequest: 13,
            .signResponse: 14, .addIdentity: 17, .removeIdentity: 18, .removeAllIdentities: 19,
            .addSmartcardKey: 20, .removeSmartcardKey: 21, .lock: 22, .unlock: 23,
            .addIdentityConstrained: 25, .addSmartcardKeyConstrained: 26, .extension: 27,
            .extensionFailure: 28, .extensionResponse: 29,
        ]
        #expect(AgentMessageType.allCases.count == expected.count)
        for type in AgentMessageType.allCases { #expect(type.rawValue == expected[type]) }
        #expect(AgentSignFlags.rsaSHA2_256.rawValue == 2 && AgentSignFlags.rsaSHA2_512.rawValue == 4)
        #expect(AgentLimits.maximumMessageLength == 262_144)
    }

    @Test func requestsRoundTrip() throws {
        let requests: [AgentRequest] = [
            .requestIdentities,
            .sign(AgentSignRequest(keyBlob: [1, 2], data: [3], flags: .rsaSHA2_512)),
            .extension(name: "query", contents: []),
            .extension(name: "session-bind@openssh.com", contents: [9, 9]),
            .unsupported(type: 17),
        ]
        for request in requests {
            #expect(try AgentRequest.parse(request.encoded) == request)
        }
    }

    @Test func strictRequestParsing() {
        // REQUEST_IDENTITIES with a trailing byte.
        #expect(throws: AgentProtocolError.malformed(type: 11, .trailingData(byteCount: 1))) { try AgentRequest.parse([11, 0]) }
        // SIGN_REQUEST missing its flags, and with trailing data.
        let sign = AgentRequest.sign(AgentSignRequest(keyBlob: [1], data: [2], flags: [])).encoded
        #expect(throws: AgentProtocolError.malformed(type: 13, .truncated)) { try AgentRequest.parse(Array(sign.dropLast())) }
        #expect(throws: AgentProtocolError.malformed(type: 13, .trailingData(byteCount: 1))) { try AgentRequest.parse(sign + [0]) }
        // Extension name that is not text.
        #expect(throws: AgentProtocolError.self) { try AgentRequest.parse([27] + Wire.string([0x00])) }
        // Empty message.
        #expect(throws: AgentProtocolError.self) { try AgentRequest.parse([]) }
    }

    @Test func unsupportedTypesAreNotParsed() throws {
        // An ADD_IDENTITY body is never interpreted, even when it is garbage.
        #expect(try AgentRequest.parse([17, 0xFF, 0xFF]) == .unsupported(type: 17))
        #expect(try AgentRequest.parse([200]) == .unsupported(type: 200))
    }

    @Test func responsesRoundTrip() throws {
        let key = TestHostKey().publicKey
        let responses: [AgentResponse] = [
            .failure, .success, .extensionFailure,
            .identities([AgentIdentity(publicKey: key, comment: "passstore-test-only")]),
            .identities([]),
            .signature([1, 2, 3]),
            .extensionResponse(name: "query", contents: Wire.string(Array("x".utf8))),
        ]
        for response in responses {
            #expect(try AgentResponse.parse(response.encoded) == response)
            #expect(response.framed == Wire.frame(response.encoded))
        }
    }
}

@Suite("Agent framing")
struct AgentFramingTests {
    private func connection() -> AgentConnection {
        AgentConnection(id: AgentConnectionID(1), dispatcher: AgentDispatcher(keys: FakeKeySource([]), approver: RecordingApprover(.deny)))
    }

    @Test func zeroLengthCloses() async {
        var connection = connection()
        let result = await connection.receive([0, 0, 0, 0])
        #expect(result.close == .frame(.emptyFrame))
        #expect(result.replies.isEmpty)
        // A closed connection stays closed.
        #expect(await connection.receive(Wire.frame([11])).close != nil)
    }

    @Test func oversizeClosesAtTheHeader() async {
        var connection = connection()
        let limit = AgentLimits.maximumMessageLength
        let result = await connection.receive(withUnsafeBytes(of: UInt32(limit + 1).bigEndian) { Array($0) })
        #expect(result.close == .frame(.frameTooLarge(length: limit + 1, limit: limit)))
    }

    @Test func largestMessageIsAccepted() async throws {
        var connection = connection()
        // A message of exactly 256 KiB with an unknown type: read whole, answered with FAILURE.
        let message = [UInt8(200)] + [UInt8](repeating: 0x41, count: AgentLimits.maximumMessageLength - 1)
        let result = await connection.receive(Wire.frame(message))
        #expect(result.close == nil)
        #expect(try Golden.frames(result.replies) == [[5]])
    }

    @Test func truncatedStreamIsReported() async {
        var connection = connection()
        _ = await connection.receive([0, 0, 0, 5, 13, 0])
        #expect(connection.finish() == .frame(.truncated(bufferedByteCount: 6)))
        var clean = self.connection()
        _ = await clean.receive(Wire.frame([11]))
        #expect(clean.finish() == nil)
    }

    @Test func malformedMessageCloses() async {
        var connection = connection()
        let (replies, close) = await connection.send([11, 0])
        #expect(replies.isEmpty)
        #expect(close == .malformed(.malformed(type: 11, .trailingData(byteCount: 1))))
    }

    /// Requests captured from real OpenSSH clients, split at every byte boundary, give the
    /// same replies as when sent whole.
    @Test func everySplitOfARealStreamGivesTheSameReplies() async throws {
        let stream = try Golden.conversation("ssh-userauth.agent").map(\.request).flatMap(Wire.frame)
        var whole = connection()
        let expected = await whole.receive(stream)
        #expect(expected.close == nil)
        #expect(try Golden.frames(expected.replies).count == 3)
        for split in 0...stream.count {
            var connection = connection()
            var replies = await connection.receive(stream[..<split]).replies
            replies += await connection.receive(stream[split...]).replies
            #expect(replies == expected.replies, "split at \(split)")
            #expect(connection.finish() == nil)
        }
    }

    @Test func oneByteAtATime() async throws {
        let stream = try Golden.conversation("ssh-add-L.agent").map(\.request).flatMap(Wire.frame)
            + Wire.frame(Wire.extensionRequest("query"))
        var connection = connection()
        var replies: [UInt8] = []
        for byte in stream { replies += await connection.receive(CollectionOfOne(byte)).replies }
        let parsed = try Golden.frames(replies).map(AgentResponse.parse)
        #expect(parsed.count == 2)
        #expect(parsed.first == .identities([]))
    }
}
