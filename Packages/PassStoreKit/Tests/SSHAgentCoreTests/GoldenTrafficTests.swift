import CryptoKit
import Foundation
@testable import SSHAgentCore
import Testing

/// Traffic between real OpenSSH 10.5 clients and a real `ssh-agent`, captured by
/// `Golden/capture.py`. These pin the wire layouts the design took from memory.
@Suite("Golden OpenSSH traffic")
struct GoldenTrafficTests {
    static let files = ["ssh-add-L.agent", "sshsig-ed25519.agent", "sshsig-ecdsa-p256.agent", "sshsig-rsa-3072.agent", "query.agent", "ssh-userauth.agent"]

    @Test(arguments: files)
    func everyMessageParsesAndReencodesIdentically(_ file: String) throws {
        for (request, reply) in try Golden.conversation(file) {
            #expect(try AgentRequest.parse(request).encoded == request, "\(file) request")
            #expect(try AgentResponse.parse(reply).encoded == reply, "\(file) reply")
        }
    }

    private func goldenIdentities() throws -> [AgentIdentity] {
        try ["ed25519", "ecdsa-p256", "rsa-3072"].map {
            let (key, comment) = try Golden.manifestKey($0)
            return AgentIdentity(publicKey: key, comment: comment)
        }
    }

    /// The identity list is byte-identical to `ssh-agent`'s for the same keys and comments.
    @Test func identitiesAnswerMatchesSSHAgent() async throws {
        let (request, reply) = try #require(Golden.conversation("ssh-add-L.agent").first)
        let dispatcher = AgentDispatcher(keys: FakeKeySource(try goldenIdentities().map { ($0, nil) }), approver: RecordingApprover(.deny))
        var connection = AgentConnection(id: AgentConnectionID(1), dispatcher: dispatcher)
        let result = await connection.receive(Wire.frame(request))
        #expect(result.replies == Wire.frame(reply))
    }

    /// `query` is answered with `SSH_AGENT_EXTENSION_RESPONSE` (29), "query", then the
    /// supported names, byte-identical to `ssh-agent`. (The design said `SSH_AGENT_SUCCESS`.)
    @Test func queryReplyMatchesSSHAgent() async throws {
        let (request, reply) = try #require(Golden.conversation("query.agent").first)
        #expect(reply.first == AgentMessageType.extensionResponse.rawValue)
        var connection = AgentConnection(id: AgentConnectionID(1), dispatcher: AgentDispatcher(keys: FakeKeySource([]), approver: RecordingApprover(.deny)))
        let result = await connection.receive(Wire.frame(request))
        #expect(result.replies == Wire.frame(reply))
        #expect(try AgentResponse.parse(reply) == .extensionResponse(name: "query", contents: Wire.string(Array("session-bind@openssh.com".utf8))))
    }

    /// Signatures made by `ssh-agent` verify with this package's verifier, for each key type,
    /// and the signed data classifies as SSHSIG with namespace `git`.
    @Test(arguments: [("sshsig-ed25519.agent", "ed25519", 0), ("sshsig-ecdsa-p256.agent", "ecdsa-p256", 0), ("sshsig-rsa-3072.agent", "rsa-3072", 4)] as [(String, String, UInt32)])
    func sshAgentSignaturesVerify(_ file: String, _ keyName: String, _ expectedFlags: UInt32) throws {
        let (key, _) = try Golden.manifestKey(keyName)
        let conversation = try Golden.conversation(file)
        // ssh-keygen lists identities first, then signs.
        #expect(conversation.map { $0.request.first } == [11, 13])
        let (request, reply) = conversation[1]
        guard case let .sign(sign) = try AgentRequest.parse(request), case let .signature(blob) = try AgentResponse.parse(reply) else {
            Issue.record("not a sign exchange")
            return
        }
        #expect(sign.keyBlob == key.blob)
        // RSA asks for rsa-sha2-512 (flag 0x04); other types send no flags.
        #expect(sign.flags.rawValue == expectedFlags)
        #expect(key.isValidSignature(blob, for: sign.data))
        #expect(!key.isValidSignature(blob, for: sign.data + [0]))

        guard case let .sshSignature(payload) = SignedPayload.classify(sign.data, signingKey: key) else {
            Issue.record("not classified as SSHSIG")
            return
        }
        let message = try Golden.bytes("sshsig-message.txt")
        #expect(payload.namespace == "git")
        #expect(payload.hashAlgorithm == "sha512")
        #expect(payload.reserved.isEmpty)
        #expect(payload.messageHash == Array(SHA512.hash(data: message)))
    }

    /// Armored signatures written by `ssh-keygen -Y sign` verify with this package's code.
    @Test(arguments: ["ed25519", "ecdsa-p256", "rsa-3072"])
    func sshKeygenArmoredSignaturesVerify(_ keyName: String) throws {
        let (key, _) = try Golden.manifestKey(keyName)
        let parsed = try Wire.parseArmoredSSHSIG(try Golden.text("sshsig-\(keyName).sig"))
        #expect(parsed.publicKey == key)
        #expect(parsed.namespace == "git")
        let signed = Wire.sshsigSignedData(namespace: "git", message: try Golden.bytes("sshsig-message.txt"), hash: parsed.hashAlgorithm)
        #expect(key.isValidSignature(parsed.signature, for: signed))
        #expect(!key.isValidSignature(parsed.signature, for: Wire.sshsigSignedData(namespace: "file", message: try Golden.bytes("sshsig-message.txt"))))
    }

    /// The real `ssh` → `sshd` conversation: `session-bind@openssh.com` (with the server's real
    /// host-key signature), then a host-bound userauth sign request.
    @Test func sessionBindAndHostBoundUserauthFromRealSSH() async throws {
        let conversation = try Golden.conversation("ssh-userauth.agent")
        #expect(conversation.map { $0.request.first } == [27, 11, 13])
        let (hostKey, _) = try Golden.manifestKey("host")
        let (clientKey, clientComment) = try Golden.manifestKey("ed25519")

        // Layout of session-bind as sent by ssh: string hostkey, string session id,
        // string signature, bool is_forwarding.
        guard case let .extension(name, contents) = try AgentRequest.parse(conversation[0].request) else {
            Issue.record("not an extension")
            return
        }
        #expect(name == "session-bind@openssh.com")
        var reader = SSHWireReader(contents)
        #expect(Array(try reader.readString()) == hostKey.blob)
        let sessionID = Array(try reader.readString())
        let signature = Array(try reader.readString())
        #expect(try reader.readBool() == false)
        try reader.expectEnd()
        #expect(hostKey.isValidSignature(signature, for: sessionID))
        #expect(conversation[0].reply == [AgentMessageType.success.rawValue])

        // Classification of the userauth data.
        guard case let .sign(sign) = try AgentRequest.parse(conversation[2].request),
              case let .userAuthentication(userauth) = SignedPayload.classify(sign.data, signingKey: clientKey)
        else {
            Issue.record("not classified as userauth")
            return
        }
        #expect(userauth.user == "nobody")
        #expect(userauth.service == "ssh-connection")
        #expect(userauth.method == .publicKeyHostBound)
        #expect(userauth.algorithm == "ssh-ed25519")
        #expect(userauth.sessionID == sessionID)
        #expect(userauth.hostKey?.blob == hostKey.blob)
        #expect(userauth.hostKey?.fingerprint == hostKey.fingerprint)
        // ssh-agent's own signature over it verifies.
        guard case let .signature(blob) = try AgentResponse.parse(conversation[2].reply) else {
            Issue.record("no signature")
            return
        }
        #expect(clientKey.isValidSignature(blob, for: sign.data))

        // Replayed through the dispatcher: bound, listed, and the approval request carries the
        // verified host key. (The private key is not available, so the approver denies.)
        let approver = RecordingApprover(.deny)
        let keys = FakeKeySource([(AgentIdentity(publicKey: clientKey, comment: clientComment), nil)])
        var connection = AgentConnection(id: AgentConnectionID(9), dispatcher: AgentDispatcher(keys: keys, approver: approver))
        let result = await connection.receive(conversation.map(\.request).flatMap(Wire.frame))
        let replies = try Golden.frames(result.replies)
        #expect(replies.count == 3)
        #expect(replies.first == conversation[0].reply)
        #expect(replies.last == [AgentMessageType.failure.rawValue])
        #expect(connection.bindings.forwarding == .notForwarded)
        let asked = try #require(approver.requests.first)
        #expect(asked.destination == .verified(hostKey))
        #expect(asked.forwarding == .notForwarded)
        #expect(asked.algorithm == .ed25519)
        #expect(asked.payload == .userAuthentication(userauth))
        #expect(asked.connection == AgentConnectionID(9))
        #expect(keys.fetched.isEmpty)
    }
}
