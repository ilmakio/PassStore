import CryptoKit
import Foundation
import SSHAgentCore
import Synchronization

/// A key source over a fixed list. Records every private key fetch.
final class FakeKeySource: AgentKeySource {
    let identities: [AgentIdentity]
    private let privateKeys: [SSHPublicKey: SSHPrivateKey]
    private let fetches = Mutex<[SSHPublicKey]>([])

    init(_ entries: [(identity: AgentIdentity, privateKey: SSHPrivateKey?)]) {
        identities = entries.map(\.identity)
        var keys: [SSHPublicKey: SSHPrivateKey] = [:]
        for entry in entries { keys[entry.identity.publicKey] = entry.privateKey }
        privateKeys = keys
    }

    convenience init(_ keys: [SSHPrivateKey], comment: String = "passstore-test-only") {
        self.init(keys.map { (AgentIdentity(publicKey: $0.publicKey, comment: comment), $0) })
    }

    var fetched: [SSHPublicKey] { fetches.withLock { $0 } }

    func identities(for connection: AgentConnectionID) async -> [AgentIdentity] { identities }

    func privateKey(for identity: AgentIdentity, connection: AgentConnectionID) async throws -> SSHPrivateKey {
        fetches.withLock { $0.append(identity.publicKey) }
        guard let key = privateKeys[identity.publicKey] else { throw POSIXError(.ENOENT) }
        return key
    }
}

/// An approver that answers with a fixed decision and records what it was asked.
final class RecordingApprover: AgentSignApprover {
    private let decision: SignApprovalDecision
    private let asked = Mutex<[SignApprovalRequest]>([])

    init(_ decision: SignApprovalDecision) {
        self.decision = decision
    }

    var requests: [SignApprovalRequest] { asked.withLock { $0 } }

    func decide(_ request: SignApprovalRequest) async -> SignApprovalDecision {
        asked.withLock { $0.append(request) }
        return decision
    }
}

/// Test helpers around the agent and SSHSIG formats.
enum Wire {
    static func string(_ bytes: some Collection<UInt8>) -> [UInt8] {
        SSHWireWriter.build { $0.writeString(bytes) }
    }

    static func frame(_ message: [UInt8]) -> [UInt8] {
        SSHWireWriter.build { $0.writeString(message) }
    }

    static func extensionRequest(_ name: String, _ contents: [UInt8] = []) -> [UInt8] {
        AgentRequest.extension(name: name, contents: contents).encoded
    }

    static func sessionBind(hostKey: [UInt8], sessionID: [UInt8], signature: [UInt8], forwarding: Bool) -> [UInt8] {
        extensionRequest(AgentExtensionName.sessionBind, SSHWireWriter.build {
            $0.writeString(hostKey)
            $0.writeString(sessionID)
            $0.writeString(signature)
            $0.writeBool(forwarding)
        })
    }

    /// The data `ssh` signs for public key userauth (RFC 4252 §7, `PROTOCOL` §3.1).
    static func userauth(
        sessionID: [UInt8], user: String, key: SSHPublicKey, algorithm: String? = nil, hostKey: [UInt8]? = nil
    ) -> [UInt8] {
        SSHWireWriter.build {
            $0.writeString(sessionID)
            $0.writeByte(50)
            $0.writeString(user)
            $0.writeString("ssh-connection")
            $0.writeString(hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
            $0.writeBool(true)
            $0.writeString(algorithm ?? (key.type == .rsa ? "rsa-sha2-512" : key.type.name))
            $0.writeString(key.blob)
            if let hostKey { $0.writeString(hostKey) }
        }
    }

    /// The data signed for an SSHSIG signature (`PROTOCOL.sshsig` §3).
    static func sshsigSignedData(namespace: String, message: [UInt8], hash: String = "sha512") -> [UInt8] {
        let digest: [UInt8] = hash == "sha256" ? Array(SHA256.hash(data: message)) : Array(SHA512.hash(data: message))
        return Array("SSHSIG".utf8) + SSHWireWriter.build {
            $0.writeString(namespace)
            $0.writeString([UInt8]())
            $0.writeString(hash)
            $0.writeString(digest)
        }
    }

    /// An armored SSHSIG signature (`PROTOCOL.sshsig` §1–2) around a signature blob.
    static func armoredSSHSIG(publicKey: SSHPublicKey, namespace: String, signature: [UInt8], hash: String = "sha512") -> String {
        let blob = Array("SSHSIG".utf8) + SSHWireWriter.build {
            $0.writeUInt32(1)
            $0.writeString(publicKey.blob)
            $0.writeString(namespace)
            $0.writeString([UInt8]())
            $0.writeString(hash)
            $0.writeString(signature)
        }
        let base64 = Data(blob).base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
        return "-----BEGIN SSH SIGNATURE-----\n" + base64 + "\n-----END SSH SIGNATURE-----\n"
    }

    struct ParsedSSHSIG {
        let publicKey: SSHPublicKey
        let namespace: String
        let hashAlgorithm: String
        let signature: [UInt8]
    }

    static func parseArmoredSSHSIG(_ text: String) throws -> ParsedSSHSIG {
        let body = text
            .replacingOccurrences(of: "-----BEGIN SSH SIGNATURE-----", with: "")
            .replacingOccurrences(of: "-----END SSH SIGNATURE-----", with: "")
            .filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: body), data.starts(with: Array("SSHSIG".utf8)) else {
            throw POSIXError(.EINVAL)
        }
        var reader = SSHWireReader(Array(data.dropFirst(6)))
        guard try reader.readUInt32() == 1 else { throw POSIXError(.EINVAL) }
        let key = try SSHPublicKey(blob: Array(try reader.readString()))
        let namespace = try reader.readText()
        _ = try reader.readString()
        let hash = try reader.readText()
        let signature = Array(try reader.readString())
        try reader.expectEnd()
        return ParsedSSHSIG(publicKey: key, namespace: namespace, hashAlgorithm: hash, signature: signature)
    }
}

/// An Ed25519 "server host key" made in memory, to sign session identifiers.
struct TestHostKey {
    let key = Curve25519.Signing.PrivateKey()

    var blob: [UInt8] {
        SSHWireWriter.build {
            $0.writeString("ssh-ed25519")
            $0.writeString(Array(key.publicKey.rawRepresentation))
        }
    }

    var publicKey: SSHPublicKey { try! SSHPublicKey(blob: blob) }

    func sign(_ sessionID: [UInt8]) -> [UInt8] {
        SSHWireWriter.build {
            $0.writeString("ssh-ed25519")
            $0.writeString(Array(try! key.signature(for: sessionID)))
        }
    }
}

extension AgentConnection {
    /// Sends one message and returns the parsed replies and the close reason.
    mutating func send(_ message: [UInt8]) async -> (replies: [AgentResponse], close: AgentCloseReason?) {
        let result = await receive(Wire.frame(message))
        let replies = (try? Golden.frames(result.replies))?.compactMap { try? AgentResponse.parse($0) } ?? []
        return (replies, result.close)
    }
}
