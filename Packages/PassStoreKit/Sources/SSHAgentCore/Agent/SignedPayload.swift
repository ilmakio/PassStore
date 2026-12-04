/// What the data in a sign request is, as far as its bytes show. Nothing here is a claim about
/// the destination hostname: no SSH payload contains it.
public enum SignedPayload: Hashable, Sendable {
    /// A public key authentication request (RFC 4252 §7, and OpenSSH's host-bound variant in
    /// `PROTOCOL` §3.1).
    case userAuthentication(UserAuthenticationPayload)
    /// An `SSHSIG` signature (`PROTOCOL.sshsig` §3), for example a git commit signature.
    case sshSignature(SSHSignaturePayload)
    /// Anything else. Only its size is known.
    case unknown(byteCount: Int)

    /// Classifies `data` signed with `signingKey`.
    ///
    /// The rules are OpenSSH's own (`parse_userauth_request`, `parse_sshsig_request` in
    /// `ssh-agent.c`): every field present, nothing left over, the userauth key equal to the
    /// signing key and its algorithm of the same type. Text fields that are not displayable
    /// UTF-8 make the payload `unknown` rather than shown garbled.
    public static func classify(_ data: [UInt8], signingKey: SSHPublicKey) -> SignedPayload {
        if let payload = UserAuthenticationPayload(data, signingKey: signingKey) {
            return .userAuthentication(payload)
        }
        if let payload = SSHSignaturePayload(data) {
            return .sshSignature(payload)
        }
        return .unknown(byteCount: data.count)
    }
}

public struct UserAuthenticationPayload: Hashable, Sendable {
    public enum Method: String, Hashable, Sendable {
        case publicKey = "publickey"
        case publicKeyHostBound = "publickey-hostbound-v00@openssh.com"
    }

    /// The session identifier (exchange hash) of the SSH connection being authenticated.
    public let sessionID: [UInt8]
    /// The account on the server.
    public let user: String
    /// Always `ssh-connection`; anything else is not classified as userauth.
    public let service: String
    public let method: Method
    /// The public key algorithm the client named (`rsa-sha2-512`, `ssh-ed25519`, …).
    public let algorithm: String
    /// The server's host key, present only in the host-bound method. On its own it is the
    /// client's claim; it is verified only when it matches a `session-bind`.
    public let hostKey: SSHKeyBlob?

    static let messageUserAuthRequest: UInt8 = 50

    init?(_ data: [UInt8], signingKey: SSHPublicKey) {
        var reader = SSHWireReader(data)
        guard let sessionID = try? reader.readString(maximumLength: AgentLimits.maximumSessionIDLength),
              !sessionID.isEmpty,
              (try? reader.readByte()) == Self.messageUserAuthRequest,
              let user = try? reader.readText(maximumLength: 1024),
              let service = try? reader.readText(maximumLength: 64), service == "ssh-connection",
              let methodName = try? reader.readText(maximumLength: 64),
              let method = Method(rawValue: methodName),
              (try? reader.readByte()) == 1,
              let algorithm = try? reader.readText(maximumLength: 128),
              Self.algorithm(algorithm, belongsTo: signingKey.type),
              let keyBlob = try? reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength),
              constantTimeEqual(keyBlob, signingKey.blob)
        else { return nil }
        var hostKey: SSHKeyBlob?
        if method == .publicKeyHostBound {
            guard let blob = try? reader.readString(maximumLength: AgentLimits.maximumKeyBlobLength),
                  let parsed = try? SSHKeyBlob(Array(blob))
            else { return nil }
            hostKey = parsed
        }
        guard reader.isAtEnd else { return nil }
        self.sessionID = Array(sessionID)
        self.user = user
        self.service = service
        self.method = method
        self.algorithm = algorithm
        self.hostKey = hostKey
    }

    /// OpenSSH maps the algorithm name to a key type and compares (`sshkey_type_from_name`).
    /// For RSA that includes the legacy `ssh-rsa` name; which hash is actually used comes from
    /// the request flags, not from here.
    static func algorithm(_ name: String, belongsTo type: SSHKeyType) -> Bool {
        switch type {
        case .rsa: ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"].contains(name)
        default: name == type.name
        }
    }
}

public struct SSHSignaturePayload: Hashable, Sendable {
    /// The purpose the signer stated, for example `git` or `file`. Never empty.
    public let namespace: String
    /// Reserved; empty in every current OpenSSH. Kept so a non-empty value can be shown.
    public let reserved: [UInt8]
    /// `sha256` or `sha512`.
    public let hashAlgorithm: String
    /// The hash of the signed message. The message itself is not visible to the agent.
    public let messageHash: [UInt8]

    static let preamble = Array("SSHSIG".utf8)

    init?(_ data: [UInt8]) {
        guard data.starts(with: Self.preamble) else { return nil }
        var reader = SSHWireReader(data[Self.preamble.count...])
        guard let namespace = try? reader.readText(maximumLength: 256), !namespace.isEmpty,
              let reserved = try? reader.readString(maximumLength: 1024),
              let hashAlgorithm = try? reader.readText(maximumLength: 32),
              let hash = try? reader.readString(maximumLength: 64),
              reader.isAtEnd
        else { return nil }
        let expectedLength: Int? = switch hashAlgorithm {
        case "sha256": 32
        case "sha512": 64
        default: nil
        }
        guard hash.count == expectedLength else { return nil }
        self.namespace = namespace
        self.reserved = Array(reserved)
        self.hashAlgorithm = hashAlgorithm
        messageHash = Array(hash)
    }
}
