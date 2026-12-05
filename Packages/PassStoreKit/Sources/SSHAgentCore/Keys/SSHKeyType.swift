/// The key types this agent can hold and sign with: Ed25519, ECDSA on the NIST curves, and RSA
/// (2048–8192 bits, SHA-2 signatures only).
public enum SSHKeyType: String, CaseIterable, Hashable, Sendable {
    case ed25519 = "ssh-ed25519"
    case ecdsaP256 = "ecdsa-sha2-nistp256"
    case ecdsaP384 = "ecdsa-sha2-nistp384"
    case ecdsaP521 = "ecdsa-sha2-nistp521"
    case rsa = "ssh-rsa"

    /// The wire name, as it appears in key blobs and `authorized_keys`.
    public var name: String { rawValue }

    /// The curve identifier inside an ECDSA blob (RFC 5656 §3.1).
    var curveName: String? {
        switch self {
        case .ecdsaP256: "nistp256"
        case .ecdsaP384: "nistp384"
        case .ecdsaP521: "nistp521"
        case .ed25519, .rsa: nil
        }
    }

    /// Bytes in one ECDSA field element (also the length of `d`, `r` and `s`).
    var ecdsaFieldLength: Int? {
        switch self {
        case .ecdsaP256: 32
        case .ecdsaP384: 48
        case .ecdsaP521: 66
        case .ed25519, .rsa: nil
        }
    }
}

/// RSA sizes accepted for keys this agent signs with (D9). Host keys only need to be verified
/// and follow OpenSSH's own floor of 1024 bits.
public enum RSAKeySize {
    public static let minimumBits = 2048
    public static let maximumBits = 8192
    static let minimumHostKeyBits = 1024
    static let maximumHostKeyBits = 16384
    /// The largest public exponent accepted, in bits (e < 2^32). Every RSA key in use has
    /// 65537 (or 3); a huge exponent only makes each verification a long modular
    /// exponentiation, which a client could ask for in a loop with `session-bind` (security
    /// review of #62, Low 2). OpenSSL caps it similarly.
    public static let maximumExponentBits = 32
}

/// A signature algorithm, as named in SSH signature blobs.
public enum SSHSignatureAlgorithm: String, CaseIterable, Hashable, Sendable {
    case ed25519 = "ssh-ed25519"
    case ecdsaP256 = "ecdsa-sha2-nistp256"
    case ecdsaP384 = "ecdsa-sha2-nistp384"
    case ecdsaP521 = "ecdsa-sha2-nistp521"
    /// RSA PKCS#1 v1.5 with SHA-256 (RFC 8332).
    case rsaSHA256 = "rsa-sha2-256"
    /// RSA PKCS#1 v1.5 with SHA-512 (RFC 8332).
    case rsaSHA512 = "rsa-sha2-512"
    // `ssh-rsa` (SHA-1) is deliberately absent: it is neither produced nor accepted.

    public var name: String { rawValue }

    public var keyType: SSHKeyType {
        switch self {
        case .ed25519: .ed25519
        case .ecdsaP256: .ecdsaP256
        case .ecdsaP384: .ecdsaP384
        case .ecdsaP521: .ecdsaP521
        case .rsaSHA256, .rsaSHA512: .rsa
        }
    }

    /// The single algorithm of a non-RSA key type.
    static func only(for type: SSHKeyType) -> SSHSignatureAlgorithm? {
        switch type {
        case .ed25519: .ed25519
        case .ecdsaP256: .ecdsaP256
        case .ecdsaP384: .ecdsaP384
        case .ecdsaP521: .ecdsaP521
        case .rsa: nil
        }
    }

    /// The algorithm a sign request asks for, or `nil` when it cannot be honoured: an RSA
    /// request without a SHA-2 flag asks for SHA-1 `ssh-rsa`, which is refused (D9). Unknown
    /// flag bits are refused too. When both SHA-2 flags are set, SHA-256 wins, as in OpenSSH.
    public init?(keyType: SSHKeyType, flags: AgentSignFlags) {
        guard flags.isSubset(of: .known) else { return nil }
        switch keyType {
        case .rsa:
            if flags.contains(.rsaSHA2_256) {
                self = .rsaSHA256
            } else if flags.contains(.rsaSHA2_512) {
                self = .rsaSHA512
            } else {
                return nil
            }
        default:
            // OpenSSH ignores the RSA flags for other key types; so does this agent.
            guard let algorithm = Self.only(for: keyType) else { return nil }
            self = algorithm
        }
    }
}
