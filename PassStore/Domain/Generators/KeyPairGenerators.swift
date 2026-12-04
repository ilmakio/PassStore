import CryptoKit
import Foundation

/// What a key pair is for. The two kinds are not interchangeable: a signing key proves who you
/// are, and a key-encapsulation key lets somebody send you a shared secret.
nonisolated enum KeyPairPurpose: String, Sendable {
    case signing
    case keyEncapsulation

    var title: String {
        switch self {
        case .signing: "Signing"
        case .keyEncapsulation: "Key encapsulation"
        }
    }
}

/// The key pairs the generator can make.
///
/// Ed25519 is the one most people want today, for SSH. The others are the NIST post-quantum
/// standards that Apple CryptoKit implements, offered for the people building with them; the
/// interoperability notes say plainly where they can and cannot be used yet.
nonisolated enum KeyPairAlgorithm: String, CaseIterable, Identifiable, Sendable {
    case ed25519
    case mlDSA65
    case mlDSA87
    case mlKEM768
    case mlKEM1024
    case xWing

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ed25519: "Ed25519 for SSH"
        case .mlDSA65: "ML-DSA-65"
        case .mlDSA87: "ML-DSA-87"
        case .mlKEM768: "ML-KEM-768"
        case .mlKEM1024: "ML-KEM-1024"
        case .xWing: "X-Wing"
        }
    }

    /// One line in plain English saying what the key is for.
    var explanation: String {
        switch self {
        case .ed25519:
            "An SSH key for signing in to servers and pushing to Git hosts."
        case .mlDSA65:
            "A post-quantum signing key, for software that signs and verifies with ML-DSA."
        case .mlDSA87:
            "The strongest ML-DSA signing key, for when a larger key is acceptable."
        case .mlKEM768:
            "A post-quantum key for receiving encrypted shared secrets."
        case .mlKEM1024:
            "The strongest ML-KEM key for receiving encrypted shared secrets."
        case .xWing:
            "A hybrid post-quantum and classical key (ML-KEM-768 plus X25519) for receiving shared secrets."
        }
    }

    var purpose: KeyPairPurpose {
        switch self {
        case .ed25519, .mlDSA65, .mlDSA87: .signing
        case .mlKEM768, .mlKEM1024, .xWing: .keyEncapsulation
        }
    }

    /// The document that defines the algorithm.
    var standard: String {
        switch self {
        case .ed25519: "RFC 8032"
        case .mlDSA65, .mlDSA87: "FIPS 204"
        case .mlKEM768, .mlKEM1024: "FIPS 203"
        case .xWing: "IETF CFRG Internet-Draft draft-connolly-cfrg-xwing-kem"
        }
    }

    /// NIST post-quantum security category (1 to 5), or nil for a classical algorithm, which a
    /// large enough quantum computer would break whatever its key size.
    ///
    /// Category 3 is defined as at least as hard to break as AES-192 key search, category 5 as
    /// AES-256. X-Wing takes the category of its ML-KEM-768 half.
    var nistSecurityCategory: Int? {
        switch self {
        case .ed25519: nil
        case .mlDSA65, .mlKEM768, .xWing: 3
        case .mlDSA87, .mlKEM1024: 5
        }
    }

    var isPostQuantum: Bool { nistSecurityCategory != nil }

    /// Where the key can be used today, and where it cannot.
    ///
    /// GitHub and GitLab statements are based on the SSH key types their documentation lists as
    /// supported (checked December 2026). OpenSSL statements are what this app's tests check.
    var interoperabilityNote: String {
        switch self {
        case .ed25519:
            "Accepted by GitHub, GitLab and OpenSSH. Not post-quantum: a large enough quantum computer could forge its signatures."
        case .mlDSA65, .mlDSA87:
            "NIST post-quantum signature standard. GitHub and GitLab do not list it among the SSH key types they accept, so it cannot be used for Git over SSH there. The PEM files follow RFC 9881 and OpenSSL 3.5 or later reads them."
        case .mlKEM768, .mlKEM1024:
            "NIST post-quantum key-encapsulation standard. It cannot sign, so it cannot be an SSH or Git login key. The PEM files follow RFC 9935 and OpenSSL 3.5 or later reads them."
        case .xWing:
            "Still an Internet-Draft, not a finished standard. Apple CryptoKit supports it, including in HPKE; there is no standard key file format for it yet, so the keys are given as base64. It cannot sign, so it cannot be a login key."
        }
    }

    /// True where the key carries a comment (OpenSSH keys). The post-quantum outputs have nowhere
    /// to put one.
    var acceptsComment: Bool { self == .ed25519 }

    /// The private key seed CryptoKit derives the key from: RFC 8032's 32-byte secret key, FIPS
    /// 204's 32-byte ξ, FIPS 203's 64-byte d‖z, or X-Wing's 32-byte seed.
    var seedByteCount: Int {
        switch self {
        case .ed25519, .mlDSA65, .mlDSA87, .xWing: 32
        case .mlKEM768, .mlKEM1024: 64
        }
    }

    /// Length of the raw public key in bytes, per the defining standard.
    var publicKeyByteCount: Int {
        switch self {
        case .ed25519: 32
        case .mlDSA65: 1952
        case .mlDSA87: 2592
        case .mlKEM768: 1184
        case .mlKEM1024: 1568
        case .xWing: 1216
        }
    }

    fileprivate var pkixAlgorithm: PKIXKeyFormat.AlgorithmIdentifier? {
        switch self {
        case .mlDSA65: .mlDSA65
        case .mlDSA87: .mlDSA87
        case .mlKEM768: .mlKEM768
        case .mlKEM1024: .mlKEM1024
        case .ed25519, .xWing: nil
        }
    }
}

/// How a key is written out.
nonisolated enum KeyEncoding: String, Sendable {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----`, openssh-key-v1, unencrypted.
    case openSSHPrivateKey
    /// `ssh-ed25519 AAAA… comment`.
    case openSSHPublicKey
    /// `-----BEGIN PRIVATE KEY-----`, PKCS#8 with the seed-only private key.
    case pkcs8PEM
    /// `-----BEGIN PUBLIC KEY-----`, SubjectPublicKeyInfo.
    case subjectPublicKeyInfoPEM
    /// The private key seed as standard base64, with nothing around it.
    case base64Seed
    /// The raw public key as standard base64, with nothing around it.
    case base64RawPublicKey

    /// What to call the file if it is saved, so tools that guess by extension guess right.
    var suggestedFileExtension: String {
        switch self {
        case .openSSHPrivateKey: ""
        case .openSSHPublicKey: "pub"
        case .pkcs8PEM, .subjectPublicKeyInfoPEM: "pem"
        case .base64Seed, .base64RawPublicKey: "txt"
        }
    }
}

/// A private key rendered as text, held in a wipeable buffer.
nonisolated final class PrivateKeyText {
    /// Says what the text is, e.g. "ML-DSA-65 private key (PKCS#8 PEM, seed form, RFC 9881)".
    let label: String
    let encoding: KeyEncoding
    /// UTF-8 text. Ask for `string()` only at the moment the text has to leave the buffer.
    let bytes: SensitiveBytes

    init(label: String, encoding: KeyEncoding, bytes: SensitiveBytes) {
        self.label = label
        self.encoding = encoding
        self.bytes = bytes
    }

    /// A `String` copy, which cannot be wiped afterwards.
    func string() -> String { bytes.utf8String() }

    func wipe() { bytes.wipe() }
}

/// A public key rendered as text. Nothing here is secret.
nonisolated struct PublicKeyText: Equatable, Sendable {
    let label: String
    let encoding: KeyEncoding
    let text: String
}

/// A freshly made key pair and everything needed to show, store or export it.
///
/// A class so that every holder shares one set of wipeable buffers: `wipe()` clears the private
/// key for all of them, which a struct copy could not promise. Never log or print this object or
/// its private keys.
nonisolated final class GeneratedKeyPair {
    let algorithm: KeyPairAlgorithm
    /// The sanitised comment written into the key, empty where the format has none.
    let comment: String
    /// Every rendering of the private key, the preferred one first.
    let privateKeys: [PrivateKeyText]
    /// Every rendering of the public key, the preferred one first.
    let publicKeys: [PublicKeyText]
    /// The public key in its raw, standard byte encoding.
    let rawPublicKey: Data
    /// Ed25519: `SHA256:…` exactly as `ssh-keygen -lf` prints it. Others: lowercase hex SHA-256 of
    /// the raw public key, which `base64 -d | shasum -a 256` on the base64 public key reproduces.
    let fingerprint: String
    let fingerprintLabel: String
    /// Plain statements about the formats, for the interface to show beside the keys.
    let formatNotes: [String]

    init(
        algorithm: KeyPairAlgorithm,
        comment: String,
        privateKeys: [PrivateKeyText],
        publicKeys: [PublicKeyText],
        rawPublicKey: Data,
        fingerprint: String,
        fingerprintLabel: String,
        formatNotes: [String]
    ) {
        precondition(!privateKeys.isEmpty && !publicKeys.isEmpty)
        self.algorithm = algorithm
        self.comment = comment
        self.privateKeys = privateKeys
        self.publicKeys = publicKeys
        self.rawPublicKey = rawPublicKey
        self.fingerprint = fingerprint
        self.fingerprintLabel = fingerprintLabel
        self.formatNotes = formatNotes
    }

    // No deinit wipe here: each `SensitiveBytes` zeroes itself when its last reference goes, and
    // wiping on this object's deinit would empty a `PrivateKeyText` somebody still holds.

    var privateKey: PrivateKeyText { privateKeys[0] }
    var publicKey: PublicKeyText { publicKeys[0] }

    func privateKey(_ encoding: KeyEncoding) -> PrivateKeyText? {
        privateKeys.first { $0.encoding == encoding }
    }

    func publicKey(_ encoding: KeyEncoding) -> PublicKeyText? {
        publicKeys.first { $0.encoding == encoding }
    }

    /// Zeroes every private key rendering. The public parts stay readable.
    func wipe() {
        privateKeys.forEach { $0.wipe() }
    }

    var isWiped: Bool { privateKeys.allSatisfy { $0.bytes.isWiped } }
}

nonisolated enum KeyPairGenerationError: Error, Equatable, LocalizedError {
    case invalidSeedLength(expected: Int, actual: Int)
    case keyGenerationFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidSeedLength(let expected, let actual):
            "The key seed must be \(expected) bytes, not \(actual)."
        case .keyGenerationFailed(let reason):
            "The key pair could not be generated: \(reason)"
        }
    }
}

/// Makes key pairs with Apple CryptoKit. Pure domain code: no interface, no storage, no logging.
nonisolated enum KeyPairGenerator {
    /// A new key pair from CryptoKit's random number generator.
    ///
    /// - Parameter comment: used by Ed25519 only, and sanitised (one line, no control characters).
    static func generate(_ algorithm: KeyPairAlgorithm, comment: String = "") throws -> GeneratedKeyPair {
        let seed = try freshSeed(for: algorithm)
        defer { seed.wipe() }
        return try derive(algorithm, seed: seed, comment: comment)
    }

    /// The key pair a given seed determines. The same seed always gives the same public key, which
    /// is how published known-answer vectors are checked and how a stored key can be re-derived.
    /// The caller still owns `seed` and should wipe it.
    static func derive(_ algorithm: KeyPairAlgorithm, seed: SensitiveBytes, comment: String = "") throws -> GeneratedKeyPair {
        guard seed.count == algorithm.seedByteCount else {
            throw KeyPairGenerationError.invalidSeedLength(expected: algorithm.seedByteCount, actual: seed.count)
        }
        do {
            switch algorithm {
            case .ed25519:
                let key = try seed.withUnsafeBytes { try Curve25519.Signing.PrivateKey(rawRepresentation: $0) }
                return ed25519KeyPair(seed: seed, publicKey: key.publicKey.rawRepresentation, comment: comment)
            case .mlDSA65:
                let key = try seed.withUnsafeBytes { try MLDSA65.PrivateKey(seedRepresentation: $0, publicKey: nil) }
                return postQuantumKeyPair(algorithm, seed: seed, publicKey: key.publicKey.rawRepresentation)
            case .mlDSA87:
                let key = try seed.withUnsafeBytes { try MLDSA87.PrivateKey(seedRepresentation: $0, publicKey: nil) }
                return postQuantumKeyPair(algorithm, seed: seed, publicKey: key.publicKey.rawRepresentation)
            case .mlKEM768:
                let key = try seed.withUnsafeBytes { try MLKEM768.PrivateKey(seedRepresentation: $0, publicKey: nil) }
                return postQuantumKeyPair(algorithm, seed: seed, publicKey: key.publicKey.rawRepresentation)
            case .mlKEM1024:
                let key = try seed.withUnsafeBytes { try MLKEM1024.PrivateKey(seedRepresentation: $0, publicKey: nil) }
                return postQuantumKeyPair(algorithm, seed: seed, publicKey: key.publicKey.rawRepresentation)
            case .xWing:
                let key = try seed.withUnsafeBytes {
                    try XWingMLKEM768X25519.PrivateKey(seedRepresentation: $0, publicKey: nil)
                }
                return postQuantumKeyPair(algorithm, seed: seed, publicKey: key.publicKey.rawRepresentation)
            }
        } catch let error as KeyPairGenerationError {
            throw error
        } catch {
            throw KeyPairGenerationError.keyGenerationFailed(String(describing: type(of: error)))
        }
    }

    /// Lets CryptoKit generate the key, then keeps only its seed, so random generation and
    /// derivation share one code path.
    private static func freshSeed(for algorithm: KeyPairAlgorithm) throws -> SensitiveBytes {
        do {
            var seed: Data
            switch algorithm {
            case .ed25519: seed = Curve25519.Signing.PrivateKey().rawRepresentation
            case .mlDSA65: seed = try MLDSA65.PrivateKey().seedRepresentation
            case .mlDSA87: seed = try MLDSA87.PrivateKey().seedRepresentation
            case .mlKEM768: seed = try MLKEM768.PrivateKey().seedRepresentation
            case .mlKEM1024: seed = try MLKEM1024.PrivateKey().seedRepresentation
            case .xWing: seed = try XWingMLKEM768X25519.PrivateKey.generate().seedRepresentation
            }
            return SensitiveBytes(consuming: &seed)
        } catch {
            throw KeyPairGenerationError.keyGenerationFailed(String(describing: type(of: error)))
        }
    }

    // MARK: - Ed25519

    private static func ed25519KeyPair(seed: SensitiveBytes, publicKey: Data, comment rawComment: String) -> GeneratedKeyPair {
        let comment = OpenSSHKeyFormat.sanitizedComment(rawComment)
        let privatePEM = OpenSSHKeyFormat.privateKeyPEM(ed25519Seed: seed, publicKey: publicKey, comment: comment)
        return GeneratedKeyPair(
            algorithm: .ed25519,
            comment: comment,
            privateKeys: [
                PrivateKeyText(
                    label: "Ed25519 private key (OpenSSH format, not passphrase-protected)",
                    encoding: .openSSHPrivateKey,
                    bytes: privatePEM
                ),
            ],
            publicKeys: [
                PublicKeyText(
                    label: "Ed25519 public key (OpenSSH, for authorized_keys or a Git host)",
                    encoding: .openSSHPublicKey,
                    text: OpenSSHKeyFormat.publicKeyLine(ed25519PublicKey: publicKey, comment: comment)
                ),
            ],
            rawPublicKey: publicKey,
            fingerprint: OpenSSHKeyFormat.fingerprint(ed25519PublicKey: publicKey),
            fingerprintLabel: "SHA-256 fingerprint, as ssh-keygen -lf and GitHub show it",
            formatNotes: [
                "The private key is in OpenSSH's own format (openssh-key-v1) and has no passphrase. Kept in the vault it is encrypted like any other secret; a copy saved to disk is protected only by its file permissions.",
                "Save the private key with permissions 0600 (chmod 600), or ssh will refuse to use it. To add a passphrase to a saved copy, run ssh-keygen -p -f <file>.",
            ]
        )
    }

    // MARK: - Post-quantum

    private static func postQuantumKeyPair(_ algorithm: KeyPairAlgorithm, seed: SensitiveBytes, publicKey: Data) -> GeneratedKeyPair {
        let name = algorithm.title
        var privateKeys: [PrivateKeyText] = []
        var publicKeys: [PublicKeyText] = []
        var notes: [String] = []
        let seedDescription: String
        let publicDescription: String
        switch algorithm.purpose {
        case .signing:
            seedDescription = "the 32-byte FIPS 204 seed ξ"
            publicDescription = "FIPS 204 encoding"
        case .keyEncapsulation where algorithm == .xWing:
            seedDescription = "the 32-byte X-Wing seed"
            publicDescription = "X-Wing encoding: ML-KEM-768 public key followed by the X25519 public key"
        case .keyEncapsulation:
            seedDescription = "the 64-byte FIPS 203 seed d‖z"
            publicDescription = "FIPS 203 encapsulation key"
        }

        if let pkix = algorithm.pkixAlgorithm {
            let rfc = algorithm.purpose == .signing ? "RFC 9881" : "RFC 9935"
            privateKeys.append(PrivateKeyText(
                label: "\(name) private key (PKCS#8 PEM, seed form, \(rfc))",
                encoding: .pkcs8PEM,
                bytes: PKIXKeyFormat.privateKeyPEM(seed: seed, algorithm: pkix)
            ))
            publicKeys.append(PublicKeyText(
                label: "\(name) public key (SubjectPublicKeyInfo PEM, \(rfc))",
                encoding: .subjectPublicKeyInfoPEM,
                text: PKIXKeyFormat.publicKeyPEM(publicKey: publicKey, algorithm: pkix)
            ))
            notes.append("The PEM files use the standard PKCS#8 and SubjectPublicKeyInfo containers with NIST's object identifier for \(name) (\(pkix.dottedObjectIdentifier)), as \(rfc) specifies. The private key holds only the seed; software derives the full key from it.")
        } else {
            notes.append("There is no standard file format for \(name) keys yet, so they are given as plain base64. They are not PEM, PKCS#8 or OpenSSH files.")
        }

        privateKeys.append(PrivateKeyText(
            label: "\(name) private key seed (base64 of \(seedDescription))",
            encoding: .base64Seed,
            bytes: SensitiveBase64.encode(seed)
        ))
        publicKeys.append(PublicKeyText(
            label: "\(name) public key (base64 of the \(publicKey.count)-byte \(publicDescription))",
            encoding: .base64RawPublicKey,
            text: publicKey.base64EncodedString()
        ))
        notes.append("The seed is the whole private key: anyone who has it can rebuild the key pair. Apple CryptoKit imports it with init(seedRepresentation:publicKey:).")

        return GeneratedKeyPair(
            algorithm: algorithm,
            comment: "",
            privateKeys: privateKeys,
            publicKeys: publicKeys,
            rawPublicKey: publicKey,
            fingerprint: SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined(),
            fingerprintLabel: "SHA-256 of the raw public key, in hex",
            formatNotes: notes
        )
    }
}
