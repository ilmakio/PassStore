import CryptoKit
import Foundation

nonisolated enum SecretSharingError: LocalizedError, Equatable, Sendable {
    /// The single error for every failure to open a share. Deliberately carries no detail.
    case cannotOpen
    case invalidPublicKey
    case publicKeyChecksumMismatch
    case unsupportedPublicKeyVersion
    case invalidIdentity
    case payloadTooLarge
    case sealingFailed

    var errorDescription: String? {
        switch self {
        case .cannotOpen:
            "This share cannot be opened. It may be damaged, or meant for someone else."
        case .invalidPublicKey:
            "This is not a valid PassStore sharing key."
        case .publicKeyChecksumMismatch:
            "This sharing key looks incomplete or mistyped. Ask for it to be copied again."
        case .unsupportedPublicKeyVersion:
            "This sharing key was made by a newer PassStore version."
        case .invalidIdentity:
            "The sharing identity stored in this vault is damaged."
        case .payloadTooLarge:
            "These items are too large to share in one go."
        case .sealingFailed:
            "The items could not be encrypted for sharing."
        }
    }
}

// MARK: - Fingerprint

/// A short, human-comparable digest of a public sharing identity. Two people read it to
/// each other (or compare it side by side) to make sure a pasted key really is the other
/// person's.
nonisolated struct SharingFingerprint: Hashable, Sendable {
    static let label = Data("PassStore sharing identity fingerprint v1".utf8)
    /// Bytes shown to people: 160 bits, which is 32 base32 characters.
    static let displayedByteCount = 20
    static let groupLength = 4
    /// Crockford's base32 alphabet: no I, L, O or U, so nothing is ambiguous when read aloud.
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    /// SHA-256(label ‖ 0x00 ‖ public identity bytes).
    let digest: Data

    init(publicIdentityRepresentation identity: Data) {
        var hasher = SHA256()
        hasher.update(data: Self.label)
        hasher.update(data: Data([0]))
        hasher.update(data: identity)
        digest = Data(hasher.finalize())
    }

    /// The prefix written in clear in every share addressed to this identity.
    var keyID: Data { Data(digest.prefix(SealedShareFormat.keyIDLength)) }

    /// Eight groups of four characters, e.g. `"7Q2K M0FD …"`.
    var displayString: String {
        let characters = Self.base32(digest.prefix(Self.displayedByteCount))
        return stride(from: 0, to: characters.count, by: Self.groupLength)
            .map { String(characters[$0..<min($0 + Self.groupLength, characters.count)]) }
            .joined(separator: " ")
    }

    private static func base32(_ bytes: Data) -> [Character] {
        var output: [Character] = []
        var buffer: UInt32 = 0
        var bitCount = 0
        for byte in bytes {
            buffer = buffer << 8 | UInt32(byte)
            bitCount += 8
            while bitCount >= 5 {
                bitCount -= 5
                output.append(alphabet[Int((buffer >> UInt32(bitCount)) & 0x1F)])
            }
        }
        if bitCount > 0 {
            output.append(alphabet[Int((buffer << UInt32(5 - bitCount)) & 0x1F)])
        }
        return output
    }
}

// MARK: - Public identity

/// What a vault publishes so others can share with it: an X-Wing key to encrypt to and an
/// ML-DSA-65 key that verifies its signatures on outgoing shares.
///
/// Byte form (3169 bytes): suite `0x01` ‖ X-Wing public key (1216) ‖ ML-DSA-65 public key
/// (1952). The text form is `SharingPublicKeyText`.
nonisolated struct SharingPublicIdentity: Hashable, Sendable {
    static let suiteID: UInt8 = 1
    static let encapsulationKeyLength = 1_216
    static let verifyingKeyLength = 1_952
    static let rawLength = 1 + encapsulationKeyLength + verifyingKeyLength

    let rawRepresentation: Data
    let encapsulationKey: XWingMLKEM768X25519.PublicKey
    let verifyingKey: MLDSA65.PublicKey
    let fingerprint: SharingFingerprint

    init(rawRepresentation raw: Data) throws {
        let raw = Data(raw)
        guard raw.count == Self.rawLength, raw[0] == Self.suiteID else {
            throw SecretSharingError.invalidPublicKey
        }
        let kemBytes = raw[1..<(1 + Self.encapsulationKeyLength)]
        let signingBytes = raw[(1 + Self.encapsulationKeyLength)...]
        do {
            encapsulationKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: Data(kemBytes))
            verifyingKey = try MLDSA65.PublicKey(rawRepresentation: Data(signingBytes))
        } catch {
            throw SecretSharingError.invalidPublicKey
        }
        // Refuse anything CryptoKit would re-serialise differently, so equal keys always
        // have equal bytes and therefore equal fingerprints.
        guard encapsulationKey.rawRepresentation == kemBytes,
              verifyingKey.rawRepresentation == signingBytes else {
            throw SecretSharingError.invalidPublicKey
        }
        rawRepresentation = raw
        fingerprint = SharingFingerprint(publicIdentityRepresentation: raw)
    }

    init(encapsulationKey: XWingMLKEM768X25519.PublicKey, verifyingKey: MLDSA65.PublicKey) throws {
        var raw = Data([Self.suiteID])
        raw.append(encapsulationKey.rawRepresentation)
        raw.append(verifyingKey.rawRepresentation)
        try self.init(rawRepresentation: raw)
    }

    init(text: String) throws {
        try self.init(rawRepresentation: SharingPublicKeyText.decode(text))
    }

    var text: String { SharingPublicKeyText.encode(rawRepresentation) }

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.rawRepresentation == rhs.rawRepresentation
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(rawRepresentation)
    }
}

// MARK: - Private identity

/// A vault's sharing identity: the private halves of `SharingPublicIdentity`.
///
/// ## Storage representation (74 bytes, kept only inside the encrypted vault)
///
/// | Size | Field                                                       |
/// |-----:|-------------------------------------------------------------|
/// |    1 | storage version, `0x01`                                      |
/// |    1 | suite, `0x01` (X-Wing + ML-DSA-65)                           |
/// |   32 | X-Wing private key seed                                      |
/// |   32 | ML-DSA-65 private key seed (ξ)                               |
/// |    8 | key id of the derived public identity (integrity check)      |
///
/// Seeds rather than CryptoKit's `integrityCheckedRepresentation`, because:
/// - the 32-byte seed *is* the X-Wing private key in the X-Wing specification, and ξ is the
///   FIPS 204 key generation seed, so the stored form is portable across implementations
///   instead of tied to an Apple-specific framing;
/// - it is the smallest form, and every expanded key is re-derived deterministically;
/// - one integrity check covers both keys together. On load the public identity is derived
///   again and its key id must match the stored one, which guarantees the loaded identity
///   is the one whose fingerprint the user has been showing to others. (CryptoKit's
///   integrity-checked form is the seed followed by a 32-byte hash of that key's public key:
///   the same idea, applied per key.)
///
/// The vault's own AES-GCM layer already authenticates these bytes at rest. The key id
/// check catches the remaining failure modes: migrations, copy/paste between vaults,
/// truncation by a buggy writer.
nonisolated struct SharingIdentity: Sendable {
    static let storageVersion: UInt8 = 1
    static let seedLength = 32
    static let storageLength = 2 + seedLength * 2 + SealedShareFormat.keyIDLength

    let decapsulationKey: XWingMLKEM768X25519.PrivateKey
    let signingKey: MLDSA65.PrivateKey
    let publicIdentity: SharingPublicIdentity

    static func generate() throws -> SharingIdentity {
        do {
            return try SharingIdentity(
                decapsulationKey: XWingMLKEM768X25519.PrivateKey.generate(),
                signingKey: MLDSA65.PrivateKey()
            )
        } catch {
            throw SecretSharingError.invalidIdentity
        }
    }

    /// Deterministic construction from seeds. Used for storage round trips and test vectors.
    init(encapsulationSeed: Data, signingSeed: Data) throws {
        guard encapsulationSeed.count == Self.seedLength, signingSeed.count == Self.seedLength else {
            throw SecretSharingError.invalidIdentity
        }
        do {
            try self.init(
                decapsulationKey: XWingMLKEM768X25519.PrivateKey(seedRepresentation: encapsulationSeed, publicKey: nil),
                signingKey: MLDSA65.PrivateKey(seedRepresentation: signingSeed, publicKey: nil)
            )
        } catch {
            throw SecretSharingError.invalidIdentity
        }
    }

    private init(decapsulationKey: XWingMLKEM768X25519.PrivateKey, signingKey: MLDSA65.PrivateKey) throws {
        self.decapsulationKey = decapsulationKey
        self.signingKey = signingKey
        publicIdentity = try SharingPublicIdentity(
            encapsulationKey: decapsulationKey.publicKey,
            verifyingKey: signingKey.publicKey
        )
    }

    init(storageRepresentation stored: Data) throws {
        let stored = Data(stored)
        guard stored.count == Self.storageLength,
              stored[0] == Self.storageVersion,
              stored[1] == SharingPublicIdentity.suiteID else {
            throw SecretSharingError.invalidIdentity
        }
        let kemSeed = Data(stored[2..<(2 + Self.seedLength)])
        let signingSeed = Data(stored[(2 + Self.seedLength)..<(2 + Self.seedLength * 2)])
        let expectedKeyID = Data(stored.suffix(SealedShareFormat.keyIDLength))
        try self.init(encapsulationSeed: kemSeed, signingSeed: signingSeed)
        guard publicIdentity.fingerprint.keyID == expectedKeyID else {
            throw SecretSharingError.invalidIdentity
        }
    }

    var storageRepresentation: Data {
        var data = Data(capacity: Self.storageLength)
        data.append(Self.storageVersion)
        data.append(SharingPublicIdentity.suiteID)
        data.append(decapsulationKey.seedRepresentation)
        data.append(signingKey.seedRepresentation)
        data.append(publicIdentity.fingerprint.keyID)
        return data
    }
}

/// Encoded as a single Base64 string of `storageRepresentation`, so a vault snapshot can hold
/// it as an ordinary optional property.
extension SharingIdentity: Codable {
    nonisolated init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        guard let data = Data(base64Encoded: try container.decode(String.self)) else {
            throw SecretSharingError.invalidIdentity
        }
        try self.init(storageRepresentation: data)
    }

    nonisolated func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(storageRepresentation.base64EncodedString())
    }
}
