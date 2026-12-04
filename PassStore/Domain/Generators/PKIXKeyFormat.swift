import Foundation

/// PKCS#8 private keys and SubjectPublicKeyInfo public keys for ML-DSA (RFC 9881) and ML-KEM
/// (RFC 9935), in PEM armour (RFC 7468).
///
/// Private keys are written in the seed-only form both RFCs define, `seed [0] OCTET STRING`: the
/// 32-byte ξ of FIPS 204 or the 64-byte d‖z of FIPS 203. That is the smallest form, the one
/// CryptoKit exports, and the full expanded key is derived from it on import. OpenSSL 3.5 and
/// later read it.
nonisolated enum PKIXKeyFormat {
    /// RFC 7468 wraps PEM bodies at 64 columns.
    static let lineLength = 64
    static let privateKeyLabel = "PRIVATE KEY"
    static let publicKeyLabel = "PUBLIC KEY"

    /// NIST's registered object identifiers, under 2.16.840.1.101.3.4 (`nistAlgorithms`).
    nonisolated enum AlgorithmIdentifier: Sendable {
        /// id-ml-dsa-65, 2.16.840.1.101.3.4.3.18
        case mlDSA65
        /// id-ml-dsa-87, 2.16.840.1.101.3.4.3.19
        case mlDSA87
        /// id-alg-ml-kem-768, 2.16.840.1.101.3.4.4.2
        case mlKEM768
        /// id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3
        case mlKEM1024

        /// The DER content octets of the object identifier.
        var objectIdentifier: [UInt8] {
            let nistAlgorithms: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04]
            switch self {
            case .mlDSA65: return nistAlgorithms + [0x03, 0x12]
            case .mlDSA87: return nistAlgorithms + [0x03, 0x13]
            case .mlKEM768: return nistAlgorithms + [0x04, 0x02]
            case .mlKEM1024: return nistAlgorithms + [0x04, 0x03]
            }
        }

        var dottedObjectIdentifier: String {
            switch self {
            case .mlDSA65: "2.16.840.1.101.3.4.3.18"
            case .mlDSA87: "2.16.840.1.101.3.4.3.19"
            case .mlKEM768: "2.16.840.1.101.3.4.4.2"
            case .mlKEM1024: "2.16.840.1.101.3.4.4.3"
            }
        }

        var seedLength: Int {
            switch self {
            case .mlDSA65, .mlDSA87: 32
            case .mlKEM768, .mlKEM1024: 64
            }
        }
    }

    /// `AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER }`. Both RFCs require the
    /// parameters to be absent.
    private static func algorithmIdentifier(_ algorithm: AlgorithmIdentifier) -> [UInt8] {
        let oid = algorithm.objectIdentifier
        let encodedOID = [0x06] + derLength(oid.count) + oid
        return [0x30] + derLength(encodedOID.count) + encodedOID
    }

    /// `OneAsymmetricKey` version 0 (PKCS#8) holding the seed-only private key, DER encoded.
    static func privateKeyInfo(seed: SensitiveBytes, algorithm: AlgorithmIdentifier) -> SensitiveBytes {
        precondition(seed.count == algorithm.seedLength, "Wrong seed length for this algorithm")
        let identifier = algorithmIdentifier(algorithm)
        // seed [0] IMPLICIT OCTET STRING, wrapped in the PrivateKeyInfo's OCTET STRING.
        let seedHeader: [UInt8] = [0x80] + derLength(seed.count)
        let privateKeyContentLength = seedHeader.count + seed.count
        let privateKeyHeader: [UInt8] = [0x04] + derLength(privateKeyContentLength)
        let version: [UInt8] = [0x02, 0x01, 0x00]
        let bodyLength = version.count + identifier.count + privateKeyHeader.count + privateKeyContentLength
        let outerHeader: [UInt8] = [0x30] + derLength(bodyLength)

        var writer = SensitiveWriter(capacity: outerHeader.count + bodyLength)
        writer.append(outerHeader)
        writer.append(version)
        writer.append(identifier)
        writer.append(privateKeyHeader)
        writer.append(seedHeader)
        writer.append(seed)
        return writer.finish()
    }

    /// `SubjectPublicKeyInfo` with the raw FIPS 203/204 public key as the BIT STRING, DER encoded.
    static func subjectPublicKeyInfo(publicKey: Data, algorithm: AlgorithmIdentifier) -> Data {
        let identifier = algorithmIdentifier(algorithm)
        let bitString: [UInt8] = [0x03] + derLength(publicKey.count + 1) + [0x00]
        let bodyLength = identifier.count + bitString.count + publicKey.count
        var der = Data([0x30] + derLength(bodyLength))
        der.append(contentsOf: identifier)
        der.append(contentsOf: bitString)
        der.append(publicKey)
        return der
    }

    static func privateKeyPEM(seed: SensitiveBytes, algorithm: AlgorithmIdentifier) -> SensitiveBytes {
        let der = privateKeyInfo(seed: seed, algorithm: algorithm)
        defer { der.wipe() }
        return SensitiveBase64.pem(label: privateKeyLabel, body: der, lineLength: lineLength)
    }

    static func publicKeyPEM(publicKey: Data, algorithm: AlgorithmIdentifier) -> String {
        let der = SensitiveBytes(copying: subjectPublicKeyInfo(publicKey: publicKey, algorithm: algorithm))
        return SensitiveBase64.pem(label: publicKeyLabel, body: der, lineLength: lineLength).utf8String()
    }

    /// DER definite length: short form below 128, long form above.
    static func derLength(_ length: Int) -> [UInt8] {
        precondition(length >= 0)
        if length < 0x80 { return [UInt8(length)] }
        var octets: [UInt8] = []
        var remaining = length
        while remaining > 0 {
            octets.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return [0x80 | UInt8(octets.count)] + octets
    }
}
