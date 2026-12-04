import CryptoKit
import Foundation
import Security

/// A private key of a supported type, checked against its public half when built.
///
/// The secret material lives in `SensitiveBytes`, zeroed when the key is released. Build one
/// per signature and drop it afterwards; nothing here caches keys. CryptoKit and Security
/// objects are created per signature from the stored bytes.
public final class SSHPrivateKey: Sendable {
    public let publicKey: SSHPublicKey
    private let material: Material

    private enum Material: Sendable {
        /// The 32-byte seed.
        case ed25519(SensitiveBytes)
        /// The scalar `d`, left-padded to the field length.
        case ecdsa(SensitiveBytes)
        /// PKCS#1 `RSAPrivateKey` DER, CRT parameters included.
        case rsa(SensitiveBytes)
    }

    public var type: SSHKeyType { publicKey.type }

    /// An Ed25519 key from its 32-byte seed. The public key is derived, never trusted.
    public init(ed25519Seed seed: some Collection<UInt8>) throws(SSHKeyError) {
        let stored = SensitiveBytes(seed)
        guard stored.count == 32 else { throw .inconsistentPrivateKey }
        let derived: [UInt8]
        do {
            derived = try stored.withUnsafeBytes { buffer in
                try Array(Curve25519.Signing.PrivateKey(rawRepresentation: buffer).publicKey.rawRepresentation)
            }
        } catch {
            throw .inconsistentPrivateKey
        }
        publicKey = try SSHPublicKey(ed25519: derived)
        material = .ed25519(stored)
    }

    /// An ECDSA key from the scalar `d` (big-endian; leading zeros optional). The public key is
    /// derived, never trusted.
    public init(ecdsa type: SSHKeyType, scalar d: some Collection<UInt8>) throws(SSHKeyError) {
        guard let fieldLength = type.ecdsaFieldLength else { throw .unsupportedType(type.name) }
        var trimmed = Array(d.drop { $0 == 0 })
        defer { wipe(&trimmed) }
        guard !trimmed.isEmpty, trimmed.count <= fieldLength else { throw .inconsistentPrivateKey }
        var padded = [UInt8](repeating: 0, count: fieldLength - trimmed.count) + trimmed
        let stored = SensitiveBytes(padded)
        wipe(&padded)
        let point: [UInt8]
        do {
            point = try stored.withUnsafeBytes { buffer in
                switch type {
                case .ecdsaP256: try Array(P256.Signing.PrivateKey(rawRepresentation: buffer).publicKey.x963Representation)
                case .ecdsaP384: try Array(P384.Signing.PrivateKey(rawRepresentation: buffer).publicKey.x963Representation)
                default: try Array(P521.Signing.PrivateKey(rawRepresentation: buffer).publicKey.x963Representation)
                }
            }
        } catch {
            throw .inconsistentPrivateKey
        }
        publicKey = try SSHPublicKey(ecdsa: type, point: point)
        material = .ecdsa(stored)
    }

    /// An RSA key from its OpenSSH components (all big-endian magnitudes). Checks `n = p·q`,
    /// `iqmp·q ≡ 1 (mod p)` and the D9 size range, derives the CRT exponents, then signs and
    /// verifies a probe so a wrong `d` is caught here rather than at the first real signature.
    public init(
        rsaModulus n: some Collection<UInt8>,
        publicExponent e: some Collection<UInt8>,
        privateExponent d: some Collection<UInt8>,
        iqmp: some Collection<UInt8>,
        p: some Collection<UInt8>,
        q: some Collection<UInt8>
    ) throws(SSHKeyError) {
        let modulus = BigUInt(bigEndian: n)
        let exponent = BigUInt(bigEndian: e)
        var privateExponent = BigUInt(bigEndian: d)
        var coefficient = BigUInt(bigEndian: iqmp)
        var prime1 = BigUInt(bigEndian: p)
        var prime2 = BigUInt(bigEndian: q)
        var exponent1 = BigUInt(limbs: [])
        var exponent2 = BigUInt(limbs: [])
        var product = BigUInt(limbs: [])
        var inverseCheck = BigUInt(limbs: [])
        defer {
            privateExponent.wipe(); coefficient.wipe(); prime1.wipe(); prime2.wipe()
            exponent1.wipe(); exponent2.wipe(); product.wipe(); inverseCheck.wipe()
        }

        let publicKey = try SSHPublicKey(
            rsaModulus: modulus.bigEndianBytes,
            exponent: exponent.bigEndianBytes,
            allowedBits: RSAKeySize.minimumBits...RSAKeySize.maximumBits
        )
        guard BigUInt.one < prime1, BigUInt.one < prime2, !privateExponent.isZero, !coefficient.isZero,
              coefficient < prime1
        else { throw .inconsistentPrivateKey }
        product = prime1 * prime2
        guard product == modulus else { throw .inconsistentPrivateKey }
        inverseCheck = (coefficient * prime2).modulo(prime1)
        guard inverseCheck == .one else { throw .inconsistentPrivateKey }
        exponent1 = privateExponent.modulo(prime1.minusOne())
        exponent2 = privateExponent.modulo(prime2.minusOne())

        var der = DER.sequence([
            DER.integer([0]),
            DER.integer(modulus.bigEndianBytes),
            DER.integer(exponent.bigEndianBytes),
            DER.integer(privateExponent.bigEndianBytes),
            DER.integer(prime1.bigEndianBytes),
            DER.integer(prime2.bigEndianBytes),
            DER.integer(exponent1.bigEndianBytes),
            DER.integer(exponent2.bigEndianBytes),
            DER.integer(coefficient.bigEndianBytes),
        ])
        let stored = SensitiveBytes(der)
        wipe(&der)

        self.publicKey = publicKey
        material = .rsa(stored)

        let probe = Array("PassStore RSA key consistency probe".utf8)
        guard let signature = try? rawRSASignature(probe, algorithm: .rsaSHA256),
              let verifier = publicKey.rsaSecKey(),
              SecKeyVerifySignature(verifier, .rsaSignatureMessagePKCS1v15SHA256, Data(probe) as CFData, Data(signature) as CFData, nil)
        else { throw .inconsistentPrivateKey }
    }

    /// Signs `data`, returning the SSH signature blob `string algorithm; string signature`.
    ///
    /// Ed25519 signatures from CryptoKit are randomized (not RFC 8032 deterministic); they
    /// verify like any other. ECDSA hashes with the curve's SHA-2 (RFC 5656 §6.2.1).
    public func signature(for data: [UInt8], algorithm: SSHSignatureAlgorithm) throws(SSHKeyError) -> [UInt8] {
        guard algorithm.keyType == type else { throw .unsupportedType(algorithm.name) }
        let inner: [UInt8]
        switch material {
        case let .ed25519(seed):
            do {
                inner = try seed.withUnsafeBytes { buffer in
                    try Array(Curve25519.Signing.PrivateKey(rawRepresentation: buffer).signature(for: data))
                }
            } catch {
                throw .cryptoFailure
            }
        case let .ecdsa(scalar):
            let raw: [UInt8]
            do {
                raw = try scalar.withUnsafeBytes { buffer in
                    switch type {
                    case .ecdsaP256: try Array(P256.Signing.PrivateKey(rawRepresentation: buffer).signature(for: data).rawRepresentation)
                    case .ecdsaP384: try Array(P384.Signing.PrivateKey(rawRepresentation: buffer).signature(for: data).rawRepresentation)
                    default: try Array(P521.Signing.PrivateKey(rawRepresentation: buffer).signature(for: data).rawRepresentation)
                    }
                }
            } catch {
                throw .cryptoFailure
            }
            let half = raw.count / 2
            inner = SSHWireWriter.build {
                $0.writeMPInt(unsigned: raw[..<half])
                $0.writeMPInt(unsigned: raw[half...])
            }
        case .rsa:
            inner = try rawRSASignature(data, algorithm: algorithm)
        }
        return SSHWireWriter.build {
            $0.writeString(algorithm.name)
            $0.writeString(inner)
        }
    }

    private func rawRSASignature(_ data: [UInt8], algorithm: SSHSignatureAlgorithm) throws(SSHKeyError) -> [UInt8] {
        guard case let .rsa(der) = material else { throw .cryptoFailure }
        let secAlgorithm: SecKeyAlgorithm
        switch algorithm {
        case .rsaSHA256: secAlgorithm = .rsaSignatureMessagePKCS1v15SHA256
        case .rsaSHA512: secAlgorithm = .rsaSignatureMessagePKCS1v15SHA512
        default: throw .unsupportedType(algorithm.name)
        }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        // `SecKeyCreateWithData` builds an in-memory key; nothing touches a keychain.
        let key: SecKey? = der.withUnsafeBytes { buffer in
            let data = CFDataCreateWithBytesNoCopy(nil, buffer.baseAddress?.assumingMemoryBound(to: UInt8.self), buffer.count, kCFAllocatorNull)
            return data.flatMap { SecKeyCreateWithData($0, attributes as CFDictionary, nil) }
        }
        guard let key,
              let signature = SecKeyCreateSignature(key, secAlgorithm, Data(data) as CFData, nil) as Data?
        else { throw .cryptoFailure }
        // PKCS#1 v1.5 signatures are exactly the modulus length.
        guard signature.count == publicKey.keyData.count else { throw .cryptoFailure }
        return Array(signature)
    }
}
