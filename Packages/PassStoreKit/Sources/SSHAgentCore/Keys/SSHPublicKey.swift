import CryptoKit
import Foundation
import Security

public enum SSHKeyError: Error, Hashable, Sendable {
    case malformed(SSHWireError)
    /// The blob names a type this agent does not handle (DSA, certificates, security keys…).
    case unsupportedType(String)
    /// The blob is well formed but its curve name does not match its type.
    case curveMismatch
    /// The public point or value is not valid for its type.
    case invalidPublicKey
    case rsaKeySizeOutOfRange(bits: Int)
    /// The private half does not belong to the public half, or fails a consistency check.
    case inconsistentPrivateKey
    /// Security or CryptoKit refused to build or use the key.
    case cryptoFailure
}

/// An opaque public key blob of any type, identified by its type name and fingerprint. Used for
/// host keys, which may be of types (certificates, post-quantum hybrids) this agent never signs
/// with but must still be able to name.
public struct SSHKeyBlob: Hashable, Sendable {
    public let typeName: String
    public let blob: [UInt8]

    /// Requires only that the blob starts with a text type name.
    public init(_ blob: [UInt8]) throws(SSHWireError) {
        var reader = SSHWireReader(blob)
        typeName = try reader.readText(maximumLength: 128)
        self.blob = blob
    }

    /// `SHA256:` + unpadded Base64 of the blob's SHA-256, as `ssh-keygen -l` prints it.
    public var fingerprint: String { SSHPublicKey.fingerprint(of: blob) }

    /// The parsed key, when its type is one this agent handles.
    public var publicKey: SSHPublicKey? { try? SSHPublicKey(blob: blob) }
}

/// A public key of a supported type, parsed and checked.
///
/// The blob is kept exactly as received and must be the canonical encoding of the parsed key
/// (the parser re-encodes it and compares), so two equal keys always have equal blobs.
public struct SSHPublicKey: Hashable, Sendable {
    public let type: SSHKeyType
    /// The SSH wire encoding (RFC 4253 §6.6, RFC 5656 §3.1, RFC 8709 §4).
    public let blob: [UInt8]
    /// Ed25519: the 32-byte key. ECDSA: the uncompressed point `04‖X‖Y`. RSA: the modulus `n`.
    let keyData: [UInt8]
    /// RSA only: the public exponent `e`.
    let rsaExponent: [UInt8]

    public init(blob: [UInt8]) throws(SSHKeyError) {
        var reader = SSHWireReader(blob)
        let typeName = try wire { () throws(SSHWireError) in try reader.readText(maximumLength: 128) }
        guard let type = SSHKeyType(rawValue: typeName) else { throw .unsupportedType(typeName) }
        switch type {
        case .ed25519:
            let key = try wire { () throws(SSHWireError) in
                let key = try reader.readString(maximumLength: 32)
                try reader.expectEnd()
                return Array(key)
            }
            try self.init(ed25519: key)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            let curve = try wire { () throws(SSHWireError) in try reader.readText(maximumLength: 32) }
            guard curve == type.curveName else { throw .curveMismatch }
            let point = try wire { () throws(SSHWireError) in
                let point = try reader.readString(maximumLength: 1 + 2 * 66)
                try reader.expectEnd()
                return Array(point)
            }
            try self.init(ecdsa: type, point: point)
        case .rsa:
            let (e, n) = try wire { () throws(SSHWireError) in
                let e = try reader.readMPInt()
                let n = try reader.readMPInt()
                try reader.expectEnd()
                return (Array(e), Array(n))
            }
            try self.init(
                rsaModulus: n, exponent: e,
                allowedBits: RSAKeySize.minimumHostKeyBits...RSAKeySize.maximumHostKeyBits
            )
        }
        // Rejects non-canonical encodings (for example a non-minimal mpint that parsed).
        guard self.blob == blob else { throw .malformed(.invalidValue) }
    }

    init(ed25519 key: [UInt8]) throws(SSHKeyError) {
        guard key.count == 32, (try? Curve25519.Signing.PublicKey(rawRepresentation: key)) != nil else {
            throw .invalidPublicKey
        }
        type = .ed25519
        keyData = key
        rsaExponent = []
        blob = SSHWireWriter.build {
            $0.writeString(SSHKeyType.ed25519.name)
            $0.writeString(key)
        }
    }

    init(ecdsa type: SSHKeyType, point: [UInt8]) throws(SSHKeyError) {
        guard let fieldLength = type.ecdsaFieldLength, let curve = type.curveName,
              point.count == 1 + 2 * fieldLength, point.first == 0x04
        else { throw .invalidPublicKey }
        let valid: Bool = switch type {
        case .ecdsaP256: (try? P256.Signing.PublicKey(x963Representation: point)) != nil
        case .ecdsaP384: (try? P384.Signing.PublicKey(x963Representation: point)) != nil
        case .ecdsaP521: (try? P521.Signing.PublicKey(x963Representation: point)) != nil
        case .ed25519, .rsa: false
        }
        guard valid else { throw .invalidPublicKey }
        self.type = type
        keyData = point
        rsaExponent = []
        blob = SSHWireWriter.build {
            $0.writeString(type.name)
            $0.writeString(curve)
            $0.writeString(point)
        }
    }

    init(rsaModulus n: [UInt8], exponent e: [UInt8], allowedBits: ClosedRange<Int>) throws(SSHKeyError) {
        let modulus = BigUInt(bigEndian: n)
        let exponent = BigUInt(bigEndian: e)
        guard allowedBits.contains(modulus.bitWidth) else { throw .rsaKeySizeOutOfRange(bits: modulus.bitWidth) }
        guard modulus.isOdd, exponent.isOdd, BigUInt.one < exponent, exponent < modulus,
              exponent.bitWidth <= RSAKeySize.maximumExponentBits
        else {
            throw .invalidPublicKey
        }
        type = .rsa
        keyData = modulus.bigEndianBytes
        rsaExponent = exponent.bigEndianBytes
        blob = SSHWireWriter.build {
            $0.writeString(SSHKeyType.rsa.name)
            $0.writeMPInt(unsigned: exponent.bigEndianBytes)
            $0.writeMPInt(unsigned: modulus.bigEndianBytes)
        }
    }

    /// `SHA256:` + unpadded Base64 of the blob's SHA-256, as `ssh-keygen -l` prints it.
    public var fingerprint: String { Self.fingerprint(of: blob) }

    static func fingerprint(of blob: [UInt8]) -> String {
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.replacingOccurrences(of: "=", with: "")
    }

    /// The `authorized_keys` / `.pub` form: `<type> <base64 blob>`, plus the comment if any.
    public func openSSHString(comment: String = "") -> String {
        let line = type.name + " " + Data(blob).base64EncodedString()
        return comment.isEmpty ? line : line + " " + comment
    }

    /// Parses an `authorized_keys` / `.pub` line (`<type> <base64> [comment]`).
    public init(openSSHString line: String) throws(SSHKeyError) {
        let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard parts.count >= 2, let data = Data(base64Encoded: String(parts[1])) else {
            throw .malformed(.invalidValue)
        }
        try self.init(blob: Array(data))
        guard type.name == parts[0] else { throw .malformed(.invalidValue) }
    }

    /// The RSA modulus size, or nil for other types.
    public var rsaModulusBits: Int? {
        type == .rsa ? BigUInt(bigEndian: keyData).bitWidth : nil
    }

    /// Whether this agent may sign with the key: every supported type, and RSA only within the
    /// D9 size range.
    public var isSupportedForSigning: Bool {
        guard let bits = rsaModulusBits else { return true }
        return (RSAKeySize.minimumBits...RSAKeySize.maximumBits).contains(bits)
    }

    /// The algorithms this key can produce.
    public var signatureAlgorithms: [SSHSignatureAlgorithm] {
        type == .rsa ? [.rsaSHA512, .rsaSHA256] : [SSHSignatureAlgorithm.only(for: type)!]
    }

    // MARK: - Verification

    /// Verifies an SSH signature blob (`string algorithm; string signature`) over `data`.
    ///
    /// The algorithm must belong to this key's type; RSA accepts only `rsa-sha2-256` and
    /// `rsa-sha2-512`. Any malformation is simply "not valid".
    public func isValidSignature(_ signatureBlob: [UInt8], for data: some DataProtocol) -> Bool {
        guard let (algorithm, signature) = try? Self.parseSignatureBlob(signatureBlob),
              algorithm.keyType == type
        else { return false }
        switch type {
        case .ed25519:
            guard signature.count == 64, let key = try? Curve25519.Signing.PublicKey(rawRepresentation: keyData) else {
                return false
            }
            return key.isValidSignature(signature, for: data)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard let raw = Self.ecdsaRawSignature(signature, fieldLength: type.ecdsaFieldLength!) else { return false }
            switch type {
            case .ecdsaP256:
                guard let key = try? P256.Signing.PublicKey(x963Representation: keyData),
                      let sig = try? P256.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return key.isValidSignature(sig, for: data)
            case .ecdsaP384:
                guard let key = try? P384.Signing.PublicKey(x963Representation: keyData),
                      let sig = try? P384.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return key.isValidSignature(sig, for: data)
            default:
                guard let key = try? P521.Signing.PublicKey(x963Representation: keyData),
                      let sig = try? P521.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return key.isValidSignature(sig, for: data)
            }
        case .rsa:
            let modulusLength = keyData.count
            // OpenSSH accepts a signature shorter than the modulus and left-pads it.
            guard signature.count <= modulusLength, let key = rsaSecKey() else { return false }
            let padded = [UInt8](repeating: 0, count: modulusLength - signature.count) + signature
            let secAlgorithm: SecKeyAlgorithm = algorithm == .rsaSHA256
                ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512
            return SecKeyVerifySignature(key, secAlgorithm, Data(data) as CFData, Data(padded) as CFData, nil)
        }
    }

    /// The public key as a Security key, for RSA verification. In memory only.
    func rsaSecKey() -> SecKey? {
        guard type == .rsa else { return nil }
        let der = DER.sequence([DER.integer(keyData), DER.integer(rsaExponent)])
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
        ]
        return SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, nil)
    }

    /// Splits `string algorithm; string signature` with nothing left over.
    static func parseSignatureBlob(_ blob: [UInt8]) throws(SSHWireError) -> (SSHSignatureAlgorithm, [UInt8]) {
        var reader = SSHWireReader(blob)
        let name = try reader.readText(maximumLength: 128)
        let signature = try reader.readString(maximumLength: 4096)
        try reader.expectEnd()
        guard let algorithm = SSHSignatureAlgorithm(rawValue: name) else { throw .invalidValue }
        return (algorithm, Array(signature))
    }

    /// `mpint r; mpint s` → fixed-length `r‖s`.
    static func ecdsaRawSignature(_ inner: [UInt8], fieldLength: Int) -> [UInt8]? {
        var reader = SSHWireReader(inner)
        guard let r = try? reader.readMPInt(maximumLength: fieldLength + 1),
              let s = try? reader.readMPInt(maximumLength: fieldLength + 1),
              reader.isAtEnd, r.count <= fieldLength, s.count <= fieldLength
        else { return nil }
        return [UInt8](repeating: 0, count: fieldLength - r.count) + r
            + [UInt8](repeating: 0, count: fieldLength - s.count) + s
    }
}

extension SSHPublicKey: CustomStringConvertible {
    public var description: String { "\(type.name) \(fingerprint)" }
}

/// Runs a wire read, reporting its failure as a malformed key.
func wire<T>(_ body: () throws(SSHWireError) -> T) throws(SSHKeyError) -> T {
    do {
        return try body()
    } catch {
        throw .malformed(error)
    }
}

/// Just enough DER to hand RSA keys to Security (PKCS#1 `RSAPublicKey` / `RSAPrivateKey`).
enum DER {
    static func integer(_ magnitude: some Collection<UInt8>) -> [UInt8] {
        var value = Array(magnitude.drop { $0 == 0 })
        if value.isEmpty || value[0] & 0x80 != 0 { value.insert(0, at: 0) }
        return [0x02] + length(value.count) + value
    }

    static func sequence(_ elements: [[UInt8]]) -> [UInt8] {
        let body = elements.flatMap { $0 }
        return [0x30] + length(body.count) + body
    }

    private static func length(_ count: Int) -> [UInt8] {
        if count < 0x80 { return [UInt8(count)] }
        var bytes: [UInt8] = []
        var remaining = count
        while remaining > 0 {
            bytes.insert(UInt8(remaining & 0xFF), at: 0)
            remaining >>= 8
        }
        return [0x80 | UInt8(bytes.count)] + bytes
    }
}
