import CryptoKit
import Foundation

/// The OpenSSH key formats for Ed25519: the `openssh-key-v1` private key file, the one-line
/// public key and the `SHA256:` fingerprint.
///
/// The private key layout is OpenSSH's own `PROTOCOL.key`; the wire encoding of a public key and
/// of `ssh-ed25519` is RFC 8709 on top of RFC 4251. Only unencrypted keys are written, because
/// encrypting one means bcrypt-pbkdf, which CryptoKit does not provide. The vault already
/// encrypts what it stores, and `ssh-keygen -p -f <file>` adds a passphrase to a saved copy.
nonisolated enum OpenSSHKeyFormat {
    static let ed25519KeyType = "ssh-ed25519"
    static let privateKeyLabel = "OPENSSH PRIVATE KEY"
    /// ssh-keygen wraps the base64 body of a private key at 70 columns.
    static let lineLength = 70
    /// The `none` cipher pads the private section to multiples of 8 bytes.
    static let blockSize = 8
    /// Far longer than any `user@host`, short enough that a pasted paragraph is not a comment.
    static let maximumCommentLength = 256

    private static let magic = Array("openssh-key-v1\u{0}".utf8)
    private static let ed25519PublicKeyLength = 32
    /// OpenSSH stores an Ed25519 private key as the 32-byte seed followed by the public key.
    private static let ed25519SecretKeyLength = 64

    // MARK: - Comment

    /// A comment that is safe to put on a public key line and in a private key file.
    ///
    /// A public key is one line, `type base64 comment`, so a newline in a comment would forge a
    /// second key line in an `authorized_keys` file. Whitespace of any kind, including Unicode
    /// line and paragraph separators, becomes a single space. Control characters and bidirectional
    /// overrides, which can make a comment display differently from what it contains, are dropped.
    /// The result is trimmed and capped at `maximumCommentLength` characters.
    static func sanitizedComment(_ raw: String) -> String {
        var result = String.UnicodeScalarView()
        var pendingSpace = false
        for scalar in raw.unicodeScalars {
            let category = scalar.properties.generalCategory
            if scalar.properties.isWhitespace || category == .lineSeparator || category == .paragraphSeparator {
                pendingSpace = !result.isEmpty
                continue
            }
            if category == .control || category == .surrogate || isBidirectionalControl(scalar) {
                continue
            }
            if pendingSpace {
                result.append(" ")
                pendingSpace = false
            }
            result.append(scalar)
        }
        var comment = String(result)
        if comment.count > maximumCommentLength {
            comment = String(comment.prefix(maximumCommentLength))
            while comment.last == " " { comment.removeLast() }
        }
        return comment
    }

    private static func isBidirectionalControl(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069: true
        default: false
        }
    }

    // MARK: - Public key

    /// `string "ssh-ed25519" || string publicKey`, the blob a public key line carries in base64.
    static func publicKeyBlob(ed25519PublicKey publicKey: Data) -> Data {
        precondition(publicKey.count == ed25519PublicKeyLength, "An Ed25519 public key is 32 bytes")
        var blob = Data()
        appendString(Data(ed25519KeyType.utf8), to: &blob)
        appendString(publicKey, to: &blob)
        return blob
    }

    /// `ssh-ed25519 AAAA… comment`, the line that goes into `authorized_keys` or a Git host.
    /// The comment is sanitised; an empty one is left off, as ssh-keygen does.
    static func publicKeyLine(ed25519PublicKey publicKey: Data, comment: String) -> String {
        let blob = publicKeyBlob(ed25519PublicKey: publicKey).base64EncodedString()
        let comment = sanitizedComment(comment)
        return comment.isEmpty ? "\(ed25519KeyType) \(blob)" : "\(ed25519KeyType) \(blob) \(comment)"
    }

    /// `SHA256:` and the unpadded base64 of the SHA-256 of the public key blob, as
    /// `ssh-keygen -lf` and GitHub's key settings show it.
    static func fingerprint(ed25519PublicKey publicKey: Data) -> String {
        let digest = Data(SHA256.hash(data: publicKeyBlob(ed25519PublicKey: publicKey)))
        let encoded = digest.base64EncodedString().replacingOccurrences(of: "=", with: "")
        return "SHA256:\(encoded)"
    }

    /// The key bytes and comment of an `ssh-ed25519` public key line.
    static func parsePublicKeyLine(_ line: String) throws -> (publicKey: Data, comment: String) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2 else { throw OpenSSHKeyFormatError.malformedPublicKeyLine }
        guard parts[0] == ed25519KeyType else {
            throw OpenSSHKeyFormatError.unsupportedKeyType(String(parts[0]))
        }
        guard let blob = Data(base64Encoded: String(parts[1])) else { throw OpenSSHKeyFormatError.invalidBase64 }
        let (keyType, publicKey) = try blob.withUnsafeBytes { bytes -> (Data, Data) in
            var reader = WireReader(count: bytes.count)
            let keyType = try reader.readString(bytes)
            let publicKey = try reader.readString(bytes)
            guard reader.isAtEnd else { throw OpenSSHKeyFormatError.trailingData }
            return (Data(bytes[keyType]), Data(bytes[publicKey]))
        }
        guard keyType == Data(ed25519KeyType.utf8) else {
            throw OpenSSHKeyFormatError.unsupportedKeyType(String(decoding: keyType, as: UTF8.self))
        }
        guard publicKey.count == ed25519PublicKeyLength else { throw OpenSSHKeyFormatError.invalidKeyLength }
        return (publicKey, parts.count == 3 ? String(parts[2]) : "")
    }

    // MARK: - Private key

    /// The size of the private section before padding, for a comment of `commentByteCount`.
    static func unpaddedPrivateSectionLength(commentByteCount: Int) -> Int {
        8 // two check-ints
            + 4 + ed25519KeyType.utf8.count
            + 4 + ed25519PublicKeyLength
            + 4 + ed25519SecretKeyLength
            + 4 + commentByteCount
    }

    /// Padding bytes the `none` cipher needs after a private section of `length`: 1, 2, 3, … up to
    /// the next multiple of the block size, and none when it is already a multiple.
    static func paddingLength(forPrivateSectionLength length: Int) -> Int {
        (blockSize - length % blockSize) % blockSize
    }

    /// An unencrypted `openssh-key-v1` private key in PEM armour.
    ///
    /// - Parameters:
    ///   - seed: the 32-byte Ed25519 private key (RFC 8032's secret key).
    ///   - publicKey: the 32-byte public key that `seed` derives.
    ///   - comment: sanitised before it is written.
    ///   - checkInt: the value written twice so a decrypting reader can tell a wrong passphrase.
    ///     Random by default; a fixed value only makes sense in a test.
    static func privateKeyPEM(
        ed25519Seed seed: SensitiveBytes,
        publicKey: Data,
        comment rawComment: String,
        checkInt: UInt32 = UInt32.random(in: UInt32.min...UInt32.max)
    ) -> SensitiveBytes {
        precondition(seed.count == 32, "An Ed25519 seed is 32 bytes")
        precondition(publicKey.count == ed25519PublicKeyLength, "An Ed25519 public key is 32 bytes")
        let comment = Data(sanitizedComment(rawComment).utf8)
        let publicBlob = publicKeyBlob(ed25519PublicKey: publicKey)

        let unpadded = unpaddedPrivateSectionLength(commentByteCount: comment.count)
        let padding = paddingLength(forPrivateSectionLength: unpadded)
        let privateSectionLength = unpadded + padding
        let totalLength = magic.count
            + 4 + 4 // cipher "none"
            + 4 + 4 // kdf "none"
            + 4 // empty kdf options
            + 4 // number of keys
            + 4 + publicBlob.count
            + 4 + privateSectionLength

        var writer = SensitiveWriter(capacity: totalLength)
        writer.append(magic)
        writer.appendString(Data("none".utf8))
        writer.appendString(Data("none".utf8))
        writer.appendString(Data())
        writer.appendUInt32(1)
        writer.appendString(publicBlob)

        writer.appendUInt32(UInt32(privateSectionLength))
        writer.appendUInt32(checkInt)
        writer.appendUInt32(checkInt)
        writer.appendString(Data(ed25519KeyType.utf8))
        writer.appendString(publicKey)
        writer.appendUInt32(UInt32(ed25519SecretKeyLength))
        writer.append(seed)
        writer.append(publicKey)
        writer.appendString(comment)
        for index in 0..<padding {
            writer.append(UInt8(index + 1))
        }
        let binary = writer.finish()
        defer { binary.wipe() }
        return SensitiveBase64.pem(label: privateKeyLabel, body: binary, lineLength: lineLength)
    }

    /// Reads an unencrypted `openssh-key-v1` Ed25519 private key and checks it from end to end:
    /// armour, magic, cipher and KDF, key count, check-ints, that the private section's public key
    /// matches the outer one, that the seed really derives that public key, and the padding.
    static func parsePrivateKey(_ pem: SensitiveBytes) throws -> ParsedOpenSSHPrivateKey {
        let binary = try pem.withUnsafeBytes { text -> SensitiveBytes in
            let begin = Array("-----BEGIN \(privateKeyLabel)-----".utf8)
            let end = Array("-----END \(privateKeyLabel)-----".utf8)
            guard let beginRange = firstRange(of: begin, in: text, from: 0),
                  let endRange = firstRange(of: end, in: text, from: beginRange.upperBound) else {
                throw OpenSSHKeyFormatError.notAnOpenSSHPrivateKey
            }
            let body = UnsafeRawBufferPointer(rebasing: text[beginRange.upperBound..<endRange.lowerBound])
            guard let decoded = SensitiveBase64.decode(body) else { throw OpenSSHKeyFormatError.invalidBase64 }
            return decoded
        }
        defer { binary.wipe() }
        return try binary.withUnsafeBytes { try parseBinary($0) }
    }

    /// Convenience for a key that is already in a `String`, such as one the user pasted.
    static func parsePrivateKey(_ pem: String) throws -> ParsedOpenSSHPrivateKey {
        let bytes = SensitiveBytes(utf8: pem)
        defer { bytes.wipe() }
        return try parsePrivateKey(bytes)
    }

    private static func parseBinary(_ bytes: UnsafeRawBufferPointer) throws -> ParsedOpenSSHPrivateKey {
        guard bytes.count >= magic.count, bytes.prefix(magic.count).elementsEqual(magic) else {
            throw OpenSSHKeyFormatError.badMagic
        }
        var reader = WireReader(count: bytes.count, offset: magic.count)
        let cipher = String(decoding: bytes[try reader.readString(bytes)], as: UTF8.self)
        let kdf = String(decoding: bytes[try reader.readString(bytes)], as: UTF8.self)
        _ = try reader.readString(bytes) // kdf options, empty for "none"
        guard cipher == "none" else { throw OpenSSHKeyFormatError.encrypted(cipher: cipher) }
        guard kdf == "none" else { throw OpenSSHKeyFormatError.encrypted(cipher: kdf) }
        let keyCount = try reader.readUInt32(bytes)
        guard keyCount == 1 else { throw OpenSSHKeyFormatError.unsupportedKeyCount(Int(keyCount)) }

        let outerPublic = try reader.readString(bytes)
        var outer = WireReader(count: outerPublic.upperBound, offset: outerPublic.lowerBound)
        let outerType = try outer.readString(bytes)
        let outerKey = try outer.readString(bytes)
        guard outer.isAtEnd else { throw OpenSSHKeyFormatError.trailingData }
        let keyType = String(decoding: bytes[outerType], as: UTF8.self)
        guard keyType == ed25519KeyType else { throw OpenSSHKeyFormatError.unsupportedKeyType(keyType) }
        guard outerKey.count == ed25519PublicKeyLength else { throw OpenSSHKeyFormatError.invalidKeyLength }

        let privateSection = try reader.readString(bytes)
        guard reader.isAtEnd else { throw OpenSSHKeyFormatError.trailingData }
        guard privateSection.count % blockSize == 0 else { throw OpenSSHKeyFormatError.invalidPadding }

        var inner = WireReader(count: privateSection.upperBound, offset: privateSection.lowerBound)
        let check1 = try inner.readUInt32(bytes)
        let check2 = try inner.readUInt32(bytes)
        guard check1 == check2 else { throw OpenSSHKeyFormatError.checkIntMismatch }
        let innerType = try inner.readString(bytes)
        guard bytes[innerType].elementsEqual(bytes[outerType]) else {
            throw OpenSSHKeyFormatError.unsupportedKeyType(String(decoding: bytes[innerType], as: UTF8.self))
        }
        let innerKey = try inner.readString(bytes)
        guard bytes[innerKey].elementsEqual(bytes[outerKey]) else { throw OpenSSHKeyFormatError.publicKeyMismatch }
        let secret = try inner.readString(bytes)
        guard secret.count == ed25519SecretKeyLength else { throw OpenSSHKeyFormatError.invalidKeyLength }
        // The second half of OpenSSH's 64-byte secret is the public key again.
        let embeddedPublic = (secret.lowerBound + 32)..<secret.upperBound
        guard bytes[embeddedPublic].elementsEqual(bytes[outerKey]) else {
            throw OpenSSHKeyFormatError.publicKeyMismatch
        }
        let commentRange = try inner.readString(bytes)
        var expectedPad: UInt8 = 1
        while !inner.isAtEnd {
            guard try inner.readByte(bytes) == expectedPad else { throw OpenSSHKeyFormatError.invalidPadding }
            expectedPad &+= 1
        }
        guard Int(expectedPad) - 1 < blockSize else { throw OpenSSHKeyFormatError.invalidPadding }

        let seed = SensitiveBytes(copying: UnsafeRawBufferPointer(rebasing: bytes[secret.lowerBound..<(secret.lowerBound + 32)]))
        let publicKey = Data(bytes[outerKey])
        // The file could be internally consistent and still pair a seed with somebody else's
        // public key. Derive it and compare.
        let derived = try seed.withUnsafeBytes { try Curve25519.Signing.PrivateKey(rawRepresentation: $0) }
        guard derived.publicKey.rawRepresentation == publicKey else {
            seed.wipe()
            throw OpenSSHKeyFormatError.publicKeyMismatch
        }
        return ParsedOpenSSHPrivateKey(
            keyType: keyType,
            publicKey: publicKey,
            seed: seed,
            comment: String(decoding: bytes[commentRange], as: UTF8.self),
            checkInt: check1
        )
    }

    // MARK: - Helpers

    private static func appendString(_ value: Data, to data: inout Data) {
        var length = UInt32(value.count).bigEndian
        withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
        data.append(value)
    }

    private static func firstRange(of pattern: [UInt8], in bytes: UnsafeRawBufferPointer, from start: Int) -> Range<Int>? {
        guard !pattern.isEmpty, bytes.count >= pattern.count, start <= bytes.count - pattern.count else { return nil }
        for index in start...(bytes.count - pattern.count)
        where bytes[index..<(index + pattern.count)].elementsEqual(pattern) {
            return index..<(index + pattern.count)
        }
        return nil
    }
}

/// An Ed25519 key read back from an OpenSSH private key file.
nonisolated struct ParsedOpenSSHPrivateKey {
    let keyType: String
    let publicKey: Data
    /// The 32-byte seed. The caller owns it and should wipe it when done.
    let seed: SensitiveBytes
    let comment: String
    let checkInt: UInt32
}

nonisolated enum OpenSSHKeyFormatError: Error, Equatable, LocalizedError {
    case notAnOpenSSHPrivateKey
    case invalidBase64
    case badMagic
    case encrypted(cipher: String)
    case unsupportedKeyCount(Int)
    case unsupportedKeyType(String)
    case invalidKeyLength
    case checkIntMismatch
    case publicKeyMismatch
    case invalidPadding
    case truncated
    case trailingData
    case malformedPublicKeyLine

    var errorDescription: String? {
        switch self {
        case .notAnOpenSSHPrivateKey: "This is not an OpenSSH private key."
        case .invalidBase64: "The key's base64 is damaged."
        case .badMagic: "This is not an openssh-key-v1 private key."
        case .encrypted: "This private key is protected by a passphrase, which is not supported here."
        case .unsupportedKeyCount(let count): "The file holds \(count) keys; only a single key is supported."
        case .unsupportedKeyType(let type): "\(type) keys are not supported here."
        case .invalidKeyLength: "The key has the wrong length."
        case .checkIntMismatch: "The private key's integrity check failed."
        case .publicKeyMismatch: "The private key does not match its public key."
        case .invalidPadding: "The private key's padding is wrong."
        case .truncated: "The private key is cut short."
        case .trailingData: "There is unexpected data after the key."
        case .malformedPublicKeyLine: "This is not an OpenSSH public key line."
        }
    }
}

/// Reads RFC 4251 `uint32` and `string` values, returning ranges rather than copies so private
/// material stays in the caller's wiped buffer.
nonisolated private struct WireReader {
    let count: Int
    var offset = 0

    init(count: Int, offset: Int = 0) {
        self.count = count
        self.offset = offset
    }

    var isAtEnd: Bool { offset == count }

    mutating func readByte(_ bytes: UnsafeRawBufferPointer) throws -> UInt8 {
        guard offset < count else { throw OpenSSHKeyFormatError.truncated }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func readUInt32(_ bytes: UnsafeRawBufferPointer) throws -> UInt32 {
        guard count - offset >= 4 else { throw OpenSSHKeyFormatError.truncated }
        var value: UInt32 = 0
        for index in offset..<(offset + 4) {
            value = (value << 8) | UInt32(bytes[index])
        }
        offset += 4
        return value
    }

    mutating func readString(_ bytes: UnsafeRawBufferPointer) throws -> Range<Int> {
        let length = Int(try readUInt32(bytes))
        guard count - offset >= length else { throw OpenSSHKeyFormatError.truncated }
        defer { offset += length }
        return offset..<(offset + length)
    }
}

nonisolated private extension SensitiveWriter {
    mutating func appendString(_ value: Data) {
        appendUInt32(UInt32(value.count))
        append(value)
    }
}
