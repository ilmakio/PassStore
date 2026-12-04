import CryptoKit
import Foundation

/// # PassStore sealed share format, version 1
///
/// A sealed share carries a set of vault items to one recipient over an untrusted channel
/// (chat, email, a file on a USB stick). Only the holder of the recipient's sharing identity
/// can open it, offline. The key agreement is post-quantum hybrid, so a ciphertext captured
/// today stays confidential even if X25519 is broken later ("harvest now, decrypt later").
///
/// ## Construction
///
/// RFC 9180 HPKE in base mode with the X-Wing KEM, as exposed by CryptoKit
/// (`HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256`):
///
/// - KEM: X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem), HPKE KEM id `0x647a`.
/// - KDF: HKDF-SHA256 (HPKE KDF id `0x0001`).
/// - AEAD: AES-256-GCM (HPKE AEAD id `0x0002`), one message per context, so the nonce is
///   HPKE's derived `base_nonce` and never travels on the wire.
/// - HPKE `info` = `"PassStore sealed share v1"` ‖ `0x00` ‖ the 16-byte fixed header prefix
///   (magic … recipient key id). This domain-separates the key schedule from any other use of
///   the same key pair and binds the derived key to the format version, suite and recipient.
/// - AEAD associated data = the complete serialised header (every byte before the ciphertext,
///   including the encapsulated key and the ciphertext length).
///
/// HPKE is used instead of a hand-rolled KEM + HKDF + AES-GCM composition because it is the
/// standard construction for exactly this job, CryptoKit ships the X-Wing ciphersuite, and its
/// key schedule is independently checked by a known-answer test in `SecretSharingTests`.
///
/// ## Container (binary form, file extension `.pshare`)
///
/// All integers are unsigned big-endian.
///
/// | Offset | Size | Field                                                               |
/// |-------:|-----:|---------------------------------------------------------------------|
/// |      0 |    4 | magic `"PSSH"` (`50 53 53 48`)                                       |
/// |      4 |    1 | format version, `0x01`                                               |
/// |      5 |    1 | suite id, `0x01` = the HPKE suite above + ML-DSA-65 sender signature |
/// |      6 |    2 | flags, must be `0x0000` in version 1                                 |
/// |      8 |    8 | recipient key id (first 8 bytes of the recipient fingerprint digest) |
/// |     16 |    2 | encapsulated key length, must be 1120 for suite 1                    |
/// |     18 | 1120 | HPKE encapsulated key (X-Wing ciphertext)                            |
/// |   1138 |    4 | ciphertext length `n`                                                |
/// |   1142 |    n | AES-256-GCM ciphertext ‖ 16-byte tag                                 |
///
/// The input must end exactly after the ciphertext: trailing bytes are rejected.
/// `n - 16` must be a positive multiple of 1024 (the padded inner envelope, see below).
///
/// The recipient key id is in the clear so a recipient can tell a share is not for them
/// before trying to open it. It is the same prefix the user sees at the start of the
/// fingerprint, so it reveals nothing beyond who the share is addressed to.
///
/// ## Inner envelope (the AEAD plaintext)
///
/// | Size | Field                                                                      |
/// |-----:|----------------------------------------------------------------------------|
/// |    1 | inner version, `0x01`                                                       |
/// |    1 | content type, `0x01` = `SharedSecretsPayload` as UTF-8 JSON (sorted keys)    |
/// |    1 | sender mode, `0x00` = anonymous, `0x01` = signed with ML-DSA-65              |
/// | 3169 | (signed only) sender public identity, same bytes as the public key text body |
/// | 3309 | (signed only) ML-DSA-65 signature                                           |
/// |    4 | payload length `p`                                                          |
/// |    p | payload                                                                     |
/// |    … | zero padding up to the next multiple of 1024 bytes                          |
///
/// Padding hides the exact payload size to the nearest kilobyte. It must be all zeros and
/// exactly as long as the rounding requires.
///
/// ## Sender authentication
///
/// HPKE base mode only proves that whoever sealed the share knew the recipient's public key,
/// which is public. To let the recipient see "from fingerprint X", the sender can sign:
///
/// - Algorithm: ML-DSA-65 (FIPS 204), hedged, with the context string
///   `"PassStore sealed share signature v1"`.
/// - Signed message: the complete serialised header ‖ inner version ‖ content type ‖
///   sender mode ‖ sender public identity ‖ payload length ‖ payload.
///
/// The signature sits inside the ciphertext (sign-then-encrypt) on purpose:
///
/// - The sender's identity is hidden from anyone who intercepts the share.
/// - Nobody can strip the signature and put their own in its place, because they cannot
///   decrypt. With a signature outside the ciphertext, an eavesdropper could re-sign
///   a share they cannot read and appear to be its author.
/// - The signed header includes the recipient key id and the encapsulated key. A recipient
///   therefore cannot re-encrypt a signed share to a third party while keeping the
///   sender's signature valid ("surreptitious forwarding").
///
/// A share whose sender mode says "signed" but whose signature does not verify is rejected
/// outright. It is never downgraded to "anonymous".
///
/// ## Armoured text form
///
///     -----BEGIN PASSSTORE SHARE-----
///     <standard Base64 of the binary container, wrapped at 64 columns>
///     -----END PASSSTORE SHARE-----
///
/// Readers ignore text before the BEGIN line and after the END line, and any whitespace
/// (spaces, tabs, CR, LF) inside the body, so a share survives chat clients that re-wrap or
/// indent it. The body must otherwise be strict Base64 of a valid container. There is no
/// armour checksum: the AEAD tag already detects any corruption.
///
/// ## Errors
///
/// Opening collapses every failure (bad magic, unknown version or suite, wrong length,
/// trailing data, a share for another key, a failed decapsulation or tag check, a bad
/// signature, bad padding, invalid JSON, a payload over the structural limits) into the
/// single `SecretSharingError.cannotOpen`, so a malformed or tampered share cannot be used
/// as an oracle.
///
/// ## Limits
///
/// - Inner envelope (AEAD plaintext): at most 16 MiB (`maximumPlaintextLength`).
/// - Binary container: at most header + 16 MiB + tag (`maximumContainerLength`), checked
///   before anything is parsed or allocated. Length fields are checked against the
///   remaining input before slicing.
/// - Armoured text: at most `maximumArmoredLength` UTF-8 bytes, checked before decoding.
/// - The decoded payload goes through `VaultSnapshot.validateResourceLimits()`, the same
///   structural limits applied to imported backups.
///
/// ## Versioning rules
///
/// - Readers reject any format version, suite id, inner version, content type or sender
///   mode they do not know, and any non-zero flag bit. Nothing is skipped or guessed.
/// - A new KEM, KDF, AEAD or signature algorithm gets a new suite id. A layout change gets a
///   new format version. Flags are reserved for optional features that a version-1 reader
///   may safely refuse.
/// - Public identities carry their own version in the text prefix (`passstore-pk1:`) and
///   a suite byte in the body. See `SharingPublicKeyText`.
nonisolated enum SealedShareFormat {
    static let magic = Data("PSSH".utf8)
    static let formatVersion: UInt8 = 1
    static let suiteID: UInt8 = 1
    static let flags: UInt16 = 0

    static let keyIDLength = 8
    static let encapsulatedKeyLength = 1_120
    static let tagLength = 16
    static let fixedPrefixLength = 16
    static let keyIDRange = 8..<16
    static let headerLength = fixedPrefixLength + 2 + encapsulatedKeyLength + 4

    static let paddingBlockLength = 1_024
    static let maximumPlaintextLength = 16 * 1_024 * 1_024
    static let maximumContainerLength = headerLength + maximumPlaintextLength + tagLength

    static let ciphersuite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
    static let hpkeInfoLabel = Data("PassStore sealed share v1".utf8)
    static let signatureContext = Data("PassStore sealed share signature v1".utf8)

    static let fileExtension = "pshare"
    static let armorBeginLine = "-----BEGIN PASSSTORE SHARE-----"
    static let armorEndLine = "-----END PASSSTORE SHARE-----"
    static let armorLineLength = 64

    /// Upper bound on the UTF-8 size of a pasted armoured share, including generous room for
    /// CRLF line breaks, indentation and text around the markers.
    static let maximumArmoredLength: Int = {
        let base64Length = (maximumContainerLength + 2) / 3 * 4
        let lineCount = base64Length / armorLineLength + 1
        return base64Length + lineCount * 8 + 64 * 1_024
    }()

    // MARK: Header

    nonisolated struct Header: Equatable, Sendable {
        let recipientKeyID: Data
        let encapsulatedKey: Data
        let ciphertextLength: Int

        /// Magic through recipient key id: known before encapsulation, so it can go into the
        /// HPKE `info`.
        static func fixedPrefix(recipientKeyID: Data) -> Data {
            var prefix = Data(capacity: SealedShareFormat.fixedPrefixLength)
            prefix.append(SealedShareFormat.magic)
            prefix.append(SealedShareFormat.formatVersion)
            prefix.append(SealedShareFormat.suiteID)
            prefix.shareAppendBigEndian(SealedShareFormat.flags)
            prefix.append(recipientKeyID)
            return prefix
        }

        static func hpkeInfo(recipientKeyID: Data) -> Data {
            var info = SealedShareFormat.hpkeInfoLabel
            info.append(0)
            info.append(fixedPrefix(recipientKeyID: recipientKeyID))
            return info
        }

        var hpkeInfo: Data { Self.hpkeInfo(recipientKeyID: recipientKeyID) }

        /// The exact bytes that precede the ciphertext. Used as AEAD associated data and as
        /// the start of the signed message.
        var serialized: Data {
            var header = Self.fixedPrefix(recipientKeyID: recipientKeyID)
            header.shareAppendBigEndian(UInt16(encapsulatedKey.count))
            header.append(encapsulatedKey)
            header.shareAppendBigEndian(UInt32(ciphertextLength))
            return header
        }
    }

    nonisolated struct Container: Sendable {
        let header: Header
        let ciphertext: Data

        var serialized: Data {
            var data = header.serialized
            data.append(ciphertext)
            return data
        }
    }

    nonisolated enum ParseError: Error {
        case malformed
    }

    /// Strictly parses a binary container. Never allocates in proportion to a declared length
    /// before checking it against the input actually present.
    static func parse(_ input: Data) throws -> Container {
        guard input.count >= headerLength + tagLength,
              input.count <= maximumContainerLength else {
            throw ParseError.malformed
        }
        var reader = ShareByteReader(input)
        guard try reader.read(count: magic.count) == magic,
              try reader.readByte() == formatVersion,
              try reader.readByte() == suiteID,
              try reader.readUInt16() == flags else {
            throw ParseError.malformed
        }
        let keyID = try reader.read(count: keyIDLength)
        guard try reader.readUInt16() == encapsulatedKeyLength else { throw ParseError.malformed }
        let encapsulatedKey = try reader.read(count: encapsulatedKeyLength)
        let ciphertextLength = Int(try reader.readUInt32())
        guard isValidCiphertextLength(ciphertextLength),
              ciphertextLength == reader.remaining else {
            throw ParseError.malformed
        }
        let ciphertext = try reader.read(count: ciphertextLength)
        return Container(
            header: Header(recipientKeyID: keyID, encapsulatedKey: encapsulatedKey, ciphertextLength: ciphertextLength),
            ciphertext: ciphertext
        )
    }

    static func isValidCiphertextLength(_ length: Int) -> Bool {
        let plaintextLength = length - tagLength
        return plaintextLength >= paddingBlockLength
            && plaintextLength <= maximumPlaintextLength
            && plaintextLength % paddingBlockLength == 0
    }

    /// Reads only the clear-text recipient key id, so the UI can say "this share is for a
    /// different key" before attempting to open it. Returns nil for anything that is not a
    /// structurally valid container.
    static func recipientKeyID(of input: Data) -> Data? {
        (try? parse(input))?.header.recipientKeyID
    }

    // MARK: Armour

    static func armor(_ container: Data) -> String {
        let body = container.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "\(armorBeginLine)\n\(body)\n\(armorEndLine)\n"
    }

    /// Extracts the binary container from armoured text. Tolerates text around the markers and
    /// whitespace inside the body; everything else must be strict Base64.
    static func dearmor(_ text: String) throws -> Data {
        guard text.utf8.count <= maximumArmoredLength,
              let begin = text.range(of: armorBeginLine),
              let end = text.range(of: armorEndLine, range: begin.upperBound..<text.endIndex) else {
            throw ParseError.malformed
        }
        var body = String.UnicodeScalarView()
        for scalar in text[begin.upperBound..<end.lowerBound].unicodeScalars {
            switch scalar {
            case " ", "\t", "\r", "\n":
                continue
            case "A"..."Z", "a"..."z", "0"..."9", "+", "/", "=":
                body.append(scalar)
            default:
                throw ParseError.malformed
            }
        }
        guard body.count <= (maximumContainerLength + 2) / 3 * 4,
              let data = Data(base64Encoded: String(body)) else {
            throw ParseError.malformed
        }
        return data
    }

    // MARK: Inner envelope

    nonisolated enum SenderMode: UInt8, Sendable {
        case anonymous = 0
        case signed = 1
    }

    nonisolated struct InnerEnvelope: Sendable {
        static let version: UInt8 = 1
        static let contentTypeSharedSecretsJSON: UInt8 = 1
        static let signatureLength = 3_309

        let senderIdentity: Data?
        let signature: Data?
        let payload: Data

        var senderMode: SenderMode { senderIdentity == nil ? .anonymous : .signed }

        static func unpaddedLength(payloadLength: Int, signed: Bool) -> Int {
            3 + (signed ? SharingPublicIdentity.rawLength + signatureLength : 0) + 4 + payloadLength
        }

        /// The padded plaintext length, or nil if the payload cannot fit in one share.
        static func paddedLength(payloadLength: Int, signed: Bool) -> Int? {
            let unpadded = unpaddedLength(payloadLength: payloadLength, signed: signed)
            let blocks = (unpadded + paddingBlockLength - 1) / paddingBlockLength
            let padded = blocks * paddingBlockLength
            guard payloadLength >= 0, payloadLength <= UInt32.max, padded <= maximumPlaintextLength else { return nil }
            return padded
        }

        /// The bytes covered by the sender's ML-DSA-65 signature.
        static func signedMessage(header: Data, senderIdentity: Data, payload: Data) -> Data {
            var message = Data(capacity: header.count + 3 + senderIdentity.count + 4 + payload.count)
            message.append(header)
            message.append(version)
            message.append(contentTypeSharedSecretsJSON)
            message.append(SenderMode.signed.rawValue)
            message.append(senderIdentity)
            message.shareAppendBigEndian(UInt32(payload.count))
            message.append(payload)
            return message
        }

        func serialized(paddedLength: Int) -> Data {
            var data = Data(capacity: paddedLength)
            data.append(Self.version)
            data.append(Self.contentTypeSharedSecretsJSON)
            data.append(senderMode.rawValue)
            if let senderIdentity, let signature {
                data.append(senderIdentity)
                data.append(signature)
            }
            data.shareAppendBigEndian(UInt32(payload.count))
            data.append(payload)
            data.append(Data(count: paddedLength - data.count))
            return data
        }

        static func parse(_ plaintext: Data) throws -> InnerEnvelope {
            var reader = ShareByteReader(plaintext)
            guard try reader.readByte() == version,
                  try reader.readByte() == contentTypeSharedSecretsJSON,
                  let mode = SenderMode(rawValue: try reader.readByte()) else {
                throw ParseError.malformed
            }
            var senderIdentity: Data?
            var signature: Data?
            if mode == .signed {
                senderIdentity = try reader.read(count: SharingPublicIdentity.rawLength)
                signature = try reader.read(count: signatureLength)
            }
            let payloadLength = Int(try reader.readUInt32())
            guard payloadLength <= reader.remaining,
                  paddedLength(payloadLength: payloadLength, signed: mode == .signed) == plaintext.count else {
                throw ParseError.malformed
            }
            let payload = try reader.read(count: payloadLength)
            guard reader.restIsZero() else { throw ParseError.malformed }
            return InnerEnvelope(senderIdentity: senderIdentity, signature: signature, payload: payload)
        }
    }
}

// MARK: - Public key text

/// Copy-pasteable text form of a `SharingPublicIdentity`.
///
///     passstore-pk1:<base64url, no padding, of: identity bytes ‖ checksum>
///
/// - Identity bytes (3169): suite `0x01` ‖ X-Wing public key (1216) ‖ ML-DSA-65 public
///   key (1952).
/// - Checksum (4): the first 4 bytes of SHA-256(`"PassStore public key checksum v1"` ‖ `0x00`
///   ‖ identity bytes). It catches truncation and typos. It is not an authenticity check:
///   people confirm who a key belongs to by comparing fingerprints.
///
/// Readers ignore all whitespace, so a key that a mail client wrapped still parses. The
/// prefix carries the version: an unknown `passstore-pkN:` is reported as unsupported
/// rather than as a typo.
nonisolated enum SharingPublicKeyText {
    static let prefix = "passstore-pk1:"
    static let checksumLength = 4
    static let checksumLabel = Data("PassStore public key checksum v1".utf8)
    /// Generous bound on pasted text, checked before any decoding.
    static let maximumTextLength = 16 * 1_024

    static func checksum(of identity: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: checksumLabel)
        hasher.update(data: Data([0]))
        hasher.update(data: identity)
        return Data(hasher.finalize().prefix(checksumLength))
    }

    static func encode(_ identity: Data) -> String {
        var body = identity
        body.append(checksum(of: identity))
        return prefix + body.shareBase64URLEncodedString()
    }

    static func decode(_ text: String) throws -> Data {
        guard text.utf8.count <= maximumTextLength else { throw SecretSharingError.invalidPublicKey }
        let compact = String(text.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) })
        guard compact.lowercased().hasPrefix(prefix) else {
            if compact.lowercased().hasPrefix("passstore-pk") { throw SecretSharingError.unsupportedPublicKeyVersion }
            throw SecretSharingError.invalidPublicKey
        }
        guard let body = Data(shareBase64URLEncoded: String(compact.dropFirst(prefix.count))),
              body.count == SharingPublicIdentity.rawLength + checksumLength else {
            throw SecretSharingError.invalidPublicKey
        }
        let identity = Data(body.prefix(SharingPublicIdentity.rawLength))
        guard Data(body.suffix(checksumLength)) == checksum(of: identity) else {
            throw SecretSharingError.publicKeyChecksumMismatch
        }
        return identity
    }
}

// MARK: - Byte helpers

nonisolated struct ShareByteReader {
    private let data: Data
    private var offset = 0

    init(_ data: Data) {
        // Rebase so offsets are always relative to zero, even for a slice.
        self.data = data.startIndex == 0 ? data : Data(data)
    }

    var remaining: Int { data.count - offset }

    mutating func read(count: Int) throws -> Data {
        guard count >= 0, count <= remaining else { throw SealedShareFormat.ParseError.malformed }
        let slice = Data(data[offset..<(offset + count)])
        offset += count
        return slice
    }

    mutating func readByte() throws -> UInt8 {
        guard remaining >= 1 else { throw SealedShareFormat.ParseError.malformed }
        defer { offset += 1 }
        return data[offset]
    }

    mutating func readUInt16() throws -> UInt16 {
        let high = UInt16(try readByte())
        return high << 8 | UInt16(try readByte())
    }

    mutating func readUInt32() throws -> UInt32 {
        let high = UInt32(try readUInt16())
        return high << 16 | UInt32(try readUInt16())
    }

    /// True when every byte from the current offset to the end is zero. Does not stop early,
    /// so the time taken does not depend on where a non-zero byte is.
    func restIsZero() -> Bool {
        var accumulator: UInt8 = 0
        for byte in data[offset...] { accumulator |= byte }
        return accumulator == 0
    }
}

nonisolated extension Data {
    mutating func shareAppendBigEndian(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }

    mutating func shareAppendBigEndian(_ value: UInt32) {
        shareAppendBigEndian(UInt16(truncatingIfNeeded: value >> 16))
        shareAppendBigEndian(UInt16(truncatingIfNeeded: value))
    }

    func shareBase64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Strict unpadded base64url. Rejects padding, the standard alphabet's `+` and `/`, and
    /// any other character.
    init?(shareBase64URLEncoded text: String) {
        guard text.count % 4 != 1,
              text.unicodeScalars.allSatisfy({ scalar in
                  switch scalar {
                  case "A"..."Z", "a"..."z", "0"..."9", "-", "_": true
                  default: false
                  }
              }) else {
            return nil
        }
        var standard = text
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        standard.append(String(repeating: "=", count: (4 - standard.count % 4) % 4))
        guard let data = Data(base64Encoded: standard) else { return nil }
        // Reject non-canonical encodings whose unused low bits are not zero.
        guard data.shareBase64URLEncodedString() == text else { return nil }
        self = data
    }
}
