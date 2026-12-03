import CryptoKit
import Foundation
import Testing
@testable import PassStore

struct SecretSharingTests {
    private let service = SecretSharingService()

    // MARK: Round trips

    @Test func anonymousShareRoundTripsToTheRecipient() throws {
        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)

        let opened = try service.open(share.binaryRepresentation, with: recipient)

        #expect(opened.sender == nil)
        #expect(opened.payload.vault.items.map(\.title) == ["Staging Postgres"])
        #expect(opened.payload.vault.items.first?.fields.first?.plainValue == "invented-secret-value")
        #expect(opened.payload.vault.workspaces.map(\.name) == ["Backend"])
        #expect(share.recipientKeyID == recipient.publicIdentity.fingerprint.keyID)
    }

    @Test func signedShareRevealsAVerifiedSender() throws {
        let sender = try service.makeIdentity()
        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: sender)

        let opened = try service.open(share.binaryRepresentation, with: recipient)

        #expect(opened.sender == sender.publicIdentity)
        #expect(opened.sender?.fingerprint == service.fingerprint(of: sender.publicIdentity))
        #expect(opened.payload.vault.items.first?.fields.first?.plainValue == "invented-secret-value")
    }

    @Test func shareDoesNotContainThePlaintextOrTheSender() throws {
        let sender = try service.makeIdentity()
        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: sender)
        let bytes = share.binaryRepresentation

        #expect(bytes.range(of: Data("invented-secret-value".utf8)) == nil)
        #expect(bytes.range(of: Data("Staging Postgres".utf8)) == nil)
        // Sign-then-encrypt: the sender's public key never appears in clear.
        #expect(bytes.range(of: sender.publicIdentity.rawRepresentation.prefix(64)) == nil)
    }

    @Test func sealingTwiceGivesDifferentShares() throws {
        let recipient = try service.makeIdentity()
        let first = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)
        let second = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)
        #expect(first.binaryRepresentation != second.binaryRepresentation)
    }

    @Test func plaintextIsPaddedToWholeKilobytes() throws {
        let recipient = try service.makeIdentity()
        for (length, signed) in [(1, false), (700, false), (3_000, false), (1, true), (3_000, true)] {
            let payload = makePayload(secretValue: String(repeating: "b", count: length))
            let payloadLength = try payload.encoded().count
            let sender = signed ? try service.makeIdentity() : nil
            let share = try service.seal(payload: payload, to: recipient.publicIdentity, signedBy: sender)

            let plaintextLength = share.binaryRepresentation.count - SealedShareFormat.headerLength - SealedShareFormat.tagLength
            let unpadded = SealedShareFormat.InnerEnvelope.unpaddedLength(payloadLength: payloadLength, signed: signed)
            #expect(plaintextLength % SealedShareFormat.paddingBlockLength == 0)
            #expect(plaintextLength >= unpadded)
            #expect(plaintextLength - unpadded < SealedShareFormat.paddingBlockLength)
        }
    }

    // MARK: Wrong recipient

    @Test func wrongRecipientCannotOpen() throws {
        let recipient = try service.makeIdentity()
        let someoneElse = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)

        #expect(service.isAddressed(share.binaryRepresentation, to: recipient.publicIdentity))
        #expect(!service.isAddressed(share.binaryRepresentation, to: someoneElse.publicIdentity))
        #expect(throws: SecretSharingError.cannotOpen) {
            try service.open(share.binaryRepresentation, with: someoneElse)
        }
    }

    @Test func rewritingTheKeyIDToAnotherRecipientStillCannotOpen() throws {
        let recipient = try service.makeIdentity()
        let someoneElse = try service.makeIdentity()
        var bytes = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        bytes.replaceSubrange(SealedShareFormat.keyIDRange, with: someoneElse.publicIdentity.fingerprint.keyID)

        #expect(service.isAddressed(bytes, to: someoneElse.publicIdentity))
        #expect(throws: SecretSharingError.cannotOpen) { try service.open(bytes, with: someoneElse) }
        #expect(throws: SecretSharingError.cannotOpen) { try service.open(bytes, with: recipient) }
    }

    // MARK: Tampering

    @Test func everySingleBitFlipInAnAnonymousShareIsRejected() throws {
        let recipient = try service.makeIdentity()
        let original = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        try expectEveryBitFlipRejected(original, recipient: recipient)
    }

    @Test func everySingleBitFlipInASignedShareIsRejected() throws {
        let sender = try service.makeIdentity()
        let recipient = try service.makeIdentity()
        let original = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: sender).binaryRepresentation
        try expectEveryBitFlipRejected(original, recipient: recipient)
    }

    @Test func everyTruncationIsRejected() throws {
        let recipient = try service.makeIdentity()
        let original = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        for length in 0..<original.count {
            #expect(throws: SecretSharingError.cannotOpen) {
                try service.open(original.prefix(length), with: recipient)
            }
        }
    }

    @Test func trailingDataIsRejected() throws {
        let recipient = try service.makeIdentity()
        let original = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        for extra in [Data([0]), Data([0x42]), Data(count: 16), Data(count: SealedShareFormat.paddingBlockLength)] {
            #expect(throws: SecretSharingError.cannotOpen) {
                try service.open(original + extra, with: recipient)
            }
        }
    }

    @Test func unknownVersionSuiteAndFlagsAreRejected() throws {
        let recipient = try service.makeIdentity()
        let original = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        let mutations: [(Int, UInt8)] = [
            (4, 0), (4, 2), (4, 0xFF), // format version
            (5, 0), (5, 2), (5, 0xFF), // suite
            (6, 0x80), (7, 0x01),      // flags
            (16, 0x00), (17, 0x61)     // encapsulated key length (0x0460)
        ]
        for (offset, value) in mutations {
            var bytes = original
            bytes[offset] = value
            #expect(throws: (any Error).self) { try SealedShareFormat.parse(bytes) }
            #expect(throws: SecretSharingError.cannotOpen) { try service.open(bytes, with: recipient) }
        }
    }

    @Test func authenticatedButMalformedInnerEnvelopesAreRejected() throws {
        let recipient = try service.makeIdentity()
        let payload = try makePayload().encoded()
        let valid = SealedShareFormat.InnerEnvelope(senderIdentity: nil, signature: nil, payload: payload)
        let length = try #require(SealedShareFormat.InnerEnvelope.paddedLength(payloadLength: payload.count, signed: false))
        let plaintext = valid.serialized(paddedLength: length)

        // Control: the hand-sealed share opens.
        #expect(throws: Never.self) {
            try service.open(try sealRaw(plaintext, to: recipient.publicIdentity), with: recipient)
        }

        var mutations: [Data] = []
        for (offset, value) in [(0, UInt8(2)), (1, UInt8(2)), (2, UInt8(2)), (2, UInt8(1))] {
            var bytes = plaintext
            bytes[offset] = value
            mutations.append(bytes)
        }
        var nonZeroPadding = plaintext
        nonZeroPadding[plaintext.count - 1] = 1
        mutations.append(nonZeroPadding)
        var oversizedPayloadLength = plaintext
        oversizedPayloadLength.replaceSubrange(3..<7, with: [0x00, 0x00, 0xFF, 0xFF])
        mutations.append(oversizedPayloadLength)
        // Valid layout, but one padding block more than the payload needs.
        mutations.append(plaintext + Data(count: SealedShareFormat.paddingBlockLength))

        for mutation in mutations {
            #expect(throws: SecretSharingError.cannotOpen) {
                try service.open(try sealRaw(mutation, to: recipient.publicIdentity), with: recipient)
            }
        }
    }

    @Test func aBadSignatureIsRejectedNotDowngradedToAnonymous() throws {
        let sender = try service.makeIdentity()
        let impostor = try service.makeIdentity()
        let recipient = try service.makeIdentity()
        let payload = try makePayload().encoded()
        let length = try #require(SealedShareFormat.InnerEnvelope.paddedLength(payloadLength: payload.count, signed: true))

        // Claims to be `sender`, but signed by `impostor` over the right message shape.
        let signature = try impostor.signingKey.signature(for: Data("not the share".utf8), context: SealedShareFormat.signatureContext)
        let forged = SealedShareFormat.InnerEnvelope(
            senderIdentity: sender.publicIdentity.rawRepresentation,
            signature: signature,
            payload: payload
        )
        #expect(throws: SecretSharingError.cannotOpen) {
            try service.open(try sealRaw(forged.serialized(paddedLength: length), to: recipient.publicIdentity), with: recipient)
        }
    }

    @Test func aSignedShareCannotBeForwardedToSomeoneElse() throws {
        let sender = try service.makeIdentity()
        let firstRecipient = try service.makeIdentity()
        let thirdParty = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: firstRecipient.publicIdentity, signedBy: sender)

        // The first recipient decrypts and re-seals the exact signed inner envelope to a
        // third party. The signature covers the original header, so it no longer verifies.
        let container = try SealedShareFormat.parse(share.binaryRepresentation)
        var context = try HPKE.Recipient(
            privateKey: firstRecipient.decapsulationKey,
            ciphersuite: SealedShareFormat.ciphersuite,
            info: container.header.hpkeInfo,
            encapsulatedKey: container.header.encapsulatedKey
        )
        let innerPlaintext = try context.open(container.ciphertext, authenticating: container.header.serialized)
        let forwarded = try sealRaw(innerPlaintext, to: thirdParty.publicIdentity)

        #expect(throws: SecretSharingError.cannotOpen) { try service.open(forwarded, with: thirdParty) }
    }

    // MARK: Size limits

    @Test func oversizedInputIsRejectedBeforeParsing() throws {
        let recipient = try service.makeIdentity()
        let oversized = Data(count: SealedShareFormat.maximumContainerLength + 1)
        #expect(throws: (any Error).self) { try SealedShareFormat.parse(oversized) }
        #expect(throws: SecretSharingError.cannotOpen) { try service.open(oversized, with: recipient) }

        let oversizedText = String(repeating: "A", count: SealedShareFormat.maximumArmoredLength + 1)
        #expect(throws: (any Error).self) { try SealedShareFormat.dearmor(oversizedText) }

        let hugeKey = SharingPublicKeyText.prefix + String(repeating: "A", count: SharingPublicKeyText.maximumTextLength)
        #expect(throws: SecretSharingError.invalidPublicKey) { try service.parsePublicKey(hugeKey) }
    }

    @Test func declaredLengthsLargerThanTheInputAreRejected() throws {
        let recipient = try service.makeIdentity()
        var bytes = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).binaryRepresentation
        let lengthOffset = SealedShareFormat.headerLength - 4
        for declared in [UInt32(SealedShareFormat.maximumPlaintextLength + 16), UInt32.max, UInt32(bytes.count)] {
            bytes.replaceSubrange(lengthOffset..<(lengthOffset + 4), with: withUnsafeBytes(of: declared.bigEndian, Array.init))
            #expect(throws: (any Error).self) { try SealedShareFormat.parse(bytes) }
        }
    }

    @Test func payloadsOverTheLimitAreRefusedWhenSealing() throws {
        let recipient = try service.makeIdentity()
        let tooLarge = makePayload(secretValue: String(repeating: "x", count: SealedShareFormat.maximumPlaintextLength))
        #expect(throws: SecretSharingError.payloadTooLarge) {
            try service.seal(payload: tooLarge, to: recipient.publicIdentity, signedBy: nil)
        }
    }

    @Test func structuralLimitsApplyToOpenedPayloads() throws {
        let recipient = try service.makeIdentity()
        let fields = (0..<2_001).map { index in
            FieldValueSnapshot(
                id: UUID(), fieldKey: "k\(index)", labelSnapshot: "K", kindRawValue: FieldKind.text.rawValue,
                isSensitive: false, isCopyable: true, isMasked: false, sortOrder: index, plainValue: ""
            )
        }
        let vault = VaultSnapshot(workspaces: [], items: [makeItem(fields: fields)], customTemplates: [])
        let share = try sealRaw(json: RawPayload(version: 1, createdAt: .now, vault: vault), to: recipient.publicIdentity)
        #expect(throws: SecretSharingError.cannotOpen) { try service.open(share, with: recipient) }
    }

    @Test func unknownPayloadVersionIsRejected() throws {
        let recipient = try service.makeIdentity()
        let vault = VaultSnapshot(workspaces: [], items: [makeItem()], customTemplates: [])
        let share = try sealRaw(json: RawPayload(version: 2, createdAt: .now, vault: vault), to: recipient.publicIdentity)
        #expect(throws: SecretSharingError.cannotOpen) { try service.open(share, with: recipient) }
    }

    @Test func shareFileReadIsBounded() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)
        let valid = directory.appendingPathComponent("valid.\(SealedShareFormat.fileExtension)")
        try share.binaryRepresentation.write(to: valid)
        #expect(try SecretSharingService.readShareFile(at: valid) == share.binaryRepresentation)

        let tooLarge = directory.appendingPathComponent("large.\(SealedShareFormat.fileExtension)")
        FileManager.default.createFile(atPath: tooLarge.path, contents: nil)
        let handle = try FileHandle(forWritingTo: tooLarge)
        try handle.truncate(atOffset: UInt64(SealedShareFormat.maximumContainerLength + 1))
        try handle.close()
        #expect(throws: SecretSharingError.cannotOpen) { try SecretSharingService.readShareFile(at: tooLarge) }
    }

    // MARK: Sanitising

    @Test func historyAndLocalReferencesAreNeverShared() throws {
        let recipient = try service.makeIdentity()
        let item = makeItem(
            fields: [makeField(value: "current", previous: [SecretValueVersion(value: "old-invented-value")])],
            history: true
        )
        let source = VaultSnapshot(
            workspaces: [],
            items: [item],
            customTemplates: [],
            masterPasswordHistory: [MasterPasswordChangeEntry(kind: .changed)],
            privateSidebarTagsOrder: ["client-name"],
            privateSidebarEnvironmentsOrder: ["client-env"]
        )

        let sealed = try service.seal(payload: SharedSecretsPayload(sharing: source), to: recipient.publicIdentity, signedBy: nil)
        try expectSanitized(service.open(sealed.binaryRepresentation, with: recipient).payload.vault)

        // A hand-crafted share that skips the sender-side sanitising is cleaned on open too.
        let crafted = try sealRaw(json: RawPayload(version: 1, createdAt: .now, vault: source), to: recipient.publicIdentity)
        try expectSanitized(service.open(crafted, with: recipient).payload.vault)
    }

    // MARK: Armour

    @Test func armoredShareRoundTrips() throws {
        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)
        let text = share.armoredText

        #expect(text.hasPrefix(SealedShareFormat.armorBeginLine + "\n"))
        #expect(text.hasSuffix(SealedShareFormat.armorEndLine + "\n"))
        #expect(text.split(separator: "\n").dropFirst().dropLast().allSatisfy { $0.count <= 64 })
        #expect(try service.open(armoredText: text, with: recipient).payload.vault.items.count == 1)
    }

    @Test func armoredShareSurvivesRewrappingAndSurroundingText() throws {
        let recipient = try service.makeIdentity()
        let share = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil)
        let body = share.binaryRepresentation.base64EncodedString()
        let rewrapped = stride(from: 0, to: body.count, by: 23).map { start -> String in
            let from = body.index(body.startIndex, offsetBy: start)
            let to = body.index(from, offsetBy: min(23, body.count - start))
            return "\t  " + body[from..<to] + "  "
        }.joined(separator: "\r\n")
        let pasted = """

            Here is the share you asked for:

              \(SealedShareFormat.armorBeginLine)
            \(rewrapped)
              \(SealedShareFormat.armorEndLine)

            Thanks!
            """

        #expect(try service.open(armoredText: pasted, with: recipient).payload.vault.items.count == 1)
        #expect(try SealedShareFormat.dearmor(pasted) == share.binaryRepresentation)
    }

    @Test func malformedArmorIsRejected() throws {
        let recipient = try service.makeIdentity()
        let text = try service.seal(payload: makePayload(), to: recipient.publicIdentity, signedBy: nil).armoredText
        let begin = SealedShareFormat.armorBeginLine
        let end = SealedShareFormat.armorEndLine
        let cases = [
            "",
            text.replacingOccurrences(of: begin, with: ""),
            text.replacingOccurrences(of: end, with: ""),
            text.replacingOccurrences(of: "\n", with: "\n*", options: [], range: text.range(of: "\n")),
            text.replacingOccurrences(of: begin + "\n", with: begin + "\nAAAA"),
            end + "\n" + begin
        ]
        for candidate in cases {
            #expect(throws: SecretSharingError.cannotOpen) { try service.open(armoredText: candidate, with: recipient) }
        }
    }

    // MARK: Public keys and fingerprints

    @Test func publicKeyTextRoundTrips() throws {
        let identity = try service.makeIdentity()
        let text = service.publicKeyText(for: identity.publicIdentity)

        #expect(text.hasPrefix("passstore-pk1:"))
        #expect(text.count == 4_245)
        #expect(try service.parsePublicKey(text) == identity.publicIdentity)

        let wrapped = "  \n" + stride(from: 0, to: text.count, by: 76).map { start -> String in
            let from = text.index(text.startIndex, offsetBy: start)
            return String(text[from..<text.index(from, offsetBy: min(76, text.count - start))])
        }.joined(separator: "\r\n ") + "\n\t"
        #expect(try service.parsePublicKey(wrapped) == identity.publicIdentity)
    }

    @Test func publicKeyChecksumCatchesTypos() throws {
        let text = try service.makeIdentity().publicIdentity.text
        let characters = Array(text)
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        // Every position except the last, whose low bits are padding and fail as non-canonical.
        for position in stride(from: SharingPublicKeyText.prefix.count, to: characters.count - 1, by: 7) {
            var typo = characters
            let index = alphabet.firstIndex(of: typo[position])!
            typo[position] = alphabet[(index + 1 + position % 50) % alphabet.count]
            #expect(throws: SecretSharingError.publicKeyChecksumMismatch) {
                try service.parsePublicKey(String(typo))
            }
        }
        var swapped = characters
        swapped.swapAt(100, 101)
        if swapped != characters {
            #expect(throws: SecretSharingError.publicKeyChecksumMismatch) { try service.parsePublicKey(String(swapped)) }
        }
    }

    @Test func malformedPublicKeysAreRejected() throws {
        let text = try service.makeIdentity().publicIdentity.text
        #expect(throws: SecretSharingError.invalidPublicKey) { try service.parsePublicKey("") }
        #expect(throws: SecretSharingError.invalidPublicKey) { try service.parsePublicKey(String(text.dropLast(4))) }
        #expect(throws: SecretSharingError.invalidPublicKey) { try service.parsePublicKey(text + "AAAA") }
        #expect(throws: SecretSharingError.invalidPublicKey) { try service.parsePublicKey(String(text.dropFirst(14))) }
        #expect(throws: SecretSharingError.invalidPublicKey) {
            try service.parsePublicKey(text.replacingOccurrences(of: "-", with: "+"))
        }
        #expect(throws: SecretSharingError.unsupportedPublicKeyVersion) {
            try service.parsePublicKey(text.replacingOccurrences(of: "passstore-pk1:", with: "passstore-pk2:"))
        }
        #expect(throws: SecretSharingError.invalidPublicKey) {
            try SharingPublicIdentity(rawRepresentation: Data(count: SharingPublicIdentity.rawLength))
        }
    }

    @Test func fingerprintIsStableAndReadable() throws {
        let identity = try SharingIdentity(encapsulationSeed: Self.xWingSeed, signingSeed: Self.mlDSASeed)
        let fingerprint = service.fingerprint(of: identity.publicIdentity)

        // Pinned from an independent computation over the OpenSSL-derived public keys.
        #expect(fingerprint.digest == Data(hex: "4611fc8ef2541283b1106c819081f64ac61bdaa562f6180a49f107a1ad92271a"))
        #expect(fingerprint.displayString == "8R8Z S3QJ AG98 7C8G DJ0S 10FP 9B31 QPN5")
        #expect(fingerprint.keyID == Data(hex: "4611fc8ef2541283"))
        #expect(SHA256.hash(data: Data(identity.publicIdentity.text.utf8)).hexString
            == "185b3ad407a69d7f41b5085e7a0f081825b058fb8266670dec5f826f159b5555")

        let reparsed = try service.parsePublicKey(identity.publicIdentity.text)
        #expect(service.fingerprint(of: reparsed) == fingerprint)

        let random = try service.makeIdentity().publicIdentity.fingerprint.displayString
        #expect(random.count == 39)
        #expect(random.split(separator: " ").map(\.count) == Array(repeating: 4, count: 8))
        #expect(random.allSatisfy { "0123456789ABCDEFGHJKMNPQRSTVWXYZ ".contains($0) })
    }

    // MARK: Identity storage

    @Test func identityStorageRoundTrips() throws {
        let identity = try service.makeIdentity()
        let stored = identity.storageRepresentation
        #expect(stored.count == 74)

        let restored = try SharingIdentity(storageRepresentation: stored)
        #expect(restored.publicIdentity == identity.publicIdentity)
        #expect(restored.storageRepresentation == stored)

        let encoded = try JSONEncoder().encode(identity)
        #expect(try JSONDecoder().decode(SharingIdentity.self, from: encoded).publicIdentity == identity.publicIdentity)

        // A restored identity still opens shares sealed to the original.
        let share = try service.seal(payload: makePayload(), to: identity.publicIdentity, signedBy: nil)
        #expect(try service.open(share.binaryRepresentation, with: restored).payload.vault.items.count == 1)
    }

    @Test func damagedIdentityStorageIsRejected() throws {
        let stored = try service.makeIdentity().storageRepresentation
        for index in stored.indices {
            var damaged = stored
            damaged[index] ^= 0x01
            #expect(throws: SecretSharingError.invalidIdentity) { try SharingIdentity(storageRepresentation: damaged) }
        }
        #expect(throws: SecretSharingError.invalidIdentity) { try SharingIdentity(storageRepresentation: stored.dropLast()) }
        #expect(throws: SecretSharingError.invalidIdentity) { try SharingIdentity(storageRepresentation: stored + Data([0])) }
    }

    // MARK: Known-answer tests

    // Independent vectors, generated once outside CryptoKit: ML-KEM-768 and X25519 from
    // OpenSSL 3.5/4.0, the X-Wing seed expansion (SHAKE256) and combiner (SHA3-256 with the
    // X-Wing label) and the RFC 9180 key schedule (HKDF-SHA256) in Python's hashlib/hmac.
    // CryptoKit does not expose deterministic encapsulation, so the vector fixes the
    // ciphertext and checks decapsulation, which is deterministic.

    static let xWingSeed = Data(0..<32)
    static let mlDSASeed = Data(0x80..<0xA0)

    @Test func xWingKeyGenerationMatchesIndependentVector() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Self.xWingSeed, publicKey: nil)
        #expect(key.publicKey.rawRepresentation.count == SharingPublicIdentity.encapsulationKeyLength)
        #expect(SHA256.hash(data: key.publicKey.rawRepresentation).hexString
            == "c9a3565ffde4f72b51661be391ee13e46378d7f06dd5c8bf5af9d2cfb5b8336b")
    }

    @Test func xWingDecapsulationAndHPKEKeyScheduleMatchIndependentVector() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Self.xWingSeed, publicKey: nil)
        let encapsulated = try #require(Data(base64Encoded: Self.xWingCiphertext, options: .ignoreUnknownCharacters))
        #expect(encapsulated.count == SealedShareFormat.encapsulatedKeyLength)

        let sharedSecret = try key.decapsulate(encapsulated)
        #expect(sharedSecret.withUnsafeBytes { Data($0) }
            == Data(hex: "1618c211cfe19549c1b64145ca2b14f1e8fcfe6528ac630b732b482541296995"))

        let info = Data("PassStore X-Wing HPKE KAT".utf8)
        var recipient = try HPKE.Recipient(
            privateKey: key,
            ciphersuite: SealedShareFormat.ciphersuite,
            info: info,
            encapsulatedKey: encapsulated
        )
        let exported = try recipient.exportSecret(context: Data("PassStore KAT export".utf8), outputByteCount: 32)
        #expect(exported.withUnsafeBytes { Data($0) }
            == Data(hex: "3f18d5551492ad432b97282b716c8301c297c8cb3046e2931a31abbe7623a1ba"))

        // AEAD key and base nonce from the independent key schedule: a message sealed with
        // plain AES-GCM under them must open through HPKE.
        let aeadKey = SymmetricKey(data: Data(hex: "a6a11ebf8884cc791b991cf65bf203a7e3de7d2386a1cede63824b2776d15552"))
        let nonce = try AES.GCM.Nonce(data: Data(hex: "a7f145ad3d064fd7793c10b6"))
        let aad = Data("PassStore KAT aad".utf8)
        let message = Data("PassStore KAT message".utf8)
        let sealed = try AES.GCM.seal(message, using: aeadKey, nonce: nonce, authenticating: aad)
        #expect(try recipient.open(sealed.ciphertext + sealed.tag, authenticating: aad) == message)
    }

    @Test func mlDSAKeyGenerationAndVerificationMatchIndependentVector() throws {
        let key = try MLDSA65.PrivateKey(seedRepresentation: Self.mlDSASeed, publicKey: nil)
        #expect(key.publicKey.rawRepresentation.count == SharingPublicIdentity.verifyingKeyLength)
        #expect(SHA256.hash(data: key.publicKey.rawRepresentation).hexString
            == "e00c3ad05e18901d30ebc2c9044f4b0756ae6922ff258d688292e8ead8d4a2d5")

        // Signature made by OpenSSL with the same seed and the context "PassStoreKAT".
        let signature = try #require(Data(base64Encoded: Self.mlDSASignature, options: .ignoreUnknownCharacters))
        #expect(signature.count == SealedShareFormat.InnerEnvelope.signatureLength)
        let message = Data("PassStore ML-DSA-65 KAT message".utf8)
        #expect(key.publicKey.isValidSignature(signature, for: message, context: Data("PassStoreKAT".utf8)))
        #expect(!key.publicKey.isValidSignature(signature, for: message, context: Data("PassStoreKAU".utf8)))
        #expect(!key.publicKey.isValidSignature(signature, for: message))
    }

    // MARK: Helpers

    private func expectEveryBitFlipRejected(_ original: Data, recipient: SharingIdentity) throws {
        var rejected = 0
        var bytes = original
        for index in bytes.indices {
            for bit in 0..<8 {
                bytes[index] ^= 1 << bit
                do {
                    _ = try service.open(bytes, with: recipient)
                    Issue.record("A flip of bit \(bit) in byte \(index) still opened")
                } catch {
                    if error as? SecretSharingError == .cannotOpen { rejected += 1 }
                }
                bytes[index] ^= 1 << bit
            }
        }
        #expect(rejected == original.count * 8)
        #expect(try service.open(bytes, with: recipient).payload.vault.items.count == 1)
    }

    private func sealRaw(_ plaintext: Data, to recipient: SharingPublicIdentity) throws -> Data {
        let keyID = recipient.fingerprint.keyID
        var context = try HPKE.Sender(
            recipientKey: recipient.encapsulationKey,
            ciphersuite: SealedShareFormat.ciphersuite,
            info: SealedShareFormat.Header.hpkeInfo(recipientKeyID: keyID)
        )
        let header = SealedShareFormat.Header(
            recipientKeyID: keyID,
            encapsulatedKey: context.encapsulatedKey,
            ciphertextLength: plaintext.count + SealedShareFormat.tagLength
        )
        let ciphertext = try context.seal(plaintext, authenticating: header.serialized)
        return header.serialized + ciphertext
    }

    private func sealRaw(json: RawPayload, to recipient: SharingPublicIdentity) throws -> Data {
        let payload = try JSONEncoder().encode(json)
        let envelope = SealedShareFormat.InnerEnvelope(senderIdentity: nil, signature: nil, payload: payload)
        let length = try #require(SealedShareFormat.InnerEnvelope.paddedLength(payloadLength: payload.count, signed: false))
        return try sealRaw(envelope.serialized(paddedLength: length), to: recipient)
    }

    private func expectSanitized(_ vault: VaultSnapshot) throws {
        let item = try #require(vault.items.first)
        #expect(item.changeHistory.isEmpty)
        #expect(item.ignoredHealthIssues.isEmpty)
        #expect(item.linkedFile == nil)
        #expect(item.lastAccessedAt == nil)
        #expect(item.deletedAt == nil)
        #expect(item.fields.allSatisfy { $0.previousValues.isEmpty })
        #expect(item.fields.first?.plainValue == "current")
        #expect(vault.masterPasswordHistory.isEmpty)
        #expect(vault.privateSidebarTagsOrder ?? [] == [])
        #expect(vault.privateSidebarEnvironmentsOrder ?? [] == [])
    }

    private struct RawPayload: Encodable {
        let version: Int
        let createdAt: Date
        let vault: VaultSnapshot
    }

    private func makePayload(secretValue: String = "invented-secret-value") -> SharedSecretsPayload {
        let workspaceID = UUID()
        let workspace = WorkspaceSnapshot(
            id: workspaceID,
            name: "Backend",
            icon: "shippingbox",
            colorHex: "#4A7AFF",
            notes: "",
            isArchived: false,
            createdAt: .now,
            updatedAt: .now,
            sortOrder: 0
        )
        let item = makeItem(fields: [makeField(value: secretValue)], workspaceID: workspaceID)
        return SharedSecretsPayload(sharing: VaultSnapshot(workspaces: [workspace], items: [item], customTemplates: []))
    }

    private func makeField(value: String, previous: [SecretValueVersion] = []) -> FieldValueSnapshot {
        FieldValueSnapshot(
            id: UUID(),
            fieldKey: "password",
            labelSnapshot: "Password",
            kindRawValue: FieldKind.secret.rawValue,
            isSensitive: true,
            isCopyable: true,
            isMasked: true,
            sortOrder: 0,
            plainValue: value,
            previousValues: previous
        )
    }

    private func makeItem(
        fields: [FieldValueSnapshot] = [],
        workspaceID: UUID? = nil,
        history: Bool = false
    ) -> SecretItemSnapshot {
        SecretItemSnapshot(
            id: UUID(),
            title: "Staging Postgres",
            typeRawValue: SecretItemType.database.rawValue,
            environmentRawValue: EnvironmentKind.staging.rawValue,
            customEnvironmentName: nil,
            notes: "",
            tagsRawValue: "db",
            isFavorite: false,
            isArchived: false,
            createdAt: .now,
            updatedAt: .now,
            lastAccessedAt: history ? .now : nil,
            deletedAt: history ? .now : nil,
            workspaceID: workspaceID,
            templateID: nil,
            fields: fields,
            changeHistory: history ? [SecretItemChangeEntry(kind: .detailsUpdated)] : [],
            ignoredHealthIssues: history ? [IgnoredHealthIssue(kindRawValue: "weak", fieldKey: "password", valueDigest: "invented")] : [],
            linkedFile: history ? LinkedFileReference(displayPath: "/invented/path/.env") : nil
        )
    }

    // MARK: Vectors

    static let xWingCiphertext = """
    ltbS64ZMICqZH2lV4B/NseuVJwfF4xtPfHC7zubT3SdS4MbTmtIxKGCVpfLMQNmwn0Aua/ia9IIiS6s7kICP3OyP6nFLmiMM
    6K48y709it7A4jOUoepH23dJNjH2L9vsmgoMvtNvH/31BHshVq5E+0rFWYGqi5Cizl7nORrO4ijisrjYSToGO8ArAiBARpxC
    um7GKXs8ScYSPU1uvwTuBL7HukvR6chNGJ2vrAzjhGKhAyr3wzV4i7rGVNtaT+f/rwnRfq326tj9kDBFP/JHqcamc7EmjQXu
    3IDN4+I4m05NCBFDZAK54ZgoDP3+br2tzkwB0b3Oeo6fnDNu4yXg9B696nCDjLzX7EatIbmMZl6rbutuTVANlBIw8ifY0yGm
    rvUc7LrHwFilyPvcCLKJ7aSivohfd9lGDjzYz8VcxwR2eP3OhFqMprbLM8QDGHiPLr7wTLA9KjnDnLs7+Oo89+XssJXYVLpA
    f2R5RrE4UmrWK8We328/R3BB//SJMltx5hJlSoIZcvqqPtTbRx8uQ95wrP4acJoQl7jOGbF0muFZrhm7PCMlDxCzEEimOWEe
    7HOXPdZvuVVvwFK4KGGNzbwXJFIJnkLiQ9aNnpt+2AFElCER8fAYCV854iWmOvm3IMjRQpdL7J/3tU9AakwTdW3r5R4sAjQn
    SO76QaQtUA3kyNnlVCilAQRFviHdBljQ8dXO+PIxhShCji8yYii92chI160N2vGC2u9rTsGLaHuA8LmriWMeYz97x1tUdeoe
    OZ41yeSF+GdCp5pRi6x+ROPDkWMYn8njF6elO/GFzp+bXjQVNyn1Eu07u4AQJ1MQaUJmy56QomjgbE2PmmPjCTn7P1XDSq37
    E1xyYHJwejsKelww54vh+qXTHp2qox4/iKv5MLCUMg5dfTe3KmHGVvWnj1/aydLTZiTM2tU5Co9oAQVHJ+HXYmTxqQcIf2oa
    k4K15esJKpVYLArUYml85QgkVFICmg5IZ6nFcA8/CDrid6xtdCEf0+T57CGnmq4teOMn6LZ2KBf2Fi/Q4348A4KOllmuTTbl
    yIb5q5Ay7KguEXadkB4I5Nk7fD3BlnoJ6KT+mC9evPkRDqhkSIOrxIzBSybFQvRsqpxNbr2JxGRpcz0x/BPEfUlXLqs9Cdjo
    17OBfeavz5u67xp9i59+JVIxlNZGEZnd7B9CQ6W9KcNUa9PH+oc5quz24L7pxe2d7huAolWuDFov4Y7CBTijf7nKnhjlHheU
    zQ5UY1Eqv2o7WDD1JrcDRRTKwojfrKZyNBsZ5RuKLRViSJQx9aBdfS0xDS1BblPEO2xaTTOWoe3Fd6DxpEjII+DuEADl5yDB
    beCnyAWGSp7TeWFE1Y/JJdnQt2/BjxO4gMrw6tlYCtlOBBWZn5cmE+P49noU2TBd3WMUgMzE9lAdA6oRqJ2076BpnofjKLJm
    ZAqnvUNdVqh5pjHu3hv5yY8SAyzerdDnoHk5j8eGuIzIRuyJr4WlGg==
    """

    static let mlDSASignature = """
    Y0h4bmRtpfkFy/d8IM4pEsZ5GiLw6AqggMr4trhlqTeMViB+49Bge69M4ylyshdfXqbRLOrbPL6Is+6vcbgfq1lEudiLJRwn
    qHKMyZTUC3g0vwNzt+ybVTPoYtt09GmiuLekY+R5S47RsusWYWsqVGOY81LGE1Tzfr3QZZS34At3Ll+ptGjqR5JmuFb+iwVt
    ECPOHEgrBFr0W/wYcywjaQ7bBndybyMxa99IT5d6qdVeVn8yOJ7Sy1a4CPQVr/97KV1EoT7x+K1u62VGN0qxyCmLxtR6gGiA
    kvo3T0xIVuvfY4xUtTvlzhytc8oT0MOrxWQj6tRuEkJelM+UTY7pW3SXv/IsXZhFs9CbpUA8pa1u9D1ncb9jAvmEAZEOCOS6
    YfdAUlJM4Foa64IAd1wPOZhcbSCtRfZQSKJCKPcWdmWKNGJibp//2XYFBRzSY8u2QVoRrQwl6TkMllw4dZbvBjCPUjaMmCas
    ZCuF10hrxAc5lLbdKEhcA82k8Vkn9cNoPEP2QEm4Ga6p0Nl9/sSMaOxIlzsMyBqSxSbORTkvN+8YoQ5GR8xF4CQDQ2inkGlp
    CGo/pOQPmNkyb0UbTGIfpV17Iji5xd366hvuFterIUDqm/HFe4DzjKObwscFDsn9DiPoPnsg5Ltb1D1JGTbP7/JxT27Gl/cV
    NxkV9lOWyQbuYYPiqka/ofmwhuRjlCkhTn8OovQiwLlHUoBiz1iA92ZSsgdhif/wibtCR9v7nrSORN8DFxs/zzBE17AqS4gz
    986O1apjI/We/PjDsOJUXjnk7kDF3qCcjoHWw34ZN27XyjK9EWJNJEw9qAahRaBTPYBeR84xw0Hu02FLSzwZXdaK+bYkKaOb
    zpPBBbzr5IPLCtis0yAmg5/dNHN2ivP87lu8smXcjeBq+i6KAVoptT0JKhSMFGSWDdyInfHpaPJ8X7CP9s0KWh74bT710ln8
    8eKC4XMFPLuFRRU7ETmZIJAksEFWWT8u3yf2UJQNsK/eqvgvU1RVPaVN9LsPYMhtmzn6ZMvAw+KjvvrAuYZFj85BU7HuGiXp
    CnSgWHEgkVNXZnkd1HKFKJJ9BP1k4vyLESFjXhXpjWVlz6pdPEYIE+cBR0c1EYgnmoUctWmjdaUP8Z5WbnHVKh5i0WaYfJPu
    X3ugvJd1EnN9y2vztEKIqewNyD0eaLsT5uHlGB2pMOsnEN7zdArX3WOVfVR2CtPuRAvaYgxft0XqAex+57e3Lcb9oZIkrAk4
    efd9Fmpk2Ev6crXATBPSS8y/9ploY9lUH98FOZio4ADIX0S7FafH/Kou9FXr0wDJo9QKLXFs+MRKT4FL+La/+9Ol9R5HyYsi
    k2so1AKZw6RjFNlfW8NL0WW9Eqo3rRQcnnqcRawhRuE/6LqLZjZrjXzCLE0OpM11wzkTXB5AgHjVmH23WaEE/3jT8aB2nbuY
    etMYQABMSsh11zowlLa1pd2OBwHDNauHWStZILEM89RbqdHL5efkcuTfXJmeEFGEo5BfTIEkFDUZ7SyGlIOYYFMJHhjOcVOH
    1K3vUgstZ/64qxd6sUCX0MGoI/qjcKHUs/bcz1vx+9lQvGMKnsxHo85FHRox27fG9FT+VPBEHA2UjBGUSV0NsVM6O1DS1FPB
    pQ0/p5NHN4Kn74MmmlsWf59ieyq+H5MZYQq8Zq459A/8JLPxxxFZ6Xw5VlQJrIY6J1n4uJaofIiNrh3wfPCLn14q0MKJaNl5
    UPRpi0nti7FhJ6+6sCaD+1VLrbYs0TqFK8lFHuCPhu9moM9lD1DSbFqr4rmJnQf11zc5qUOp6M4YVfWTQVMuP/7i3Q7Xf51H
    rWZhFJNJrwGzSl79wZFGLw0/0GboBZjKGSax9aBs8tjKfZ3l+mJOLTviTyDMOj//lKYgnhnt0HZZ8O/y59TARcqTFJ9yMJvo
    yaJwNGgnrpOfnS0yF6q0MosSI4brJXmKqZOLJNfddJBzVe6qSVhxmTkenVdC6SE8wWyIlPslLngIQnwwRctV9CG3YC0GNK1o
    NF1AwiM5XkX23jSNRZYML5TpJOzU3UbQc9G9qxRuyDlAi++3kRr9sb1r1ZykNNDLCrvyHo5lyYmzokugxO30wplD7Yamj6Wg
    Y9HbwrPkDhz+Cly9gJECwRI0vvuR+LsDnJv2KxssUqOnIV78lI20evigKUsaG+I/VnKsNAItXH7FBXY5qgtQ01anTRQPNNy4
    /jGKazeGCk3B7JlDNngVYboDDrrfea0ZlBfGnNzg9R1NOl24f6NP9PvIhME9MWIWRIgSX9Y8BqC+crvYtP+d7pbCTAnNEDhn
    j4YhENZn9RhB59pgYGgSzH4khQhAkGKTgDti754BjE3QkgyA5lkjzppcQKqhv1CHiQHrBE1E7Tyf2G9e+3FGtvAZhrpy3/ln
    LkHI9dlRdN3tRWS3oruH6+lkbmPFYVC1meG/lkOAwPg8Sv+D2BNDphVKylS++0lBvYzi8eh1wLDjg0MCa4KtdcK8e/WYt3Jx
    e6deXYcz15GUazgXV4k20QzqfKMD4/5LWxm3r/MIFBENDHXgvIyAr6ECOjw8fRx9TKzWRmhLuP7bgHy0xJQbalWSQeJJQoQu
    7G8ZhvOWOkEAXTuk66wrBRUuc9Bx4g8HQmZHaXg44PziTCitIUWT2dKE2ZpfQc5Z4RJR1XrDiElAAhAWxA/AmQm6LiUpolLk
    a9zljUQRsmDFkESx4uuarbfI6GNy1u/5RkHZ4f8tJgyZG8RzpD/xz7FfTPrDZ1HYCG8h6t8MMNrjQ6mZxT1fitE3FqA2wAZ7
    m/F3UIB5yKXkQa/xJK/RJMOXr41rtkWaPY0UQRD8xSZYosuCdIBLNeQImWlnWfbzlzUupH1/cMyQH+sGfdvQ5MOU8L9D1dL+
    l6XgM57MwG5HzyoNa/UDSX/QdCVlKlH48+Ycq5xmd/05uhUtAvzHpgUsF0uE5u2Ol6AgoYj0dpVIN25FcaJpLOVqJmySvN0w
    WOvEvneRJDdURtn+mnfXvFGAli2L8UUSynJFM3W5669UJ0tPVkD+VFXyLzpGbl0rir45aK4IiFGWYIjKAaRzsBNw5yODOgVD
    71Gz4Qaxap/g2JwLmeJ+slohNS/FOmyTGUQDjqaChlsqUu7j1suNUN9nXqAJFhf7To/Q8gAvL0myszSvT8qI77D4V/uhYPpF
    xDDFT9uc1JprNVwQ6+zavMwVAhgp59LXkRz8St9bWZMRqPa0ctNoUF+2qV/7eY1XGZ1tGJ0TjBCiIi7WqiQARMzkc/d9sSIc
    E6KHjwFJkC/gvu7UcqeYyM5QzpCfV+R2Sm8IA0FmhPCwifjdgHRMn7QmV25wWmkl0wMkpGe15vpW8VP+wryYEO+cxaUAG9IZ
    Wyfg1w9J6S8sqiGuyM2BU9+ixCt8a0AyWE/KZK+HK/Z8sM9+5pvRXW9MPM2LOrnxSyIWqlfzU6aooXHA9TeiWNz4RXfyy46t
    xA6Oj0mcuhtUyy3+MhPlsAVSF3IcIgXtpg9tnkPEmPCVdc1lxKxTwE7etvrlNp0OjggpkKQrAC4DRkkQY1lzz4hU0Mt4REmH
    seeWdxf5l3i9wLDg/oost40RceHdL1zzHjQ+VHXOm/xTkjnhcXLGFoqD+1S7CNYyRDmuXP4oRn04l+usten6N/4aPIZTO2RV
    nGhvcMC5jHW3KilH1zbFsBuqQScOwX+IWSrU7B+Xv8JH0F/lONwekBSKU0Ykh9+l/20vV4iTxYDrDmYZgLekxyqnHBmal1gx
    HTROdkad7hRB8VMi2LWtL5xbq/sCgGBd1khsmgbCsdhmzOs4Mk3DdmDESdIfInkifnQB4h0ztT6lJwjReYW7DpPRSdHsE0Dy
    +p3jM6hhsBYrve64/RQtOAN8xZrgEHPS2lDOVBCE3gxOfCr1/jFs2kuw+qTS20QhscCV+DX6ObvC+bjvEA3iShoiS1O0vK0r
    j7Ie3F3nmVSENDCJTXFou8DqRKR4F5Oljlr1tpK75U8nXIOnKnZos1e5Mg4u3SbLhCx3bPxKWfSW3fJ5s0HvhIJaetJXr5ia
    DeLax3FVvVpGhzpuD2EvfEzdYGwz7Vxmajw9niaGX87J4EQMAHYzu4DUCZ0k8CQSM0NSOdX85mw56T83AyT/fHppPBSlOE4H
    dnffGy62XfgcSlbFpip1Ag5GeG3SjkykYuFjRJMcgHTsU9PdOiBhb7z1ExSqGeT51TrNEeXaa0Q8vqu8HrIldTWjri8TyweR
    P/Q2It/kYC9fjqco5Frnz7w8RjgO3Ut6KzWQVYDALNQVMrYO6aJm31t75n6xd1dFrsDtDI9A7Uwz3wo1BNg5WWNv168lrHxu
    vc3whjT6qqwrYHl9kC1fbm+Tu0VJoqi7yeMfJoGfo7HR3O/yFWKatdTrSIqoyOoAAAAAAAAAAAAAAAAAAAAABQsSHCIn
    """
}

private extension Data {
    init(hex: String) {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16)!)
            index = next
        }
        self.init(bytes)
    }
}

private extension Digest {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
