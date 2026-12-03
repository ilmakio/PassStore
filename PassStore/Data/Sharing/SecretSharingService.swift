import CryptoKit
import Darwin
import Foundation

/// A share ready to send: the `.pshare` file bytes, or the same bytes armoured for pasting.
nonisolated struct SealedShare: Equatable, Sendable {
    let binaryRepresentation: Data

    var armoredText: String { SealedShareFormat.armor(binaryRepresentation) }
    var recipientKeyID: Data { Data(binaryRepresentation[SealedShareFormat.keyIDRange]) }
}

/// The result of opening a share.
nonisolated struct OpenedShare: Sendable {
    let payload: SharedSecretsPayload
    /// The sender's identity, present only when the share was signed and the signature
    /// verified. Nil means the share is anonymous: it was encrypted to you, but anyone who
    /// has your public key could have made it. Compare `sender.fingerprint` against the one
    /// your contact reads to you.
    let sender: SharingPublicIdentity?
}

/// The API the sharing UI calls. See `SealedShareFormat` for the wire format.
nonisolated protocol SecretSharing: Sendable {
    func makeIdentity() throws -> SharingIdentity
    func publicKeyText(for identity: SharingPublicIdentity) -> String
    func fingerprint(of identity: SharingPublicIdentity) -> SharingFingerprint
    func parsePublicKey(_ text: String) throws -> SharingPublicIdentity
    func seal(payload: SharedSecretsPayload, to recipient: SharingPublicIdentity, signedBy sender: SharingIdentity?) throws -> SealedShare
    func open(_ share: Data, with identity: SharingIdentity) throws -> OpenedShare
    func open(armoredText: String, with identity: SharingIdentity) throws -> OpenedShare
}

nonisolated struct SecretSharingService: SecretSharing {
    init() {}

    // MARK: Identity

    func makeIdentity() throws -> SharingIdentity {
        try SharingIdentity.generate()
    }

    func publicKeyText(for identity: SharingPublicIdentity) -> String {
        identity.text
    }

    func fingerprint(of identity: SharingPublicIdentity) -> SharingFingerprint {
        identity.fingerprint
    }

    func parsePublicKey(_ text: String) throws -> SharingPublicIdentity {
        try SharingPublicIdentity(text: text)
    }

    /// True when the share is structurally valid and addressed to `identity`. This reads only
    /// the clear-text header; it says nothing about whether the share will open.
    func isAddressed(_ share: Data, to identity: SharingPublicIdentity) -> Bool {
        SealedShareFormat.recipientKeyID(of: share) == identity.fingerprint.keyID
    }

    // MARK: Seal

    /// Encrypts `payload` so only `recipient` can open it. With `sender`, the share also
    /// carries the sender's public identity and an ML-DSA-65 signature, so the recipient
    /// sees who it is from.
    func seal(
        payload: SharedSecretsPayload,
        to recipient: SharingPublicIdentity,
        signedBy sender: SharingIdentity? = nil
    ) throws -> SealedShare {
        var payloadBytes: Data
        do {
            payloadBytes = try payload.encoded()
        } catch VaultCryptoError.vaultContentsTooLarge {
            throw SecretSharingError.payloadTooLarge
        } catch {
            throw SecretSharingError.sealingFailed
        }
        defer { Self.overwrite(&payloadBytes) }

        guard let plaintextLength = SealedShareFormat.InnerEnvelope.paddedLength(
            payloadLength: payloadBytes.count,
            signed: sender != nil
        ) else {
            throw SecretSharingError.payloadTooLarge
        }

        do {
            let keyID = recipient.fingerprint.keyID
            var context = try HPKE.Sender(
                recipientKey: recipient.encapsulationKey,
                ciphersuite: SealedShareFormat.ciphersuite,
                info: SealedShareFormat.Header.hpkeInfo(recipientKeyID: keyID)
            )
            guard context.encapsulatedKey.count == SealedShareFormat.encapsulatedKeyLength else {
                throw SecretSharingError.sealingFailed
            }
            let header = SealedShareFormat.Header(
                recipientKeyID: keyID,
                encapsulatedKey: context.encapsulatedKey,
                ciphertextLength: plaintextLength + SealedShareFormat.tagLength
            )
            let headerBytes = header.serialized

            var envelope = SealedShareFormat.InnerEnvelope(senderIdentity: nil, signature: nil, payload: payloadBytes)
            if let sender {
                let senderIdentity = sender.publicIdentity.rawRepresentation
                let message = SealedShareFormat.InnerEnvelope.signedMessage(
                    header: headerBytes,
                    senderIdentity: senderIdentity,
                    payload: payloadBytes
                )
                let signature = try sender.signingKey.signature(for: message, context: SealedShareFormat.signatureContext)
                guard signature.count == SealedShareFormat.InnerEnvelope.signatureLength else {
                    throw SecretSharingError.sealingFailed
                }
                envelope = SealedShareFormat.InnerEnvelope(senderIdentity: senderIdentity, signature: signature, payload: payloadBytes)
            }

            var plaintext = envelope.serialized(paddedLength: plaintextLength)
            defer { Self.overwrite(&plaintext) }
            let ciphertext = try context.seal(plaintext, authenticating: headerBytes)
            guard ciphertext.count == header.ciphertextLength else {
                throw SecretSharingError.sealingFailed
            }
            return SealedShare(
                binaryRepresentation: SealedShareFormat.Container(header: header, ciphertext: ciphertext).serialized
            )
        } catch let error as SecretSharingError {
            throw error
        } catch {
            throw SecretSharingError.sealingFailed
        }
    }

    // MARK: Open

    /// Opens a binary share. Every failure is `SecretSharingError.cannotOpen`.
    func open(_ share: Data, with identity: SharingIdentity) throws -> OpenedShare {
        do {
            return try openUnchecked(share, with: identity)
        } catch {
            throw SecretSharingError.cannotOpen
        }
    }

    /// Opens an armoured share pasted as text. Every failure is `SecretSharingError.cannotOpen`.
    func open(armoredText: String, with identity: SharingIdentity) throws -> OpenedShare {
        do {
            return try openUnchecked(SealedShareFormat.dearmor(armoredText), with: identity)
        } catch {
            throw SecretSharingError.cannotOpen
        }
    }

    private func openUnchecked(_ share: Data, with identity: SharingIdentity) throws -> OpenedShare {
        let container = try SealedShareFormat.parse(share)
        let header = container.header
        // The key id is public, so checking it first leaks nothing and saves a decapsulation.
        guard header.recipientKeyID == identity.publicIdentity.fingerprint.keyID else {
            throw SecretSharingError.cannotOpen
        }
        var context = try HPKE.Recipient(
            privateKey: identity.decapsulationKey,
            ciphersuite: SealedShareFormat.ciphersuite,
            info: header.hpkeInfo,
            encapsulatedKey: header.encapsulatedKey
        )
        let headerBytes = header.serialized
        var plaintext = try context.open(container.ciphertext, authenticating: headerBytes)
        defer { Self.overwrite(&plaintext) }

        var envelope = try SealedShareFormat.InnerEnvelope.parse(plaintext)
        defer { Self.overwrite(&envelope) }
        var sender: SharingPublicIdentity?
        if let senderIdentity = envelope.senderIdentity, let signature = envelope.signature {
            let senderKey = try SharingPublicIdentity(rawRepresentation: senderIdentity)
            let message = SealedShareFormat.InnerEnvelope.signedMessage(
                header: headerBytes,
                senderIdentity: senderIdentity,
                payload: envelope.payload
            )
            guard senderKey.verifyingKey.isValidSignature(signature, for: message, context: SealedShareFormat.signatureContext) else {
                throw SecretSharingError.cannotOpen
            }
            sender = senderKey
        }
        let payload = try SharedSecretsPayload.decode(envelope.payload)
        return OpenedShare(payload: payload, sender: sender)
    }

    // MARK: Files

    /// Reads a `.pshare` file without ever reading more than the largest valid share.
    static func readShareFile(at url: URL) throws -> Data {
        let gotAccess = url.startAccessingSecurityScopedResource()
        defer { if gotAccess { url.stopAccessingSecurityScopedResource() } }
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let data = try handle.read(upToCount: SealedShareFormat.maximumContainerLength + 1) ?? Data()
            guard data.count <= SealedShareFormat.maximumContainerLength else {
                throw SecretSharingError.cannotOpen
            }
            return data
        } catch {
            throw SecretSharingError.cannotOpen
        }
    }

    // MARK: Hygiene

    /// Best-effort wipe of a buffer that held plaintext secrets.
    private static func overwrite(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset(base, 0, buffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    private static func overwrite(_ envelope: inout SealedShareFormat.InnerEnvelope) {
        var payload = envelope.payload
        envelope = SealedShareFormat.InnerEnvelope(senderIdentity: nil, signature: nil, payload: Data())
        overwrite(&payload)
    }
}
