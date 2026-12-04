import Foundation

/// The fields of a Key Pair item.
///
/// The keys are storage keys, so they are part of the vault format: renaming one would leave
/// every stored Key Pair item with a field this code no longer recognises.
enum KeyPairItemFields {
    static let algorithm = "algorithm"
    static let publicKey = "publicKey"
    static let privateKey = "privateKey"
    static let fingerprint = "fingerprint"
    static let comment = "comment"

    /// Shown in the editor but not typed into. Each one describes the key the item holds, so
    /// editing it by hand could only make it disagree with that key; generating or pasting a
    /// key is how they change.
    static let derivedKeys: Set<String> = [algorithm, fingerprint, comment]

    /// What the Algorithm field says about a pasted key PassStore did not parse. Nothing is
    /// derived from such a key, because anything derived would be a guess.
    static let unparsedAlgorithmTitle = "Imported (not parsed)"

    /// The built-in template. Its id and its field ids are fixed: items point at the template by
    /// id, and fields keep their identity across a type change through them.
    static let template = TemplateDraft(
        id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E08"),
        name: "Key Pair",
        itemType: .keyPair,
        fieldDefinitions: [
            .init(id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E81")!, key: algorithm, label: "Algorithm", kind: .text, isSensitive: false, isCopyable: true, isMaskedByDefault: false, sortOrder: 0),
            .init(id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E82")!, key: publicKey, label: "Public Key", kind: .multiline, isSensitive: false, isCopyable: true, isMaskedByDefault: false, sortOrder: 1),
            .init(id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E83")!, key: privateKey, label: "Private Key", kind: .multiline, isSensitive: true, isCopyable: true, isMaskedByDefault: true, sortOrder: 2),
            .init(id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E84")!, key: fingerprint, label: "Fingerprint", kind: .text, isSensitive: false, isCopyable: true, isMaskedByDefault: false, sortOrder: 3),
            .init(id: UUID(uuidString: "3C1E8B52-9A47-4E2D-8F61-0B7A5D2C9E85")!, key: comment, label: "Comment", kind: .text, isSensitive: false, isCopyable: true, isMaskedByDefault: false, sortOrder: 4),
        ]
    )

    static func definition(for key: String) -> TemplateFieldDraft? {
        template.fieldDefinitions.first { $0.key == key }
    }
}

/// What a Key Pair item's fields hold, as plain values.
struct KeyPairFieldValues: Equatable {
    var algorithm: String
    var publicKey: String
    var privateKey: String
    var fingerprint: String
    /// Nil where the key has nowhere to carry a comment, which removes the field.
    var comment: String?
}

/// What came of pasting a private key into an item.
enum KeyPairImportResult: Equatable {
    /// An unencrypted OpenSSH Ed25519 key, checked from end to end; the public key and
    /// fingerprint are derived from it.
    case parsed(KeyPairFieldValues)
    /// Anything else, kept exactly as pasted with nothing derived from it.
    case unparsed(KeyPairFieldValues)
    /// Nothing worth storing was pasted.
    case empty
}

/// The labels and notes of a key pair just generated: everything about it that is not secret,
/// kept for the editor to show after the key pair itself has been wiped.
struct KeyPairGenerationSummary: Equatable {
    let algorithm: KeyPairAlgorithm
    let privateKeyLabel: String
    let publicKeyLabel: String
    let fingerprintLabel: String
    let formatNotes: [String]
}

/// Which half of a key pair a file holds.
enum KeyPairPart: Equatable {
    case privateKey
    case publicKey
}

/// How a generated or pasted key fills a Key Pair item, and what can be read back from one.
enum KeyPairItemContent {

    // MARK: - Generated keys

    /// The field values for `pair`, which is wiped before this returns.
    ///
    /// This is the one place a generated private key becomes a `String`, and it happens because
    /// the value is about to be stored: the item's fields are strings. Every other rendering of
    /// the private key is zeroed with the key pair.
    static func values(consuming pair: GeneratedKeyPair) -> KeyPairFieldValues {
        defer { pair.wipe() }
        return KeyPairFieldValues(
            algorithm: pair.algorithm.title,
            publicKey: pair.publicKey.text,
            privateKey: pair.privateKey.string(),
            fingerprint: pair.fingerprint,
            comment: pair.algorithm.acceptsComment ? pair.comment : nil
        )
    }

    static func summary(of pair: GeneratedKeyPair) -> KeyPairGenerationSummary {
        KeyPairGenerationSummary(
            algorithm: pair.algorithm,
            privateKeyLabel: pair.privateKey.label,
            publicKeyLabel: pair.publicKey.label,
            fingerprintLabel: pair.fingerprintLabel,
            formatNotes: pair.formatNotes
        )
    }

    // MARK: - Pasted keys

    /// Reads a pasted private key.
    ///
    /// Only an unencrypted OpenSSH Ed25519 key is parsed, with the strict parser that also checks
    /// the key really derives its public half. Everything else — a passphrase-protected key, RSA,
    /// ECDSA, PKCS#8, something that is not a key at all — is kept as pasted and nothing is
    /// derived from it: a public key or fingerprint worked out from a guess at the format would
    /// look exactly as trustworthy as a real one.
    static func importPrivateKey(_ text: String) -> KeyPairImportResult {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .empty }
        guard let parsed = try? OpenSSHKeyFormat.parsePrivateKey(trimmed) else {
            return .unparsed(KeyPairFieldValues(
                algorithm: KeyPairItemFields.unparsedAlgorithmTitle,
                publicKey: "",
                privateKey: text,
                fingerprint: "",
                comment: nil
            ))
        }
        defer { parsed.seed.wipe() }
        let comment = OpenSSHKeyFormat.sanitizedComment(parsed.comment)
        return .parsed(KeyPairFieldValues(
            algorithm: KeyPairAlgorithm.ed25519.title,
            publicKey: OpenSSHKeyFormat.publicKeyLine(ed25519PublicKey: parsed.publicKey, comment: comment),
            // The armour as ssh-keygen writes it: no stray whitespace around it, one newline after.
            privateKey: trimmed + "\n",
            fingerprint: OpenSSHKeyFormat.fingerprint(ed25519PublicKey: parsed.publicKey),
            comment: comment
        ))
    }

    // MARK: - Drafts

    /// Writes `values` into the draft's key pair fields, adding any the draft is missing and
    /// removing the comment where the key cannot carry one. Other fields are left alone.
    static func apply(_ values: KeyPairFieldValues, to draft: inout SecretItemDraft) {
        set(KeyPairItemFields.algorithm, to: values.algorithm, in: &draft)
        set(KeyPairItemFields.publicKey, to: values.publicKey, in: &draft)
        set(KeyPairItemFields.privateKey, to: values.privateKey, in: &draft)
        set(KeyPairItemFields.fingerprint, to: values.fingerprint, in: &draft)
        if let comment = values.comment {
            set(KeyPairItemFields.comment, to: comment, in: &draft)
        } else {
            draft.fieldDrafts.removeAll { $0.key == KeyPairItemFields.comment }
            for index in draft.fieldDrafts.indices {
                draft.fieldDrafts[index].sortOrder = index
            }
        }
    }

    /// True when the draft already holds a private key, so replacing it needs a confirmation.
    static func holdsPrivateKey(_ draft: SecretItemDraft) -> Bool {
        draft.fieldDrafts.contains {
            $0.key == KeyPairItemFields.privateKey
                && !$0.value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    static func value(of key: String, in draft: SecretItemDraft) -> String? {
        draft.fieldDrafts.first { $0.key == key }?.value
    }

    private static func set(_ key: String, to value: String, in draft: inout SecretItemDraft) {
        if let index = draft.fieldDrafts.firstIndex(where: { $0.key == key }) {
            draft.fieldDrafts[index].value = value
            return
        }
        guard let definition = KeyPairItemFields.definition(for: key) else { return }
        draft.fieldDrafts.append(FieldDraft(
            key: definition.key,
            label: definition.label,
            value: value,
            kind: definition.kind,
            isSensitive: definition.isSensitive,
            isCopyable: definition.isCopyable,
            isMasked: definition.isMaskedByDefault,
            sortOrder: draft.fieldDrafts.count
        ))
    }

    // MARK: - Reading an item back

    /// The algorithm a stored Algorithm field names, or nil for a pasted key that was not parsed
    /// and for anything typed by hand.
    static func algorithm(named stored: String) -> KeyPairAlgorithm? {
        let trimmed = stored.trimmingCharacters(in: .whitespacesAndNewlines)
        return KeyPairAlgorithm.allCases.first { $0.title == trimmed }
    }

    /// The encoding the generator puts first, and so the one an item stores.
    static func storedEncoding(of part: KeyPairPart, for algorithm: KeyPairAlgorithm) -> KeyEncoding {
        switch (algorithm, part) {
        case (.ed25519, .privateKey): .openSSHPrivateKey
        case (.ed25519, .publicKey): .openSSHPublicKey
        case (.mlDSA65, .privateKey), (.mlDSA87, .privateKey), (.mlKEM768, .privateKey), (.mlKEM1024, .privateKey): .pkcs8PEM
        case (.mlDSA65, .publicKey), (.mlDSA87, .publicKey), (.mlKEM768, .publicKey), (.mlKEM1024, .publicKey): .subjectPublicKeyInfoPEM
        case (.xWing, .privateKey): .base64Seed
        case (.xWing, .publicKey): .base64RawPublicKey
        }
    }

    /// A file name for saving one half of a key.
    ///
    /// Ed25519 follows the names ssh-keygen uses, so a key saved into `~/.ssh` by hand is where
    /// ssh already looks. The others are named after the algorithm, with the extension their
    /// format suggests.
    static func suggestedFileName(for algorithm: KeyPairAlgorithm?, part: KeyPairPart) -> String {
        guard let algorithm else {
            return part == .privateKey ? "private_key" : "public_key.txt"
        }
        if algorithm == .ed25519 {
            return part == .privateKey ? "id_ed25519" : "id_ed25519.pub"
        }
        let stem = "\(fileStem(for: algorithm))-\(part == .privateKey ? "private" : "public")"
        let fileExtension = storedEncoding(of: part, for: algorithm).suggestedFileExtension
        return fileExtension.isEmpty ? stem : "\(stem).\(fileExtension)"
    }

    private static func fileStem(for algorithm: KeyPairAlgorithm) -> String {
        switch algorithm {
        case .ed25519: "id_ed25519"
        case .mlDSA65: "ml-dsa-65"
        case .mlDSA87: "ml-dsa-87"
        case .mlKEM768: "ml-kem-768"
        case .mlKEM1024: "ml-kem-1024"
        case .xWing: "x-wing"
        }
    }

    /// One line on what kind of key this is, for the detail pane: purpose, defining standard and
    /// post-quantum category.
    static func facts(for algorithm: KeyPairAlgorithm) -> String {
        let strength = algorithm.nistSecurityCategory.map { "NIST post-quantum category \($0)" }
            ?? "Classical"
        return [algorithm.purpose.title, algorithm.standard, strength].joined(separator: " · ")
    }
}
