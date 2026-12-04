import Foundation

/// Someone this vault can share with: a name the owner chose and the public key they pasted or
/// opened. Kept inside the encrypted vault, never in UserDefaults or the Keychain.
nonisolated struct SharingContact: Codable, Identifiable, Hashable, Sendable {
    static let maximumNameLength = 200

    let id: UUID
    var name: String
    /// The `passstore-pk1:` text exactly as `SharingPublicIdentity.text` writes it.
    let publicKeyText: String
    /// `SharingFingerprint.displayString` of that key, kept so lists do not re-parse every key.
    let fingerprint: String
    /// Set only by an explicit "Mark as Verified", after comparing the fingerprint with the person.
    var isVerified: Bool
    let addedAt: Date

    init(
        id: UUID = UUID(),
        name: String,
        publicKey: SharingPublicIdentity,
        isVerified: Bool = false,
        addedAt: Date = .now
    ) {
        self.id = id
        self.name = name
        publicKeyText = publicKey.text
        fingerprint = publicKey.fingerprint.displayString
        self.isVerified = isVerified
        self.addedAt = addedAt
    }

    private enum CodingKeys: String, CodingKey {
        case id
        case name
        case publicKeyText = "publicKey"
        case fingerprint
        case isVerified = "verified"
        case addedAt
    }
}

/// Everything sharing keeps in the vault: this vault's own identity and its contacts.
///
/// Stored as the optional `sharing` key of `VaultSnapshot`. A vault that never used sharing has
/// no such key at all, so it is written byte for byte as before. PassStore 1.4.x and earlier do
/// not know the key: they decode the vault without it and drop it on their next save.
nonisolated struct VaultSharingState: Codable, Sendable {
    static let maximumContacts = 1_000
    /// One entry per item at most, so the same bound as items in a vault.
    static let maximumItemOrigins = 100_000

    /// Created lazily, the first time the owner looks at their sharing key or shares or opens
    /// something.
    var identity: SharingIdentity?
    var contacts: [SharingContact]
    /// Which signed sender each item received in a share came from: item id → the sender's
    /// fingerprint (`SharingFingerprint.displayString`). Written only by share imports. An
    /// in-place update from a share is allowed only when its verified sender is the one recorded
    /// here, so a contact cannot overwrite an item that came from somebody else.
    var itemOrigins: [UUID: String]

    init(identity: SharingIdentity? = nil, contacts: [SharingContact] = [], itemOrigins: [UUID: String] = [:]) {
        self.identity = identity
        self.contacts = contacts
        self.itemOrigins = itemOrigins
    }

    var isEmpty: Bool { identity == nil && contacts.isEmpty && itemOrigins.isEmpty }

    private enum CodingKeys: String, CodingKey {
        case identity
        case contacts
        case itemOrigins
    }

    /// Tolerant on purpose: this sits inside the vault snapshot, and a damaged identity or one
    /// malformed contact must never stop the whole vault from opening. Contacts whose key no
    /// longer parses are dropped, and every fingerprint is recomputed from the key itself.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        identity = try? container.decodeIfPresent(SharingIdentity.self, forKey: .identity)
        let stored = (try? container.decodeIfPresent([LossyContact].self, forKey: .contacts)) ?? []
        var decoded: [SharingContact] = []
        for raw in stored.lazy.compactMap(\.value) where decoded.count < Self.maximumContacts {
            guard let key = try? SharingPublicIdentity(text: raw.publicKeyText) else { continue }
            decoded.append(SharingContact(
                id: raw.id,
                name: String(raw.name.prefix(SharingContact.maximumNameLength)),
                publicKey: key,
                isVerified: raw.isVerified,
                addedAt: raw.addedAt
            ))
        }
        contacts = decoded
        // String keys, so it encodes as a JSON object rather than an array of pairs.
        let origins = (try? container.decodeIfPresent([String: String].self, forKey: .itemOrigins)) ?? [:]
        var decodedOrigins: [UUID: String] = [:]
        for (key, fingerprint) in origins where decodedOrigins.count < Self.maximumItemOrigins {
            guard let id = UUID(uuidString: key), fingerprint.utf8.count <= 64 else { continue }
            decodedOrigins[id] = fingerprint
        }
        itemOrigins = decodedOrigins
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(identity, forKey: .identity)
        try container.encode(contacts, forKey: .contacts)
        if !itemOrigins.isEmpty {
            try container.encode(
                Dictionary(uniqueKeysWithValues: itemOrigins.map { ($0.key.uuidString, $0.value) }),
                forKey: .itemOrigins
            )
        }
    }

    /// Decodes one contact without ever failing the list it is in.
    private struct LossyContact: Decodable {
        let value: SharingContact?

        init(from decoder: Decoder) throws {
            value = try? SharingContact(from: decoder)
        }
    }
}
