import Foundation

/// What this Mac keeps about format 2 vaults, in its own preferences (design §5.1, §2.5,
/// decisions 8 and 10). Keyed by vaultID, so several vaults and moved vaults stay independent.
///
/// - `vault.v2.seen`: the last version accepted per vault, at most `maximumSeenRecords`, the
///   least recently accepted dropped first. Losing it means the next open is trust on first use.
/// - `vault.v2.touchID`: per vault, at most `maximumTouchIDFlags`, the keyID of the key the
///   Keychain item holds and the slot proof from the password unlock that stored it. The lock
///   screen offers Touch ID only when that keyID equals the file's, so a key changed on another
///   Mac hides the button instead of failing a prompt.
///
/// Nothing here is secret. Anything malformed that is read back is ignored, as if absent.
final class VaultFormatV2LocalState {
    static let seenKey = "vault.v2.seen"
    static let touchIDKey = "vault.v2.touchID"
    static let keyChangeKey = "vault.v2.keyChange"
    static let maximumSeenRecords = 16
    static let maximumTouchIDFlags = 16
    /// Far above 16 records of at most 32 identities; a larger value is not ours.
    private static let maximumStoredBytes = 256 * 1_024

    struct TouchIDFlag: Equatable, Sendable {
        let keyID: Data
        let slotProof: VaultFormatV2.SlotProof?
    }

    private let defaults: UserDefaults

    init(defaults: UserDefaults) {
        self.defaults = defaults
    }

    // MARK: Seen record

    func seenRecord(for vaultID: Data) -> VaultFormatV2SeenRecord? {
        loadSeen()[vaultID.v2LowercaseHex]
    }

    /// Records `header` as the version this Mac now holds. Call only with an authenticated header
    /// that the owner has accepted (`freshness == .accept`, or a prompt answered).
    /// `parentEpoch`: the epoch of the version `header` replaced, when it is not `header`'s own
    /// (the first write under a new key).
    func recordAccepted(_ header: VaultFormatV2.Header, parentEpoch: UInt32? = nil, at date: Date = .now) {
        var records = loadSeen()
        let key = header.vaultID.v2LowercaseHex
        records[key] = VaultFormatV2SeenRecord(accepting: header, at: date, previous: records[key], parentEpoch: parentEpoch)
        while records.count > Self.maximumSeenRecords,
              let oldest = records.min(by: { $0.value.acceptedAt < $1.value.acceptedAt })?.key {
            records.removeValue(forKey: oldest)
        }
        storeSeen(records)
    }

    func removeSeenRecord(for vaultID: Data) {
        var records = loadSeen()
        guard records.removeValue(forKey: vaultID.v2LowercaseHex) != nil else { return }
        storeSeen(records)
    }

    private func loadSeen() -> [String: VaultFormatV2SeenRecord] {
        guard let data = defaults.data(forKey: Self.seenKey),
              data.count <= Self.maximumStoredBytes,
              let decoded = try? JSONDecoder().decode([String: VaultFormatV2SeenRecord].self, from: data) else {
            return [:]
        }
        return decoded.filter { key, record in
            Data(v2LowercaseHex: key)?.count == VaultFormatV2.identifierLength && record.isWellFormed
        }
    }

    private func storeSeen(_ records: [String: VaultFormatV2SeenRecord]) {
        guard !records.isEmpty else {
            defaults.removeObject(forKey: Self.seenKey)
            return
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let data = try? encoder.encode(records) else { return }
        defaults.set(data, forKey: Self.seenKey)
    }

    // MARK: Touch ID flag

    func touchIDFlag(for vaultID: Data) -> TouchIDFlag? {
        guard let value = loadFlags()[vaultID.v2LowercaseHex],
              value.count == VaultFormatV2.identifierLength || value.count == VaultFormatV2.identifierLength + 33 else {
            return nil
        }
        let keyID = Data(value.prefix(VaultFormatV2.identifierLength))
        let proof = VaultFormatV2.SlotProof(bytes: Data(value.dropFirst(VaultFormatV2.identifierLength)))
        return TouchIDFlag(keyID: keyID, slotProof: proof)
    }

    /// True when the Keychain item for this vault holds the key the file names. Compares the
    /// file's **unauthenticated** keyID: a forged one can only hide the button or make the open
    /// fail before any decryption (the key is checked against the file before use).
    func offersTouchID(vaultID: Data, keyID: Data) -> Bool {
        guard let flag = touchIDFlag(for: vaultID) else { return false }
        return VaultFormatV2.constantTimeEquals(flag.keyID, keyID)
    }

    /// - Returns: the vaults whose flags were dropped to stay within `maximumTouchIDFlags`; the
    ///   caller deletes their Keychain items, which no lock screen would offer any more.
    @discardableResult
    func setTouchIDFlag(vaultID: Data, keyID: Data, slotProof: VaultFormatV2.SlotProof?) -> [Data] {
        guard vaultID.count == VaultFormatV2.identifierLength, keyID.count == VaultFormatV2.identifierLength else { return [] }
        var flags = loadFlags()
        var dropped: [Data] = []
        let key = vaultID.v2LowercaseHex
        flags[key] = keyID + (slotProof?.bytes ?? Data())
        // Bounded like the seen record. The flags carry no date, so the vault this Mac accepted
        // least recently goes first (one with no record before any other). That vault then asks
        // for its password, which stores its key and flag again.
        if flags.count > Self.maximumTouchIDFlags {
            let seen = loadSeen()
            let others = flags.keys.filter { $0 != key }.sorted { left, right in
                let leftDate = seen[left]?.acceptedAt ?? .distantPast
                let rightDate = seen[right]?.acceptedAt ?? .distantPast
                return leftDate == rightDate ? left < right : leftDate < rightDate
            }
            for stale in others.prefix(flags.count - Self.maximumTouchIDFlags) {
                flags.removeValue(forKey: stale)
                if let staleID = Data(v2LowercaseHex: stale) { dropped.append(staleID) }
            }
        }
        defaults.set(flags, forKey: Self.touchIDKey)
        return dropped
    }

    func removeTouchIDFlag(for vaultID: Data) {
        var flags = loadFlags()
        guard flags.removeValue(forKey: vaultID.v2LowercaseHex) != nil else { return }
        if flags.isEmpty {
            defaults.removeObject(forKey: Self.touchIDKey)
        } else {
            defaults.set(flags, forKey: Self.touchIDKey)
        }
    }

    private func loadFlags() -> [String: Data] {
        (defaults.dictionary(forKey: Self.touchIDKey) ?? [:]).compactMapValues { $0 as? Data }
    }

    // MARK: Key change journal (design §4 R2)

    /// The rotation this Mac started and has not finished, if any. One at a time.
    var keyChangeJournal: VaultFormatV2KeyChangeJournal? {
        guard let data = defaults.data(forKey: Self.keyChangeKey), data.count <= 1_024,
              let journal = try? JSONDecoder().decode(VaultFormatV2KeyChangeJournal.self, from: data),
              journal.vaultID.count == VaultFormatV2.identifierLength,
              journal.fromKeyID.count == VaultFormatV2.identifierLength,
              journal.toKeyID.count == VaultFormatV2.identifierLength else { return nil }
        return journal
    }

    func beginKeyChange(_ journal: VaultFormatV2KeyChangeJournal) {
        guard let data = try? JSONEncoder().encode(journal) else { return }
        defaults.set(data, forKey: Self.keyChangeKey)
    }

    func endKeyChange(for vaultID: Data) {
        guard keyChangeJournal.map({ $0.vaultID == vaultID }) ?? true else { return }
        defaults.removeObject(forKey: Self.keyChangeKey)
    }

    // MARK: Upgrade declined (design §7.1)

    /// Format 1 vaults whose owner answered "Not Now" to P6, by the vaultID the upgrade would give
    /// them, at most `maximumTouchIDFlags`. Settings › Data still offers the upgrade.
    static let upgradeDeclinedKey = "vault.v2.upgradeDeclined"

    func isUpgradeDeclined(vaultID: Data) -> Bool {
        loadDeclined().contains(vaultID.v2LowercaseHex)
    }

    func declineUpgrade(vaultID: Data) {
        var declined = loadDeclined().filter { $0 != vaultID.v2LowercaseHex }
        declined.append(vaultID.v2LowercaseHex)
        defaults.set(Array(declined.suffix(Self.maximumTouchIDFlags)), forKey: Self.upgradeDeclinedKey)
    }

    private func loadDeclined() -> [String] {
        ((defaults.array(forKey: Self.upgradeDeclinedKey) as? [String]) ?? [])
            .filter { Data(v2LowercaseHex: $0)?.count == VaultFormatV2.identifierLength }
    }

    /// Erase: forgets everything this Mac kept about the vault.
    func forget(vaultID: Data) {
        removeSeenRecord(for: vaultID)
        removeTouchIDFlag(for: vaultID)
        endKeyChange(for: vaultID)
    }
}
