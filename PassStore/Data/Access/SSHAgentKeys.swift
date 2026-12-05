import Foundation
import SSHAgentCore

/// How a key the SSH agent offers is approved (X6).
nonisolated enum SSHKeyApproval: String, Codable, Sendable, CaseIterable {
    /// Every signature asks: Touch ID or Apple Watch (the password where the fallback is on).
    case everySignature
    /// The prompt may also offer "Allow for 10 minutes in this terminal": at most 50 uses,
    /// bound to the terminal session, the key and the verified host key (or SSHSIG
    /// namespace), ended by lock, sleep and screen lock.
    case tenMinuteWindow
}

/// Which keys the SSH agent offers, and how each one is approved: nothing until the owner opts a
/// key in (X6), in Settings. Keyed by the key's `SHA256:` fingerprint, so replacing the key in
/// an item withdraws it, and the choice stays on this Mac (a vault synced to another Mac offers
/// nothing there until opted in there).
///
/// Kept in `TerminalAccessConsent` (the keychain), not in defaults: another program of the same
/// user could otherwise opt a key in with `defaults write` (#51 review, follow-up 5). Settings
/// also asks for Touch ID or the login password before a key is offered or gets the 10-minute
/// window.
@MainActor
final class SSHAgentKeySettings {
    private let store: any TerminalAccessConsentStoring
    /// Called with a key's fingerprint whenever its setting is written, whatever the change:
    /// the owner of the policy ends that key's windows, so narrowing a key from the 10-minute
    /// window to "every signature" (or no longer offering it) closes what it had opened
    /// (security review of #62, M2).
    var onApprovalChange: (@MainActor (String) -> Void)?

    init(store: any TerminalAccessConsentStoring) {
        self.store = store
    }

    /// `nil`: the key is not offered.
    func approval(forFingerprint fingerprint: String) -> SSHKeyApproval? {
        approvals()[fingerprint]
    }

    /// Every opted-in key's choice, by fingerprint, read once.
    func approvals() -> [String: SSHKeyApproval] {
        store.load().sshKeys
    }

    func setApproval(_ approval: SSHKeyApproval?, forFingerprint fingerprint: String) throws {
        // Even when the write fails: ending windows is always safe.
        defer { onApprovalChange?(fingerprint) }
        try store.update { $0.sshKeys[fingerprint] = approval }
    }
}

/// The keys the vault holds that the SSH agent may offer: the private key of Key Pair items and
/// of Server / SSH items, unencrypted OpenSSH keys of a supported type and size, opted in by
/// fingerprint. Archived and trashed items are never offered. Keys are read from the vault each
/// time and not kept: what is returned for signing lives only for that signature. Listing reads
/// only each key file's unencrypted header (its public key); a private key is decoded only to
/// sign, and only the one whose header matches.
@MainActor
struct SSHAgentKeyring {
    nonisolated struct Key: Sendable {
        let itemID: UUID
        let title: String
        let publicKey: SSHPublicKey
        let approval: SSHKeyApproval
    }

    let vault: any VaultAccessReading
    let settings: SSHAgentKeySettings

    /// A key the agent could offer, and whether it does (`approval == nil`: not offered).
    nonisolated struct AvailableKey: Sendable, Equatable {
        let itemID: UUID
        let title: String
        let publicKey: SSHPublicKey
        let approval: SSHKeyApproval?
    }

    /// Every key the agent could offer, opted in or not, in title order, each public key once.
    /// For Settings.
    func availableKeys() -> [AvailableKey] {
        var seen = Set<[UInt8]>()
        let approvals = settings.approvals()
        return candidates().compactMap { item, text -> AvailableKey? in
            guard let publicKey = Self.publicKey(text), publicKey.isSupportedForSigning,
                  seen.insert(publicKey.blob).inserted
            else { return nil }
            return AvailableKey(
                itemID: item.id, title: item.title, publicKey: publicKey,
                approval: approvals[publicKey.fingerprint]
            )
        }
    }

    /// The offered keys, in title order, each public key once.
    func offeredKeys() -> [Key] {
        availableKeys().compactMap { key in
            key.approval.map { Key(itemID: key.itemID, title: key.title, publicKey: key.publicKey, approval: $0) }
        }
    }

    func offeredKey(for publicKey: SSHPublicKey) -> Key? {
        offeredKeys().first { $0.publicKey == publicKey }
    }

    /// The private key of an offered key, decoded for one signature.
    func privateKey(for publicKey: SSHPublicKey) -> SSHPrivateKey? {
        guard settings.approval(forFingerprint: publicKey.fingerprint) != nil else { return nil }
        for (_, text) in candidates() where Self.publicKey(text) == publicKey {
            if let key = Self.parse(text), key.publicKey == publicKey { return key }
        }
        return nil
    }

    private func candidates() -> [(item: SecretItemEntity, privateKey: String)] {
        guard vault.isUnlocked else { return [] }
        return vault.allItems()
            .filter { item in
                (item.type == .keyPair || item.type == .serverSSH) && !item.isDeleted && !item.isArchived
                    && item.workspace?.isArchived != true
            }
            .sorted { lhs, rhs in
                let order = lhs.title.localizedStandardCompare(rhs.title)
                return order == .orderedSame ? lhs.id.uuidString < rhs.id.uuidString : order == .orderedAscending
            }
            .compactMap { item in
                guard let field = item.fields.first(where: { $0.fieldKey == KeyPairItemFields.privateKey }),
                      !field.plainValue.isEmpty
                else { return nil }
                return (item, field.plainValue)
            }
    }

    /// The public key of an unencrypted OpenSSH key, from the file's header: the private
    /// section is not decoded.
    private static func publicKey(_ text: String) -> SSHPublicKey? {
        guard text.utf8.count <= OpenSSHPrivateKeyParser.maximumInputLength,
              let header = try? OpenSSHPrivateKeyParser.header(armored: text), !header.isEncrypted
        else { return nil }
        return header.publicKey
    }

    /// Unencrypted OpenSSH keys only: a passphrase cannot be asked for in the middle of a
    /// signature.
    private static func parse(_ text: String) -> SSHPrivateKey? {
        guard text.utf8.count <= OpenSSHPrivateKeyParser.maximumInputLength,
              case let .unencrypted(key, _)? = try? OpenSSHPrivateKeyParser.parse(armored: text)
        else { return nil }
        return key
    }
}
