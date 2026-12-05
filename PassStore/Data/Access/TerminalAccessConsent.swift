import Foundation
import Security

/// The two features that register PassStore Agent with launchd.
nonisolated enum TerminalAccessFeature: String, Codable, Sendable, CaseIterable {
    case terminalAccess
    case sshAgent
}

/// What the owner confirmed inside PassStore: which features may run, and which SSH keys the
/// agent offers and how.
///
/// The feature flags (`labs.terminalAccess`, `labs.sshAgent`) live in the app's defaults, which
/// any process of the same user can write with `defaults write`. A flag alone therefore never
/// registers a LaunchAgent (#48 review, F7): the feature also needs its confirmation here,
/// which only Settings writes, after the owner said yes in the app. For the same reason the
/// per-key SSH choices live here, not in defaults (#51 review, follow-up 5).
nonisolated struct TerminalAccessConsent: Codable, Equatable, Sendable {
    var confirmedFeatures: Set<TerminalAccessFeature> = []
    /// Keyed by the key's `SHA256:` fingerprint. No entry: the key is not offered.
    var sshKeys: [String: SSHKeyApproval] = [:]
    /// Approvals may fall back to the Mac's login password when Touch ID or an Apple Watch
    /// cannot be used (a desktop Mac without a Touch ID keyboard, a closed lid). Kept here, not
    /// in defaults, for the same reason as the rest: turning it on widens who can approve, so
    /// Settings asks for Touch ID or the password first.
    var allowsPasswordFallback = true

    init(confirmedFeatures: Set<TerminalAccessFeature> = [], sshKeys: [String: SSHKeyApproval] = [:], allowsPasswordFallback: Bool = true) {
        self.confirmedFeatures = confirmedFeatures
        self.sshKeys = sshKeys
        self.allowsPasswordFallback = allowsPasswordFallback
    }

    /// What decisions use when the record exists but cannot be read: nothing confirmed, no
    /// key offered, and no password fallback. A missing record is the documented first-run
    /// default instead (`TerminalAccessConsent()`, fallback on); only a read error fails closed
    /// here (security review of #62, Low 1).
    static let unreadable = TerminalAccessConsent(allowsPasswordFallback: false)

    func isConfirmed(_ feature: TerminalAccessFeature) -> Bool {
        confirmedFeatures.contains(feature)
    }

    private enum CodingKeys: String, CodingKey {
        case confirmedFeatures, sshKeys, allowsPasswordFallback
    }

    /// Tolerant of what a later version may write: an unknown feature or approval drops that
    /// one entry (fail closed: not confirmed, not offered), never the whole record.
    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let features = try container.decodeIfPresent([String].self, forKey: .confirmedFeatures) ?? []
        confirmedFeatures = Set(features.compactMap(TerminalAccessFeature.init(rawValue:)))
        let keys = try container.decodeIfPresent([String: String].self, forKey: .sshKeys) ?? [:]
        sshKeys = keys.compactMapValues(SSHKeyApproval.init(rawValue:))
        allowsPasswordFallback = try container.decodeIfPresent(Bool.self, forKey: .allowsPasswordFallback) ?? true
    }
}

/// Where `TerminalAccessConsent` is kept.
///
/// `read` tells a missing record (an empty consent) from one that cannot be read; `load` fails
/// closed (anything unreadable is `TerminalAccessConsent.unreadable`: nothing confirmed, no key
/// offered, no password fallback) and is what decisions use. Changes go through `update`, which never overwrites a record it could
/// not read.
@MainActor
protocol TerminalAccessConsentStoring: AnyObject {
    func read() throws -> TerminalAccessConsent
    func save(_ consent: TerminalAccessConsent) throws
    /// Removes the record (Erase Vault): afterwards `read` returns an empty consent.
    func erase() throws
}

extension TerminalAccessConsentStoring {
    func load() -> TerminalAccessConsent {
        (try? read()) ?? .unreadable
    }

    func update(_ change: (inout TerminalAccessConsent) -> Void) throws {
        var consent = try read()
        change(&consent)
        try save(consent)
    }
}

nonisolated enum TerminalAccessConsentError: LocalizedError, Equatable {
    case keychain(OSStatus)
    /// The record is there but is not one this version can read.
    case unreadable

    var errorDescription: String? {
        switch self {
        case let .keychain(status) where status == errSecMissingEntitlement:
            "This build of PassStore cannot keep the confirmation: it needs a signed build."
        case let .keychain(status):
            "PassStore could not use the confirmation in the keychain (error \(status))."
        case .unreadable:
            "PassStore could not read the confirmation in the keychain. Erase Vault removes it."
        }
    }
}

/// One item in the data protection keychain, in PassStore's own access group: other programs
/// of the same user can neither read nor write it, unlike the app's defaults. Never synced,
/// never migrated to another Mac.
@MainActor
final class KeychainTerminalAccessConsentStore: TerminalAccessConsentStoring {
    private let service: String
    private let account: String

    init(service: String = "app.makio.PassStore.terminal-access", account: String = "consent") {
        self.service = service
        self.account = account
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    func read() throws -> TerminalAccessConsent {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return TerminalAccessConsent() }
        guard status == errSecSuccess else { throw TerminalAccessConsentError.keychain(status) }
        guard let data = result as? Data else { throw TerminalAccessConsentError.unreadable }
        return try Self.decode(data)
    }

    /// The record's bytes, read tolerantly (`TerminalAccessConsent.init(from:)`).
    nonisolated static func decode(_ data: Data) throws(TerminalAccessConsentError) -> TerminalAccessConsent {
        do {
            return try JSONDecoder().decode(TerminalAccessConsent.self, from: data)
        } catch {
            throw .unreadable
        }
    }

    func erase() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw TerminalAccessConsentError.keychain(status) }
    }

    func save(_ consent: TerminalAccessConsent) throws {
        let data = try JSONEncoder().encode(consent)
        let update: [String: Any] = [kSecValueData as String: data]
        var status = SecItemUpdate(baseQuery as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = baseQuery
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            add[kSecAttrSynchronizable as String] = false
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw TerminalAccessConsentError.keychain(status) }
    }
}

/// For tests and previews: nothing confirmed unless given.
@MainActor
final class InMemoryTerminalAccessConsentStore: TerminalAccessConsentStoring {
    private var consent: TerminalAccessConsent
    /// Makes `save` throw, as a keychain refusing the write would.
    var failsToSave = false
    /// Makes `read` throw, as a keychain that cannot be read (locked, interaction not allowed)
    /// would.
    var failsToRead = false
    /// Makes `erase` throw.
    var failsToErase = false

    init(_ consent: TerminalAccessConsent = TerminalAccessConsent()) {
        self.consent = consent
    }

    /// What is stored, whatever `failsToRead` says.
    var stored: TerminalAccessConsent { consent }

    func read() throws -> TerminalAccessConsent {
        if failsToRead { throw TerminalAccessConsentError.keychain(errSecInteractionNotAllowed) }
        return consent
    }

    func save(_ consent: TerminalAccessConsent) throws {
        if failsToSave { throw TerminalAccessConsentError.keychain(errSecMissingEntitlement) }
        self.consent = consent
    }

    func erase() throws {
        if failsToErase { throw TerminalAccessConsentError.keychain(errSecMissingEntitlement) }
        consent = TerminalAccessConsent()
    }
}
