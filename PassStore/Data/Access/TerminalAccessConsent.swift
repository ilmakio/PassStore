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

    func isConfirmed(_ feature: TerminalAccessFeature) -> Bool {
        confirmedFeatures.contains(feature)
    }
}

/// Where `TerminalAccessConsent` is kept. Reads fail closed: anything unreadable is an empty
/// consent (nothing confirmed, no key offered).
@MainActor
protocol TerminalAccessConsentStoring: AnyObject {
    func load() -> TerminalAccessConsent
    func save(_ consent: TerminalAccessConsent) throws
}

extension TerminalAccessConsentStoring {
    func update(_ change: (inout TerminalAccessConsent) -> Void) throws {
        var consent = load()
        change(&consent)
        try save(consent)
    }
}

nonisolated enum TerminalAccessConsentError: LocalizedError, Equatable {
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case let .keychain(status) where status == errSecMissingEntitlement:
            "This build of PassStore cannot keep the confirmation: it needs a signed build."
        case let .keychain(status):
            "PassStore could not save the confirmation in the keychain (error \(status))."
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

    func load() -> TerminalAccessConsent {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data,
              let consent = try? JSONDecoder().decode(TerminalAccessConsent.self, from: data)
        else { return TerminalAccessConsent() }
        return consent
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

    init(_ consent: TerminalAccessConsent = TerminalAccessConsent()) {
        self.consent = consent
    }

    func load() -> TerminalAccessConsent { consent }

    func save(_ consent: TerminalAccessConsent) throws {
        if failsToSave { throw TerminalAccessConsentError.keychain(errSecMissingEntitlement) }
        self.consent = consent
    }
}
