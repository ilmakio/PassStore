import Darwin
import Foundation
import LocalAuthentication
import Security

enum VaultKeyStoreError: LocalizedError {
    case itemNotFound
    case invalidData
    case unexpectedStatus(OSStatus)

    var errorDescription: String? {
        switch self {
        case .itemNotFound:
            "Biometric vault key not found."
        case .invalidData:
            "Vault key data is invalid."
        case let .unexpectedStatus(status):
            if status == errSecMissingEntitlement {
                "Biometric unlock is unavailable in this build because Keychain access is not properly entitled."
            } else {
                "Keychain error: \(status)"
            }
        }
    }
}

extension Error {
    /// The build cannot use the Keychain at all (an unsigned or ad-hoc build lacks the
    /// entitlement), so nothing can be stored, read or removed there, and retrying won't help.
    var isMissingKeychainEntitlement: Bool {
        guard let error = self as? VaultKeyStoreError, case let .unexpectedStatus(status) = error else {
            return false
        }
        return status == errSecMissingEntitlement
    }
}

nonisolated final class KeychainVaultKeyStore: VaultKeyStore, @unchecked Sendable {
    fileprivate let service: String
    private let account: String
    private let legacySecretService: String

    init(
        service: String = "app.makio.PassStore.vaultkey",
        account: String = "biometric-unlock",
        legacySecretService: String = "app.makio.DevVault.secret"
    ) {
        self.service = service
        self.account = account
        self.legacySecretService = legacySecretService
    }

    var isBiometricHardwareAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    func saveVaultKey(_ key: Data, requireBiometrics: Bool) throws {
        // The vault key must never be stored without biometric access control when hardware supports it;
        // PassStore only calls this with `true` from `VaultSessionManager.syncBiometricState`.
        guard requireBiometrics, key.count == 32 else {
            throw VaultKeyStoreError.invalidData
        }

        try deleteVaultKey()

        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            nil
        ) else {
            throw VaultKeyStoreError.invalidData
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: key,
            kSecAttrAccessControl as String: accessControl
        ]

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VaultKeyStoreError.unexpectedStatus(status)
        }
    }

    func readVaultKey(prompt: String) throws -> Data {
        let context = LAContext()
        context.localizedReason = prompt

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context
        ]

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status != errSecItemNotFound else { throw VaultKeyStoreError.itemNotFound }
        guard status == errSecSuccess else { throw VaultKeyStoreError.unexpectedStatus(status) }
        guard let data = result as? Data, data.count == 32 else {
            throw VaultKeyStoreError.invalidData
        }
        return data
    }

    func deleteVaultKey() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultKeyStoreError.unexpectedStatus(status)
        }
    }

    /// Best-effort removal of secrets written under the app's former identity.
    ///
    /// A sandboxed app cannot always address a keychain service it never created: the delete
    /// comes back with an ownership or access error rather than "not found". That is not a
    /// failed erase — there is nothing of ours left behind — so those statuses are treated as
    /// success. Reporting them made a completed Erase claim it had failed.
    func clearLegacySecrets() throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: legacySecretService
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard !Self.tolerableLegacyCleanupStatuses.contains(status) else { return }
        throw VaultKeyStoreError.unexpectedStatus(status)
    }

    private static let tolerableLegacyCleanupStatuses: Set<OSStatus> = [
        errSecSuccess,
        errSecItemNotFound,
        errSecInvalidOwnerEdit,
        errSecNoAccessForItem,
        errSecMissingEntitlement,
        errSecNoSuchKeychain
    ]
}

// MARK: - Format 2: one Touch ID item per vault

/// Service `app.makio.PassStore.vaultkey` (shared with the format 1 item), account
/// `v2:<vaultID as 32 lowercase hex digits>`, in the data protection keychain, readable only after
/// Touch ID with the currently enrolled fingers and only on this Mac.
extension KeychainVaultKeyStore: VaultFormatV2KeyStore {
    nonisolated static func formatV2Account(vaultID: Data) -> String {
        "v2:" + vaultID.v2LowercaseHex
    }

    /// The attributes that identify one vault's item. No `kSecReturn…`, no data.
    nonisolated func formatV2ItemQuery(vaultID: Data) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.formatV2Account(vaultID: vaultID),
            kSecUseDataProtectionKeychain as String: true
        ]
    }

    func saveFormatV2Key(_ key: Data, vaultID: Data) throws {
        guard key.count == VaultFormatV2.vaultKeyLength, vaultID.count == VaultFormatV2.identifierLength else {
            throw VaultKeyStoreError.invalidData
        }
        try deleteFormatV2Key(vaultID: vaultID)
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            nil
        ) else {
            throw VaultKeyStoreError.invalidData
        }
        var query = formatV2ItemQuery(vaultID: vaultID)
        query[kSecValueData as String] = key
        query[kSecAttrAccessControl as String] = accessControl
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw VaultKeyStoreError.unexpectedStatus(status) }
    }

    func readFormatV2Key(vaultID: Data, prompt: String) throws -> Data {
        guard vaultID.count == VaultFormatV2.identifierLength else { throw VaultKeyStoreError.itemNotFound }
        let context = LAContext()
        context.localizedReason = prompt
        var query = formatV2ItemQuery(vaultID: vaultID)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status != errSecItemNotFound else { throw VaultKeyStoreError.itemNotFound }
        guard status == errSecSuccess else { throw VaultKeyStoreError.unexpectedStatus(status) }
        guard let data = result as? Data, data.count == VaultFormatV2.vaultKeyLength else {
            throw VaultKeyStoreError.invalidData
        }
        return data
    }

    func deleteFormatV2Key(vaultID: Data) throws {
        guard vaultID.count == VaultFormatV2.identifierLength else { return }
        let status = SecItemDelete(formatV2ItemQuery(vaultID: vaultID) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultKeyStoreError.unexpectedStatus(status)
        }
    }
}

nonisolated final class InMemoryVaultKeyStore: VaultKeyStore, VaultFormatV2KeyStore, @unchecked Sendable {
    private let lock = NSLock()
    private var biometricHardwareAvailable: Bool
    private var key: Data?
    private var legacySecretsCleared = false

    var isBiometricHardwareAvailable: Bool {
        get { lock.withLock { biometricHardwareAvailable } }
        set { lock.withLock { biometricHardwareAvailable = newValue } }
    }

    init(isBiometricHardwareAvailable: Bool = true) {
        self.biometricHardwareAvailable = isBiometricHardwareAvailable
    }

    func saveVaultKey(_ key: Data, requireBiometrics: Bool) throws {
        guard requireBiometrics, key.count == 32 else { throw VaultKeyStoreError.invalidData }
        lock.withLock { self.key = key }
    }

    func readVaultKey(prompt: String) throws -> Data {
        guard let key = lock.withLock({ key }) else { throw VaultKeyStoreError.itemNotFound }
        guard key.count == 32 else { throw VaultKeyStoreError.invalidData }
        return key
    }

    /// Test hook: how many of the next `deleteVaultKey` calls fail, as a Keychain that refuses can.
    var failingVaultKeyDeletions: Int {
        get { lock.withLock { vaultKeyDeletionFailures } }
        set { lock.withLock { vaultKeyDeletionFailures = newValue } }
    }
    private var vaultKeyDeletionFailures = 0

    func deleteVaultKey() throws {
        try lock.withLock {
            if vaultKeyDeletionFailures > 0 {
                vaultKeyDeletionFailures -= 1
                throw VaultKeyStoreError.unexpectedStatus(errSecInteractionNotAllowed)
            }
            if key != nil {
                key!.withUnsafeMutableBytes { buffer in
                    guard let base = buffer.baseAddress else { return }
                    memset(base, 0, buffer.count)
                }
            }
            key = nil
        }
    }

    func clearLegacySecrets() throws {
        lock.withLock { legacySecretsCleared = true }
    }

    // MARK: Format 2

    private var formatV2Keys: [Data: Data] = [:]

    /// Test hook: how many format 2 items are held.
    var formatV2KeyCount: Int { lock.withLock { formatV2Keys.count } }

    func saveFormatV2Key(_ key: Data, vaultID: Data) throws {
        guard key.count == VaultFormatV2.vaultKeyLength, vaultID.count == VaultFormatV2.identifierLength else {
            throw VaultKeyStoreError.invalidData
        }
        lock.withLock { formatV2Keys[vaultID] = key }
    }

    func readFormatV2Key(vaultID: Data, prompt: String) throws -> Data {
        guard let key = lock.withLock({ formatV2Keys[vaultID] }) else { throw VaultKeyStoreError.itemNotFound }
        return key
    }

    func deleteFormatV2Key(vaultID: Data) throws {
        lock.withLock {
            if var key = formatV2Keys.removeValue(forKey: vaultID) {
                SensitiveBytes.zero(&key)
            }
        }
    }
}
