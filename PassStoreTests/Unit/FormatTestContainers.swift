import AppKit
import Foundation
@testable import PassStore

/// App containers with a real, unlocked vault in either format, for tests of features that only a
/// format 2 vault allows (sharing, Key Pair items) and of the gate that keeps them off format 1.
///
/// Format 2 needs a folder, so its vault lives in a throwaway temporary directory with the
/// `labs.vaultFormatV2` flag on. Nothing touches the real Keychain or the real vault.
@MainActor
enum FormatTestContainers {
    static let password = "test-password"

    /// A new, unlocked format 2 vault.
    static func formatV2(
        _ label: String,
        keyStore: VaultKeyStore = InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
        pasteboard: SecretPasteboard? = nil
    ) -> AppContainer {
        formatV2(
            defaults: UserDefaults(suiteName: "FormatV2-\(label)-\(UUID().uuidString)")!,
            keyStore: keyStore,
            pasteboard: pasteboard
        )
    }

    /// A new, unlocked format 2 vault whose settings live in `defaults` (the flag is turned on
    /// there), for fixtures that read those defaults themselves.
    static func formatV2(
        defaults: UserDefaults,
        password: String = password,
        keyStore: VaultKeyStore = InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
        pasteboard: SecretPasteboard? = nil
    ) -> AppContainer {
        defaults.set(true, forKey: AppSettingsStore.vaultFormatV2Key)
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-format-v2-\(UUID().uuidString)", isDirectory: true)
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let store = FileEncryptedVaultStore(baseDirectory: directory, managedDirectory: directory)
        let container = if let pasteboard {
            AppContainer(inMemory: true, defaults: defaults, keyStore: keyStore, encryptedVaultStore: store, pasteboard: pasteboard)
        } else {
            AppContainer(inMemory: true, defaults: defaults, keyStore: keyStore, encryptedVaultStore: store)
        }
        container.sessionManager.createVaultSynchronously(password: password)
        return container
    }

    /// A new, unlocked format 1 vault, held in memory: what every vault is until it is upgraded.
    static func formatV1(_ label: String, pasteboard: SecretPasteboard? = nil) -> AppContainer {
        let defaults = UserDefaults(suiteName: "FormatV1-\(label)-\(UUID().uuidString)")!
        let keyStore = InMemoryVaultKeyStore(isBiometricHardwareAvailable: false)
        let store = InMemoryEncryptedVaultStore()
        let container = if let pasteboard {
            AppContainer(inMemory: true, defaults: defaults, keyStore: keyStore, encryptedVaultStore: store, pasteboard: pasteboard)
        } else {
            AppContainer(inMemory: true, defaults: defaults, keyStore: keyStore, encryptedVaultStore: store)
        }
        container.sessionManager.createVaultSynchronously(password: password)
        return container
    }
}

extension UserDefaults {
    /// These defaults with writing vault format 2 switched off, so a new vault is format 1 and
    /// is never upgraded. For tests of format 1 files, which PassStore still writes for a vault
    /// that stays format 1 ("Not Now", design §7.1), and of the switch itself.
    func writingFormatOne() -> UserDefaults {
        set(false, forKey: AppSettingsStore.vaultFormatV2Key)
        return self
    }
}
