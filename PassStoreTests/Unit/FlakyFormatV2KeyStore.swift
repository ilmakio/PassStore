import Foundation
@testable import PassStore

/// Format 2 Touch ID items in memory, whose saves and deletes can be made to fail the way the
/// Keychain can (`errSecInteractionNotAllowed`, a locked keychain). A save is a delete then an add,
/// like `KeychainVaultKeyStore`'s, so a failing delete leaves the previous item in place.
///
/// The items outlive a crash of the simulated file system: `copy()` hands them, with no failures
/// switched on, to the app that is started again.
nonisolated final class FlakyFormatV2KeyStore: VaultFormatV2KeyStore, @unchecked Sendable {
    struct Failure: Error, LocalizedError {
        var errorDescription: String? { "The Keychain refused the change." }
    }

    private let lock = NSLock()
    private var items: [Data: Data]
    private var savesFail = false
    private var deletesFail = false

    let isBiometricHardwareAvailable = true
    /// Called after each key is saved, with the key: lets a test tell which step saved what.
    var didSave: ((Data) -> Void)?

    init(items: [Data: Data] = [:]) {
        self.items = items
    }

    /// From now on, saves and deletes fail as asked.
    func fail(saves: Bool, deletes: Bool) {
        lock.withLock {
            savesFail = saves
            deletesFail = deletes
        }
    }

    /// The same items, with nothing failing.
    func copy() -> FlakyFormatV2KeyStore {
        FlakyFormatV2KeyStore(items: lock.withLock { items })
    }

    var itemCount: Int { lock.withLock { items.count } }

    /// Every item, by vault ID.
    var storedItems: [Data: Data] { lock.withLock { items } }

    func item(for vaultID: Data) -> Data? {
        lock.withLock { items[vaultID] }
    }

    func saveFormatV2Key(_ key: Data, vaultID: Data) throws {
        try deleteFormatV2Key(vaultID: vaultID)
        try lock.withLock {
            if savesFail { throw Failure() }
            items[vaultID] = key
        }
        didSave?(key)
    }

    func readFormatV2Key(vaultID: Data, prompt: String) throws -> Data {
        guard let key = item(for: vaultID) else { throw VaultKeyStoreError.itemNotFound }
        return key
    }

    func deleteFormatV2Key(vaultID: Data) throws {
        try lock.withLock {
            if deletesFail { throw Failure() }
            items[vaultID] = nil
        }
    }
}
