import Foundation
import Testing
@testable import PassStore

/// Apps on one simulated folder, for the upgrade from format 1 (design §7). Format 1 KDF and
/// Argon2id for format 2 both run at their cheapest here.
@MainActor
enum MigrationFixtures {
    typealias V2 = VaultFormatV2

    nonisolated static let folder = URL(fileURLWithPath: "/passstore-simulated-volume/vault-migration", isDirectory: true)
    /// The app's own container, when the vault is somewhere the owner chose.
    nonisolated static let elsewhere = URL(fileURLWithPath: "/passstore-simulated-volume/app-container", isDirectory: true)
    nonisolated static let password = "migration-test-password"
    nonisolated static let thisMac = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    nonisolated static let otherMac = "11111111-2222-3333-4444-555555555555"
    nonisolated static let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
    nonisolated static let biometricsKey = "settings.biometricsEnabled"

    struct App {
        let manager: VaultSessionManager
        let memoryStore: VaultMemoryStore
        let items: SecretItemRepository
        let settings: AppSettingsStore
        let keys: InMemoryVaultKeyStore
        let defaults: UserDefaults
    }

    /// Preference suites of one test, removed together.
    @MainActor final class Suites {
        let scope = UUID().uuidString
        private(set) var names: Set<String> = []

        /// `inheriting`: the preferences a relaunched app finds (record, flags, Touch ID).
        func fresh(_ role: String, writesV2: Bool = true, inheriting source: UserDefaults? = nil) -> UserDefaults {
            let name = "VaultMigrationTests-\(scope)-\(role)"
            names.insert(name)
            let defaults = UserDefaults(suiteName: name)!
            defaults.removePersistentDomain(forName: name)
            for key in [
                VaultFormatV2LocalState.seenKey, VaultFormatV2LocalState.touchIDKey, VaultFormatV2LocalState.keyChangeKey,
                VaultFormatV2LocalState.upgradeDeclinedKey, MigrationFixtures.biometricsKey,
            ] {
                if let value = source?.object(forKey: key) { defaults.set(value, forKey: key) }
            }
            defaults.set(writesV2, forKey: AppSettingsStore.vaultFormatV2Key)
            return defaults
        }

        func removeAll() {
            for name in names { UserDefaults(suiteName: name)?.removePersistentDomain(forName: name) }
        }
    }

    static func makeApp(
        _ fileSystem: SimulatedVaultFileSystem,
        defaults: UserDefaults,
        managed: Bool = true,
        install: String = thisMac,
        keys: InMemoryVaultKeyStore = InMemoryVaultKeyStore(isBiometricHardwareAvailable: false)
    ) -> App {
        let settings = AppSettingsStore(defaults: defaults)
        let memoryStore = VaultMemoryStore()
        let manager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: crypto,
            vaultStore: FileEncryptedVaultStore(
                fileSystem: fileSystem,
                baseDirectory: folder,
                managedDirectory: managed ? folder : elsewhere
            ),
            keyStore: keys,
            memoryStore: memoryStore,
            installIdentifier: install,
            formatV2Policy: V2Fixtures.policy,
            formatV2KeyStore: keys
        )
        let items = SecretItemRepository(store: memoryStore, settings: settings) { .unrestricted }
        return App(manager: manager, memoryStore: memoryStore, items: items, settings: settings, keys: keys, defaults: defaults)
    }

    static func save(_ title: String, in app: App) throws {
        var draft = SecretItemDraft.empty
        draft.title = title
        _ = try app.items.saveItem(draft)
    }

    static func titles(_ app: App) -> Set<String> {
        Set(app.memoryStore.items.map(\.title))
    }

    /// A locked format 1 vault holding "Alpha" and "Beta", last written by `install`. With
    /// `rollback`, "Before" is kept in an undo copy taken before "Beta" was added.
    static func formatV1Vault(
        in suites: Suites,
        install: String = thisMac,
        rollback: Bool = false,
        volume: SimulatedVaultFileSystem.Snapshot = SimulatedVaultFileSystem().snapshot
    ) throws -> SimulatedVaultFileSystem.Snapshot {
        let fileSystem = SimulatedVaultFileSystem(volume)
        let app = makeApp(fileSystem, defaults: suites.fresh("v1-setup-\(UUID().uuidString)", writesV2: false), install: install)
        app.manager.createVaultSynchronously(password: password)
        try #require(app.manager.lockState == .unlocked)
        try save("Alpha", in: app)
        if rollback {
            try app.manager.writeRollbackCopy()
        }
        try save("Beta", in: app)
        app.manager.lock()
        return fileSystem.snapshot
    }

    static func file(_ name: String, in fileSystem: SimulatedVaultFileSystem) -> Data? {
        fileSystem.files(in: folder)[name]
    }

    static func stub(in fileSystem: SimulatedVaultFileSystem) -> V2.Stub? {
        file("vault.package", in: fileSystem).flatMap(V2.Stub.decode)
    }

    static func names(in fileSystem: SimulatedVaultFileSystem) -> Set<String> {
        Set(fileSystem.files(in: folder).keys)
    }

    /// The authenticated header of `vault.v2`, opened with `password`.
    static func header(in fileSystem: SimulatedVaultFileSystem, password: String = password) throws -> V2.Header {
        let opened = try V2Fixtures.openWithPassword(try #require(file("vault.v2", in: fileSystem)), password: password)
        defer { opened.key.wipe() }
        return opened.header
    }

    /// K₁ of the format 1 package `data`.
    static func formatV1Key(of data: Data, password: String = password) throws -> Data {
        struct Package: Decodable { let metadata: VaultMetadata }
        let metadata = try JSONDecoder.vaultDecoder.decode(Package.self, from: data).metadata
        return try crypto.unwrapVaultKey(metadata.wrappedVaultKey, password: password)
    }

    static func reference(_ fileSystem: SimulatedVaultFileSystem) -> V140Reference {
        V140Reference(fileSystem: fileSystem, directory: folder, crypto: crypto)
    }
}
