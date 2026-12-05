import AppKit
import Foundation

@MainActor
final class AppContainer {
    let settings: AppSettingsStore
    let locationStore: VaultLocationStore
    let relocation: VaultRelocationService
    let sessionManager: VaultSessionManager
    let clipboard: ClipboardService
    let envImport: EnvImportService
    let exportService: ExportService
    let linkedFiles: LinkedFileService
    let envDiscovery: EnvFileDiscoveryService
    let memoryStore: VaultMemoryStore
    /// Which format 2 features the open vault allows (sharing, Key Pair items).
    let featureGate: VaultFeatureGate
    /// The `passstore` command-line server. Idle unless `labs.terminalAccess` is on.
    let terminalAccess: TerminalAccessController

    let workspaceRepository: WorkspaceRepository
    let itemRepository: SecretItemRepository
    let templateRepository: TemplateRepository

    init(
        inMemory: Bool = false,
        defaults: UserDefaults = .standard,
        keyStore: VaultKeyStore? = nil,
        encryptedVaultStore: EncryptedVaultStore? = nil,
        locationStore: VaultLocationStore? = nil,
        pasteboard: SecretPasteboard = NSPasteboard.general
    ) {
        self.settings = AppSettingsStore(defaults: defaults)
        // Resolved before the store is built: where the vault lives has to be known before
        // anything tries to read it.
        let locationStore = locationStore ?? VaultLocationStore(defaults: defaults)
        self.locationStore = locationStore
        let cryptoService = VaultCryptoService(
            defaultIterations: inMemory ? 20_000 : 600_000,
            defaultOpsLimit: inMemory ? 1 : 3,
            defaultMemLimit: inMemory ? 8_192 : 268_435_456
        )
        self.memoryStore = VaultMemoryStore()
        let activeKeyStore = keyStore ?? (inMemory ? InMemoryVaultKeyStore() : KeychainVaultKeyStore())
        let activeVaultStore = encryptedVaultStore
            ?? (inMemory
                ? InMemoryEncryptedVaultStore()
                : FileEncryptedVaultStore(
                    baseDirectory: locationStore.activeDirectory,
                    managedDirectory: locationStore.defaultDirectory
                ))
        let sessionManager = VaultSessionManager(
            defaults: defaults,
            settings: settings,
            cryptoService: cryptoService,
            vaultStore: activeVaultStore,
            keyStore: activeKeyStore,
            memoryStore: memoryStore,
            installIdentifier: locationStore.installIdentifier,
            formatV2Policy: Self.formatV2Policy(inMemory: inMemory)
        )
        self.sessionManager = sessionManager
        self.relocation = VaultRelocationService(
            locationStore: locationStore,
            sessionManager: sessionManager,
            vaultStore: activeVaultStore
        )
        self.clipboard = ClipboardService(settings: settings, pasteboard: pasteboard)
        self.envImport = EnvImportService()
        self.exportService = ExportService(cryptoService: cryptoService)
        self.linkedFiles = LinkedFileService()
        self.envDiscovery = EnvFileDiscoveryService()
        self.workspaceRepository = WorkspaceRepository(store: memoryStore)
        let featureGate = VaultFeatureGate(sessionManager: sessionManager)
        self.featureGate = featureGate
        self.itemRepository = SecretItemRepository(store: memoryStore, settings: settings) { featureGate.capabilities }
        self.templateRepository = TemplateRepository(store: memoryStore) { featureGate.capabilities }
        let terminalAccess = TerminalAccessController(
            settings: settings,
            sessionManager: sessionManager,
            itemRepository: itemRepository,
            clipboard: clipboard,
            // Previews and tests never reach launchd.
            agentEnvironment: inMemory ? nil : TerminalAgentEnvironment.live(defaults: defaults),
            // What the owner confirmed in Settings; previews and tests keep it in memory.
            consent: inMemory ? InMemoryTerminalAccessConsentStore() : KeychainTerminalAccessConsentStore()
        )
        self.terminalAccess = terminalAccess
        // Erase Vault resets the settings: the terminal confirmations in the keychain go too.
        settings.onResetToDefaults = { [weak terminalAccess] in terminalAccess?.forgetConsent() }

        sessionManager.onLock = { [clipboard, weak terminalAccess] in
            clipboard.resetSessionState()
            terminalAccess?.vaultDidLock()
        }
        // Previews and tests never register PassStore Agent.
        if !inMemory {
            terminalAccess.activate()
        }
    }

    /// Runs as the app quits: writes what is still pending, and takes back a secret PassStore
    /// left on the clipboard — the timer that would have cleared it dies with the process.
    /// Something copied from another app since is left alone.
    func prepareForTermination() {
        terminalAccess.shutdown()
        memoryStore.flushPendingPersist()
        clipboard.resetSessionState()
    }

    /// Format 2 key derivation: production costs, except for the cheap KDF that previews and
    /// tests use (`inMemory`), which only debug builds have.
    private static func formatV2Policy(inMemory: Bool) -> VaultFormatV2.KDFPolicy {
        #if DEBUG
        inMemory ? .testing() : .production
        #else
        .production
        #endif
    }

    static let live = AppContainer()

    static func preview() -> AppContainer {
        let defaults = UserDefaults(suiteName: "PassStorePreview-\(UUID().uuidString)")!
        let container = AppContainer(inMemory: true, defaults: defaults)
        container.sessionManager.createVaultSynchronously(password: "preview-ok")
        PreviewSeeder.seedIfNeeded(container)
        return container
    }

    /// A throwaway container with no vault in it, so the app starts in setup and shows the
    /// onboarding flow. Nothing here touches the real vault or the real Keychain.
    static func uiTestingSetupRequired() -> AppContainer {
        let defaults = UserDefaults(suiteName: "PassStoreUITestSetup-\(UUID().uuidString)")!
        return AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: true),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
    }

    static func uiTesting() -> AppContainer {
        let defaults = UserDefaults(suiteName: "PassStoreUITest-\(UUID().uuidString)")!
        let container = AppContainer(
            inMemory: true,
            defaults: defaults,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: true),
            encryptedVaultStore: InMemoryEncryptedVaultStore()
        )
        container.sessionManager.createVaultSynchronously(password: "uitest-ok")
        PreviewSeeder.seedIfNeeded(container)

        let sshTemplate = (try? container.templateRepository.fetchAll())?.first(where: { $0.itemType == .serverSSH })
        let workspace = (try? container.workspaceRepository.fetchAll(includeArchived: false))?.first

        _ = try? container.itemRepository.saveItem(.init(
            title: "SSH Optional Empty",
            type: .serverSSH,
            workspaceID: workspace?.id,
            environment: .preset(.staging),
            notes: "",
            tags: ["ssh", "empty"],
            isFavorite: false,
            fieldDrafts: [
                .init(key: "smokeMarker", label: "Smoke Marker", value: "launch-readiness", kind: .text, isSensitive: false, sortOrder: 0),
                .init(key: "host", label: "Host", value: "empty.example.dev", kind: .text, isSensitive: false, sortOrder: 1),
                .init(key: "port", label: "Port", value: "22", kind: .number, isSensitive: false, sortOrder: 2),
                .init(key: "username", label: "Username", value: "deploy", kind: .text, isSensitive: false, sortOrder: 3),
                .init(key: "password", label: "Password", value: "", kind: .secret, isSensitive: true, isMasked: true, sortOrder: 4),
                .init(key: "privateKey", label: "Private Key", value: "", kind: .multiline, isSensitive: true, isMasked: true, sortOrder: 5)
            ],
            templateID: sshTemplate?.id
        ))

        return container
    }
}
