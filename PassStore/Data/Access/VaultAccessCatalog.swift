import Darwin
import Foundation
import PassStoreRefs

/// The vault as terminal access sees it. Live: the session manager and the item repository.
@MainActor
protocol VaultAccessReading: AnyObject {
    var isUnlocked: Bool { get }
    /// Every item, archived and trashed ones included (the catalog marks them). Empty while
    /// locked.
    func allItems() -> [SecretItemEntity]
}

@MainActor
final class LiveVaultAccessReader: VaultAccessReading {
    private let sessionManager: VaultSessionManager
    private let itemRepository: SecretItemRepository

    init(sessionManager: VaultSessionManager, itemRepository: SecretItemRepository) {
        self.sessionManager = sessionManager
        self.itemRepository = itemRepository
    }

    var isUnlocked: Bool { sessionManager.lockState == .unlocked }

    func allItems() -> [SecretItemEntity] {
        guard isUnlocked else { return [] }
        return (try? itemRepository.fetchAll(includeArchived: true)) ?? []
    }
}

/// The metadata the reference resolver works on, built from the unlocked vault: item IDs,
/// titles, workspace and environment names, field keys and labels. Never a value.
@MainActor
struct VaultAccessCatalog {
    let resolver: CatalogResolver
    private let entities: [UUID: SecretItemEntity]

    init(vault: any VaultAccessReading) {
        let items = vault.allItems()
        var entities: [UUID: SecretItemEntity] = [:]
        for item in items { entities[item.id] = item }
        self.entities = entities
        self.resolver = CatalogResolver(items: items.map(Self.catalogItem))
    }

    func entity(_ id: UUID) -> SecretItemEntity? { entities[id] }

    static func catalogItem(_ item: SecretItemEntity) -> CatalogItem {
        let environment = item.environmentValue
        return CatalogItem(
            id: item.id,
            title: item.title,
            workspace: item.workspace?.name,
            environment: CatalogEnvironment(title: environment.title, isPreset: environment.kind != .custom),
            isArchived: item.isArchived || item.workspace?.isArchived == true,
            isTrashed: item.isDeleted,
            fields: orderedFields(of: item).map {
                CatalogField(key: $0.fieldKey, label: $0.labelSnapshot, isSensitive: $0.isSensitive, isOneTimeCode: $0.kind == .totp)
            }
        )
    }

    /// The order the app shows fields in.
    static func orderedFields(of item: SecretItemEntity) -> [SecretFieldValueEntity] {
        item.fields.sorted {
            if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
            return $0.id.uuidString < $1.id.uuidString
        }
    }
}

/// A value on its way out of the vault: UTF-8 bytes that are zeroed when the buffer goes away.
///
/// Swift strings cannot be wiped, so the value is turned into one only at the last moment, to
/// build the response. Wiped after use: the encoder's output (`MessageCodec`) and the encoded
/// payload once XPC has copied it (`XPCTerminalServer.send`). Best effort only: the `String`,
/// the encoder's internal buffers and XPC's own copy of the message are not ours to zero.
nonisolated final class SecretBuffer {
    private var bytes: [UInt8]

    init(_ value: String) {
        bytes = Array(value.utf8)
    }

    var string: String { String(decoding: bytes, as: UTF8.self) }

    func wipe() {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset_s(base, buffer.count, 0, buffer.count)
        }
        bytes = []
    }

    deinit { wipe() }
}
