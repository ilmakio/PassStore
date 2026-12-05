import Foundation
@testable import PassStore

/// PassStore 1.4.0, reduced to what it does to a vault folder (design §10, "Golden v1 fixtures"
/// and "Cross-version"): the store's `hasVault`, load, save and erase, and the session's unlock,
/// `requireNoForeignWrite`, `writeVault`, `overwriteForeignChange`, `reloadFromDisk` and
/// `restoreRollbackCopy`, as they are at tag `v1.4.0` (`b218e83`):
///
/// - `VaultPersistence.swift`: `hasVault` (1111–1115), `loadMetadata`/`loadEnvelope` with the
///   package preferred over the mirror, `save` (1139–1170: the package, then the 1.1.1 mirror,
///   best effort), `resetSecureVault` (1172–1194: the six format 1 names and `.vault.*.tmp`).
/// - `VaultSecurity.swift`: every entry point refuses `metadata.version != 1` with
///   `unsupportedVaultVersion` before any cryptography; `requireNoForeignWrite` (1358–1361) treats
///   a package it cannot decode as "no file yet"; a save writes `max(loaded, onDisk) + 1`.
///
/// It decodes with this build's `VaultMetadata` and `VaultEnvelope`, whose JSON is the same as
/// 1.4.0's for every member 1.4.0 knows. Writes go through the folder's `VaultFileSystem` with a
/// plain rename, as 1.4.0's `Data.write(.atomic)` does. The real 1.4.0 binary is the manual QA
/// run of §10; this is what CI can run.
nonisolated struct V140Reference {
    static let installIdentifier = "00000000-0000-0000-0000-000000000140"
    /// The only names 1.4.0 knows: what its erase deletes and its move copies (1048–1057).
    static let formatV1Names = ["vault.package", "vault.meta", "vault.enc", "vault.rollback", "vault.meta.rollback", "vault.enc.rollback"]

    let fileSystem: VaultFileSystem
    let directory: URL
    let crypto: VaultCryptoService

    private func url(_ name: String) -> URL { directory.appendingPathComponent(name, isDirectory: false) }

    private struct Package: Codable {
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
    }

    // MARK: Store

    func hasVault() -> Bool {
        fileSystem.fileExists(at: url("vault.package"))
            || (fileSystem.fileExists(at: url("vault.enc")) && fileSystem.fileExists(at: url("vault.meta")))
    }

    func loadMetadata() throws -> VaultMetadata {
        if fileSystem.fileExists(at: url("vault.package")) {
            return try JSONDecoder.vaultDecoder.decode(Package.self, from: read("vault.package")).metadata
        }
        return try JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: read("vault.meta"))
    }

    func loadEnvelope() throws -> VaultEnvelope {
        if fileSystem.fileExists(at: url("vault.package")) {
            return try JSONDecoder.vaultDecoder.decode(Package.self, from: read("vault.package")).envelope
        }
        return try JSONDecoder.vaultDecoder.decode(VaultEnvelope.self, from: read("vault.enc"))
    }

    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        try fileSystem.writeDurably(try JSONEncoder.vaultEncoder.encode(Package(metadata: metadata, envelope: envelope)), to: url("vault.package"))
        try? fileSystem.writeDurably(try JSONEncoder.vaultEncoder.encode(metadata), to: url("vault.meta"))
        try? fileSystem.writeDurably(try JSONEncoder.vaultEncoder.encode(envelope), to: url("vault.enc"))
    }

    func erase() throws {
        let temporary = ((try? fileSystem.contentsOfDirectory(at: directory)) ?? [])
            .filter { $0.hasPrefix(".vault.") && $0.hasSuffix(".tmp") }
        try fileSystem.removeDurably((Self.formatV1Names + temporary).map(url))
    }

    private func read(_ name: String) throws -> Data {
        try fileSystem.readData(at: url(name), upToCount: 256 * 1_024 * 1_024)
    }

    // MARK: Session

    /// An unlocked 1.4.0 session.
    final class Session {
        let store: V140Reference
        private var key: Data
        private(set) var metadata: VaultMetadata
        private(set) var snapshot: VaultSnapshot
        private var loadedWriteCounter: Int
        private(set) var hasForeignChange = false

        /// `unlockWithPassword`: the version check comes first, before the Keychain or Argon2id.
        init(store: V140Reference, password: String) throws {
            self.store = store
            let metadata = try store.loadMetadata()
            guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            let envelope = try store.loadEnvelope()
            key = try store.crypto.unwrapVaultKey(metadata.wrappedVaultKey, password: password)
            snapshot = try store.crypto.decryptVault(envelope, using: key)
            self.metadata = metadata
            loadedWriteCounter = metadata.writeCounter
        }

        /// The automatic Touch ID attempt: refused at the version check, before the Keychain.
        static func unlockWithTouchID(store: V140Reference) throws {
            guard try store.loadMetadata().version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
        }

        func replaceSnapshot(_ snapshot: VaultSnapshot) { self.snapshot = snapshot }

        /// `saveCurrentVault` → `writeVault`.
        func save() throws {
            try requireNoForeignWrite()
            try writeVault()
        }

        /// "Keep My Version": the counter on disk becomes the floor, then a plain save.
        func keepMyVersion() throws {
            let onDisk = (try? store.loadMetadata())?.writeCounter ?? 0
            loadedWriteCounter = max(loadedWriteCounter, onDisk)
            hasForeignChange = false
            try writeVault()
        }

        /// "Use the Other Version" (`reloadFromDisk`): the version check refuses a stub.
        func useOtherVersion() throws {
            let metadata = try store.loadMetadata()
            guard metadata.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
            snapshot = try store.crypto.decryptVault(try store.loadEnvelope(), using: key)
            self.metadata = metadata
            loadedWriteCounter = metadata.writeCounter
        }

        /// "Restore previous vault": the store writes the rollback package back before any
        /// version check (1263–1298, the save at 1295).
        func restoreRollbackCopy() throws {
            let data = try store.read("vault.rollback")
            let copy = try JSONDecoder.vaultDecoder.decode(Package.self, from: data)
            try store.save(metadata: copy.metadata, envelope: copy.envelope)
        }

        private func requireNoForeignWrite() throws {
            // A package that does not decode counts as no file yet.
            guard let onDisk = try? store.loadMetadata() else { return }
            guard onDisk.writeCounter != loadedWriteCounter else { return }
            hasForeignChange = true
            throw VaultCryptoError.vaultChangedElsewhere
        }

        private func writeVault() throws {
            var stamped = metadata
            let onDisk = (try? store.loadMetadata())?.writeCounter ?? 0
            stamped.writeCounter = max(loadedWriteCounter, onDisk) + 1
            stamped.lastWriterID = V140Reference.installIdentifier
            stamped.updatedAt = .now
            try store.save(metadata: stamped, envelope: try store.crypto.encryptVault(snapshot, using: key))
            metadata = stamped
            loadedWriteCounter = stamped.writeCounter
        }
    }
}
