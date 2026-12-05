import CommonCrypto
import CryptoKit
import Darwin
import Foundation
import Sodium

enum VaultCryptoError: LocalizedError, Equatable {
    case invalidEnvelope
    case invalidWrappedKey
    case keyDerivationFailed(CCStatus)
    case vaultLocked
    case metadataMissing
    case emptyPassword
    case passwordTooShort(Int)
    case incorrectPassword
    case incorrectCurrentPassword
    case newPasswordMustDiffer
    /// The new password chosen for a copy from before a key change opens that copy: it is a
    /// password replaced since (design §5.2).
    case retiredPasswordReused
    /// A wrong master password was entered too often too quickly; the same delay as the lock
    /// screen's.
    case tooManyFailedAttempts(retryAfterSeconds: Int)
    case securityOperationInProgress
    case unsupportedVaultVersion
    case vaultContentsTooLarge
    /// The vault on disk was written by something else since this session opened it — the case a
    /// synced folder creates when the same vault is open on two Macs.
    case vaultChangedElsewhere
    /// Same, and the copy on disk can no longer be opened with the key this session holds, which
    /// means the master password was changed wherever it was written.
    case vaultChangedElsewhereAndRelocked
    case vaultAlreadyPresentInFolder
    /// The folder holds vault files that do not make up an openable vault on their own — a lone
    /// rollback copy or half of the 1.1.1 pair. Moving on top of them would overwrite or adopt
    /// files that may belong to another vault.
    case vaultFilesPresentInFolder
    case noVaultInFolder
    /// The vault moved and works from its new folder, but the copy in the old one could not be
    /// deleted. Carries the old folder's path so the owner knows what to remove by hand.
    case previousVaultFolderNotCleared(String)
    /// The undo copy of the last import could not be brought over to the new master password
    /// (usually: no free space), so the password was not changed.
    case rollbackCopyBlocksPasswordChange
    /// The undo copy of the last import does not open with this vault's key — damaged, or from
    /// another vault — so nothing was restored.
    case rollbackCopyUnusable
    /// The undo copy is in a format that cannot be brought over to a new password.
    case rollbackCopyCannotBeRewritten
    /// The vault uses a feature from a newer PassStore that this build may show but not write.
    case vaultIsReadOnly(featureName: String, minimumAppVersion: String)
    /// The vault uses a feature from a newer PassStore that this build must not even read.
    case vaultNeedsNewerVersion(minimumAppVersion: String)
    /// The item or template uses a type or field kind from a newer PassStore. Saving it here
    /// would replace what this build does not understand.
    case unsupportedRecordIsReadOnly
    /// The vault file (format 2) is damaged, or was not written by PassStore.
    case vaultFileDamaged
    /// The folder's `vault.package` says the vault was upgraded, but `vault.v2` is not there (P5).
    case vaultDataFileMissing
    /// The Touch ID item holds a key the vault no longer uses: the key was changed on another Mac.
    case vaultKeyChangedElsewhere
    /// The format 2 vault file this session saves to is no longer in its folder (design §5.3).
    case vaultFileMissing
    /// The vault's password slots were changed on another Mac (same key). Touch ID cannot prove
    /// them, so a session that writes needs the master password once.
    case vaultSlotsChangedElsewhere
    /// A new vault was not written: a vault file appeared in the folder while it was being
    /// created, and was left alone.
    case vaultCreatedElsewhere
    /// The vault file in the folder is another vault, or a copy older than the one this Mac last
    /// opened: no way forward for the changes of the session that found it.
    case vaultReplacedInFolder
    /// An upgrade to format 2 found a `vault.v2` already there: another Mac upgraded the vault
    /// first. Nothing was written over it, and the session locked.
    case vaultUpgradedElsewhere
    /// The session saved the vault while it was being upgraded: the upgrade, which holds the
    /// vault as it was before that save, stopped before writing anything.
    case vaultChangedDuringUpgrade

    var errorDescription: String? {
        switch self {
        case .invalidEnvelope:
            "Encrypted vault payload is invalid."
        case .invalidWrappedKey:
            "Wrapped vault key is invalid."
        case let .keyDerivationFailed(status):
            "Key derivation failed: \(status)"
        case .vaultLocked:
            "Unlock the vault first."
        case .metadataMissing:
            "Vault metadata is missing."
        case .emptyPassword:
            "Password cannot be empty."
        case let .passwordTooShort(minimum):
            "Password must be at least \(minimum) characters."
        case .incorrectPassword:
            "Incorrect password."
        case .incorrectCurrentPassword:
            "That is not your current master password."
        case .newPasswordMustDiffer:
            "The new password must be different from the current password."
        case .retiredPasswordReused:
            "This is a password you replaced. Choose a new one."
        case let .tooManyFailedAttempts(seconds):
            "Too many failed attempts. Try again in \(seconds)s."
        case .securityOperationInProgress:
            "Wait for the current security operation to finish, then try again."
        case .unsupportedVaultVersion:
            "This vault was created by a newer PassStore version. Update PassStore before opening it."
        case .vaultContentsTooLarge:
            "The vault contains more data than PassStore can load safely."
        case .vaultChangedElsewhere:
            "This vault was changed somewhere else since you unlocked it. Saving now would discard those changes."
        case .vaultChangedElsewhereAndRelocked:
            "This vault was changed somewhere else, and its master password no longer matches the one you unlocked with. PassStore has locked so you can open the current version."
        case .vaultAlreadyPresentInFolder:
            "That folder already holds a PassStore vault. Use “Open Vault in Another Folder” to open it instead of moving this one on top of it."
        case .vaultFilesPresentInFolder:
            "That folder already contains PassStore vault files. Move them somewhere else or delete them first, so moving this vault cannot overwrite them."
        case .noVaultInFolder:
            "That folder does not hold a PassStore vault."
        case let .previousVaultFolderNotCleared(path):
            "Your vault was moved and works from its new folder, but its old copy in \(path) could not be deleted. Delete the vault files there yourself."
        case .rollbackCopyBlocksPasswordChange:
            "Your master password was not changed: the copy saved before your last import could not be updated to the new password. Free up disk space, or discard that copy in Settings, then try again."
        case .rollbackCopyUnusable:
            "The copy saved before your last import cannot be opened with this vault's key, so nothing was restored. Your vault is unchanged."
        case .rollbackCopyCannotBeRewritten:
            "The copy saved before your last import is in a format that cannot be updated to a new password."
        case let .vaultIsReadOnly(featureName, minimumAppVersion):
            VaultSessionAccess.readOnlyExplanation(featureName: featureName, minimumAppVersion: minimumAppVersion)
        case let .vaultNeedsNewerVersion(minimumAppVersion):
            "This vault needs PassStore \(minimumAppVersion) or later."
        case .unsupportedRecordIsReadOnly:
            "This was created by a newer PassStore version. You can view it; update PassStore to change it."
        case .vaultFileDamaged:
            "The vault file is damaged or was not written by PassStore. Nothing was changed."
        case .vaultDataFileMissing:
            "This folder's vault was upgraded on another Mac, but its data file (vault.v2) is not here. If the folder is still syncing, wait and try again."
        case .vaultKeyChangedElsewhere:
            "The vault key changed on another Mac. Unlock with your master password."
        case .vaultFileMissing:
            "The vault file is no longer in its folder. Nothing was saved."
        case .vaultSlotsChangedElsewhere:
            "The vault's password settings changed on another Mac. Unlock with your master password."
        case .vaultCreatedElsewhere:
            "Another vault appeared in this folder while yours was being created, so nothing was written over it. Unlock that vault, or choose another folder."
        case .vaultReplacedInFolder:
            "The vault file in the folder is another vault, or a copy older than the one this Mac last opened. Nothing was changed. Save your changes as a backup, or lock."
        case .vaultUpgradedElsewhere:
            "This vault was upgraded to the PassStore 2 format on another Mac while it was open here, so nothing was written over it. Unlock it with its master password."
        case .vaultChangedDuringUpgrade:
            "The vault was saved while it was being upgraded, so the upgrade stopped before changing anything. Your changes are saved; try again."
        }
    }
}

nonisolated struct VaultCryptoService: Sendable {
    private static let minimumArgonMemory = 8 * 1_024
    private static let maximumArgonMemory = 256 * 1_024 * 1_024
    private static let maximumArgonOperations = 10
    private static let maximumPBKDF2Iterations = 10_000_000

    let defaultIterations: Int
    /// Argon2id opslimit (number of passes). Default: 3 = OPSLIMIT_MODERATE.
    let defaultOpsLimit: Int
    /// Argon2id memory limit in bytes. Default: 268_435_456 = MEMLIMIT_MODERATE (256 MB).
    let defaultMemLimit: Int

    init(defaultIterations: Int = 600_000, defaultOpsLimit: Int = 3, defaultMemLimit: Int = 268_435_456) {
        self.defaultIterations = defaultIterations
        self.defaultOpsLimit = defaultOpsLimit
        self.defaultMemLimit = defaultMemLimit
    }

    func generateVaultKey() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    func wrapVaultKey(_ vaultKey: Data, password: String) throws -> WrappedVaultKey {
        guard vaultKey.count == 32,
              (1...Self.maximumArgonOperations).contains(defaultOpsLimit),
              (Self.minimumArgonMemory...Self.maximumArgonMemory).contains(defaultMemLimit) else {
            throw VaultCryptoError.invalidWrappedKey
        }
        // Generate a 16-byte salt (crypto_pwhash_SALTBYTES) for Argon2id.
        let sodium = Sodium()
        guard let saltBytes = sodium.randomBytes.buf(length: sodium.pwHash.SaltBytes) else {
            throw VaultCryptoError.keyDerivationFailed(CCStatus(kCCParamError))
        }
        let salt = Data(saltBytes)
        let opsLimit = defaultOpsLimit
        let memLimit = defaultMemLimit
        let derivedKey = try deriveKeyArgon2id(password: password, salt: saltBytes, opsLimit: opsLimit, memLimit: memLimit)
        let sealed = try AES.GCM.seal(vaultKey, using: derivedKey)
        return WrappedVaultKey(
            kdfAlgorithm: "argon2id",
            salt: salt.base64EncodedString(),
            iterations: opsLimit,
            memoryLimit: memLimit,
            nonce: Data(sealed.nonce).base64EncodedString(),
            ciphertext: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString()
        )
    }

    func unwrapVaultKey(_ wrappedKey: WrappedVaultKey, password: String) throws -> Data {
        guard let salt = Data(base64Encoded: wrappedKey.salt),
              let nonceData = Data(base64Encoded: wrappedKey.nonce),
              let ciphertext = Data(base64Encoded: wrappedKey.ciphertext),
              let tag = Data(base64Encoded: wrappedKey.tag),
              nonceData.count == 12,
              ciphertext.count == 32,
              tag.count == 16,
              let nonce = try? AES.GCM.Nonce(data: nonceData) else {
            throw VaultCryptoError.invalidWrappedKey
        }

        let algorithm = wrappedKey.kdfAlgorithm ?? "pbkdf2-sha256"
        let derivedKey: SymmetricKey
        switch algorithm {
        case "argon2id":
            let opsLimit = wrappedKey.iterations
            let memLimit = wrappedKey.memoryLimit ?? defaultMemLimit
            let sodium = Sodium()
            guard salt.count == sodium.pwHash.SaltBytes,
                  (1...Self.maximumArgonOperations).contains(opsLimit),
                  (Self.minimumArgonMemory...Self.maximumArgonMemory).contains(memLimit) else {
                throw VaultCryptoError.invalidWrappedKey
            }
            derivedKey = try deriveKeyArgon2id(password: password, salt: Array(salt), opsLimit: opsLimit, memLimit: memLimit)
        case "pbkdf2-sha256":
            guard (8...1_024).contains(salt.count),
                  (1...Self.maximumPBKDF2Iterations).contains(wrappedKey.iterations) else {
                throw VaultCryptoError.invalidWrappedKey
            }
            derivedKey = try deriveKeyPBKDF2(password: password, salt: salt, iterations: wrappedKey.iterations)
        default:
            throw VaultCryptoError.invalidWrappedKey
        }

        let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        do {
            return try AES.GCM.open(sealedBox, using: derivedKey)
        } catch CryptoKitError.authenticationFailure {
            // Only failure to authenticate the wrapped vault key proves the password is
            // wrong. A later authentication failure while opening the vault payload means
            // the encrypted file is corrupt and must not advance the brute-force lockout.
            throw VaultCryptoError.incorrectPassword
        }
    }

    func encryptVault(_ snapshot: VaultSnapshot, using vaultKey: Data) throws -> VaultEnvelope {
        guard vaultKey.count == 32 else { throw VaultCryptoError.invalidEnvelope }
        try snapshot.validateResourceLimits()
        var payload = try JSONEncoder.vaultEncoder.encode(snapshot)
        defer { Self.overwrite(&payload) }
        return try encryptEnvelopePayload(payload, using: vaultKey)
    }

    /// Encrypts an already encoded payload with the active vault key. Used for small
    /// vault-adjacent records (currently rollback settings) that must not be stored as
    /// readable JSON next to the encrypted vault.
    func encryptEnvelopePayload(_ payload: Data, using vaultKey: Data) throws -> VaultEnvelope {
        guard vaultKey.count == 32 else { throw VaultCryptoError.invalidEnvelope }
        let key = SymmetricKey(data: vaultKey)
        let sealed = try AES.GCM.seal(payload, using: key)
        return VaultEnvelope(
            version: 1,
            nonce: Data(sealed.nonce).base64EncodedString(),
            ciphertext: sealed.ciphertext.base64EncodedString(),
            tag: sealed.tag.base64EncodedString(),
            createdAt: .now
        )
    }

    func decryptEnvelopePayload(_ envelope: VaultEnvelope, using vaultKey: Data) throws -> Data {
        guard vaultKey.count == 32,
              envelope.version == 1,
              let nonceData = Data(base64Encoded: envelope.nonce),
              let ciphertext = Data(base64Encoded: envelope.ciphertext),
              let tag = Data(base64Encoded: envelope.tag),
              nonceData.count == 12,
              tag.count == 16,
              let nonce = try? AES.GCM.Nonce(data: nonceData) else {
            throw VaultCryptoError.invalidEnvelope
        }
        let key = SymmetricKey(data: vaultKey)
        let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
        return try AES.GCM.open(sealedBox, using: key)
    }

    func decryptVault(_ envelope: VaultEnvelope, using vaultKey: Data) throws -> VaultSnapshot {
        guard envelope.version == 1 else { throw VaultCryptoError.unsupportedVaultVersion }
        var payload = try decryptEnvelopePayload(envelope, using: vaultKey)
        defer { Self.overwrite(&payload) }
        let snapshot = try JSONDecoder.vaultDecoder.decode(VaultSnapshot.self, from: payload)
        try snapshot.validateResourceLimits()
        return snapshot
    }

    /// Best-effort clearing for temporary plaintext and key buffers owned by this service.
    /// `Data` is copy-on-write, so callers still avoid retaining aliases across this call.
    static func overwrite(_ data: inout Data) {
        data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset(base, 0, buffer.count)
        }
        data.removeAll(keepingCapacity: false)
    }

    // MARK: - Key derivation

    /// Argon2id key derivation (memory-hard, GPU/ASIC resistant).
    /// Salt must be exactly crypto_pwhash_SALTBYTES (16 bytes).
    private func deriveKeyArgon2id(password: String, salt: [UInt8], opsLimit: Int, memLimit: Int) throws -> SymmetricKey {
        var passwordBytes = Array(password.utf8)
        defer {
            for i in 0..<passwordBytes.count { passwordBytes[i] = 0 }
        }
        let sodium = Sodium()
        guard var resultBytes = sodium.pwHash.hash(
            outputLength: 32,
            passwd: passwordBytes,
            salt: salt,
            opsLimit: opsLimit,
            memLimit: memLimit,
            alg: .Argon2ID13
        ) else {
            throw VaultCryptoError.keyDerivationFailed(CCStatus(kCCParamError))
        }
        defer {
            for i in 0..<resultBytes.count { resultBytes[i] = 0 }
        }
        return SymmetricKey(data: Data(resultBytes))
    }

    /// Legacy PBKDF2-HMAC-SHA256 key derivation. Used to read existing vaults.
    private func deriveKeyPBKDF2(password: String, salt: Data, iterations: Int) throws -> SymmetricKey {
        var passwordData = Data(password.utf8)
        defer {
            passwordData.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress else { return }
                memset(base, 0, buf.count)
            }
        }
        var derived = Data(count: 32)
        defer {
            derived.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress else { return }
                memset(base, 0, buf.count)
            }
        }
        let derivedCount = derived.count
        let status: CCStatus = derived.withUnsafeMutableBytes { derivedBytes in
            salt.withUnsafeBytes { saltBytes in
                if passwordData.isEmpty {
                    // Empty UTF-8 password: PBKDF length is 0; use a non-null dummy base.
                    return withUnsafeBytes(of: UInt8(0)) { dummy in
                        CCKeyDerivationPBKDF(
                            CCPBKDFAlgorithm(kCCPBKDF2),
                            dummy.baseAddress,
                            0,
                            saltBytes.bindMemory(to: UInt8.self).baseAddress,
                            salt.count,
                            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                            UInt32(iterations),
                            derivedBytes.bindMemory(to: UInt8.self).baseAddress,
                            derivedCount
                        )
                    }
                }
                return passwordData.withUnsafeBytes { passwordBytes in
                    guard let passwordBase = passwordBytes.bindMemory(to: UInt8.self).baseAddress else {
                        return CCStatus(kCCParamError)
                    }
                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passwordBase,
                        passwordData.count,
                        saltBytes.bindMemory(to: UInt8.self).baseAddress,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        derivedBytes.bindMemory(to: UInt8.self).baseAddress,
                        derivedCount
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw VaultCryptoError.keyDerivationFailed(status)
        }
        return SymmetricKey(data: derived)
    }
}

// MARK: - Off-main key derivation
//
// Argon2id is deliberately expensive: 256 MB and three passes take the better part of a
// second. Running that on the main actor froze the whole window on every unlock, every
// password change and every backup — and because the work was synchronous, the `isBusy`
// flag was set and cleared within one runloop turn, so no spinner ever rendered.
//
// Only pure value types cross the boundary here (`Data`, the Codable envelopes, and the
// service itself), so no store or view model is touched off the main actor.

extension VaultCryptoService {
    func wrapVaultKeyOffMain(_ vaultKey: Data, password: String) async throws -> WrappedVaultKey {
        try await Task.detached(priority: .userInitiated) { [self] in
            try wrapVaultKey(vaultKey, password: password)
        }.value
    }

    func unwrapVaultKeyOffMain(_ wrappedKey: WrappedVaultKey, password: String) async throws -> Data {
        try await Task.detached(priority: .userInitiated) { [self] in
            try unwrapVaultKey(wrappedKey, password: password)
        }.value
    }

    /// Unwraps the vault key and decrypts the payload in a single hop off the main actor.
    func openVaultOffMain(
        metadata: VaultMetadata,
        envelope: VaultEnvelope,
        password: String
    ) async throws -> (vaultKey: Data, snapshot: VaultSnapshot) {
        try await Task.detached(priority: .userInitiated) { [self] in
            var vaultKey = try unwrapVaultKey(metadata.wrappedVaultKey, password: password)
            do {
                let snapshot = try decryptVault(envelope, using: vaultKey)
                return (vaultKey, snapshot)
            } catch {
                // On success ownership is transferred to the caller, which clears it. On a
                // decode/authentication failure there is no caller-owned result to do that.
                Self.overwrite(&vaultKey)
                throw error
            }
        }.value
    }
}

extension VaultSnapshot {
    /// Structural limits for decrypted local vaults and imported backups. The encrypted file
    /// has a byte limit too, but a small JSON document can still expand into pathological
    /// numbers of objects and make a malicious backup exhaust memory or monopolise the UI.
    nonisolated func validateResourceLimits() throws {
        guard workspaces.count <= 10_000,
              items.count <= 100_000,
              customTemplates.count <= 10_000,
              masterPasswordHistory.count <= 10_000,
              (privateSidebarTagsOrder?.count ?? 0) <= 500,
              (privateSidebarEnvironmentsOrder?.count ?? 0) <= 500,
              (sharing?.contacts.count ?? 0) <= VaultSharingState.maximumContacts else {
            throw VaultCryptoError.vaultContentsTooLarge
        }

        let privateOrderValues = (privateSidebarTagsOrder ?? [])
            + (privateSidebarEnvironmentsOrder ?? [])
        guard privateOrderValues.allSatisfy({ $0.utf8.count <= 1_024 }) else {
            throw VaultCryptoError.vaultContentsTooLarge
        }

        var totalFields = 0
        for item in items {
            guard item.fields.count <= 2_000,
                  item.changeHistory.count <= 10_000,
                  item.ignoredHealthIssues.count <= 10_000,
                  item.fields.count <= 1_000_000 - totalFields else {
                throw VaultCryptoError.vaultContentsTooLarge
            }
            totalFields += item.fields.count
            for field in item.fields where field.previousValues.count > 1_000 {
                throw VaultCryptoError.vaultContentsTooLarge
            }
            if let lineCount = item.envLayout?.lines.count, lineCount > EnvDocumentLayout.maximumLines {
                throw VaultCryptoError.vaultContentsTooLarge
            }
        }

        for template in customTemplates where template.fieldDefinitions.count > 2_000 {
            throw VaultCryptoError.vaultContentsTooLarge
        }

        try validateUnknownMemberBudget()
    }

    /// Data from a newer PassStore is kept without being understood, so it gets a budget of its
    /// own (vault format v2, §6). Its nesting depth is bounded while decoding.
    nonisolated private func validateUnknownMemberBudget() throws {
        var total = 0
        func add(_ members: [String: JSONValue]) throws {
            guard !members.isEmpty else { return }
            total += members.approximateEncodedSize
            guard total <= JSONValue.maximumUnknownBytesPerVault else {
                throw VaultCryptoError.vaultContentsTooLarge
            }
        }
        try add(unknownMembers)
        for workspace in workspaces {
            try add(workspace.unknownMembers)
        }
        for item in items {
            try add(item.unknownMembers)
            for field in item.fields {
                try add(field.unknownMembers)
                for version in field.previousValues {
                    try add(version.unknownMembers)
                }
            }
        }
        for template in customTemplates {
            try add(template.unknownMembers)
            for definition in template.fieldDefinitions {
                try add(definition.unknownMembers)
            }
        }
    }
}

@MainActor
final class VaultMemoryStore {
    var workspaces: [WorkspaceEntity] = []
    var items: [SecretItemEntity] = []
    var customTemplates: [SecretFieldTemplateEntity] = []
    /// Newest-first record of master password changes. Kept here rather than in `VaultMetadata`
    /// because the metadata file is written unencrypted.
    var masterPasswordHistory: [MasterPasswordChangeEntry] = []
    /// This vault's sharing identity and contacts. Nil until sharing is first used.
    var sharing: VaultSharingState?
    /// Top-level vault members a newer PassStore wrote. Carried to every snapshot unchanged.
    var unknownMembers: [String: JSONValue] = [:]
    /// Read-only when the vault uses a feature this build may show but not write.
    private(set) var access: VaultSessionAccess = .readWrite
    private let builtInTemplates: [SecretFieldTemplateEntity]
    private var persistHandler: (() throws -> Void)?

    /// Pending coalesced write scheduled by `persistSoon`.
    private var deferredPersist: Task<Void, Never>?
    /// Set when a deferred write is owed, so `flushPendingPersist` knows whether to do anything.
    private var hasUnsavedDeferredChanges = false
    private var transactionDepth = 0
    private var transactionNeedsPersist = false
    /// Moves on every write that changes the vault, so a caller can tell whether anything changed
    /// since a point it remembered. A rolled-back transaction puts it back; `persistSoon` ("last
    /// used" stamps) does not move it.
    private(set) var contentRevision = 0

    init(builtInTemplates: [SecretFieldTemplateEntity]? = nil) {
        self.builtInTemplates = builtInTemplates ?? BuiltInTemplates.entities()
    }

    var isUnlocked: Bool {
        persistHandler != nil
    }

    var isReadOnly: Bool {
        access != .readWrite
    }

    var allTemplates: [SecretFieldTemplateEntity] {
        builtInTemplates + customTemplates
    }

    /// A read-only session gets a persist handler that always throws, so no path that reaches
    /// the handler can write. Transactions are also refused before they mutate anything.
    func activate(
        snapshot: VaultSnapshot,
        access: VaultSessionAccess = .readWrite,
        persistHandler: @escaping () throws -> Void
    ) {
        self.access = access
        switch access {
        case .readWrite:
            self.persistHandler = persistHandler
        case let .readOnly(featureName, minimumAppVersion):
            self.persistHandler = {
                throw VaultCryptoError.vaultIsReadOnly(featureName: featureName, minimumAppVersion: minimumAppVersion)
            }
        }
        load(snapshot)
        contentRevision &+= 1
    }

    /// A read-only session the owner chose to write after all (an older format 1 copy, §5.2): the
    /// contents stay as loaded, and writes go to `persistHandler` from now on.
    func allowWriting(persistHandler: @escaping () throws -> Void) {
        access = .readWrite
        self.persistHandler = persistHandler
    }

    func clear() {
        // The session decides whether outstanding low-priority changes should be flushed
        // (ordinary lock) or discarded (erase/rollback) before clearing plaintext.
        discardPendingPersist()

        // Release every piece of decrypted vault content, not only fields the UI happens to
        // mark sensitive. Notes, usernames, paths and even titles can be confidential too.
        for workspace in workspaces {
            Self.clearString(&workspace.name)
            Self.clearString(&workspace.icon)
            Self.clearString(&workspace.colorHex)
            Self.clearString(&workspace.notes)
            workspace.unknownMembers = [:]
            workspace.items = []
        }
        for item in items {
            Self.clearString(&item.title)
            Self.clearString(&item.typeRawValue)
            Self.clearString(&item.environmentRawValue)
            if var customName = item.customEnvironmentName {
                Self.clearString(&customName)
                item.customEnvironmentName = nil
            }
            Self.clearString(&item.notes)
            Self.clearString(&item.tagsRawValue)
            for field in item.fields {
                Self.clearString(&field.fieldKey)
                Self.clearString(&field.labelSnapshot)
                Self.clearString(&field.kindRawValue)
                Self.clearString(&field.plainValue)
                if var reference = field.secretReference {
                    Self.clearString(&reference)
                    field.secretReference = nil
                }
                for index in field.previousValues.indices {
                    field.previousValues[index].securelyClear()
                }
                field.previousValues.removeAll(keepingCapacity: false)
                field.unknownMembers = [:]
                field.item = nil
            }
            item.fields = []
            item.unknownMembers = [:]
            item.changeHistory = []
            item.ignoredHealthIssues = []
            if var linkedFile = item.linkedFile {
                if var bookmark = linkedFile.bookmark {
                    VaultCryptoService.overwrite(&bookmark)
                }
                linkedFile.bookmark = nil
                linkedFile.displayPath = ""
                linkedFile.syncedDigest = nil
                linkedFile.syncedVaultDigest = nil
                item.linkedFile = nil
            }
            item.workspace = nil
            item.template = nil
        }
        for template in customTemplates {
            Self.clearString(&template.itemTypeRawValue)
            Self.clearString(&template.name)
            for definition in template.fieldDefinitions {
                Self.clearString(&definition.key)
                Self.clearString(&definition.label)
                Self.clearString(&definition.kindRawValue)
                definition.unknownMembers = [:]
                definition.template = nil
            }
            template.fieldDefinitions = []
            template.unknownMembers = [:]
        }
        workspaces = []
        items = []
        customTemplates = []
        masterPasswordHistory = []
        // The identity's private keys and the contact list go with everything else.
        sharing = nil
        unknownMembers = [:]
        access = .readWrite
        persistHandler = nil
    }

    private static func clearString(_ value: inout String) {
        guard !value.isEmpty else { return }
        // Swift String does not promise in-place mutable storage, but replacing the reachable
        // value with zeroes before releasing it is the strongest best-effort available here.
        value = String(repeating: "\0", count: value.utf8.count)
        value.removeAll(keepingCapacity: false)
    }

    /// Appends a master password event and persists. Called on vault creation and on every
    /// successful password change.
    func recordMasterPasswordChange(_ kind: MasterPasswordChangeKind, at date: Date = .now) {
        masterPasswordHistory.insert(MasterPasswordChangeEntry(kind: kind, changedAt: date), at: 0)
        masterPasswordHistory = Array(masterPasswordHistory.prefix(Self.masterPasswordHistoryLimit))
    }

    /// Bounded so a long-lived vault can't grow an unbounded audit trail.
    static let masterPasswordHistoryLimit = 50

    func requireUnlocked() throws {
        guard isUnlocked else { throw VaultCryptoError.vaultLocked }
    }

    /// Unlocked, and allowed to change the vault.
    func requireWritable() throws {
        try requireUnlocked()
        if case let .readOnly(featureName, minimumAppVersion) = access {
            throw VaultCryptoError.vaultIsReadOnly(featureName: featureName, minimumAppVersion: minimumAppVersion)
        }
    }

    func persist() throws {
        try requireWritable()
        contentRevision &+= 1
        deferredPersist?.cancel()
        deferredPersist = nil
        hasUnsavedDeferredChanges = false
        if transactionDepth > 0 {
            transactionNeedsPersist = true
            return
        }
        try persistHandler?()
    }

    /// Coalesces a multi-entity operation into one encrypted write and restores the exact
    /// pre-operation snapshot if either a mutation or that final write fails.
    func performTransaction<Result>(_ body: () throws -> Result) throws -> Result {
        try requireWritable()
        if transactionDepth > 0 {
            transactionDepth += 1
            defer { transactionDepth -= 1 }
            return try body()
        }

        let original = makeSnapshot()
        let originalRevision = contentRevision
        transactionDepth = 1
        transactionNeedsPersist = false
        do {
            let result = try body()
            transactionDepth = 0
            if transactionNeedsPersist {
                transactionNeedsPersist = false
                try persistHandler?()
            }
            return result
        } catch {
            transactionDepth = 0
            transactionNeedsPersist = false
            load(original)
            contentRevision = originalRevision
            // The final handler may have failed after touching one of the two vault files.
            // Best effort restores a coherent encrypted copy of the original snapshot.
            try? persistHandler?()
            throw error
        }
    }

    /// Schedules a coalesced write instead of encrypting the whole vault immediately.
    ///
    /// Used for high-frequency, low-value mutations — currently only "last used" timestamps.
    /// Selecting a row used to re-encrypt and rewrite the entire vault synchronously, so
    /// holding ⌥↓ through a list meant one full AES pass and one disk write per row.
    func persistSoon() {
        guard isUnlocked, !isReadOnly else { return }
        hasUnsavedDeferredChanges = true
        deferredPersist?.cancel()
        deferredPersist = Task { [weak self] in
            try? await Task.sleep(for: .seconds(Self.deferredPersistDelay))
            guard !Task.isCancelled, let self else { return }
            self.deferredPersist = nil
            guard self.hasUnsavedDeferredChanges, self.isUnlocked else { return }
            self.hasUnsavedDeferredChanges = false
            try? self.persistHandler?()
        }
    }

    /// Writes any owed coalesced changes right now. Called on lock and on app termination.
    func flushPendingPersist() {
        deferredPersist?.cancel()
        deferredPersist = nil
        guard hasUnsavedDeferredChanges, isUnlocked else {
            hasUnsavedDeferredChanges = false
            return
        }
        hasUnsavedDeferredChanges = false
        try? persistHandler?()
    }

    func discardPendingPersist() {
        deferredPersist?.cancel()
        deferredPersist = nil
        hasUnsavedDeferredChanges = false
    }

    /// Takes over a write `persistSoon` still owes without performing it, and says whether one
    /// was owed. For the lock, which encrypts that write while the key is there and performs it
    /// only after the key is gone.
    func takePendingPersist() -> Bool {
        deferredPersist?.cancel()
        deferredPersist = nil
        defer { hasUnsavedDeferredChanges = false }
        return hasUnsavedDeferredChanges && isUnlocked
    }

    private static let deferredPersistDelay: Double = 2

    /// Replaces the entire vault contents with the given snapshot and persists.
    func replaceContents(with snapshot: VaultSnapshot) throws {
        try performTransaction {
            load(snapshot)
            try persist()
        }
    }

    func makeSnapshot() -> VaultSnapshot {
        let workspaceSnapshots = workspaces.map {
            WorkspaceSnapshot(
                id: $0.id,
                name: $0.name,
                icon: $0.icon,
                colorHex: $0.colorHex,
                notes: $0.notes,
                isArchived: $0.isArchived,
                createdAt: $0.createdAt,
                updatedAt: $0.updatedAt,
                sortOrder: $0.sortOrder,
                // Nil rather than [] so a workspace that declares no environment encodes
                // exactly as it did before 1.3.
                environments: $0.environments.isEmpty ? nil : $0.environments,
                linkedFolder: $0.linkedFolder,
                unknownMembers: $0.unknownMembers
            )
        }

        let itemSnapshots = items.map { item in
            SecretItemSnapshot(
                id: item.id,
                title: item.title,
                typeRawValue: item.typeRawValue,
                environmentRawValue: item.environmentRawValue,
                customEnvironmentName: item.customEnvironmentName,
                notes: item.notes,
                tagsRawValue: item.tagsRawValue,
                isFavorite: item.isFavorite,
                isArchived: item.isArchived,
                createdAt: item.createdAt,
                updatedAt: item.updatedAt,
                lastAccessedAt: item.lastAccessedAt,
                expiresAt: item.expiresAt,
                deletedAt: item.deletedAt,
                workspaceID: item.workspace?.id,
                templateID: item.template?.id,
                fields: item.fields.map {
                    FieldValueSnapshot(
                        id: $0.id,
                        fieldKey: $0.fieldKey,
                        labelSnapshot: $0.labelSnapshot,
                        kindRawValue: $0.kindRawValue,
                        isSensitive: $0.isSensitive,
                        isCopyable: $0.isCopyable,
                        isMasked: $0.isMasked,
                        sortOrder: $0.sortOrder,
                        plainValue: $0.plainValue,
                        previousValues: $0.previousValues,
                        unknownMembers: $0.unknownMembers
                    )
                }.sorted {
                    if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                    return $0.id.uuidString < $1.id.uuidString
                },
                changeHistory: item.changeHistory,
                ignoredHealthIssues: item.ignoredHealthIssues,
                linkedFile: item.linkedFile,
                envLayout: item.envLayout,
                unknownMembers: item.unknownMembers
            )
        }

        let templateSnapshots = customTemplates.map { template in
            TemplateSnapshot(
                id: template.id,
                itemTypeRawValue: template.itemTypeRawValue,
                name: template.name,
                createdAt: template.createdAt,
                updatedAt: template.updatedAt,
                fieldDefinitions: template.fieldDefinitions.map {
                    TemplateFieldSnapshot(
                        id: $0.id,
                        key: $0.key,
                        label: $0.label,
                        kindRawValue: $0.kindRawValue,
                        isSensitive: $0.isSensitive,
                        isCopyable: $0.isCopyable,
                        isMaskedByDefault: $0.isMaskedByDefault,
                        sortOrder: $0.sortOrder,
                        unknownMembers: $0.unknownMembers
                    )
                }.sorted {
                    if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                    return $0.id.uuidString < $1.id.uuidString
                },
                unknownMembers: template.unknownMembers
            )
        }

        return VaultSnapshot(
            workspaces: workspaceSnapshots,
            items: itemSnapshots,
            customTemplates: templateSnapshots,
            masterPasswordHistory: masterPasswordHistory,
            // Nil rather than an empty state, so a vault that never used sharing encodes as before.
            sharing: sharing?.isEmpty == false ? sharing : nil,
            unknownMembers: unknownMembers
        )
    }

    private func load(_ snapshot: VaultSnapshot) {
        // Snapshots can come from an imported backup file, so duplicate ids must not trap.
        // Preserve every record while keeping references deterministic: when a malformed
        // snapshot repeats an id, references to that source id resolve to its first record and
        // later records receive stable derived ids instead of being silently discarded.
        var seenWorkspaceIDs: Set<UUID> = []
        var workspaceMap: [UUID: WorkspaceEntity] = [:]
        let loadedWorkspaces = snapshot.workspaces.map { workspaceSnapshot in
            let workspaceID = Self.uniqueID(
                preferred: workspaceSnapshot.id,
                namespace: "workspace",
                seen: &seenWorkspaceIDs
            )
            let workspace = WorkspaceEntity(
                id: workspaceID,
                name: workspaceSnapshot.name,
                icon: workspaceSnapshot.icon,
                colorHex: workspaceSnapshot.colorHex,
                notes: workspaceSnapshot.notes,
                isArchived: workspaceSnapshot.isArchived,
                createdAt: workspaceSnapshot.createdAt,
                updatedAt: workspaceSnapshot.updatedAt,
                sortOrder: workspaceSnapshot.sortOrder,
                // Snapshots also arrive from imported backups, which are untrusted input even
                // after their password is accepted: clamp the list rather than store it as-is.
                environments: WorkspaceEnvironment.sanitizedList(workspaceSnapshot.environments ?? []),
                linkedFolder: workspaceSnapshot.linkedFolder,
                unknownMembers: workspaceSnapshot.unknownMembers
            )
            if workspaceMap[workspaceSnapshot.id] == nil {
                workspaceMap[workspaceSnapshot.id] = workspace
            }
            return workspace
        }

        let builtInTemplateMap = Dictionary(
            builtInTemplates.map { ($0.id, $0) },
            uniquingKeysWith: { first, _ in first }
        )
        var seenTemplateIDs = Set(builtInTemplateMap.keys)
        var customTemplateMap: [UUID: SecretFieldTemplateEntity] = [:]
        let loadedCustomTemplates = snapshot.customTemplates.map { templateSnapshot in
            let templateID = Self.uniqueID(
                preferred: templateSnapshot.id,
                namespace: "custom-template",
                seen: &seenTemplateIDs
            )
            let template = SecretFieldTemplateEntity(
                id: templateID,
                itemType: SecretItemType(rawValue: templateSnapshot.itemTypeRawValue) ?? .customTemplate,
                name: templateSnapshot.name,
                isBuiltIn: false,
                createdAt: templateSnapshot.createdAt,
                updatedAt: templateSnapshot.updatedAt,
                unknownMembers: templateSnapshot.unknownMembers
            )
            // The raw type, not the fallback: a type from a newer PassStore must survive a save.
            template.itemTypeRawValue = templateSnapshot.itemTypeRawValue
            var seenDefinitionIDs: Set<UUID> = []
            template.fieldDefinitions = templateSnapshot.fieldDefinitions.map { fieldSnapshot in
                let definitionID = Self.uniqueID(
                    preferred: fieldSnapshot.id,
                    namespace: "template-definition|\(templateID.uuidString)",
                    seen: &seenDefinitionIDs
                )
                let definition = SecretFieldDefinitionEntity(
                    id: definitionID,
                    key: fieldSnapshot.key,
                    label: fieldSnapshot.label,
                    kind: FieldKind(rawValue: fieldSnapshot.kindRawValue) ?? .text,
                    isSensitive: fieldSnapshot.isSensitive,
                    isCopyable: fieldSnapshot.isCopyable,
                    isMaskedByDefault: fieldSnapshot.isMaskedByDefault,
                    sortOrder: fieldSnapshot.sortOrder,
                    unknownMembers: fieldSnapshot.unknownMembers,
                    template: template
                )
                definition.kindRawValue = fieldSnapshot.kindRawValue
                return definition
            }.sorted {
                if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                return $0.id.uuidString < $1.id.uuidString
            }
            // A custom record may maliciously collide with a built-in id. Built-ins remain
            // authoritative; otherwise the first custom record owns the source id.
            if builtInTemplateMap[templateSnapshot.id] == nil,
               customTemplateMap[templateSnapshot.id] == nil {
                customTemplateMap[templateSnapshot.id] = template
            }
            return template
        }

        let templatesByID = builtInTemplateMap.merging(customTemplateMap) { builtIn, _ in builtIn }

        var seenItemIDs: Set<UUID> = []
        let items = snapshot.items.map { itemSnapshot in
            let itemID = Self.uniqueID(
                preferred: itemSnapshot.id,
                namespace: "item",
                seen: &seenItemIDs
            )
            let item = SecretItemEntity(
                id: itemID,
                title: itemSnapshot.title,
                type: SecretItemType(rawValue: itemSnapshot.typeRawValue) ?? .generic,
                environment: itemSnapshot.environmentRawValue == EnvironmentKind.custom.rawValue
                    ? .custom(itemSnapshot.customEnvironmentName ?? "Custom")
                    : .preset(EnvironmentKind(rawValue: itemSnapshot.environmentRawValue) ?? .dev),
                notes: itemSnapshot.notes,
                tags: itemSnapshot.tagsRawValue
                    .split(separator: ",")
                    .map(String.init),
                isFavorite: itemSnapshot.isFavorite,
                isArchived: itemSnapshot.isArchived,
                createdAt: itemSnapshot.createdAt,
                updatedAt: itemSnapshot.updatedAt,
                lastAccessedAt: itemSnapshot.lastAccessedAt,
                expiresAt: itemSnapshot.expiresAt,
                deletedAt: itemSnapshot.deletedAt,
                workspace: itemSnapshot.workspaceID.flatMap { workspaceMap[$0] },
                template: itemSnapshot.templateID.flatMap { templatesByID[$0] },
                changeHistory: Self.uniqueChangeHistory(
                    itemSnapshot.changeHistory,
                    namespace: "item-history|\(itemID.uuidString)"
                ),
                ignoredHealthIssues: Self.uniqueIgnoredIssues(itemSnapshot.ignoredHealthIssues),
                linkedFile: itemSnapshot.linkedFile,
                envLayout: itemSnapshot.envLayout,
                unknownMembers: itemSnapshot.unknownMembers
            )
            // Raw values, not the fallbacks: a type or environment from a newer PassStore must
            // survive a save. Such an item is read-only (`hasUnsupportedContent`).
            item.typeRawValue = itemSnapshot.typeRawValue
            if EnvironmentKind(rawValue: itemSnapshot.environmentRawValue) == nil {
                item.environmentRawValue = itemSnapshot.environmentRawValue
                item.customEnvironmentName = itemSnapshot.customEnvironmentName
            }
            var seenFieldIDs: Set<UUID> = []
            item.fields = itemSnapshot.fields.map { fieldSnapshot in
                let fieldID = Self.uniqueID(
                    preferred: fieldSnapshot.id,
                    namespace: "item-field|\(itemID.uuidString)",
                    seen: &seenFieldIDs
                )
                let field = SecretFieldValueEntity(
                    id: fieldID,
                    fieldKey: fieldSnapshot.fieldKey,
                    labelSnapshot: fieldSnapshot.labelSnapshot,
                    kind: FieldKind(rawValue: fieldSnapshot.kindRawValue) ?? .text,
                    isSensitive: fieldSnapshot.isSensitive,
                    isCopyable: fieldSnapshot.isCopyable,
                    isMasked: fieldSnapshot.isMasked,
                    sortOrder: fieldSnapshot.sortOrder,
                    plainValue: fieldSnapshot.plainValue,
                    previousValues: fieldSnapshot.isSensitive
                        ? Self.uniqueValueHistory(
                            fieldSnapshot.previousValues,
                            namespace: "value-history|\(itemID.uuidString)|\(fieldID.uuidString)"
                        )
                        : [],
                    unknownMembers: fieldSnapshot.unknownMembers,
                    item: item
                )
                field.kindRawValue = fieldSnapshot.kindRawValue
                return field
            }.sorted {
                if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
                return $0.id.uuidString < $1.id.uuidString
            }
            return item
        }

        var orderedWorkspaces = loadedWorkspaces.sorted {
            if $0.updatedAt != $1.updatedAt { return $0.updatedAt > $1.updatedAt }
            return $0.id.uuidString < $1.id.uuidString
        }
        if orderedWorkspaces.count > 1, orderedWorkspaces.allSatisfy({ $0.sortOrder == 0 }) {
            for (index, ws) in orderedWorkspaces.enumerated() {
                ws.sortOrder = index
            }
        }
        orderedWorkspaces.sort {
            if $0.sortOrder != $1.sortOrder { return $0.sortOrder < $1.sortOrder }
            return $0.id.uuidString < $1.id.uuidString
        }
        workspaces = orderedWorkspaces
        self.items = items
        customTemplates = loadedCustomTemplates.sorted {
            let comparison = $0.name.localizedCaseInsensitiveCompare($1.name)
            if comparison != .orderedSame { return comparison == .orderedAscending }
            return $0.id.uuidString < $1.id.uuidString
        }
        masterPasswordHistory = Self.uniqueMasterPasswordHistory(
            snapshot.masterPasswordHistory,
            namespace: "master-password-history"
        )
        sharing = snapshot.sharing
        unknownMembers = snapshot.unknownMembers

        for workspace in workspaces {
            workspace.items = items
                .filter { $0.workspace?.id == workspace.id }
                .sorted { $0.updatedAt > $1.updatedAt }
        }
    }

    /// Produces the same canonical representation used after an unlock without touching the
    /// live entity graph. Backup merge uses this so importing one malformed-but-decodable
    /// file twice remains idempotent even when ids or history entries had to be repaired.
    func normalizedSnapshotCopy(_ snapshot: VaultSnapshot) -> VaultSnapshot {
        let normalizer = VaultMemoryStore(builtInTemplates: builtInTemplates)
        normalizer.activate(snapshot: snapshot, persistHandler: {})
        var normalized = normalizer.makeSnapshot()
        normalized.privateSidebarTagsOrder = snapshot.privateSidebarTagsOrder
        normalized.privateSidebarEnvironmentsOrder = snapshot.privateSidebarEnvironmentsOrder
        normalizer.clear()
        return normalized
    }

    private static func uniqueID(
        preferred: UUID,
        namespace: String,
        seen: inout Set<UUID>
    ) -> UUID {
        if seen.insert(preferred).inserted { return preferred }

        var attempt = 1
        while true {
            let input = Data("\(namespace)|\(preferred.uuidString)|\(attempt)".utf8)
            var bytes = Array(SHA256.hash(data: input).prefix(16))
            bytes[6] = (bytes[6] & 0x0F) | 0x50
            bytes[8] = (bytes[8] & 0x3F) | 0x80
            let candidate = UUID(uuid: (
                bytes[0], bytes[1], bytes[2], bytes[3],
                bytes[4], bytes[5], bytes[6], bytes[7],
                bytes[8], bytes[9], bytes[10], bytes[11],
                bytes[12], bytes[13], bytes[14], bytes[15]
            ))
            if seen.insert(candidate).inserted { return candidate }
            attempt += 1
        }
    }

    private static func uniqueValueHistory(
        _ values: [SecretValueVersion],
        namespace: String
    ) -> [SecretValueVersion] {
        var seen: Set<UUID> = []
        return values
            .enumerated()
            .sorted {
                if $0.element.replacedAt != $1.element.replacedAt {
                    return $0.element.replacedAt > $1.element.replacedAt
                }
                return $0.offset < $1.offset
            }
            .prefix(SecretItemRepository.valueHistoryLimit)
            .map { indexed in
                let value = indexed.element
                let id = uniqueID(preferred: value.id, namespace: namespace, seen: &seen)
                guard id != value.id else { return value }
                return SecretValueVersion(
                    id: id,
                    value: value.value,
                    replacedAt: value.replacedAt,
                    unknownMembers: value.unknownMembers
                )
            }
    }

    private static func uniqueChangeHistory(
        _ entries: [SecretItemChangeEntry],
        namespace: String
    ) -> [SecretItemChangeEntry] {
        var seen: Set<UUID> = []
        return entries
            .enumerated()
            .sorted {
                if $0.element.changedAt != $1.element.changedAt {
                    return $0.element.changedAt > $1.element.changedAt
                }
                return $0.offset < $1.offset
            }
            .prefix(SecretItemRepository.historyLimit)
            .map { indexed in
                let entry = indexed.element
                let id = uniqueID(preferred: entry.id, namespace: namespace, seen: &seen)
                guard id != entry.id else { return entry }
                return SecretItemChangeEntry(
                    id: id,
                    kind: entry.kind,
                    changedAt: entry.changedAt,
                    detail: entry.detail
                )
            }
    }

    private static func uniqueIgnoredIssues(_ issues: [IgnoredHealthIssue]) -> [IgnoredHealthIssue] {
        var seen: Set<String> = []
        var result: [IgnoredHealthIssue] = []
        for issue in issues where seen.insert(issue.id).inserted {
            result.append(issue)
            if result.count == 500 { break }
        }
        return result
    }

    private static func uniqueMasterPasswordHistory(
        _ entries: [MasterPasswordChangeEntry],
        namespace: String
    ) -> [MasterPasswordChangeEntry] {
        var seen: Set<UUID> = []
        return entries
            .enumerated()
            .sorted {
                if $0.element.changedAt != $1.element.changedAt {
                    return $0.element.changedAt > $1.element.changedAt
                }
                return $0.offset < $1.offset
            }
            .prefix(Self.masterPasswordHistoryLimit)
            .map { indexed in
                let entry = indexed.element
                let id = uniqueID(preferred: entry.id, namespace: namespace, seen: &seen)
                guard id != entry.id else { return entry }
                return MasterPasswordChangeEntry(id: id, kind: entry.kind, changedAt: entry.changedAt)
            }
    }
}

final class FileEncryptedVaultStore: EncryptedVaultStore, RelocatableVaultStore {
    private static let maximumVaultFileSize = 256 * 1_024 * 1_024
    /// Not `let`: the owner can move the vault to a folder of their choosing, and the live store
    /// has to follow it without the app being relaunched.
    private var directoryURL: URL
    /// The app's own container folder. Only there is a failure to keep the folder owner-only
    /// (0700) treated as a failed save; a folder the owner chose is theirs to set up.
    private let managedDirectoryURL: URL
    /// Every file operation goes through here, so tests can interrupt a write sequence after any
    /// step and check that the folder still holds an openable vault.
    fileprivate let fileSystem: VaultFileSystem
    private var cachedPrimaryPackage: PrimaryPackage?

    /// Derived rather than stored, so moving the vault is one assignment and cannot leave one
    /// path pointing at the old folder.
    private var envelopeURL: URL { directoryURL.appendingPathComponent("vault.enc", isDirectory: false) }
    private var metadataURL: URL { directoryURL.appendingPathComponent("vault.meta", isDirectory: false) }
    private var primaryPackageURL: URL { directoryURL.appendingPathComponent("vault.package", isDirectory: false) }

    private struct PrimaryPackage: Codable {
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
    }

    init(
        fileSystem: VaultFileSystem = PosixVaultFileSystem(),
        baseDirectory: URL? = nil,
        managedDirectory: URL? = nil,
        bundleIdentifier: String = Bundle.main.bundleIdentifier ?? "app.makio.PassStore"
    ) {
        let containerDirectory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent(bundleIdentifier, isDirectory: true)
        self.directoryURL = baseDirectory ?? containerDirectory
        self.managedDirectoryURL = managedDirectory ?? containerDirectory
        self.fileSystem = fileSystem
    }

    /// True while the vault lives in the app's own container rather than a folder the owner chose.
    private var isInManagedDirectory: Bool {
        directoryURL.standardizedFileURL.path == managedDirectoryURL.standardizedFileURL.path
    }

    // MARK: - Relocation

    var currentDirectory: URL { directoryURL }

    /// Every vault file in `directory`, in the order they should be copied. The vault file is
    /// required: `vault.v2` when there is one, otherwise the package. The rest (the stub or the
    /// downgrade mirror, rollback copies, the pre-v2 and set-aside copies) are worth bringing
    /// along but not worth failing a move over. Only the fixed names are listed when the folder
    /// cannot be read.
    private func artifactNames(in directory: URL) -> [(name: String, isRequired: Bool)] {
        let names = (try? fileSystem.contentsOfDirectory(at: directory)).map(VaultArtifacts.artifacts(among:))
        let required = names?.contains(VaultArtifacts.formatV2) == true ? VaultArtifacts.formatV2 : VaultArtifacts.package
        var listed = names ?? VaultArtifacts.fixedNames
        if !listed.contains(required) { listed.insert(required, at: 0) }
        return listed.map { ($0, $0 == required) }
    }

    /// Names of every fixed-name file a vault of any supported format can leave in its folder.
    /// Set-aside copies (`vault.package.1x-…`) carry a date; see `VaultArtifacts.isArtifact`.
    static let artifactFileNames: [String] = VaultArtifacts.fixedNames

    /// Copies the vault into `destination` without touching what is already here.
    ///
    /// Deliberately a copy and not a move: the original stays put until the caller has opened the
    /// copy and satisfied itself that it works. Losing a vault to a half-finished move is not a
    /// recoverable mistake.
    @discardableResult
    func copyArtifacts(to destination: URL) throws -> [URL] {
        try createDirectoryIfMissing(destination)
        try? fileSystem.setPermissions(0o700, at: destination)

        var written: [URL] = []
        do {
            for artifact in artifactNames(in: directoryURL) {
                let source = directoryURL.appendingPathComponent(artifact.name, isDirectory: false)
                guard fileSystem.fileExists(at: source) else {
                    if artifact.isRequired { throw VaultCryptoError.metadataMissing }
                    continue
                }
                let target = destination.appendingPathComponent(artifact.name, isDirectory: false)
                // Each copy is written like any other vault file: a crash mid-copy leaves either
                // no file or a whole one in the destination, never a truncated package.
                try fileSystem.writeDurably(try readBoundedData(from: source), to: target, synchronizingDirectory: false)
                written.append(target)
            }
            _ = try? fileSystem.synchronizeDirectory(at: destination, .full)
        } catch {
            // Leave nothing half-written behind in somebody's Dropbox folder.
            try? fileSystem.removeDurably(written)
            throw error
        }
        return written
    }

    /// Removes the vault files from the folder the store is currently pointing at, including
    /// temporary files an interrupted write left behind — they can hold a whole vault package.
    func removeArtifactsFromCurrentDirectory() throws {
        try removeArtifacts(in: directoryURL)
    }

    func removeArtifacts(in directory: URL) throws {
        if directory.standardizedFileURL == directoryURL.standardizedFileURL {
            cachedPrimaryPackage = nil
        }
        let urls = artifactNames(in: directory).map { directory.appendingPathComponent($0.name, isDirectory: false) }
        try fileSystem.removeDurably(urls + leftoverTemporaryFiles(in: directory))
    }

    /// `.vault.*.tmp` files from writes that never reached their rename, e.g. after a crash.
    ///
    /// With `olderThan`, only files last modified at least that long ago: a fresh one may be
    /// another PassStore's write still in progress (the same vault open on two Macs), and
    /// removing it would make that save fail.
    private func leftoverTemporaryFiles(in directory: URL? = nil, olderThan age: TimeInterval? = nil) -> [URL] {
        let directory = directory ?? directoryURL
        guard let names = try? fileSystem.contentsOfDirectory(at: directory) else { return [] }
        return names
            .filter(VaultArtifacts.isTemporaryFile)
            .map { directory.appendingPathComponent($0, isDirectory: false) }
            .filter { url in
                guard let age else { return true }
                return isOlder(url, than: age)
            }
    }

    private func isOlder(_ url: URL, than age: TimeInterval) -> Bool {
        guard let modified = fileSystem.linkStatus(at: url)?.modified else { return false }
        return Date().timeIntervalSince(modified) >= age
    }

    private func isOlderThanStaleAge(_ url: URL) -> Bool {
        isOlder(url, than: Self.staleTemporaryFileAge)
    }

    /// How old a temporary file must be before housekeeping treats it as a crash leftover.
    static let staleTemporaryFileAge: TimeInterval = 10 * 60

    /// Points the store at another folder. The cache is dropped because it describes the old one.
    func relocate(to destination: URL) {
        directoryURL = destination
        cachedPrimaryPackage = nil
    }

    /// A format 1 package or mirror pair, or a format 2 vault (whose `vault.package` is a stub,
    /// or is missing while the folder syncs).
    func hasVault() -> Bool {
        fileSystem.fileExists(at: primaryPackageURL)
            || (fileSystem.fileExists(at: envelopeURL) && fileSystem.fileExists(at: metadataURL))
            || fileSystem.fileExists(at: formatV2URL)
    }

    private var formatV2URL: URL { directoryURL.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false) }

    func loadMetadata() throws -> VaultMetadata {
        if let package = try loadPrimaryPackageIfPresent() {
            return package.metadata
        }
        let data = try readBoundedData(from: metadataURL)
        return try JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: data)
    }

    /// Re-reads the package from disk, discarding the cached copy first.
    func loadMetadataFromStorage() throws -> VaultMetadata {
        cachedPrimaryPackage = nil
        return try loadMetadata()
    }

    func loadEnvelope() throws -> VaultEnvelope {
        if let package = try loadPrimaryPackageIfPresent() {
            return package.envelope
        }
        let data = try readBoundedData(from: envelopeURL)
        return try JSONDecoder.vaultDecoder.decode(VaultEnvelope.self, from: data)
    }

    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        // Read before anything is replaced. Only a vault that was read successfully and wraps
        // the key differently makes this a master password change. One that cannot be read is
        // not written over at all: what is there may be a newer version, or a newer format,
        // that another Mac saved — and guessing would either skip the password change's own
        // order or clear files out on a misreading.
        let onDisk = onDiskWrapper()
        if case let .unreadable(error) = onDisk { throw VaultWriteNotStarted(reason: error) }
        let changesWrapper = if case let .readable(previous) = onDisk { previous != metadata.wrappedVaultKey } else { false }

        let packageData: Data
        let mirror: (metadata: Data, envelope: Data)
        do {
            // Owner-only directory: rwx------ (0700)
            try createDirectoryIfMissing(directoryURL)
            if isInManagedDirectory {
                try fileSystem.setPermissions(0o700, at: directoryURL)
            } else {
                // A folder the owner chose (a synced folder, an external drive) may not allow its
                // mode to be changed. Every vault file inside it is still written 0600, so failing
                // to tighten the folder must not turn into a failed save.
                try? fileSystem.setPermissions(0o700, at: directoryURL)
            }
            packageData = try JSONEncoder.vaultEncoder.encode(
                PrimaryPackage(metadata: metadata, envelope: envelope)
            )
            guard packageData.count <= Self.maximumVaultFileSize else {
                throw VaultCryptoError.vaultContentsTooLarge
            }
            mirror = (
                metadata: try JSONEncoder.vaultEncoder.encode(metadata),
                envelope: try JSONEncoder.vaultEncoder.encode(envelope)
            )
        } catch {
            // Nothing has been written yet; a password change says so, see `saveChangingWrapper`.
            throw changesWrapper ? VaultWriteNotStarted(reason: error) : error
        }

        switch onDisk {
        case .readable where changesWrapper:
            try saveChangingWrapper(metadata: metadata, envelope: envelope, packageData: packageData, mirror: mirror)
        case .readable:
            try saveKeepingWrapper(metadata: metadata, envelope: envelope, packageData: packageData, mirror: mirror, mirrorMustMatch: false)
        case .absent, .unreadable:
            try saveKeepingWrapper(metadata: metadata, envelope: envelope, packageData: packageData, mirror: mirror, mirrorMustMatch: true)
        }
    }

    private enum OnDiskWrapper {
        case absent
        case unreadable(Error)
        case readable(WrappedVaultKey)
    }

    private func onDiskWrapper() -> OnDiskWrapper {
        if cachedPrimaryPackage == nil,
           !fileSystem.fileExists(at: primaryPackageURL),
           !fileSystem.fileExists(at: metadataURL) {
            return .absent
        }
        do {
            return .readable(try loadMetadata().wrappedVaultKey)
        } catch {
            return .unreadable(error)
        }
    }

    /// An ordinary save.
    ///
    /// **Commit point: the package's rename.** Its contents are flushed with a barrier first, so
    /// they reach the medium before the new name can. The folder gets one full flush at the end,
    /// after the mirror pair: until then a power cut leaves the previous package, which is still
    /// a whole vault, and the mirror is a best-effort copy whose halves may come from different
    /// saves anyway. Each full flush costs a few milliseconds whatever the size, and ordinary
    /// saves are almost all of them.
    private func saveKeepingWrapper(
        metadata: VaultMetadata,
        envelope: VaultEnvelope,
        packageData: Data,
        mirror: (metadata: Data, envelope: Data),
        mirrorMustMatch: Bool
    ) throws {
        // One atomic rename means metadata (including the wrapped master key) and ciphertext can
        // never come from different save attempts.
        try writeOwnerOnlyAtomically(packageData, to: primaryPackageURL, synchronizingDirectory: false)
        cachedPrimaryPackage = PrimaryPackage(metadata: metadata, envelope: envelope)
        defer {
            // After the rename, never a reason to fail the save; see `writeDurably`.
            _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
        }

        // Keep the 1.1.1 pair as a best-effort downgrade mirror. A mirror failure must not
        // turn an already written package into a reported failure or trigger rollback — with one
        // exception: a mirror that may still hold a different wrapped key.
        do {
            try writeOwnerOnlyAtomically(mirror.metadata, to: metadataURL, synchronizingDirectory: false)
            try writeOwnerOnlyAtomically(mirror.envelope, to: envelopeURL, synchronizingDirectory: false)
        } catch {
            // The package above remains complete and is always preferred by this version. A
            // stale or half-updated mirror is worse than none, so it goes.
            try? removeExistingFiles([metadataURL, envelopeURL])
            // A mirror that survived both the write and the removal could keep opening with
            // another password. Report it, so the caller puts the previous state back.
            if mirrorMustMatch, !compatibilityMirrorIsAbsentOrWraps(metadata.wrappedVaultKey) {
                throw error
            }
        }
    }

    /// A save that changes the wrapped vault key: a master password change, or the write that
    /// puts the previous password back after one failed.
    ///
    /// 1. **Prepare.** Every file the change needs is written to a temporary file and flushed:
    ///    the rollback copy under the new wrapper, the rollback copy as it is now (to put back),
    ///    the package, and the mirror pair. Nothing anyone opens has changed yet, so any failure
    ///    — a full disk included — removes what was prepared and leaves the folder as it was. A
    ///    rollback copy that cannot be prepared stops the change: it may be all that is left of
    ///    the owner's data after a mistaken import, and is never traded for a new password.
    /// 2. **Clear the way.** The mirror (holding the outgoing wrapper) is removed, and the
    ///    rollback copy takes the new wrapper, each flushed before the next step. The copy is
    ///    then ahead of the package — the safe direction: it opens with a password that has not
    ///    taken effect, never with a retired one, and the next unlock puts it back in line.
    /// 3. **Commit point: the package's rename**, right after checking that nobody else has
    ///    written the package since it was read. Before it the vault opens with the previous
    ///    password, after it with the new one. If the check or the rename fails, the rollback copy
    ///    is put back from its prepared original — a rename, which needs no free space.
    /// 4. After the commit nothing fails the save (unless the package turns out to have been
    ///    swapped by someone else, which fails loudly). The prepared original of the rollback
    ///    copy — the last file holding the outgoing wrapper — goes first, then the mirror comes
    ///    back under the new wrapper (only if the commit's flush succeeded).
    ///
    /// Every failure before the commit throws `VaultWriteNotStarted`: nothing anyone opens has
    /// changed (at most the best-effort mirror is gone), so there is nothing for the caller to
    /// repair. Each ordering point is a full flush of the folder; one that fails with a real error
    /// aborts the change, while a volume that cannot flush directories at all (some network
    /// shares) gets the order of the calls and no more.
    private func saveChangingWrapper(
        metadata: VaultMetadata,
        envelope: VaultEnvelope,
        packageData: Data,
        mirror: (metadata: Data, envelope: Data)
    ) throws {
        // Leftovers of interrupted writes can hold a whole package under the outgoing wrapper.
        try? removeExistingFiles(leftoverTemporaryFiles(olderThan: Self.staleTemporaryFileAge))

        // Prepared files not yet renamed into place; whatever is left here on the way out goes.
        var pending: [PreparedFile] = []
        func abandon(_ error: Error) -> Error {
            for file in pending { fileSystem.discard(file) }
            pending = []
            _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
            return error is VaultWriteNotStarted ? error : VaultWriteNotStarted(reason: error)
        }

        // 1. Prepare.
        let packageOnDisk: VaultMetadata?
        let rollback: (rewrapped: PreparedFile, original: PreparedFile)?
        let packageFile: PreparedFile
        var mirrorFiles: (metadata: PreparedFile, envelope: PreparedFile)?
        do {
            packageOnDisk = try currentPackageMetadataOnDisk()
            rollback = try prepareRollbackCopy(for: metadata.wrappedVaultKey)
            if let rollback { pending += [rollback.rewrapped, rollback.original] }
            packageFile = try fileSystem.prepareTemporaryFile(packageData, for: primaryPackageURL)
            pending.append(packageFile)
            // The mirror is a best-effort copy: if it cannot be prepared, the change goes ahead
            // and leaves none rather than a stale one.
            if let metadataFile = try? fileSystem.prepareTemporaryFile(mirror.metadata, for: metadataURL) {
                pending.append(metadataFile)
                if let envelopeFile = try? fileSystem.prepareTemporaryFile(mirror.envelope, for: envelopeURL) {
                    pending.append(envelopeFile)
                    mirrorFiles = (metadataFile, envelopeFile)
                }
            }
            // Everything prepared is on the medium before anything is replaced.
            try fileSystem.synchronizeDirectory(at: directoryURL, .full)
        } catch {
            throw abandon(error)
        }

        // 2. Clear the way.
        var rollbackReplaced = false
        func putRollbackCopyBack() {
            guard rollbackReplaced, let rollback else { return }
            try? fileSystem.moveIntoPlace(rollback.original, at: rollbackPackageURL)
            pending.removeAll { $0.url == rollback.original.url }
            _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
        }
        do {
            try removeExistingFiles([metadataURL, envelopeURL], strict: true)
            if let rollback {
                pending.removeAll { $0.url == rollback.rewrapped.url }
                try fileSystem.moveIntoPlace(rollback.rewrapped, at: rollbackPackageURL)
                rollbackReplaced = true
                try fileSystem.synchronizeDirectory(at: directoryURL, .full)
            }
            // 3. Commit point. A package another writer replaced since it was read (a synced
            // folder) is not overwritten; that is a conflict for the owner to resolve.
            guard Self.isSameWrite(try currentPackageMetadataOnDisk(), packageOnDisk) else {
                throw VaultCryptoError.vaultChangedElsewhere
            }
            pending.removeAll { $0.url == packageFile.url }
            do {
                try fileSystem.moveIntoPlace(packageFile, at: primaryPackageURL)
            } catch VaultFileSystemError.replacedDuringRename(let name) {
                // The rename happened; the destination is someone else's file. Not a failure to
                // undo quietly: say so.
                for file in pending { fileSystem.discard(file) }
                throw VaultFileSystemError.replacedDuringRename(name)
            }
        } catch let error as VaultFileSystemError where error != .temporaryFileChanged {
            throw error
        } catch {
            putRollbackCopyBack()
            throw abandon(error)
        }
        cachedPrimaryPackage = PrimaryPackage(metadata: metadata, envelope: envelope)
        // Nothing after the rename can fail the save. But the mirror may come back only once the
        // commit is known to be on the medium: otherwise a power cut could keep the mirror under
        // the new wrapper and lose the package that carries it. Without that certainty the change
        // leaves no mirror, which only a 1.1.1 downgrade would miss.
        let commitIsDurable = (try? fileSystem.synchronizeDirectory(at: directoryURL, .full)) == true

        // 4. After the commit. The outgoing wrapper's last copy goes first, with one retry.
        if let rollback {
            pending.removeAll { $0.url == rollback.original.url }
            fileSystem.close(rollback.original.handle)
            if (try? fileSystem.removeItem(at: rollback.original.url)) == nil {
                try? fileSystem.removeItem(at: rollback.original.url)
            }
        }
        if commitIsDurable, let mirrorFiles {
            pending.removeAll { $0.url == mirrorFiles.metadata.url || $0.url == mirrorFiles.envelope.url }
            // `moveIntoPlace` closes its file either way; each file is handed over exactly once.
            if (try? fileSystem.moveIntoPlace(mirrorFiles.metadata, at: metadataURL)) == nil {
                fileSystem.discard(mirrorFiles.envelope)
                try? removeExistingFiles([metadataURL, envelopeURL])
            } else if (try? fileSystem.moveIntoPlace(mirrorFiles.envelope, at: envelopeURL)) == nil {
                try? removeExistingFiles([metadataURL, envelopeURL])
            }
        }
        for file in pending { fileSystem.discard(file) }
        _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
    }

    private static func isSameWrite(_ first: VaultMetadata?, _ second: VaultMetadata?) -> Bool {
        guard let first, let second else { return first == nil && second == nil }
        return first.writeCounter == second.writeCounter
            && first.lastWriterID == second.lastWriterID
            && first.updatedAt == second.updatedAt
            && first.wrappedVaultKey == second.wrappedVaultKey
    }

    /// The package's metadata as it is on disk now (not the cache), or nil if there is none.
    private func currentPackageMetadataOnDisk() throws -> VaultMetadata? {
        guard fileSystem.linkStatus(at: primaryPackageURL) != nil else { return nil }
        return try JSONDecoder.vaultDecoder.decode(PrimaryPackage.self, from: readBoundedData(from: primaryPackageURL)).metadata
    }

    /// Prepares the rollback copy for `newKey`: the copy rewritten under it, and the copy as it
    /// is now. A pre-release format is first brought to the current one under the wrapper it
    /// already has. Nil when there is no copy or it already carries `newKey`.
    ///
    /// Any failure is reported as `rollbackCopyBlocksPasswordChange`, and nothing it wrote is a
    /// change anyone can see: the upgrade keeps the copy's contents and its wrapper.
    private func prepareRollbackCopy(for newKey: WrappedVaultKey) throws -> (rewrapped: PreparedFile, original: PreparedFile)? {
        var rewrapped: PreparedFile?
        do {
            try upgradeLegacyRollbackCopy()
            guard fileSystem.fileExists(at: rollbackPackageURL) else { return nil }
            let original = try readBoundedData(from: rollbackPackageURL)
            let package = try JSONDecoder.vaultDecoder.decode(RollbackPackage.self, from: original)
            guard package.metadata.wrappedVaultKey != newKey else { return nil }
            rewrapped = try fileSystem.prepareTemporaryFile(
                try encodeRollbackPackage(package, wrappedKey: newKey),
                for: rollbackPackageURL
            )
            let originalCopy = try fileSystem.prepareTemporaryFile(original, for: rollbackPackageURL)
            return (rewrapped!, originalCopy)
        } catch {
            if let rewrapped { fileSystem.discard(rewrapped) }
            throw VaultCryptoError.rollbackCopyBlocksPasswordChange
        }
    }

    /// True when `vault.meta` is gone, or provably wraps the vault key as `wrappedKey` does.
    private func compatibilityMirrorIsAbsentOrWraps(_ wrappedKey: WrappedVaultKey) -> Bool {
        guard fileSystem.fileExists(at: metadataURL) else { return true }
        guard let data = try? readBoundedData(from: metadataURL),
              let mirrored = try? JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: data) else {
            return false
        }
        return mirrored.wrappedVaultKey == wrappedKey
    }

    func resetSecureVault() throws {
        cachedPrimaryPackage = nil
        // Try every target even if one deletion fails, then report the first failure. Erase
        // must not silently leave a rollback copy or half of the primary vault behind — nor a
        // format 2 vault, its rollback copies or the copies kept from before its upgrade.
        let targets = [
            envelopeURL,
            metadataURL,
            primaryPackageURL,
            rollbackPackageURL,
            rollbackEnvelopeURL,
            rollbackMetadataURL,
        ]
        let formatV2Targets = artifactNames(in: directoryURL)
            .map { directoryURL.appendingPathComponent($0.name, isDirectory: false) }
            .filter { !targets.contains($0) }
        try removeExistingFiles(targets + formatV2Targets + leftoverTemporaryFiles())
    }

    // MARK: - Rollback copy

    private var rollbackEnvelopeURL: URL { directoryURL.appendingPathComponent("vault.enc.rollback", isDirectory: false) }
    private var rollbackMetadataURL: URL { directoryURL.appendingPathComponent("vault.meta.rollback", isDirectory: false) }
    private var rollbackPackageURL: URL { directoryURL.appendingPathComponent("vault.rollback", isDirectory: false) }

    private struct RollbackPackage: Codable {
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
        /// Present in all newly written packages.
        let settingsEnvelope: VaultEnvelope?
        /// Decode-only compatibility with pre-release 1.2 packages. Kept optional so new
        /// packages serialize `null`, never the owner's tags or environment names.
        let settings: ExportedSettingsPayload?
        let takenAt: Date

        /// `settingsEnvelope` is nil only for a copy brought over from a pre-release format.
        init(
            metadata: VaultMetadata,
            envelope: VaultEnvelope,
            settingsEnvelope: VaultEnvelope?,
            takenAt: Date
        ) {
            self.metadata = metadata
            self.envelope = envelope
            self.settingsEnvelope = settingsEnvelope
            self.settings = nil
            self.takenAt = takenAt
        }
    }

    /// Snapshots the on-disk vault before a destructive operation (currently: restoring a
    /// backup). The copy stays encrypted with the same key, so this adds no new exposure —
    /// it only means "replace my whole vault" is survivable across a relaunch.
    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws {
        guard hasVault() else {
            throw VaultCryptoError.metadataMissing
        }
        let package = RollbackPackage(
            metadata: try loadMetadata(),
            envelope: try loadEnvelope(),
            settingsEnvelope: settingsEnvelope,
            takenAt: .now
        )
        let data = try JSONEncoder.vaultEncoder.encode(package)
        guard data.count <= Self.maximumVaultFileSize else {
            throw VaultCryptoError.vaultContentsTooLarge
        }
        // One atomic package prevents a crash between copying metadata and ciphertext from
        // leaving a mismatched rollback pair. The old rollback remains valid until this write
        // has succeeded.
        try writeOwnerOnlyAtomically(data, to: rollbackPackageURL)
        try removeExistingFiles([rollbackEnvelopeURL, rollbackMetadataURL])
    }

    func rollbackCopyDate() -> Date? {
        if let data = try? readBoundedData(from: rollbackPackageURL),
           let package = try? JSONDecoder.vaultDecoder.decode(RollbackPackage.self, from: data) {
            return package.takenAt
        }
        guard fileSystem.fileExists(at: rollbackEnvelopeURL), fileSystem.fileExists(at: rollbackMetadataURL) else {
            return nil
        }
        return fileSystem.modificationDate(at: rollbackEnvelopeURL)
    }

    /// The copy as it is on disk, read and decoded but not written anywhere. The session
    /// decrypts it before restoring anything, so a damaged copy, or one from another vault,
    /// leaves the vault exactly as it is.
    func loadRollbackCopy() throws -> RollbackCopy {
        if fileSystem.fileExists(at: rollbackPackageURL) {
            let package = try loadRollbackPackage()
            let settings: RollbackSettingsPayload? = if let settingsEnvelope = package.settingsEnvelope {
                .encrypted(settingsEnvelope)
            } else if let legacySettings = package.settings {
                .legacyPlaintext(legacySettings)
            } else {
                nil
            }
            return RollbackCopy(metadata: package.metadata, envelope: package.envelope, settings: settings)
        }
        // Read the 1.2 beta's two-file format once so existing rollback copies remain useful.
        guard fileSystem.fileExists(at: rollbackEnvelopeURL), fileSystem.fileExists(at: rollbackMetadataURL) else {
            throw VaultCryptoError.metadataMissing
        }
        return RollbackCopy(
            metadata: try JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: readBoundedData(from: rollbackMetadataURL)),
            envelope: try JSONDecoder.vaultDecoder.decode(VaultEnvelope.self, from: readBoundedData(from: rollbackEnvelopeURL)),
            settings: nil
        )
    }

    func discardRollbackCopy() throws {
        try removeExistingFiles([rollbackPackageURL, rollbackEnvelopeURL, rollbackMetadataURL])
    }

    /// A master password change has normally done this already, inside `save`; then this finds
    /// the copy under `wrappedVaultKey` and writes nothing.
    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws {
        try upgradeLegacyRollbackCopy()
        guard fileSystem.fileExists(at: rollbackPackageURL) else { return }
        try rewriteRollbackPackage(wrappedKey: wrappedVaultKey)
    }

    /// After a successful open: removes what interrupted writes left behind — temporary files
    /// can hold a whole package, under either password of an interrupted change — and puts the
    /// rollback copy back in line with the package, which an interrupted change can leave it
    /// ahead of. Best effort: an unlock never fails over housekeeping.
    func tidyAfterOpening() {
        try? removeExistingFiles(leftoverTemporaryFiles(olderThan: Self.staleTemporaryFileAge))
        // An upgrade that never reached its commit (§7.2 M2): a staged format 2 rollback copy
        // with no `vault.v2` to belong to. It opens only with that upgrade's discarded key.
        // The name is shared by every Mac: a recent one may be another Mac's upgrade between its
        // M2 and its commit, whose undo copy this would take away. Only an old one is abandoned.
        let pending = directoryURL.appendingPathComponent(VaultArtifacts.formatV2RollbackPending, isDirectory: false)
        if fileSystem.linkStatus(at: formatV2URL) == nil, fileSystem.linkStatus(at: pending) != nil, isOlderThanStaleAge(pending) {
            try? removeExistingFiles([pending])
        }
        guard fileSystem.fileExists(at: rollbackPackageURL),
              let current = try? loadMetadata() else { return }
        try? rewriteRollbackPackage(wrappedKey: current.wrappedVaultKey)
    }

    private func loadRollbackPackage() throws -> RollbackPackage {
        try JSONDecoder.vaultDecoder.decode(RollbackPackage.self, from: readBoundedData(from: rollbackPackageURL))
    }

    /// Writes the rollback package again with `wrappedKey`, unless it already carries it and
    /// nothing else needs changing.
    private func rewriteRollbackPackage(wrappedKey: WrappedVaultKey) throws {
        let package = try loadRollbackPackage()
        guard package.metadata.wrappedVaultKey != wrappedKey || package.settings != nil else { return }
        // Atomic: until the rename the previous copy stays whole, under the previous wrapper.
        try writeOwnerOnlyAtomically(try encodeRollbackPackage(package, wrappedKey: wrappedKey), to: rollbackPackageURL)
    }

    /// The package with `wrappedKey`, and without the plaintext settings of a pre-release copy.
    private func encodeRollbackPackage(_ package: RollbackPackage, wrappedKey: WrappedVaultKey) throws -> Data {
        var metadata = package.metadata
        metadata.wrappedVaultKey = wrappedKey
        let data = try JSONEncoder.vaultEncoder.encode(RollbackPackage(
            metadata: metadata,
            envelope: package.envelope,
            settingsEnvelope: package.settingsEnvelope,
            takenAt: package.takenAt
        ))
        guard data.count <= Self.maximumVaultFileSize else {
            throw VaultCryptoError.vaultContentsTooLarge
        }
        return data
    }

    /// Brings a pre-release 1.2 rollback copy to the current format under the wrapper it already
    /// has, so a password change can carry it over instead of deleting it: the two-file pair
    /// becomes one package, and a package holding plaintext settings (the owner's tag and
    /// environment names) loses them — restoring it brings the vault back without them. A lone
    /// half of the pair is not a usable copy and goes. A current copy is left alone.
    private func upgradeLegacyRollbackCopy() throws {
        if fileSystem.fileExists(at: rollbackPackageURL) {
            let package = try loadRollbackPackage()
            if package.settings != nil {
                try writeOwnerOnlyAtomically(
                    try encodeRollbackPackage(package, wrappedKey: package.metadata.wrappedVaultKey),
                    to: rollbackPackageURL
                )
            }
            try removeExistingFiles([rollbackEnvelopeURL, rollbackMetadataURL])
            return
        }
        let hasMetadata = fileSystem.fileExists(at: rollbackMetadataURL)
        let hasEnvelope = fileSystem.fileExists(at: rollbackEnvelopeURL)
        guard hasMetadata || hasEnvelope else { return }
        if hasMetadata, hasEnvelope {
            let package = RollbackPackage(
                metadata: try JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: readBoundedData(from: rollbackMetadataURL)),
                envelope: try JSONDecoder.vaultDecoder.decode(VaultEnvelope.self, from: readBoundedData(from: rollbackEnvelopeURL)),
                settingsEnvelope: nil,
                takenAt: fileSystem.modificationDate(at: rollbackEnvelopeURL) ?? .now
            )
            let data = try JSONEncoder.vaultEncoder.encode(package)
            guard data.count <= Self.maximumVaultFileSize else { throw VaultCryptoError.vaultContentsTooLarge }
            try writeOwnerOnlyAtomically(data, to: rollbackPackageURL)
        }
        try removeExistingFiles([rollbackEnvelopeURL, rollbackMetadataURL])
    }

    func resetLegacyArtifacts() throws {
        guard fileSystem.fileExists(at: directoryURL) else { return }
        let legacyURLs = try fileSystem.contentsOfDirectory(at: directoryURL)
            .filter { name in
                name.hasSuffix(".store")
                || name.hasSuffix(".store-shm")
                || name.hasSuffix(".store-wal")
                || name == "default.store"
                || name == "default.store-shm"
                || name == "default.store-wal"
            }
            .map { directoryURL.appendingPathComponent($0, isDirectory: false) }
        try removeExistingFiles(legacyURLs)
    }

    /// Removes every existing file in `urls` durably; see `VaultFileSystem.removeDurably`.
    private func removeExistingFiles(_ urls: [URL], strict: Bool = false) throws {
        try fileSystem.removeDurably(urls, strict: strict)
    }

    /// Creates a missing vault folder owner-only, and makes it durable.
    private func createDirectoryIfMissing(_ url: URL) throws {
        guard !fileSystem.isDirectory(at: url) else { return }
        var created: [URL] = []
        var cursor = url.standardizedFileURL
        while cursor.path != "/", !fileSystem.fileExists(at: cursor) {
            created.insert(cursor, at: 0)
            cursor = cursor.deletingLastPathComponent().standardizedFileURL
        }
        try fileSystem.createDirectory(at: url, permissions: 0o700)
        // A new folder survives a power cut only once the folder holding it has been flushed.
        // Without this, flushing every file inside it protects nothing: the first save of a new
        // vault, or the copy a move has just verified and deleted the original of, can vanish.
        for folder in created {
            _ = try? fileSystem.synchronizeDirectory(at: folder.deletingLastPathComponent(), .full)
        }
    }

    /// The atomic package is authoritative whenever it exists. Compatibility mirrors are
    /// accepted only when no package has ever been written (a genuine 1.1.1 vault); silently
    /// falling back after a corrupt package could combine stale/mismatched mirror generations
    /// and turn detected corruption into an unexplained rollback or failed authentication.
    private func loadPrimaryPackageIfPresent() throws -> PrimaryPackage? {
        if let cachedPrimaryPackage { return cachedPrimaryPackage }
        guard fileSystem.fileExists(at: primaryPackageURL) else { return nil }
        let data = try readBoundedData(from: primaryPackageURL)
        let package = try JSONDecoder.vaultDecoder.decode(PrimaryPackage.self, from: data)
        cachedPrimaryPackage = package
        return package
    }

    /// Writes a fully flushed 0600 temporary file and only then atomically renames it over the
    /// destination, then flushes the folder; see `VaultFileSystem.writeDurably`. Applying
    /// permissions after `Data.write(.atomic)` leaves a bad edge case: chmod can fail after the
    /// new vault is already live, making callers roll memory back while disk contains the newer
    /// state.
    private func writeOwnerOnlyAtomically(
        _ data: Data,
        to destination: URL,
        synchronizingDirectory: Bool = true
    ) throws {
        try fileSystem.writeDurably(
            data,
            to: destination,
            permissions: 0o600,
            synchronizingDirectory: synchronizingDirectory
        )
    }

    private func readBoundedData(from url: URL) throws -> Data {
        let data = try fileSystem.readData(at: url, upToCount: Self.maximumVaultFileSize + 1)
        guard data.count <= Self.maximumVaultFileSize else {
            throw VaultCryptoError.vaultContentsTooLarge
        }
        return data
    }
}

// MARK: - Format 2 reading

extension FileEncryptedVaultStore: FormatV2VaultSource {
    func inspectFolder() -> VaultFolderInspection {
        folderClassifier().inspect()
    }

    func folderClassifier() -> VaultFolderClassifier {
        VaultFolderClassifier(fileSystem: fileSystem, directory: currentDirectory)
    }

    func formatV2Preamble() -> VaultFormatV2.Preamble? {
        folderClassifier().probeFormatV2Preamble()
    }

    func formatV2DataFileIsMissing() -> Bool {
        folderClassifier().dataFileIsMissing()
    }

    // MARK: Format 2 writing

    func readFormatV2Header() throws -> VaultFormatV2.Container? {
        try folderClassifier().readFormatV2Header()
    }

    func readFormatV2Container() throws -> VaultFormatV2.Container? {
        let classifier = folderClassifier()
        let url = currentDirectory.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false)
        // Only a confirmed "no such file" is missing; an `lstat` that fails is thrown.
        guard try fileSystem.entryStatus(at: url) != nil else { return nil }
        return try classifier.readVaultContainer()
    }

    func writeFormatV2Vault(_ bytes: Data, creating: Bool) throws {
        // The folder rules of a format 1 save: owner-only, created durably when missing, and a
        // folder the owner chose may refuse a mode change without failing the save.
        try createDirectoryIfMissing(directoryURL)
        if isInManagedDirectory {
            try fileSystem.setPermissions(0o700, at: directoryURL)
        } else {
            try? fileSystem.setPermissions(0o700, at: directoryURL)
        }
        try fileSystem.writeDurably(
            bytes,
            to: directoryURL.appendingPathComponent(VaultArtifacts.formatV2, isDirectory: false),
            exclusively: creating
        )
    }

    func writeFormatV2Stub(_ bytes: Data, replacing expected: VaultFolderPackageState) throws {
        cachedPrimaryPackage = nil
        guard try folderClassifier().readPackageState() == expected else {
            throw VaultCryptoError.vaultChangedElsewhere
        }
        try fileSystem.writeDurably(bytes, to: primaryPackageURL, exclusively: expected == .absent)
    }

    // MARK: Format 2 rollback copy and recovery

    private func formatV2RollbackURL(pending: Bool) -> URL {
        directoryURL.appendingPathComponent(VaultFolderClassifier.rollbackName(pending: pending), isDirectory: false)
    }

    func formatV2RollbackDate() -> Date? {
        // When the copy was taken, from its header: a rotation re-seals the copy and keeps that
        // date, while the file's own date is then the rotation's.
        folderClassifier().probeRollbackHeader(pending: false)?.savedAt
    }

    func writeFormatV2Rollback(_ bytes: Data, pending: Bool) throws {
        try fileSystem.writeDurably(bytes, to: formatV2RollbackURL(pending: pending))
    }

    func promotePendingFormatV2Rollback() throws {
        try fileSystem.rename(formatV2RollbackURL(pending: true), to: formatV2RollbackURL(pending: false))
        _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
    }

    func synchronizeFormatV2Folder() -> Bool {
        do {
            // False from the call itself: the volume cannot flush a folder at all (some SMB and
            // AFP shares). Waiting for a flush that never comes would leave R5 and R7 undone for
            // good, so this goes ahead, as `writeDurably` does there.
            _ = try fileSystem.synchronizeDirectory(at: directoryURL, .full)
            return true
        } catch {
            return false
        }
    }

    func removeFormatV2Rollback(pending: Bool) throws {
        try removeExistingFiles([formatV2RollbackURL(pending: pending)])
    }

    func tidyFormatV2Folder(openedWith header: VaultFormatV2.Header) {
        let classifier = folderClassifier()
        let pendingURL = formatV2RollbackURL(pending: true)
        let preV2URL = directoryURL.appendingPathComponent(VaultArtifacts.preV2Copy, isDirectory: false)
        // R3–R5: a staged copy under the vault's own key is the one a committed rotation could not
        // move into place yet; any other belongs to a rotation that never committed.
        // One that cannot be read right now is left for the next unlock: removing it on a read
        // error would lose the undo copy an interrupted upgrade or rotation staged.
        var promotesPending = false
        if fileSystem.linkStatus(at: pendingURL) != nil,
           let data = try? fileSystem.readData(at: pendingURL, upToCount: VaultFolderClassifier.headerProbeLength) {
            if let staged = VaultFolderClassifier.header(fromPrefix: data, kind: .rollback)?.preamble, Self.isUnderKey(of: header, staged) {
                promotesPending = true
            } else {
                try? removeFormatV2Rollback(pending: true)
            }
        }
        // A copy of this vault under an earlier key can never be restored (a restore needs the
        // session's key), and it still opens for whoever holds the retired one. A copy of another
        // vault, or one that does not parse, is not this session's to judge.
        let retiredCopy = !promotesPending && classifier.probeRollbackPreamble(pending: false).map {
            $0.vaultID == header.vaultID && $0.keyEpoch < header.keyEpoch
        } == true
        // R7: the format 1 copy kept from before the upgrade opens with the password of that time.
        // Once the key has been rotated since, that password may be a retired one.
        let retiredPreV2 = header.migratedFrom.map { header.keyEpoch > $0.migrationEpoch } == true
            && fileSystem.linkStatus(at: preV2URL) != nil
        // Each of these is right only for the `vault.v2` just opened, which a crash may not have let
        // reach the disk yet: a power cut could then keep the cleanup and lose that file. So the
        // folder is flushed first, and nothing happens unless that worked.
        if promotesPending || retiredCopy || retiredPreV2, synchronizeFormatV2Folder() {
            if promotesPending { try? promotePendingFormatV2Rollback() }
            if retiredCopy { try? removeFormatV2Rollback(pending: false) }
            if retiredPreV2 { try? removeExistingFiles([preV2URL]) }
        }
        // Interrupted format 2 writes. Only names a format 2 write gives its temporary files, and
        // only old ones: a fresh one may be another Mac's save in progress. One of this vault
        // under a retired key goes at once: no write under that key can still succeed (the
        // writer invariant refuses it), and the file opens for whoever holds that key.
        let leftovers = leftoverTemporaryFiles()
            .filter { VaultArtifacts.isFormatV2TemporaryFile($0.lastPathComponent) }
            .filter { url in
                isOlderThanStaleAge(url) || classifier.probePreamble(ofFileNamed: url.lastPathComponent).map {
                    $0.vaultID == header.vaultID && $0.keyEpoch < header.keyEpoch
                } == true
            }
        try? removeExistingFiles(leftovers)
    }

    private static func isUnderKey(of header: VaultFormatV2.Header, _ preamble: VaultFormatV2.Preamble) -> Bool {
        preamble.vaultID == header.vaultID && preamble.keyEpoch == header.keyEpoch
            && VaultFormatV2.constantTimeEquals(preamble.keyID, header.keyID)
    }

    // MARK: The upgrade from format 1 (design §7)

    var isInManagedFolder: Bool { isInManagedDirectory }

    private var preV2CopyURL: URL { directoryURL.appendingPathComponent(VaultArtifacts.preV2Copy, isDirectory: false) }

    func readFormatV1PackageBytes() throws -> Data? {
        guard try fileSystem.entryStatus(at: primaryPackageURL) != nil else { return nil }
        return try readBoundedData(from: primaryPackageURL)
    }

    func writePreV2Copy(_ bytes: Data) throws {
        try writeOwnerOnlyAtomically(bytes, to: preV2CopyURL)
    }

    func hasPreV2Copy() -> Bool {
        fileSystem.linkStatus(at: preV2CopyURL) != nil
    }

    func removePreV2Copy() throws {
        try removeExistingFiles([preV2CopyURL])
    }

    func setAsideFormatV1Package(expected: VaultFolderPackageState, at date: Date) throws -> VaultSetAsidePackage {
        cachedPrimaryPackage = nil
        switch expected {
        case .formatV1, .unrecognised: break
        case .absent, .stub: throw VaultCryptoError.vaultChangedElsewhere
        }
        guard try folderClassifier().readPackageState() == expected else { throw VaultCryptoError.vaultChangedElsewhere }
        let savedAt = (try? readBoundedData(from: primaryPackageURL))
            .flatMap { try? JSONDecoder.vaultDecoder.decode(PrimaryPackage.self, from: $0) }?.metadata.updatedAt
        let names = try setAside([VaultArtifacts.package], at: date)
        return VaultSetAsidePackage(fileNames: names, savedAt: savedAt)
    }

    /// Renames each format 1 file `bases` names to `<base>.1x-<stamp>`, one stamp for all of them,
    /// exclusively: a set-aside copy is never written over. The stamp moves on a second at a time
    /// until every name is free. Returns the names that were taken; throws only when none was.
    private func setAside(_ bases: [String], at date: Date) throws -> [String] {
        var stamp = date
        func names(at stamp: Date) -> [String] { bases.map { VaultSetAsidePackage.fileName($0, at: stamp) } }
        while names(at: stamp).contains(where: { fileSystem.linkStatus(at: directoryURL.appendingPathComponent($0, isDirectory: false)) != nil }) {
            stamp = stamp.addingTimeInterval(1)
        }
        var moved: [String] = []
        var failure: Error?
        for (base, name) in zip(bases, names(at: stamp)) {
            do {
                try fileSystem.renameExclusively(
                    directoryURL.appendingPathComponent(base, isDirectory: false),
                    to: directoryURL.appendingPathComponent(name, isDirectory: false)
                )
                moved.append(name)
            } catch {
                failure = failure ?? error
            }
        }
        _ = try? fileSystem.synchronizeDirectory(at: directoryURL, .full)
        if moved.isEmpty, let failure { throw failure }
        return moved
    }

    func settleFormatV1Leftovers(
        openedWith header: VaultFormatV2.Header,
        alsoKept: [VaultSetAsidePackage],
        at date: Date
    ) -> [VaultSetAsidePackage] {
        guard case .stub? = try? folderClassifier().readPackageState(),
              // What is kept cannot be read right now: nothing is judged until the next open.
              let kept = try? keptFormatV1Packages(openedWith: header, alsoKept: alsoKept) else { return [] }
        var movedAside: [VaultSetAsidePackage] = []
        var removable: [URL] = []
        let groups: [(bases: [String], belongs: (FormatV1Leftover) -> Bool)] = [
            // The 1.1.1 mirror: the same contents as a kept package, and not newer than it.
            ([VaultArtifacts.mirrorMetadata, VaultArtifacts.mirrorEnvelope], { leftover in
                kept.contains { $0.envelope == leftover.envelope && leftover.metadata.writeCounter <= $0.metadata.writeCounter }
            }),
            // A rollback copy holds an earlier version, so its contents cannot match: it belongs
            // when it is this vault's under the password of the upgrade, and not newer than B₁.
            ([VaultArtifacts.rollbackPackage], { leftover in
                kept.contains { $0.metadata.wrappedVaultKey == leftover.metadata.wrappedVaultKey && leftover.metadata.writeCounter <= $0.metadata.writeCounter }
            }),
            ([VaultArtifacts.rollbackMirrorMetadata, VaultArtifacts.rollbackMirrorEnvelope], { leftover in
                kept.contains { $0.metadata.wrappedVaultKey == leftover.metadata.wrappedVaultKey && leftover.metadata.writeCounter <= $0.metadata.writeCounter }
            }),
        ]
        for group in groups {
            let urls = group.bases.map { directoryURL.appendingPathComponent($0, isDirectory: false) }
            let present = zip(group.bases, urls).filter { fileSystem.linkStatus(at: $0.1) != nil }
            guard !present.isEmpty else { continue }
            // A file that cannot be read right now waits for the next open.
            let leftover: FormatV1Leftover?
            do {
                leftover = try readFormatV1Leftover(group.bases)
            } catch {
                continue
            }
            if let leftover, !group.belongs(leftover) {
                if let names = try? setAside(present.map(\.0), at: date) {
                    movedAside.append(VaultSetAsidePackage(fileNames: names, savedAt: leftover.metadata.updatedAt))
                }
            } else {
                // Kept elsewhere, or nothing PassStore 1.x can open (a half pair, or bytes that do
                // not decode).
                removable += present.map(\.1)
            }
        }
        // Interrupted format 1 writes of the vault this one was upgraded from
        // (`.vault.package.<uuid>.tmp` can hold a whole package under K₁), once old enough not to
        // be another Mac's write in progress. Only for an upgraded vault: otherwise they are not
        // this vault's to judge.
        if header.migratedFrom != nil {
            removable += leftoverTemporaryFiles(olderThan: Self.staleTemporaryFileAge)
                .filter { VaultArtifacts.isFormatV1TemporaryFile($0.lastPathComponent) }
        }
        // Right only for the `vault.v2` just opened, which must be durable first.
        if !removable.isEmpty, synchronizeFormatV2Folder() {
            try? removeExistingFiles(removable)
        }
        return movedAside
    }

    /// A format 1 package, mirror pair or rollback copy, as far as the leftover check reads it.
    private struct FormatV1Leftover {
        let metadata: VaultMetadata
        let envelope: VaultEnvelope
    }

    /// The packages whose contents stay in the folder: B₁, from the pre-v2 copy when its digest is
    /// the one `header.migratedFrom` records (its counter capped at that record's), and the
    /// packages set aside in this open. Throws when one of them is there and cannot be read.
    private func keptFormatV1Packages(openedWith header: VaultFormatV2.Header, alsoKept: [VaultSetAsidePackage]) throws -> [FormatV1Leftover] {
        var kept: [FormatV1Leftover] = []
        if let migratedFrom = header.migratedFrom,
           try fileSystem.entryStatus(at: preV2CopyURL) != nil,
           case let bytes = try readBoundedData(from: preV2CopyURL),
           VaultFormatV2.constantTimeEquals(Data(SHA256.hash(data: bytes)), migratedFrom.v1PackageDigest),
           let package = try? JSONDecoder.vaultDecoder.decode(PrimaryPackage.self, from: bytes),
           UInt64(max(0, package.metadata.writeCounter)) <= migratedFrom.v1WriteCounter {
            kept.append(FormatV1Leftover(metadata: package.metadata, envelope: package.envelope))
        }
        for name in alsoKept.flatMap(\.fileNames) where name.hasPrefix(VaultArtifacts.setAsidePrefix) {
            let bytes = try readBoundedData(from: directoryURL.appendingPathComponent(name, isDirectory: false))
            if let package = try? JSONDecoder.vaultDecoder.decode(PrimaryPackage.self, from: bytes) {
                kept.append(FormatV1Leftover(metadata: package.metadata, envelope: package.envelope))
            }
        }
        return kept
    }

    /// Reads a leftover: a package (`vault.rollback`) or a metadata and envelope pair (the mirror,
    /// the 1.2 beta rollback pair). Nil when it is not one 1.x can open: a half pair, or bytes that
    /// do not decode. Throws when it cannot be read right now.
    private func readFormatV1Leftover(_ bases: [String]) throws -> FormatV1Leftover? {
        struct Package: Decodable {
            let metadata: VaultMetadata
            let envelope: VaultEnvelope
        }
        let urls = bases.map { directoryURL.appendingPathComponent($0, isDirectory: false) }
        guard urls.allSatisfy({ fileSystem.linkStatus(at: $0) != nil }) else { return nil }
        let data: [Data]
        do {
            data = try urls.map(readBoundedData(from:))
        } catch VaultCryptoError.vaultContentsTooLarge {
            return nil
        } catch let error as NSError where error.domain == NSPOSIXErrorDomain && Self.persistentReadErrors.contains(Int32(error.code)) {
            return nil
        }
        if data.count == 1 {
            guard let package = try? JSONDecoder.vaultDecoder.decode(Package.self, from: data[0]) else { return nil }
            return FormatV1Leftover(metadata: package.metadata, envelope: package.envelope)
        }
        guard let metadata = try? JSONDecoder.vaultDecoder.decode(VaultMetadata.self, from: data[0]),
              let envelope = try? JSONDecoder.vaultDecoder.decode(VaultEnvelope.self, from: data[1]) else { return nil }
        return FormatV1Leftover(metadata: metadata, envelope: envelope)
    }

    /// `readData` failures that the same file gives every time: a directory, a symbolic link, a
    /// FIFO or a device in place of a vault file. Anything else (`EIO`, `EACCES` on a network
    /// volume, …) may pass.
    nonisolated static let persistentReadErrors: Set<Int32> = [EISDIR, ELOOP, EFTYPE, ENOTDIR]

    func pendingFormatV2RollbackIsUnder(_ header: VaultFormatV2.Header) -> Bool {
        guard let data = try? fileSystem.readData(at: formatV2RollbackURL(pending: true), upToCount: VaultFolderClassifier.headerProbeLength),
              let staged = VaultFolderClassifier.header(fromPrefix: data, kind: .rollback)?.preamble else { return false }
        return Self.isUnderKey(of: header, staged)
    }
}

final class InMemoryEncryptedVaultStore: EncryptedVaultStore {
    private var metadata: VaultMetadata?
    private var envelope: VaultEnvelope?
    private var rollback: (metadata: VaultMetadata, envelope: VaultEnvelope, settingsEnvelope: VaultEnvelope, takenAt: Date)?

    func hasVault() -> Bool {
        metadata != nil && envelope != nil
    }

    func loadMetadata() throws -> VaultMetadata {
        guard let metadata else { throw VaultCryptoError.metadataMissing }
        return metadata
    }

    func loadEnvelope() throws -> VaultEnvelope {
        guard let envelope else { throw VaultCryptoError.invalidEnvelope }
        return envelope
    }

    func save(metadata: VaultMetadata, envelope: VaultEnvelope) throws {
        self.metadata = metadata
        self.envelope = envelope
    }

    func resetSecureVault() throws {
        metadata = nil
        envelope = nil
        rollback = nil
    }

    func resetLegacyArtifacts() throws {}

    func writeRollbackCopy(settingsEnvelope: VaultEnvelope) throws {
        guard let metadata, let envelope else { throw VaultCryptoError.metadataMissing }
        rollback = (metadata, envelope, settingsEnvelope, Date())
    }

    func rollbackCopyDate() -> Date? { rollback?.takenAt }

    func loadRollbackCopy() throws -> RollbackCopy {
        guard let rollback else { throw VaultCryptoError.metadataMissing }
        return RollbackCopy(metadata: rollback.metadata, envelope: rollback.envelope, settings: .encrypted(rollback.settingsEnvelope))
    }

    func discardRollbackCopy() throws {
        rollback = nil
    }

    func rewrapRollbackCopy(with wrappedVaultKey: WrappedVaultKey) throws {
        rollback?.metadata.wrappedVaultKey = wrappedVaultKey
    }
}

/// Also used by the format 2 writer, whose payload is the same snapshot encoding.
extension JSONEncoder {
    nonisolated static var vaultEncoder: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}

/// Also used by the format 2 reader, whose payload is the same snapshot encoding.
extension JSONDecoder {
    nonisolated static var vaultDecoder: JSONDecoder { JSONDecoder() }
}
