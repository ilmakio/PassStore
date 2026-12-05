import Foundation

/// What a format 2 rollback copy (`vault.v2.rollback`) holds: the vault as it was before an
/// import, and the settings a restore puts back. Sealed under the vault key with its own subkey
/// label (design §2.4), so it opens only for a session holding that key, and is carried to a new
/// key by every rotation (§4 R1) or dropped.
nonisolated struct VaultFormatV2RollbackPayload: Codable, Sendable {
    var vault: VaultSnapshot
    var settings: ExportedSettingsPayload
}

/// Seals and opens rollback copies. Nothing here reads or writes files.
nonisolated enum VaultFormatV2RollbackCopy {
    /// A copy of `payload`, taken from the version with `generation`. The encoded plaintext is
    /// wiped before this returns.
    static func seal(
        _ payload: VaultFormatV2RollbackPayload,
        generation: UInt64,
        features: [VaultFormatV2.Feature],
        savedAt: Date,
        using key: VaultFormatV2.VaultKey
    ) throws -> VaultFormatV2.SealedFile {
        try payload.vault.validateResourceLimits()
        var plaintext = try JSONEncoder.vaultEncoder.encode(payload)
        defer { VaultCryptoService.overwrite(&plaintext) }
        let write = VaultFormatV2.RollbackWrite(
            generation: generation,
            savedAtMilliseconds: VaultFormatV2.milliseconds(since1970: savedAt),
            features: features
        )
        do {
            return try VaultFormatV2.sealRollback(plaintext, write: write, using: key)
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
    }

    /// Authenticates and decodes a copy with the session's key. Any failure (another key or
    /// vault, damage, contents over the limits) is `rollbackCopyUnusable`. The plaintext is
    /// wiped whatever happens; `key` is never wiped here.
    static func open(_ container: VaultFormatV2.Container, with key: VaultFormatV2.VaultKey) throws -> VaultFormatV2RollbackPayload {
        do {
            let opened = try VaultFormatV2.openRollback(container, with: key)
            defer { opened.plaintext.wipe() }
            let payload = try opened.plaintext.withUnsafeBytes { buffer in
                guard let base = buffer.baseAddress, !buffer.isEmpty else { throw VaultCryptoError.rollbackCopyUnusable }
                // A view of the buffer, so the only copy of the plaintext is the one wiped above.
                let view = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: base), count: buffer.count, deallocator: .none)
                return try JSONDecoder.vaultDecoder.decode(VaultFormatV2RollbackPayload.self, from: view)
            }
            try payload.vault.validateResourceLimits()
            return payload
        } catch {
            throw VaultCryptoError.rollbackCopyUnusable
        }
    }

    /// The same copy under `newKey` (R1): the plaintext is re-sealed as it is, with the header
    /// fields of the copy kept. Throws when the copy does not open with `oldKey`; the rotation
    /// then drops it.
    static func reseal(
        _ container: VaultFormatV2.Container,
        from oldKey: VaultFormatV2.VaultKey,
        to newKey: VaultFormatV2.VaultKey
    ) throws -> VaultFormatV2.SealedFile {
        let opened = try VaultFormatV2.openRollback(container, with: oldKey)
        defer { opened.plaintext.wipe() }
        var plaintext = opened.plaintext.withUnsafeBytes { Data($0) }
        defer { VaultCryptoService.overwrite(&plaintext) }
        let write = VaultFormatV2.RollbackWrite(
            generation: opened.header.generation,
            savedAtMilliseconds: opened.header.savedAtMilliseconds,
            features: opened.header.features,
            preservedRecords: opened.header.unknownRecords
        )
        return try VaultFormatV2.sealRollback(plaintext, write: write, using: newKey)
    }
}

/// The expensive half of a vault-key rotation (design §4 R0–R1), made off the main actor: the new
/// key and its password slot (two Argon2id runs), and the rollback copy carried over to it.
nonisolated struct VaultFormatV2PreparedRotation: Sendable {
    let rotation: VaultFormatV2.KeyRotation
    /// The rollback copy under the new key (R′), when there was one that opened.
    let rollback: VaultFormatV2.SealedFile?
    /// There was a rollback copy and it did not open with the current key: it is removed with
    /// the commit (R5), and the owner is told the undo of their last import is gone.
    let dropsRollback: Bool

    /// - Parameters:
    ///   - rollback: `vault.v2.rollback` as read just before, or nil when there is none. A file
    ///     that is not a readable rollback copy counts as one that does not open. One that could
    ///     not be read at all (an I/O error) stops the rotation before anything is written,
    ///     rather than costing the owner the undo of their last import.
    static func prepare(
        _ vault: VaultFormatV2.UnlockedVault,
        currentPassword: String,
        newPassword: String,
        newEpoch: UInt32,
        policy: VaultFormatV2.KDFPolicy,
        rollback: Result<VaultFormatV2.Container?, Error>
    ) throws -> VaultFormatV2PreparedRotation {
        let rotation: VaultFormatV2.KeyRotation
        do {
            rotation = try VaultFormatV2.rotate(
                vault,
                currentPassword: currentPassword,
                newPassword: newPassword,
                newEpoch: newEpoch,
                policy: policy
            )
        } catch VaultFormatV2Error.incorrectPassword {
            throw VaultCryptoError.incorrectCurrentPassword
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        return try carrying(rollback, from: vault, to: rotation)
    }

    /// The rotation that makes a copy from before a key change current (§5.2), under a password
    /// the owner chooses now. `vault` is the copy's, proven by the password unlock in progress.
    ///
    /// That copy's own password was current when the copy was saved and may have been replaced
    /// since: whoever put the copy back may know it. So a `newPassword` that opens the copy is
    /// refused (`retiredPasswordReused`), and nothing is kept under it.
    static func prepare(
        replacing vault: VaultFormatV2.UnlockedVault,
        newPassword: String,
        newEpoch: UInt32,
        policy: VaultFormatV2.KDFPolicy,
        rollback: Result<VaultFormatV2.Container?, Error>
    ) throws -> VaultFormatV2PreparedRotation {
        let rotation: VaultFormatV2.KeyRotation
        do {
            do {
                try VaultFormatV2.verifyPassword(newPassword, for: vault, policy: policy)
                throw VaultCryptoError.retiredPasswordReused
            } catch VaultFormatV2Error.incorrectPassword {
                // Not the copy's password: what is wanted.
            }
            rotation = try VaultFormatV2.rotate(proven: vault, newPassword: newPassword, newEpoch: newEpoch, policy: policy)
        } catch let error as VaultCryptoError {
            throw error
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        return try carrying(rollback, from: vault, to: rotation)
    }

    /// R1's rollback copy: re-sealed under the new key, or dropped when it does not open.
    private static func carrying(
        _ rollback: Result<VaultFormatV2.Container?, Error>,
        from vault: VaultFormatV2.UnlockedVault,
        to rotation: VaultFormatV2.KeyRotation
    ) throws -> VaultFormatV2PreparedRotation {
        switch rollback {
        case .success(nil):
            return VaultFormatV2PreparedRotation(rotation: rotation, rollback: nil, dropsRollback: false)
        case let .success(container?):
            if let sealed = try? VaultFormatV2RollbackCopy.reseal(container, from: vault.key, to: rotation.vault.key) {
                return VaultFormatV2PreparedRotation(rotation: rotation, rollback: sealed, dropsRollback: false)
            }
            return VaultFormatV2PreparedRotation(rotation: rotation, rollback: nil, dropsRollback: true)
        case let .failure(error):
            guard error is VaultFormatV2Error else {
                rotation.vault.key.wipe()
                throw error
            }
            return VaultFormatV2PreparedRotation(rotation: rotation, rollback: nil, dropsRollback: true)
        }
    }

    func wipe() { rotation.vault.key.wipe() }
}

/// R2: a rotation in progress on this Mac, for the lock screen only. Not a secret.
nonisolated struct VaultFormatV2KeyChangeJournal: Codable, Equatable, Sendable {
    var vaultID: Data
    var fromKeyID: Data
    var toKeyID: Data
    var changesPassword: Bool
    var startedAt: Date

    /// What the lock screen says while `vault.v2` still has the key the rotation started from: it
    /// did not commit, so the previous password is the one that opens.
    var notice: String {
        changesPassword
            ? "Your last password change did not finish. Unlock with your previous password."
            : "Your last vault key change did not finish. Unlock with your master password."
    }
}
