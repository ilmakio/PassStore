import CryptoKit
import Foundation

// MARK: - Upgrading a format 1 vault (design §7)
//
// The upgrade is a write sequence like a save or a rotation, in the order of §7.2:
//
// | Step | Action                                                         | If the process dies after |
// |------|----------------------------------------------------------------|---------------------------|
// | M0   | In memory: K₂, F₂ (generation c₁ + 1, `migratedFrom`), R₂.     | Nothing changed.          |
// | M1   | `vault.package.pre-v2` ← B₁, byte for byte.                    | An extra copy; still v1.  |
// | M2   | `vault.v2.rollback.pending` ← R₂, when there is one.           | No `vault.v2` to match:   |
// |      |                                                                | removed at the next open. |
// | M3   | `vault.v2` ← F₂, exclusively. **The commit.**                  | "Unfinished": the next    |
// |      |                                                                | open finishes M4–M5.      |
// | M4   | `vault.package` ← the stub, if it is still B₁; otherwise B₁'s  | Redo M4.                  |
// |      | successor is set aside first (P4).                             |                           |
// | M5   | Pending → `vault.v2.rollback`; the v1 rollback files and the   | Leftovers, removed again  |
// |      | 1.1.1 mirror go.                                               | at every open.            |
// | M6   | Touch ID: K₂ under `v2:<vaultID>`, the v1 item removed.        | Touch ID hidden until the |
// |      |                                                                | next password unlock.     |
// | M7   | This Mac's record, and the session moves to format 2.          | Trust on first use.       |
//
// This file builds M0, which needs no file and no session. The session (`VaultSecurity.swift`)
// runs the rest through `FormatV2VaultSource`.

/// What an upgrade writes, built in memory (M0). Argon2id runs once, on the calling thread.
nonisolated struct VaultFormatV2PreparedMigration: Sendable {
    /// The epoch of the first key of an upgraded vault, recorded in `migratedFrom` so that the
    /// pre-upgrade copy can be removed once a later key retires the password it opens with (R7).
    static let migrationEpoch: UInt32 = 1

    /// K₂ with its password slot.
    let vault: VaultFormatV2.UnlockedVault
    /// F₂, and the contents it holds.
    let sealed: VaultFormatV2.SealedFile
    let snapshot: VaultSnapshot
    /// R₂: the format 1 rollback copy under K₂, when there was one that opened.
    let rollback: VaultFormatV2.SealedFile?
    /// There was a format 1 rollback copy and it could not be carried over (it does not open
    /// with the vault key, or it is the pre-release copy with plaintext settings). It is removed
    /// with the upgrade (M5), and the owner is told the undo of their last import is gone.
    let dropsRollback: Bool
    /// B₁: the format 1 package the upgrade is based on, kept as `vault.package.pre-v2`.
    let v1Package: Data
    /// What `vault.package` holds while it is still the vault the upgrade was based on: B₁, or
    /// nothing for a vault that only has the 1.1.1 mirror.
    let basePackage: VaultFolderPackageState

    /// The format 1 vault being upgraded, as the session holds it.
    struct Source: Sendable {
        /// B₁: `vault.package` as read for this upgrade, or, for a 1.1.1 vault with only the mirror,
        /// the package built from the mirror (`packageIsOnDisk` false).
        var package: Data
        var packageIsOnDisk: Bool
        /// The write counter of B₁.
        var writeCounter: Int
        /// K₁. Copied, not owned: the caller wipes its own copy.
        var key: Data
        /// The contents the first format 2 write holds: the session's, with its private settings.
        var snapshot: VaultSnapshot
        /// The format 1 rollback copy, if there is one, and when it was taken.
        var rollback: RollbackCopy?
        var rollbackTakenAt: Date?
        /// There is a format 1 rollback copy, and it does not decode: it cannot be carried over.
        var rollbackIsDamaged = false
    }

    /// M0. Throws before anything exists outside memory; the new key is wiped on every throw.
    static func prepare(
        _ source: Source,
        password: String,
        writer: VaultFormatV2Writer,
        crypto: VaultCryptoService,
        policy: VaultFormatV2.KDFPolicy,
        savedAt: Date
    ) throws -> VaultFormatV2PreparedMigration {
        guard source.writeCounter >= 0 else { throw VaultCryptoError.vaultFileDamaged }
        let digest = Data(SHA256.hash(data: source.package))
        // Two Macs upgrading the same vault at once derive the same vaultID (design §2.3), so
        // the second one's exclusive write sees the first's file as the same vault.
        let vaultID: Data
        do {
            vaultID = try VaultFormatV2.vaultID(fromV1Key: source.key)
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        let vault: VaultFormatV2.UnlockedVault
        do {
            vault = try VaultFormatV2.create(password: password, vaultID: vaultID, policy: policy)
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
        do {
            let (generation, overflow) = UInt64(source.writeCounter).addingReportingOverflow(1)
            guard !overflow else { throw VaultCryptoError.vaultFileDamaged }
            var write = writer.firstWrite(savedAt: savedAt)
            write.generation = generation
            write.migratedFrom = VaultFormatV2.MigrationRecord(
                v1WriteCounter: UInt64(source.writeCounter),
                v1PackageDigest: digest,
                migrationEpoch: migrationEpoch
            )
            let sealed = try writer.seal(source.snapshot, write: write, using: vault)
            let carried = carryRollback(source, crypto: crypto, to: vault.key, savedAt: savedAt)
            return VaultFormatV2PreparedMigration(
                vault: vault,
                sealed: sealed,
                snapshot: source.snapshot,
                rollback: carried.sealed,
                dropsRollback: carried.dropped,
                v1Package: source.package,
                basePackage: source.packageIsOnDisk ? .formatV1(sha256: digest) : .absent
            )
        } catch {
            vault.key.wipe()
            throw error
        }
    }

    /// R₂: the format 1 rollback copy decrypted with K₁ and sealed under K₂, keeping when it was
    /// taken. A pre-release copy with plaintext settings is not carried (as a password change
    /// would not either), nor one that does not open.
    private static func carryRollback(
        _ source: Source,
        crypto: VaultCryptoService,
        to key: VaultFormatV2.VaultKey,
        savedAt: Date
    ) -> (sealed: VaultFormatV2.SealedFile?, dropped: Bool) {
        guard let copy = source.rollback else { return (nil, source.rollbackIsDamaged) }
        guard copy.metadata.version == 1, copy.envelope.version == 1,
              case let .encrypted(settingsEnvelope) = copy.settings else { return (nil, true) }
        do {
            let snapshot = try crypto.decryptVault(copy.envelope, using: source.key)
            var settingsData = try crypto.decryptEnvelopePayload(settingsEnvelope, using: source.key)
            defer { VaultCryptoService.overwrite(&settingsData) }
            let settings = try JSONDecoder().decode(ExportedSettingsPayload.self, from: settingsData)
            let sealed = try VaultFormatV2RollbackCopy.seal(
                VaultFormatV2RollbackPayload(vault: snapshot, settings: settings),
                generation: UInt64(max(0, copy.metadata.writeCounter)),
                features: [],
                savedAt: source.rollbackTakenAt ?? savedAt,
                using: key
            )
            return (sealed, false)
        } catch {
            return (nil, true)
        }
    }

    func wipe() { vault.key.wipe() }
}

/// Whether a format 1 vault is upgraded when it is opened (design §7.1).
nonisolated enum VaultFormatUpgradePolicy: Equatable, Sendable {
    /// In the app's own folder and last written by this install (or by a build from before
    /// writers were recorded): nobody else is using it, so nobody is cut off.
    case automatic
    /// Ask once (P6): another Mac, or another copy of PassStore, may still be using it with 1.x.
    case ask
    /// Not now: writing format 2 is off, the session cannot write, or the owner said "Not Now".
    case none

    /// - Parameters:
    ///   - lastWriterID: `VaultMetadata.lastWriterID` of the format 1 vault.
    ///   - seenBefore: this Mac already holds a record of this vault in format 2: the format 1
    ///     file may be an older copy put back (§5.2), so nothing happens by itself.
    static func decide(
        writesFormatV2: Bool,
        canWrite: Bool,
        isInManagedFolder: Bool,
        lastWriterID: String?,
        installIdentifier: String,
        declined: Bool,
        seenBefore: Bool
    ) -> VaultFormatUpgradePolicy {
        guard writesFormatV2, canWrite, !seenBefore else { return .none }
        if isInManagedFolder, lastWriterID == nil || lastWriterID == installIdentifier { return .automatic }
        return declined ? .none : .ask
    }
}

/// An upgrade waiting for the owner, shown after a format 1 vault was unlocked.
nonisolated enum VaultFormatUpgradeOffer: Equatable, Sendable {
    /// P6: the vault may still be used by PassStore 1.x elsewhere.
    case askOnce
    /// The vault would have been upgraded by itself, but Touch ID unlocked it: the upgrade needs
    /// the master password for its new password slot.
    case needsPassword
    /// Not an upgrade: P3 for a format 1 copy of a vault this Mac has already opened in format 2
    /// (§5.2). It opened read-only; "Lock" (the default) or "Use This Version".
    case olderCopy

    var title: String {
        switch self {
        case .askOnce: "Upgrade This Vault to the PassStore 2 Format?"
        case .needsPassword: "Finish Upgrading This Vault"
        case .olderCopy: "This Vault Is Older Than the One This Mac Last Opened"
        }
    }

    var message: String {
        switch self {
        case .askOnce:
            "It detects older copies being put back and keeps data that older versions would throw away. After upgrading, PassStore 1.x on your other Macs will not open this vault until they are updated."
        case .needsPassword:
            "Enter your master password to upgrade this vault to the PassStore 2 format. It then detects older copies being put back and keeps data that older versions would throw away."
        case .olderCopy:
            "This Mac has already opened this vault in the PassStore 2 format, and the folder now holds an older-format copy. A sync service or a restored backup can put an older copy back — so can someone with access to the folder. It is open read-only. Use this version only if you put it back yourself."
        }
    }
}

/// Format 1 files that PassStore 1.x wrote beside an upgraded vault, moved aside (P4): a package,
/// a 1.1.1 mirror pair, or a rollback copy.
nonisolated struct VaultSetAsidePackage: Equatable, Sendable {
    /// `vault.package.1x-<UTC yyyyMMdd-HHmmss>`, or the mirror pair `vault.meta.1x-…` and
    /// `vault.enc.1x-…`, or `vault.rollback.1x-…`.
    let fileNames: [String]
    /// When 1.x saved it, from its unauthenticated metadata; nil when that does not decode.
    let savedAt: Date?

    init(fileName: String, savedAt: Date?) {
        self.init(fileNames: [fileName], savedAt: savedAt)
    }

    init(fileNames: [String], savedAt: Date?) {
        self.fileNames = fileNames
        self.savedAt = savedAt
    }

    /// The first (for a package, the only) name.
    var fileName: String { fileNames.first ?? "" }

    /// P4, as the owner reads it after the unlock.
    var notice: String {
        let when = savedAt.map { " on \(Self.formatter.string(from: $0))" } ?? ""
        let kept = fileNames.count == 1
            ? "The file was kept in the vault's folder as \(fileName)."
            : "The files were kept in the vault's folder as \(fileNames.dropLast().joined(separator: ", ")) and \(fileNames.last ?? "")."
        return "PassStore 1.x on another Mac saved changes to this vault's old-format file\(when). They are not in your vault. \(kept)"
    }

    /// The name for a package set aside at `date`.
    static func fileName(at date: Date) -> String {
        fileName(VaultArtifacts.package, at: date)
    }

    /// The name for the format 1 file `base` set aside at `date`: `<base>.1x-<stamp>`.
    static func fileName(_ base: String, at date: Date) -> String {
        base + VaultArtifacts.setAsideInfix + stampFormatter.string(from: date)
    }

    private static let stampFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return formatter
    }()

    private static let formatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return formatter
    }()
}
