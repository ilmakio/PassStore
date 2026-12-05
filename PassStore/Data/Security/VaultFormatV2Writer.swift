import CryptoKit
import Foundation

/// Builds the next `vault.v2` of an open vault (design §3, step S0) and tells whether the file on
/// disk may be replaced by it (S1, §5.3). Nothing here reads or writes files; the session does,
/// in the order the design gives.
nonisolated struct VaultFormatV2Writer: Sendable {
    /// This install, written into every header (`writerID`).
    let writerID: UUID

    /// `installIdentifier` is a UUID string (`VaultLocationStore.installIdentifier`). Anything
    /// else still gets a stable writer ID, the first 16 bytes of its SHA-256, so "saved on this
    /// Mac" keeps working.
    init(installIdentifier: String) {
        if let uuid = UUID(uuidString: installIdentifier) {
            writerID = uuid
        } else {
            let digest = Array(SHA256.hash(data: Data(installIdentifier.utf8)))
            writerID = UUID(uuid: (digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
                                   digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]))
        }
    }

    var writerIDBytes: Data { withUnsafeBytes(of: writerID.uuid) { Data($0) } }

    /// The first write of a new vault.
    func firstWrite(savedAt: Date) -> VaultFormatV2.VaultWrite {
        VaultFormatV2.VaultWrite(
            generation: 1,
            writerID: writerID,
            savedAtMilliseconds: VaultFormatV2.milliseconds(since1970: savedAt)
        )
    }

    /// The write that replaces `loaded`: one generation above `loaded` and `generationFloor`,
    /// based on `parent` (by default `loaded` itself). Features, the migration record and unknown
    /// non-critical records are carried forward unchanged; `previousKeyID` and `slotsRemoved`
    /// belong to the first write of an epoch only and are not.
    func nextWrite(
        after loaded: VaultFormatV2.Header,
        parent: VaultFormatV2.WriteIdentity? = nil,
        generationFloor: UInt64 = 0,
        savedAt: Date
    ) throws -> VaultFormatV2.VaultWrite {
        let (generation, overflow) = max(loaded.generation, generationFloor).addingReportingOverflow(1)
        guard !overflow else { throw VaultCryptoError.vaultFileDamaged }
        return VaultFormatV2.VaultWrite(
            generation: generation,
            writerID: writerID,
            savedAtMilliseconds: VaultFormatV2.milliseconds(since1970: savedAt),
            features: loaded.features,
            parentWrite: parent ?? loaded.writeIdentity,
            migratedFrom: loaded.migratedFrom,
            preservedRecords: loaded.unknownRecords
        )
    }

    /// Encodes `snapshot` the way the reader decodes it and seals it. The encoded plaintext is
    /// wiped before this returns.
    func seal(
        _ snapshot: VaultSnapshot,
        write: VaultFormatV2.VaultWrite,
        using vault: VaultFormatV2.UnlockedVault
    ) throws -> VaultFormatV2.SealedFile {
        try snapshot.validateResourceLimits()
        var plaintext = try JSONEncoder.vaultEncoder.encode(snapshot)
        defer { VaultCryptoService.overwrite(&plaintext) }
        do {
            return try VaultFormatV2.sealVault(plaintext, write: write, using: vault)
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
    }

    /// S1 and §5.3: whether `vault.v2` may be replaced by a write with `header`, based on
    /// `expected` (the header bytes of the version the write replaces; nil when the file is
    /// expected to be missing).
    ///
    /// Uses the file's **unauthenticated** header, which can only ever make a save stop: any
    /// difference is a conflict for the owner to resolve. The writer invariant comes first: never
    /// write over another vault, a higher epoch, or the same epoch under another key, so that an
    /// out-of-date Mac cannot bring a retired key back.
    static func conflict(
        onDisk: VaultFormatV2.Container?,
        expected: Data?,
        writing header: VaultFormatV2.Header
    ) -> VaultForeignChange? {
        guard let onDisk else { return expected == nil ? nil : .fileMissing }
        if refusesToReplace(onDisk.preamble, writing: header) { return .keyChangedElsewhere }
        return onDisk.headerBytes == expected ? nil : .changedElsewhere
    }

    /// True when a file with `preamble` must not be replaced by a write with `header`.
    static func refusesToReplace(_ preamble: VaultFormatV2.Preamble, writing header: VaultFormatV2.Header) -> Bool {
        guard preamble.vaultID == header.vaultID else { return true }
        if preamble.keyEpoch > header.keyEpoch { return true }
        return preamble.keyEpoch == header.keyEpoch && !VaultFormatV2.constantTimeEquals(preamble.keyID, header.keyID)
    }

    /// A new vault (random vaultID and key, epoch 1, one password slot), with errors as the
    /// session reports them. Argon2id runs on the calling thread.
    static func createVault(password: String, policy: VaultFormatV2.KDFPolicy) throws -> VaultFormatV2.UnlockedVault {
        do {
            return try VaultFormatV2.create(password: password, policy: policy)
        } catch {
            throw VaultFormatV2Reader.sessionError(error)
        }
    }
}

/// Why a save was refused because of what is on disk (design §5.3), so the UI can offer the ways
/// out instead of only reporting a failure.
enum VaultForeignChange: Equatable, Sendable {
    /// Another copy of PassStore wrote the vault after this session read it (P1).
    case changedElsewhere
    /// The vault file in the folder uses another key: its master password was changed on another
    /// Mac, or another vault was put in its place. Nothing this session holds may be written over
    /// it.
    case keyChangedElsewhere
    /// `vault.v2` is no longer in its folder.
    case fileMissing

    var error: VaultCryptoError {
        switch self {
        case .changedElsewhere: .vaultChangedElsewhere
        case .keyChangedElsewhere: .vaultKeyChangedElsewhere
        case .fileMissing: .vaultFileMissing
        }
    }

    var title: String {
        switch self {
        case .changedElsewhere: "This vault changed somewhere else"
        case .fileMissing: "The vault file is no longer in its folder"
        // Neutral: a password changed elsewhere, slots re-wrapped elsewhere and another vault put
        // in its place look the same from here.
        case .keyChangedElsewhere: "The vault in the folder can no longer be saved over"
        }
    }

    var message: String {
        switch self {
        case .changedElsewhere:
            "Another copy of PassStore wrote this vault after you unlocked it. Keeping your version replaces theirs; using theirs discards the changes you have made since unlocking."
        case .fileMissing:
            "It was moved, deleted, or a sync service has not put it back yet. Saving it again writes your version back into the folder; locking discards the changes you have made since unlocking."
        case .keyChangedElsewhere:
            "Its master password or its password settings were changed on another Mac, or another vault was put in its place, so PassStore will not save over it. Enter its current master password to decide which version to keep, or save your changes as a backup file. Locking discards the changes you have made since unlocking."
        }
    }

    /// The alert's buttons, in order. Only the P2 case names a default: Return must not lock and
    /// discard unsaved changes. The other two keep the alert they always had. P2's ways out
    /// (design §4): the current password, after which the P1 choice follows; a `.pstore` backup,
    /// which needs no vault key, then Lock; or Lock, after a confirmation
    /// (`VaultLockWithoutSavingConfirmation`).
    var actions: [VaultAlertAction] {
        switch self {
        case .changedElsewhere:
            [
                VaultAlertAction(.keepMyVersion, "Keep My Version"),
                VaultAlertAction(.useOtherVersion, "Use the Other Version", role: .destructive),
                VaultAlertAction(.decideLater, "Decide Later", role: .cancel),
            ]
        case .fileMissing:
            [
                VaultAlertAction(.saveAgain, "Save It Again"),
                VaultAlertAction(.lock, "Lock", role: .destructive),
                VaultAlertAction(.decideLater, "Decide Later", role: .cancel),
            ]
        case .keyChangedElsewhere:
            [
                VaultAlertAction(.decideLater, "Decide Later", role: .cancel, isDefault: true),
                VaultAlertAction(.enterNewPassword, "Enter New Password…"),
                VaultAlertAction(.saveBackupThenLock, "Save My Changes as a Backup…"),
                VaultAlertAction(.confirmLock, "Lock…", role: .destructive),
            ]
        }
    }
}

/// P2's "Lock…" (design §4): locking discards the changes made since unlocking, which can no
/// longer be saved into the folder, so it is asked first, with the backup as the way to keep them.
/// Return cancels.
enum VaultLockWithoutSavingConfirmation {
    static let title = "Lock without saving your changes?"
    static let message = "The changes you made since unlocking can no longer be saved into the vault folder. To keep them, save them as a backup file first; locking now discards them."
    static let actions: [VaultAlertAction] = [
        VaultAlertAction(.cancel, "Cancel", role: .cancel, isDefault: true),
        VaultAlertAction(.saveBackupThenLock, "Save My Changes as a Backup…"),
        VaultAlertAction(.lock, "Lock Without Saving", role: .destructive),
    ]
}

/// One button of the vault alerts (`VaultForeignChange`, `VaultVersionDecision`), so which one
/// Return triggers is decided, and tested, here rather than left to how SwiftUI orders roles.
struct VaultAlertAction: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case keepMyVersion, useOtherVersion, saveAgain, lock, decideLater
        case enterNewPassword, saveBackupThenLock, confirmLock, cancel
        case useThisVersion, decline
    }

    enum Role: Equatable, Sendable { case plain, destructive, cancel }

    let kind: Kind
    let title: String
    let role: Role
    /// The default button: `.keyboardShortcut(.defaultAction)`, so Return triggers it.
    let isDefault: Bool

    init(_ kind: Kind, _ title: String, role: Role = .plain, isDefault: Bool = false) {
        self.kind = kind
        self.title = title
        self.role = role
        self.isDefault = isDefault
    }
}

/// An authenticated version of the vault that is not newer than the one this Mac last accepted
/// (design §5.2), waiting for the owner to use it or not. Nothing is written and this Mac's record
/// stays as it is until they do.
struct VaultVersionDecision: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        /// P1: the same point in the vault's history as the version this Mac last opened, but a
        /// different write.
        case differentVersion
        /// P3: an older write under the same key. `seenHere` when this Mac has opened exactly
        /// this version before.
        case olderVersion(seenHere: Bool)
        /// P3, strong wording: a copy from before the vault's key was changed. Using it rotates the
        /// key at once, under a new password the owner chooses then (design §5.2; the password
        /// just typed may be a replaced one), so it can be used only after a password unlock.
        case olderKey
    }

    let kind: Kind
    /// The offered version's own (writer's) clock.
    let savedAt: Date
    let savedOnThisMac: Bool
    /// When the version this Mac last accepted was saved.
    let lastOpenedSavedAt: Date?
    /// The offered version is exactly the one this Mac's own last save replaced: that save may
    /// have been lost to a power cut. The owner still decides.
    let possiblePowerLoss: Bool
    /// Found while unlocking (declining keeps the vault locked), or when the owner chose "Use the
    /// Other Version" (declining keeps the session as it is).
    let isAtUnlock: Bool
    /// For `.olderKey`: a key rotation under a new password can make it the current vault
    /// (`VaultSessionManager.useOfferedVaultVersion(newPassword:)`).
    let rotates: Bool

    init(
        freshness: VaultFormatV2Freshness,
        header: VaultFormatV2.Header,
        record: VaultFormatV2SeenRecord?,
        writerID: Data,
        isAtUnlock: Bool,
        rotates: Bool = false
    ) {
        switch freshness {
        case .accept, .differentVersion: kind = .differentVersion
        case let .olderVersion(seenHere): kind = .olderVersion(seenHere: seenHere)
        case .olderKey: kind = .olderKey
        }
        savedAt = header.savedAt
        savedOnThisMac = header.writerID == writerID
        lastOpenedSavedAt = record.map { Date(timeIntervalSince1970: Double($0.savedAtMilliseconds) / 1_000) }
        let identity = VaultFormatV2SeenRecord.Identity(
            epoch: header.keyEpoch,
            generation: header.generation,
            payloadSalt: header.payloadSalt
        )
        possiblePowerLoss = record.map { $0.writerID == writerID && $0.parentWrite == identity } ?? false
        self.isAtUnlock = isAtUnlock
        self.rotates = rotates && kind == .olderKey
    }

    var canUseIt: Bool { kind != .olderKey || rotates }

    /// Lock (at unlock) or Cancel first, and the default (§5.2 P3): Return never takes a version
    /// the owner has not looked at.
    var actions: [VaultAlertAction] {
        var actions = [VaultAlertAction(.decline, isAtUnlock ? "Lock" : "Cancel", role: .cancel, isDefault: true)]
        // A copy from before a key change asks for the new password next.
        if canUseIt { actions.append(VaultAlertAction(.useThisVersion, rotates ? "Use This Version…" : "Use This Version", role: .destructive)) }
        return actions
    }

    var title: String {
        switch kind {
        case .differentVersion: "This is a different version of the vault"
        case .olderVersion, .olderKey: "This vault is older than the one this Mac last opened"
        }
    }

    var message: String {
        let saved = savedAt.formatted(date: .abbreviated, time: .shortened)
        let origin = savedOnThisMac ? "this Mac" : "another Mac"
        let lastOpened = lastOpenedSavedAt.map { " This Mac has already opened a version saved on \($0.formatted(date: .abbreviated, time: .shortened))." } ?? ""
        let why = "A sync service or a restored backup can put an older copy back — so can someone with access to the folder."
        var parts: [String]
        switch kind {
        case .differentVersion:
            parts = ["This copy was saved on \(saved) (\(origin)) at the same point as the version this Mac opened last, but with different contents.\(lastOpened) Another Mac may have saved changes at the same time."]
        case let .olderVersion(seenHere):
            parts = ["This copy was saved on \(saved) (\(origin)).\(lastOpened) \(why)"]
            if seenHere { parts.append("This Mac has opened this exact version before.") }
        case .olderKey:
            parts = ["This copy was saved on \(saved) (\(origin)), before the vault's master password was changed.\(lastOpened) \(why)"]
            parts.append(rotates
                ? "Using it gives the vault a new key and a new master password, which you choose next: the password you just entered was the vault's when this copy was saved, may have been replaced since, and may be known to whoever put this copy back. The copy that replaced this one can then no longer be saved over it. Changes made in that copy are not in this one."
                : "To use it, unlock with its master password. Otherwise put the current vault file back in the folder, then unlock again.")
        }
        if possiblePowerLoss {
            parts.append("It is the version this Mac's last save replaced, so that save may have been lost when the Mac shut down unexpectedly.")
        }
        return parts.joined(separator: " ")
    }
}
