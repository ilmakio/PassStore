import Foundation

/// Opens `vault.v2` for a session: authenticates it with the password or with a key restored
/// from the Keychain, decodes the payload as a `VaultSnapshot` and derives what the session may
/// do from the header's feature list. Nothing here writes.
///
/// The payload of a vault file is the snapshot encoded exactly as a format 1 envelope's
/// plaintext (`JSONEncoder.vaultEncoder`), so every bound `VaultSnapshot` applies to it.
nonisolated struct VaultFormatV2Reader: Sendable {
    let policy: VaultFormatV2.KDFPolicy

    init(policy: VaultFormatV2.KDFPolicy = .production) {
        self.policy = policy
    }

    /// An authenticated, decoded vault file.
    struct Opened: Sendable {
        let snapshot: VaultSnapshot
        /// Authenticated.
        let header: VaultFormatV2.Header
        let key: VaultFormatV2.VaultKey
        /// Whether the file's slot list was proven in this session; see `VaultFormatV2.SlotState`.
        let slotState: VaultFormatV2.SlotState
        /// From the authenticated feature list (`VaultFormatV2.sessionAccess(for:)`).
        let access: VaultSessionAccess
    }

    /// Opens with the master password. Argon2id runs on the calling thread; call it off the main
    /// actor.
    func open(_ container: VaultFormatV2.Container, password: String) throws -> Opened {
        let opened: VaultFormatV2.OpenedVault
        do {
            opened = try VaultFormatV2.open(container, password: password, policy: policy)
        } catch {
            throw Self.sessionError(error)
        }
        return try finish(opened)
    }

    /// Opens with a vault key read from the Keychain (Touch ID). A key for another vault or epoch
    /// fails with `VaultCryptoError.vaultKeyChangedElsewhere` before anything is decrypted; the
    /// caller then deletes that Keychain item. `material` is not wiped here.
    func open(
        _ container: VaultFormatV2.Container,
        restoringKey material: SensitiveBytes,
        slotProof: VaultFormatV2.SlotProof?
    ) throws -> Opened {
        let opened: VaultFormatV2.OpenedVault
        do {
            opened = try VaultFormatV2.open(container, restoringKey: material, slotProof: slotProof)
        } catch VaultFormatV2Error.keyMismatch {
            throw VaultCryptoError.vaultKeyChangedElsewhere
        } catch {
            throw Self.sessionError(error)
        }
        return try finish(opened)
    }

    /// Opens with the key an open session holds ("Use the Other Version", "Keep My Version").
    /// A file under another key or vault fails with `vaultKeyChangedElsewhere`. The session's key
    /// is never wiped here, whatever fails.
    func open(_ container: VaultFormatV2.Container, with vault: VaultFormatV2.UnlockedVault) throws -> Opened {
        let opened: VaultFormatV2.OpenedVault
        do {
            opened = try VaultFormatV2.open(container, with: vault)
        } catch VaultFormatV2Error.keyMismatch {
            throw VaultCryptoError.vaultKeyChangedElsewhere
        } catch {
            throw Self.sessionError(error)
        }
        return try finish(opened, wipingKeyOnFailure: false)
    }

    /// Decodes an opened file and wipes its plaintext, whatever happens, and its key if decoding
    /// fails (unless the key belongs to a session). Internal for tests.
    func finish(_ opened: VaultFormatV2.OpenedVault, wipingKeyOnFailure: Bool = true) throws -> Opened {
        defer { opened.plaintext.wipe() }
        do {
            // A level-2 feature this build does not know refuses the vault before its contents
            // are even decoded.
            let access = try VaultFormatV2.sessionAccess(for: opened.header.features)
            let snapshot = try Self.decodeSnapshot(opened.plaintext)
            return Opened(
                snapshot: snapshot,
                header: opened.header,
                key: opened.key,
                slotState: opened.slotState,
                access: access
            )
        } catch {
            if wipingKeyOnFailure { opened.key.wipe() }
            throw Self.sessionError(error)
        }
    }

    static func decodeSnapshot(_ plaintext: SensitiveBytes) throws -> VaultSnapshot {
        let snapshot: VaultSnapshot
        do {
            // A view of the buffer, not a copy, so the only copy stays the one that is wiped.
            snapshot = try plaintext.withUnsafeBytes { buffer in
                guard let base = buffer.baseAddress, !buffer.isEmpty else {
                    return try JSONDecoder.vaultDecoder.decode(VaultSnapshot.self, from: Data())
                }
                let view = Data(bytesNoCopy: UnsafeMutableRawPointer(mutating: base), count: buffer.count, deallocator: .none)
                return try JSONDecoder.vaultDecoder.decode(VaultSnapshot.self, from: view)
            }
        } catch {
            // Authenticated, so written by a holder of the key: a newer or broken writer.
            throw VaultCryptoError.vaultFileDamaged
        }
        try snapshot.validateResourceLimits()
        return snapshot
    }

    /// What the session reports for a failure. Only a password that opens no slot counts as a
    /// wrong password (and towards the lockout delay); everything else is about the file.
    static func sessionError(_ error: Error) -> Error {
        guard let error = error as? VaultFormatV2Error else { return error }
        switch error {
        case .incorrectPassword:
            return VaultCryptoError.incorrectPassword
        case .invalidArgument:
            return VaultCryptoError.emptyPassword
        case .newerVersionOrDamaged, .kdfParametersOutOfRange:
            // Unauthenticated: a newer writer and a damaged file look the same.
            return VaultCryptoError.unsupportedVaultVersion
        case .malformed(.tooLarge), .plaintextTooLarge:
            return VaultCryptoError.vaultContentsTooLarge
        case .notVaultV2File, .malformed, .wrongFileKind, .keyMismatch, .authenticationFailed, .keyWiped,
             .randomnessUnavailable, .keyDerivationFailed:
            return VaultCryptoError.vaultFileDamaged
        }
    }

    /// Runs a password open off the main actor.
    func openOffMain(_ container: VaultFormatV2.Container, password: String) async throws -> Opened {
        try await Task.detached(priority: .userInitiated) { [self] in
            try open(container, password: password)
        }.value
    }
}

// MARK: - Rollback and fork detection against this Mac's record (design §5.2)

/// How an authenticated vault file compares with the last version this Mac accepted.
nonisolated enum VaultFormatV2Freshness: Equatable, Sendable {
    /// No record (trust on first use), a newer epoch or generation, or exactly what was accepted.
    case accept
    /// Same key, same generation, a different write (P1): another Mac wrote in parallel. Also a
    /// different key at the same epoch, where generations cannot be compared.
    case differentVersion
    /// Same key, an older generation (P3). `seenHere` when this Mac has opened exactly that
    /// version before.
    case olderVersion(seenHere: Bool)
    /// An older key epoch (P3, strong wording): a copy from before a key change.
    case olderKey
}

/// What this Mac remembers about one vault: the last version it accepted. Not a secret, and not
/// protected against software running as the same user (design §5.1).
nonisolated struct VaultFormatV2SeenRecord: Codable, Equatable, Sendable {
    static let recentLimit = 32

    var epoch: UInt32
    var keyID: Data
    var generation: UInt64
    var payloadSalt: Data
    var savedAtMilliseconds: Int64
    var writerID: Data?
    var acceptedAt: Date
    /// The last `recentLimit` write identities accepted here, newest last, the current one
    /// included.
    var recent: [Identity]
    /// The write the accepted version replaced, when it names one. Absent in records written
    /// before it existed.
    var parentWrite: Identity?

    struct Identity: Codable, Equatable, Hashable, Sendable {
        var epoch: UInt32
        var generation: UInt64
        var payloadSalt: Data
    }

    /// `parentEpoch`: the epoch of the write `header` names as its parent, when it is not
    /// `header`'s own (the first write under a new key, design §4). When the caller does not know
    /// it, the first write of an epoch (it names a `previousKeyID`) is taken to replace the
    /// version this Mac accepted before, if that one is of an earlier epoch.
    init(
        accepting header: VaultFormatV2.Header,
        at date: Date,
        previous: VaultFormatV2SeenRecord? = nil,
        parentEpoch: UInt32? = nil
    ) {
        epoch = header.keyEpoch
        keyID = header.keyID
        generation = header.generation
        payloadSalt = header.payloadSalt
        savedAtMilliseconds = header.savedAtMilliseconds
        writerID = header.writerID
        acceptedAt = date
        let identity = Identity(epoch: header.keyEpoch, generation: header.generation, payloadSalt: header.payloadSalt)
        var recent = (previous?.recent ?? []).filter { $0 != identity }
        recent.append(identity)
        self.recent = Array(recent.suffix(Self.recentLimit))
        let previousEpoch = header.previousKeyID == nil ? nil : previous.map(\.epoch).flatMap { $0 < header.keyEpoch ? $0 : nil }
        parentWrite = header.parentWrite.map {
            Identity(epoch: parentEpoch ?? previousEpoch ?? header.keyEpoch, generation: $0.generation, payloadSalt: $0.payloadSalt)
        }
    }

    /// Design §5.2, applied to an **authenticated** header.
    func freshness(of header: VaultFormatV2.Header) -> VaultFormatV2Freshness {
        if header.keyEpoch > epoch { return .accept }
        if header.keyEpoch < epoch { return .olderKey }
        guard VaultFormatV2.constantTimeEquals(header.keyID, keyID) else { return .differentVersion }
        if header.generation > generation { return .accept }
        if header.generation == generation {
            return header.payloadSalt == payloadSalt ? .accept : .differentVersion
        }
        let identity = Identity(epoch: header.keyEpoch, generation: header.generation, payloadSalt: header.payloadSalt)
        return .olderVersion(seenHere: recent.contains(identity))
    }

    /// The highest generation of `epoch` this record names (the accepted version and the recent
    /// ones), or nil when it names none of that epoch.
    func highestGeneration(inEpoch epoch: UInt32) -> UInt64? {
        var generations = recent.filter { $0.epoch == epoch }.map(\.generation)
        if self.epoch == epoch { generations.append(generation) }
        return generations.max()
    }

    /// Structurally sound: what a record read back from preferences must be before it is used.
    var isWellFormed: Bool {
        epoch >= 1
            && keyID.count == VaultFormatV2.identifierLength
            && payloadSalt.count == VaultFormatV2.payloadSaltLength
            && (writerID.map { $0.count == VaultFormatV2.identifierLength } ?? true)
            && recent.count <= Self.recentLimit
            && recent.allSatisfy { $0.payloadSalt.count == VaultFormatV2.payloadSaltLength }
            && (parentWrite.map { $0.payloadSalt.count == VaultFormatV2.payloadSaltLength } ?? true)
    }
}

nonisolated extension VaultFormatV2SeenRecord? {
    /// No record means trust on first use.
    func freshness(of header: VaultFormatV2.Header) -> VaultFormatV2Freshness {
        self?.freshness(of: header) ?? .accept
    }
}
