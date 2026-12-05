import CryptoKit
import Foundation
import Security
import Sodium

/// The key schedule of vault format v2 and the only API that seals or opens v2 files. The format
/// itself, including every derivation and AAD, is specified at the top of `VaultFormatV2.swift`.
///
/// The API is shaped so that the mistakes that matter cannot be written:
///
/// - Salts, nonces and the vault key are drawn here, never passed in.
/// - The subkey and its label follow from the kind of file being sealed or opened; there is no
///   "seal with label X".
/// - The vault key lives in a `VaultKey`, a wipeable buffer that also carries the vault, epoch
///   and keyID it belongs to, so it cannot be used with another vault's file.
/// - A file is sealed only with an `UnlockedVault`: a key plus a slot list in which one password
///   slot was proven to wrap that key in this session (created here, or opened with the
///   password), or matched against a `SlotProof` of such a list. A slot list read from a file
///   with only the key (Touch ID, a session reload) is never adopted silently: if it differs,
///   the open reports `.unproven` and `adoptSlots` needs the password.
/// - `rewrap` keeps the password: it proves it against the proven slot and has no "new
///   password" parameter. Changing the password is `rotate`, which also changes the key.
/// - KDF parameters are checked against `KDFPolicy` before every Argon2id run, and a new slot
///   never costs less than the one it replaces.
nonisolated extension VaultFormatV2 {

    // MARK: Labels

    /// Every domain-separation label, in one place. Each use of a key has its own.
    nonisolated enum Label: String, CaseIterable, Sendable {
        case slotContext = "PassStore/v2/slot-context"
        case slotKey = "PassStore/v2/slot-key"
        case slotCommitment = "PassStore/v2/slot-commitment"
        case slotList = "PassStore/v2/slot-list"
        case keyID = "PassStore/v2/key-id"
        case payload = "PassStore/v2/payload"
        case rollback = "PassStore/v2/rollback"
        case vaultIDFromV1 = "PassStore/v2/vault-id-from-v1"
        /// Reserved.
        case accessLog = "PassStore/v2/access-log"
        /// Reserved.
        case localState = "PassStore/v2/local-state"

        var bytes: Data { Data(rawValue.utf8) }
    }

    // MARK: KDF policy

    /// Argon2id parameters a reader accepts and a writer uses.
    ///
    /// - `minimum` is the reader floor, per parameter: the cheapest setting any v2 writer has
    ///   ever used (3 passes, 256 MiB in 2.0). It must never be raised, or vaults written by
    ///   earlier releases would stop opening.
    /// - The caps (16 passes; 1 GiB and at most a quarter of this Mac's memory; `ops × memory`
    ///   of all password slots in a file at most 4,096 pass·MiB) bound what a hostile file in a
    ///   synced folder can make an unlock cost.
    /// - `writeParameters` is the release default for new vaults. A new slot that replaces an
    ///   existing one never costs less than it (`parameters(replacing:)`). When a later release
    ///   raises the default, slots below it still open and `needsRewrap` reports them.
    ///
    /// Release builds can only use `production`. Debug builds (the test suite) can build a
    /// cheaper policy with `testing`.
    nonisolated struct KDFPolicy: Sendable {
        let minimum: KDFParameters
        let maximumOpsLimit: UInt32
        let maximumMemoryKiB: UInt32
        /// Upper bound on the summed `ops × memKiB` of the password slots in one file.
        let maximumCost: UInt64
        let writeParameters: KDFParameters
        #if DEBUG
        /// Called just before Argon2id runs, so tests can prove it did not.
        let willDerive: (@Sendable (KDFParameters) -> Void)?
        #endif

        static let readerFloor = KDFParameters(opsLimit: 3, memoryKiB: 256 * 1_024)
        static let maximumOpsLimitCap: UInt32 = 16
        static let maximumMemoryKiBCap: UInt32 = 1_024 * 1_024
        /// 4,096 pass·MiB, in pass·KiB.
        static let maximumCostCap: UInt64 = 4_096 * 1_024

        static var production: KDFPolicy {
            let quarterOfMemoryKiB = ProcessInfo.processInfo.physicalMemory / 4 / 1_024
            return KDFPolicy(
                minimum: readerFloor,
                maximumOpsLimit: maximumOpsLimitCap,
                maximumMemoryKiB: UInt32(min(UInt64(maximumMemoryKiBCap), quarterOfMemoryKiB)),
                maximumCost: maximumCostCap,
                writeParameters: readerFloor
            )
        }

        private init(
            minimum: KDFParameters,
            maximumOpsLimit: UInt32,
            maximumMemoryKiB: UInt32,
            maximumCost: UInt64,
            writeParameters: KDFParameters
        ) {
            self.minimum = minimum
            self.maximumOpsLimit = maximumOpsLimit
            self.maximumMemoryKiB = maximumMemoryKiB
            self.maximumCost = maximumCost
            self.writeParameters = writeParameters
            #if DEBUG
            self.willDerive = nil
            #endif
        }

        #if DEBUG
        private init(
            minimum: KDFParameters,
            maximumOpsLimit: UInt32,
            maximumMemoryKiB: UInt32,
            maximumCost: UInt64,
            writeParameters: KDFParameters,
            willDerive: (@Sendable (KDFParameters) -> Void)?
        ) {
            self.minimum = minimum
            self.maximumOpsLimit = maximumOpsLimit
            self.maximumMemoryKiB = maximumMemoryKiB
            self.maximumCost = maximumCost
            self.writeParameters = writeParameters
            self.willDerive = willDerive
        }

        /// A policy for tests. Not compiled into release builds.
        static func testing(
            minimum: KDFParameters = KDFParameters(opsLimit: 1, memoryKiB: 8),
            maximumOpsLimit: UInt32 = 4,
            maximumMemoryKiB: UInt32 = 1_024,
            maximumCost: UInt64 = 4 * 1_024,
            writeParameters: KDFParameters = KDFParameters(opsLimit: 1, memoryKiB: 8),
            willDerive: (@Sendable (KDFParameters) -> Void)? = nil
        ) -> KDFPolicy {
            KDFPolicy(
                minimum: minimum,
                maximumOpsLimit: maximumOpsLimit,
                maximumMemoryKiB: maximumMemoryKiB,
                maximumCost: maximumCost,
                writeParameters: writeParameters,
                willDerive: willDerive
            )
        }
        #endif

        /// Throws unless `parameters` lie between the floor and the caps.
        func checkReadable(_ parameters: KDFParameters) throws {
            try checkReadable(passwordSlots: [parameters])
        }

        /// Throws unless every set of parameters lies between the floor and the caps and their
        /// summed cost is within `maximumCost`. Run before the first derivation of an open.
        func checkReadable(passwordSlots parameters: [KDFParameters]) throws {
            var total: UInt64 = 0
            for candidate in parameters {
                guard candidate.opsLimit >= minimum.opsLimit,
                      candidate.opsLimit <= maximumOpsLimit,
                      candidate.memoryKiB >= minimum.memoryKiB,
                      candidate.memoryKiB <= maximumMemoryKiB,
                      // libsodium's own lower bounds, should a test policy go below them.
                      candidate.opsLimit >= 1,
                      candidate.memoryKiB >= 8 else {
                    throw VaultFormatV2Error.kdfParametersOutOfRange
                }
                total += candidate.cost
            }
            guard total <= maximumCost else { throw VaultFormatV2Error.kdfParametersOutOfRange }
        }

        /// True when a readable slot is cheaper than this release writes.
        func needsRewrap(_ parameters: KDFParameters) -> Bool {
            parameters.opsLimit < writeParameters.opsLimit || parameters.memoryKiB < writeParameters.memoryKiB
        }

        /// Parameters for a slot that replaces one with `current`: field by field the larger of
        /// `current` and `writeParameters`, clamped to the caps. If that combination is over the
        /// cost limit, the costlier of the two inputs (both are within it). So a release with a
        /// lower default never weakens a slot a later release wrote.
        func parameters(replacing current: KDFParameters) -> KDFParameters {
            let merged = KDFParameters(
                opsLimit: min(max(writeParameters.opsLimit, current.opsLimit), maximumOpsLimit),
                memoryKiB: min(max(writeParameters.memoryKiB, current.memoryKiB), maximumMemoryKiB)
            )
            guard merged.cost > maximumCost else { return merged }
            return current.cost >= writeParameters.cost ? current : writeParameters
        }
    }

    // MARK: Keys

    /// The vault key `K_v`, bound to the vault, epoch and keyID it belongs to.
    ///
    /// The 32 bytes live in a `SensitiveBytes` that is zeroed by `wipe()` or on release. Every
    /// access goes through a lock, so the key can cross actors (Argon2id runs off the main
    /// actor) and a wipe can never race a read. Using a wiped key throws `keyWiped`.
    nonisolated final class VaultKey: @unchecked Sendable {
        let vaultID: Data
        let epoch: UInt32
        let keyID: Data
        private let material: SensitiveBytes
        private let lock = NSLock()

        /// Takes ownership of `material`.
        fileprivate init(material: SensitiveBytes, vaultID: Data, epoch: UInt32) throws {
            guard material.count == VaultFormatV2.vaultKeyLength,
                  vaultID.count == VaultFormatV2.identifierLength,
                  epoch >= 1 else {
                material.wipe()
                throw VaultFormatV2Error.invalidArgument
            }
            self.material = material
            self.vaultID = vaultID
            self.epoch = epoch
            self.keyID = VaultFormatV2.deriveKeyID(material: material, vaultID: vaultID)
        }

        var isWiped: Bool { lock.withLock { material.isWiped } }

        func wipe() { lock.withLock { material.wipe() } }

        /// The raw key, for storing it in the Keychain (Touch ID). Nothing else needs it.
        func withUnsafeKeyMaterial<Result>(_ body: (UnsafeRawBufferPointer) throws -> Result) throws -> Result {
            try lock.withLock {
                guard !material.isWiped else { throw VaultFormatV2Error.keyWiped }
                return try material.withUnsafeBytes(body)
            }
        }

        fileprivate func symmetricKey() throws -> SymmetricKey {
            try withUnsafeKeyMaterial { SymmetricKey(data: $0) }
        }

        fileprivate func matches(_ preamble: Preamble) -> Bool {
            vaultID == preamble.vaultID && epoch == preamble.keyEpoch
                && VaultFormatV2.constantTimeEquals(keyID, preamble.keyID)
        }

        fileprivate func equalsMaterial(_ other: SensitiveBytes) throws -> Bool {
            try withUnsafeKeyMaterial { other.constantTimeEquals($0) }
        }
    }

    /// Lets a Mac recognise, on a Touch ID open, a slot list it proved earlier with the password.
    /// Not secret; store `bytes` next to the Touch ID flag.
    nonisolated struct SlotProof: Equatable, Sendable {
        let index: UInt8
        /// SHA-256(`"PassStore/v2/slot-list"` ‖ 00 ‖ index u8 ‖ keySlots value).
        let digest: Data

        var bytes: Data { Data([index]) + digest }

        init?(bytes: Data) {
            guard bytes.count == 33 else { return nil }
            index = bytes[bytes.startIndex]
            digest = Data(bytes.dropFirst())
        }

        fileprivate init(index: Int, slots: SlotList) throws {
            self.index = UInt8(index)
            self.digest = try Self.digest(index: UInt8(index), slots: slots)
        }

        fileprivate func matches(_ slots: SlotList) -> Bool {
            guard let expected = try? Self.digest(index: index, slots: slots) else { return false }
            return VaultFormatV2.constantTimeEquals(expected, digest)
        }

        private static func digest(index: UInt8, slots: SlotList) throws -> Data {
            var hasher = SHA256()
            hasher.update(data: Label.slotList.bytes)
            hasher.update(data: Data([0, index]))
            hasher.update(data: try slots.serialized())
            return Data(hasher.finalize())
        }
    }

    /// A vault key and the slot list this session writes, with one password slot proven to
    /// wrap that key. Only this file can make one.
    nonisolated struct UnlockedVault: Sendable {
        let key: VaultKey
        let slots: SlotList
        let provenSlotIndex: Int
        let provenSlot: PasswordSlot
        let slotProof: SlotProof

        fileprivate init(key: VaultKey, slots: SlotList, provenSlotIndex: Int) throws {
            guard slots.slots.indices.contains(provenSlotIndex),
                  case let .password(slot) = slots.slots[provenSlotIndex] else {
                throw VaultFormatV2Error.invalidArgument
            }
            self.key = key
            self.slots = slots
            self.provenSlotIndex = provenSlotIndex
            self.provenSlot = slot
            self.slotProof = try SlotProof(index: provenSlotIndex, slots: slots)
        }

        var needsRewrap: Bool { needsRewrap(under: .production) }

        func needsRewrap(under policy: KDFPolicy) -> Bool { policy.needsRewrap(provenSlot.kdf) }
    }

    /// Whether an opened file's slot list can be written back as it is.
    nonisolated enum SlotState: Sendable {
        /// Ready to write.
        case proven(UnlockedVault)
        /// The key opened the file, but its slot list is not one this session proved: another Mac
        /// re-wrapped or changed the slots, or someone holding the key planted one. Do not write
        /// until `adoptSlots` has proven the password against it.
        case unproven
    }

    nonisolated struct KeyRotation: Sendable {
        let vault: UnlockedVault
        /// Goes into the `previousKeyID` record of the first write under the new key.
        let previousKeyID: Data
        /// Goes into the `slotsRemoved` record of that write, if any slot was dropped.
        let slotsRemoved: SlotsRemovedNote?
    }

    // MARK: Writes and results

    /// What the caller decides about a vault write. Everything else (vault, epoch, keyID, slots,
    /// payload salt, nonce) comes from the `UnlockedVault` or is drawn fresh.
    nonisolated struct VaultWrite: Sendable {
        var generation: UInt64
        var writerID: UUID
        var savedAtMilliseconds: Int64
        var features: [Feature] = []
        var parentWrite: WriteIdentity?
        var previousKeyID: Data?
        var migratedFrom: MigrationRecord?
        var slotsRemoved: SlotsRemovedNote?
        /// Unknown non-critical records of the file this write replaces, written back unchanged.
        var preservedRecords: [UnknownRecord] = []
    }

    nonisolated struct RollbackWrite: Sendable {
        /// The generation of the vault the copy was taken from.
        var generation: UInt64
        var savedAtMilliseconds: Int64
        var features: [Feature] = []
        var preservedRecords: [UnknownRecord] = []
    }

    nonisolated struct SealedFile: Sendable {
        let bytes: Data
        let header: Header
    }

    /// Not `Sendable`: the plaintext buffer has a single owner, on one thread.
    nonisolated struct OpenedVault {
        let key: VaultKey
        /// Authenticated.
        let header: Header
        /// The decrypted payload, the only copy. Wipe it as soon as it is decoded (it is also
        /// wiped when released).
        let plaintext: SensitiveBytes
        /// The file's slot list. Authenticated by the payload, which only proves that whoever
        /// wrote it held the vault key.
        let fileSlots: SlotList
        let slotState: SlotState

        var vault: UnlockedVault? {
            if case let .proven(vault) = slotState { return vault }
            return nil
        }
    }

    nonisolated struct OpenedRollback {
        let header: Header
        /// Wipe it as soon as it is decoded.
        let plaintext: SensitiveBytes
    }

    static func milliseconds(since1970 date: Date) -> Int64 {
        let value = (date.timeIntervalSince1970 * 1_000).rounded(.down)
        guard value.isFinite, value >= Double(Int64.min), value < Double(Int64.max) else { return 0 }
        return Int64(value)
    }

    // MARK: Entropy

    /// Where salts, nonces and keys come from. Always the system generator in release builds;
    /// debug builds can replay fixed bytes to reproduce the known-answer vectors.
    nonisolated struct Entropy {
        private var replay: [UInt8]?
        private var position = 0

        static var system: Entropy { Entropy(replay: nil) }

        private init(replay: [UInt8]?) {
            self.replay = replay
        }

        #if DEBUG
        static func replaying(_ bytes: [UInt8]) -> Entropy { Entropy(replay: bytes) }

        var isExhausted: Bool { position == (replay?.count ?? 0) }
        #endif

        mutating func fill(_ buffer: UnsafeMutableRawBufferPointer) throws {
            guard let base = buffer.baseAddress, buffer.count > 0 else { return }
            if let replay {
                guard position + buffer.count <= replay.count else { throw VaultFormatV2Error.randomnessUnavailable }
                replay.withUnsafeBytes { source in
                    base.copyMemory(from: source.baseAddress! + position, byteCount: buffer.count)
                }
                position += buffer.count
                return
            }
            guard SecRandomCopyBytes(kSecRandomDefault, buffer.count, base) == errSecSuccess else {
                throw VaultFormatV2Error.randomnessUnavailable
            }
        }

        mutating func data(count: Int) throws -> Data {
            var data = Data(count: count)
            try data.withUnsafeMutableBytes { try fill($0) }
            return data
        }

        mutating func secret(count: Int) throws -> SensitiveBytes {
            let bytes = SensitiveBytes(count: count)
            do {
                try bytes.withUnsafeMutableBytes { try fill($0) }
            } catch {
                bytes.wipe()
                throw error
            }
            return bytes
        }
    }

    // MARK: Password bytes

    /// `UTF-8(NFC(password))`. Throws `invalidArgument` for an empty password. The caller zeroes
    /// the result.
    static func passwordBytes(_ password: String) throws -> [UInt8] {
        let bytes = Array(password.precomposedStringWithCanonicalMapping.utf8)
        guard !bytes.isEmpty else { throw VaultFormatV2Error.invalidArgument }
        return bytes
    }

    // MARK: Create

    /// A new vault: random vaultID, random key, epoch 1, one password slot.
    static func create(password: String, policy: KDFPolicy = .production) throws -> UnlockedVault {
        var entropy = Entropy.system
        return try create(password: password, vaultID: nil, policy: policy, entropy: &entropy)
    }

    /// A new key and slot for a vault whose identity is already fixed: at migration, the vaultID
    /// is `vaultID(fromV1Key:)`, so that two Macs upgrading at once agree on it.
    static func create(password: String, vaultID: Data, policy: KDFPolicy = .production) throws -> UnlockedVault {
        var entropy = Entropy.system
        return try create(password: password, vaultID: vaultID, policy: policy, entropy: &entropy)
    }

    /// Draws, in order: vaultID (unless given), the vault key, the Argon2id salt, the slot nonce.
    static func create(
        password: String,
        vaultID: Data?,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> UnlockedVault {
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        let identity = try vaultID ?? entropy.data(count: identifierLength)
        let key = try VaultKey(material: try entropy.secret(count: vaultKeyLength), vaultID: identity, epoch: 1)
        do {
            let slot = try makePasswordSlot(
                wrapping: key,
                index: 0,
                passwordBytes: bytes,
                parameters: policy.writeParameters,
                policy: policy,
                entropy: &entropy
            )
            return try UnlockedVault(key: key, slots: SlotList(slots: [.password(slot)]), provenSlotIndex: 0)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// The vaultID a v1 vault gets when it is upgraded: the first 16 bytes of
    /// HKDF-SHA256(K₁, salt 32 zero bytes, info `PassStore/v2/vault-id-from-v1`).
    static func vaultID(fromV1Key v1Key: some ContiguousBytes) throws -> Data {
        let count = v1Key.withUnsafeBytes { $0.count }
        guard count == vaultKeyLength else { throw VaultFormatV2Error.invalidArgument }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: v1Key),
            salt: zeroSalt,
            info: Label.vaultIDFromV1.bytes,
            outputByteCount: identifierLength
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    // MARK: Open

    /// Opens a vault file with the master password, verifying everything: KDF parameters of
    /// every password slot (before any Argon2id run), the commitment and tag of the slot that
    /// opens, the keyID, and the payload with every header byte. The slot list comes back
    /// proven.
    static func open(_ container: Container, password: String, policy: KDFPolicy = .production) throws -> OpenedVault {
        let preamble = container.preamble
        guard container.kind == .vault, let slots = preamble.keySlots else { throw VaultFormatV2Error.wrongFileKind }
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        let candidates = slots.passwordSlots
        guard !candidates.isEmpty else { throw VaultFormatV2Error.newerVersionOrDamaged }
        try policy.checkReadable(passwordSlots: candidates.map(\.slot.kdf))

        for candidate in candidates {
            guard let material = try openPasswordSlot(
                candidate.slot,
                index: candidate.index,
                passwordBytes: bytes,
                vaultID: preamble.vaultID,
                epoch: preamble.keyEpoch,
                keyID: preamble.keyID,
                policy: policy
            ) else { continue }
            let key = try VaultKey(material: material, vaultID: preamble.vaultID, epoch: preamble.keyEpoch)
            do {
                // The slot bound keyID in its context, so a mismatch is a bad writer, not a bad
                // password.
                guard key.matches(preamble) else { throw VaultFormatV2Error.keyMismatch }
                let vault = try UnlockedVault(key: key, slots: slots, provenSlotIndex: candidate.index)
                let opened = try decryptPayload(container, key: key)
                return OpenedVault(
                    key: key,
                    header: opened.header,
                    plaintext: opened.plaintext,
                    fileSlots: slots,
                    slotState: .proven(vault)
                )
            } catch {
                key.wipe()
                throw error
            }
        }
        throw VaultFormatV2Error.incorrectPassword
    }

    /// Opens a vault file with a key restored from the Keychain (Touch ID). A key for another
    /// epoch or vault fails with `keyMismatch` before any decryption: the caller should delete
    /// that Keychain item. The slot list is `.proven` only if `slotProof` (kept from the last
    /// password unlock on this Mac) matches it. `material` is copied; the caller still wipes it.
    static func open(
        _ container: Container,
        restoringKey material: SensitiveBytes,
        slotProof: SlotProof?
    ) throws -> OpenedVault {
        let preamble = container.preamble
        guard container.kind == .vault, let slots = preamble.keySlots else { throw VaultFormatV2Error.wrongFileKind }
        guard material.count == vaultKeyLength, !material.isWiped else { throw VaultFormatV2Error.keyMismatch }
        let key = try VaultKey(
            material: material.slice(0..<vaultKeyLength),
            vaultID: preamble.vaultID,
            epoch: preamble.keyEpoch
        )
        do {
            guard key.matches(preamble) else { throw VaultFormatV2Error.keyMismatch }
            var state = SlotState.unproven
            if let slotProof, slotProof.matches(slots),
               let vault = try? UnlockedVault(key: key, slots: slots, provenSlotIndex: Int(slotProof.index)) {
                state = .proven(vault)
            }
            let opened = try decryptPayload(container, key: key)
            return OpenedVault(key: key, header: opened.header, plaintext: opened.plaintext, fileSlots: slots, slotState: state)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// Opens a vault file with the key this session holds (a reload, "Use the Other Version").
    /// The slot list is `.proven` (the session's own) only if it is byte-for-byte the session's.
    static func open(_ container: Container, with session: UnlockedVault) throws -> OpenedVault {
        let preamble = container.preamble
        guard container.kind == .vault, let slots = preamble.keySlots else { throw VaultFormatV2Error.wrongFileKind }
        guard session.key.matches(preamble) else { throw VaultFormatV2Error.keyMismatch }
        let opened = try decryptPayload(container, key: session.key)
        return OpenedVault(
            key: session.key,
            header: opened.header,
            plaintext: opened.plaintext,
            fileSlots: slots,
            slotState: slots == session.slots ? .proven(session) : .unproven
        )
    }

    /// Proves `password` against a password slot of an opened file's slot list, so that list can
    /// be written. Fails with `incorrectPassword` if no slot opens, and with `keyMismatch` if one
    /// opens to a different key.
    static func adoptSlots(_ opened: OpenedVault, password: String, policy: KDFPolicy = .production) throws -> UnlockedVault {
        let header = opened.header
        let slots = opened.fileSlots
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        let candidates = slots.passwordSlots
        guard !candidates.isEmpty else { throw VaultFormatV2Error.newerVersionOrDamaged }
        try policy.checkReadable(passwordSlots: candidates.map(\.slot.kdf))
        for candidate in candidates {
            guard let material = try openPasswordSlot(
                candidate.slot,
                index: candidate.index,
                passwordBytes: bytes,
                vaultID: header.vaultID,
                epoch: header.keyEpoch,
                keyID: header.keyID,
                policy: policy
            ) else { continue }
            defer { material.wipe() }
            guard try opened.key.equalsMaterial(material) else { throw VaultFormatV2Error.keyMismatch }
            return try UnlockedVault(key: opened.key, slots: slots, provenSlotIndex: candidate.index)
        }
        throw VaultFormatV2Error.incorrectPassword
    }

    static func openRollback(_ container: Container, with key: VaultKey) throws -> OpenedRollback {
        guard container.kind == .rollback else { throw VaultFormatV2Error.wrongFileKind }
        guard key.matches(container.preamble) else { throw VaultFormatV2Error.keyMismatch }
        let opened = try decryptPayload(container, key: key)
        return OpenedRollback(header: opened.header, plaintext: opened.plaintext)
    }

    // MARK: Seal

    static func sealVault(_ plaintext: Data, write: VaultWrite, using vault: UnlockedVault) throws -> SealedFile {
        var entropy = Entropy.system
        return try sealVault(plaintext, write: write, using: vault, entropy: &entropy)
    }

    /// Draws, in order: the payload salt, the payload nonce.
    static func sealVault(
        _ plaintext: Data,
        write: VaultWrite,
        using vault: UnlockedVault,
        entropy: inout Entropy
    ) throws -> SealedFile {
        let key = vault.key
        let header = Header(
            kind: .vault,
            formatMinor: writtenFormatMinor,
            vaultID: key.vaultID,
            keyEpoch: key.epoch,
            keyID: key.keyID,
            generation: write.generation,
            writerID: withUnsafeBytes(of: write.writerID.uuid) { Data($0) },
            savedAtMilliseconds: write.savedAtMilliseconds,
            features: write.features,
            payloadSalt: try entropy.data(count: payloadSaltLength),
            keySlots: vault.slots,
            parentWrite: write.parentWrite,
            previousKeyID: write.previousKeyID,
            migratedFrom: write.migratedFrom,
            slotsRemoved: write.slotsRemoved,
            unknownRecords: write.preservedRecords
        )
        return try seal(plaintext, header: header, key: key, entropy: &entropy)
    }

    static func sealRollback(_ plaintext: Data, write: RollbackWrite, using key: VaultKey) throws -> SealedFile {
        var entropy = Entropy.system
        return try sealRollback(plaintext, write: write, using: key, entropy: &entropy)
    }

    /// Draws, in order: the payload salt, the payload nonce.
    static func sealRollback(
        _ plaintext: Data,
        write: RollbackWrite,
        using key: VaultKey,
        entropy: inout Entropy
    ) throws -> SealedFile {
        let header = Header(
            kind: .rollback,
            formatMinor: writtenFormatMinor,
            vaultID: key.vaultID,
            keyEpoch: key.epoch,
            keyID: key.keyID,
            generation: write.generation,
            writerID: nil,
            savedAtMilliseconds: write.savedAtMilliseconds,
            features: write.features,
            payloadSalt: try entropy.data(count: payloadSaltLength),
            keySlots: nil,
            parentWrite: nil,
            previousKeyID: nil,
            migratedFrom: nil,
            slotsRemoved: nil,
            unknownRecords: write.preservedRecords
        )
        return try seal(plaintext, header: header, key: key, entropy: &entropy)
    }

    // MARK: Rotate, rewrap, verify

    /// A new vault key for the same vault, at `newEpoch`, with one password slot for
    /// `newPassword`. Proves `currentPassword` against the proven slot first (two Argon2id runs
    /// in all). Every other slot is dropped, because the new key cannot be wrapped for secrets
    /// this app does not hold; `slotsRemoved` lists them for the first write.
    ///
    /// The caller picks `newEpoch` (max of the session's and this Mac's record, plus one); it
    /// must be above the current epoch. Pass the same password twice to rotate without changing
    /// it. The new slot costs at least as much as the proven one (`KDFPolicy.parameters`).
    static func rotate(
        _ vault: UnlockedVault,
        currentPassword: String,
        newPassword: String,
        newEpoch: UInt32,
        policy: KDFPolicy = .production
    ) throws -> KeyRotation {
        var entropy = Entropy.system
        return try rotate(
            vault,
            currentPassword: currentPassword,
            newPassword: newPassword,
            newEpoch: newEpoch,
            policy: policy,
            entropy: &entropy
        )
    }

    /// Draws, in order: the new vault key, the Argon2id salt, the slot nonce.
    static func rotate(
        _ vault: UnlockedVault,
        currentPassword: String,
        newPassword: String,
        newEpoch: UInt32,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> KeyRotation {
        try rotate(vault, verifying: currentPassword, newPassword: newPassword, newEpoch: newEpoch, policy: policy, entropy: &entropy)
    }

    /// `rotate` for a vault whose password slot the unlock still in progress has just proven,
    /// with no current password to check again: a copy from before a key change, made current
    /// under a password the owner chooses then (§5.2). One Argon2id run.
    static func rotate(
        proven vault: UnlockedVault,
        newPassword: String,
        newEpoch: UInt32,
        policy: KDFPolicy = .production
    ) throws -> KeyRotation {
        var entropy = Entropy.system
        return try rotate(vault, verifying: nil, newPassword: newPassword, newEpoch: newEpoch, policy: policy, entropy: &entropy)
    }

    private static func rotate(
        _ vault: UnlockedVault,
        verifying currentPassword: String?,
        newPassword: String,
        newEpoch: UInt32,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> KeyRotation {
        guard newEpoch > vault.key.epoch else { throw VaultFormatV2Error.invalidArgument }
        var newBytes = try passwordBytes(newPassword)
        defer { SensitiveBytes.zero(&newBytes) }
        if let currentPassword { try verifyPassword(currentPassword, for: vault, policy: policy) }
        let parameters = policy.parameters(replacing: vault.provenSlot.kdf)
        let key = try VaultKey(
            material: try entropy.secret(count: vaultKeyLength),
            vaultID: vault.key.vaultID,
            epoch: newEpoch
        )
        do {
            let slot = try makePasswordSlot(
                wrapping: key,
                index: 0,
                passwordBytes: newBytes,
                parameters: parameters,
                policy: policy,
                entropy: &entropy
            )
            let dropped = vault.slots.slots.indices
                .filter { $0 != vault.provenSlotIndex }
                .map { vault.slots.slots[$0].type }
            return KeyRotation(
                vault: try UnlockedVault(key: key, slots: SlotList(slots: [.password(slot)]), provenSlotIndex: 0),
                previousKeyID: vault.key.keyID,
                slotsRemoved: dropped.isEmpty ? nil : SlotsRemovedNote(epoch: newEpoch, slotTypes: dropped)
            )
        } catch {
            key.wipe()
            throw error
        }
    }

    /// A new proven slot for the same key and the same password, with a fresh salt and
    /// parameters no cheaper than before (`KDFPolicy.parameters`). Every other slot is kept
    /// byte-for-byte at its index. For upgrading a slot below `KDFPolicy.writeParameters`. The
    /// password is proven first, so this cannot change the password: that must rotate the key.
    static func rewrap(_ vault: UnlockedVault, password: String, policy: KDFPolicy = .production) throws -> UnlockedVault {
        var entropy = Entropy.system
        return try rewrap(vault, password: password, policy: policy, entropy: &entropy)
    }

    /// Draws, in order: the Argon2id salt, the slot nonce.
    static func rewrap(
        _ vault: UnlockedVault,
        password: String,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> UnlockedVault {
        try verifyPassword(password, for: vault, policy: policy)
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        var parameters = policy.parameters(replacing: vault.provenSlot.kdf)
        let otherCost = vault.slots.passwordSlots
            .filter { $0.index != vault.provenSlotIndex }
            .reduce(UInt64(0)) { $0 + $1.slot.kdf.cost }
        if otherCost + parameters.cost > policy.maximumCost {
            parameters = vault.provenSlot.kdf
        }
        let slot = try makePasswordSlot(
            wrapping: vault.key,
            index: vault.provenSlotIndex,
            passwordBytes: bytes,
            parameters: parameters,
            policy: policy,
            entropy: &entropy
        )
        var slots = vault.slots
        slots.slots[vault.provenSlotIndex] = .password(slot)
        return try UnlockedVault(key: vault.key, slots: slots, provenSlotIndex: vault.provenSlotIndex)
    }

    /// Throws `incorrectPassword` unless `password` opens the proven slot, and `keyMismatch` if
    /// that slot opens to a different key than `vault.key`.
    static func verifyPassword(_ password: String, for vault: UnlockedVault, policy: KDFPolicy = .production) throws {
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        let key = vault.key
        guard let material = try openPasswordSlot(
            vault.provenSlot,
            index: vault.provenSlotIndex,
            passwordBytes: bytes,
            vaultID: key.vaultID,
            epoch: key.epoch,
            keyID: key.keyID,
            policy: policy
        ) else {
            throw VaultFormatV2Error.incorrectPassword
        }
        defer { material.wipe() }
        guard try key.equalsMaterial(material) else { throw VaultFormatV2Error.keyMismatch }
    }

    // MARK: Derivations

    /// `ctx_i` of a password slot.
    static func slotContext(
        vaultID: Data,
        epoch: UInt32,
        keyID: Data,
        index: Int,
        kdf: KDFParameters,
        salt: Data
    ) -> Data {
        var context = Label.slotContext.bytes
        context.append(0)
        context.append(vaultID)
        context.v2AppendBigEndian(epoch)
        context.append(keyID)
        context.append(UInt8(truncatingIfNeeded: index))
        context.append(SlotType.password)
        context.append(PasswordSlot.argon2id13)
        context.v2AppendBigEndian(kdf.opsLimit)
        context.v2AppendBigEndian(kdf.memoryKiB)
        context.append(salt)
        return context
    }

    /// `C_i` and `W_i` from a KEK and `ctx_i`.
    static func slotSubkeys(kek: SymmetricKey, context: Data) -> (commitment: Data, wrapKey: SymmetricKey) {
        func info(_ label: Label) -> Data {
            var info = label.bytes
            info.append(0)
            info.append(context)
            return info
        }
        let commitment = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: kek,
            salt: zeroSalt,
            info: info(.slotCommitment),
            outputByteCount: commitmentLength
        ).withUnsafeBytes { Data($0) }
        let wrapKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: kek,
            salt: zeroSalt,
            info: info(.slotKey),
            outputByteCount: 32
        )
        return (commitment, wrapKey)
    }

    static func fileKeyInfo(kind: FileKind, vaultID: Data, epoch: UInt32) -> Data {
        var info = (kind == .vault ? Label.payload : Label.rollback).bytes
        info.append(0)
        info.append(vaultID)
        info.v2AppendBigEndian(epoch)
        return info
    }

    fileprivate static func deriveKeyID(material: SensitiveBytes, vaultID: Data) -> Data {
        let derived = material.withUnsafeBytes { bytes in
            HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                salt: vaultID,
                info: Label.keyID.bytes,
                outputByteCount: identifierLength
            )
        }
        return derived.withUnsafeBytes { Data($0) }
    }

    private static func fileKey(for key: VaultKey, kind: FileKind, payloadSalt: Data) throws -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: try key.symmetricKey(),
            salt: payloadSalt,
            info: fileKeyInfo(kind: kind, vaultID: key.vaultID, epoch: key.epoch),
            outputByteCount: 32
        )
    }

    private static func seal(_ plaintext: Data, header: Header, key: VaultKey, entropy: inout Entropy) throws -> SealedFile {
        let headerBytes = try header.serialized()
        guard plaintext.count <= maximumFileLength - headerBytes.count - nonceLength - tagLength else {
            throw VaultFormatV2Error.plaintextTooLarge
        }
        let subkey = try fileKey(for: key, kind: header.kind, payloadSalt: header.payloadSalt)
        let nonce = try AES.GCM.Nonce(data: try entropy.data(count: nonceLength))
        let sealed = try AES.GCM.seal(plaintext, using: subkey, nonce: nonce, authenticating: headerBytes)
        var file = Data(capacity: headerBytes.count + nonceLength + sealed.ciphertext.count + tagLength)
        file.append(headerBytes)
        file.append(contentsOf: nonce)
        file.append(sealed.ciphertext)
        file.append(sealed.tag)
        return SealedFile(bytes: file, header: header)
    }

    private static func decryptPayload(_ container: Container, key: VaultKey) throws -> (header: Header, plaintext: SensitiveBytes) {
        let subkey = try fileKey(for: key, kind: container.kind, payloadSalt: container.preamble.payloadSalt)
        return try container.openPayload(with: subkey)
    }

    /// The parts of a new password slot that do not need the vault key: salt and nonce (drawn in
    /// that order), commitment, wrapping key and AAD.
    private static func passwordSlotParts(
        index: Int,
        vaultID: Data,
        epoch: UInt32,
        keyID: Data,
        passwordBytes: [UInt8],
        parameters: KDFParameters,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> (salt: Data, nonce: AES.GCM.Nonce, commitment: Data, wrapKey: SymmetricKey, aad: Data) {
        let salt = try entropy.data(count: kdfSaltLength)
        let nonce = try AES.GCM.Nonce(data: try entropy.data(count: nonceLength))
        let context = slotContext(vaultID: vaultID, epoch: epoch, keyID: keyID, index: index, kdf: parameters, salt: salt)
        let kek = try deriveKEK(passwordBytes: passwordBytes, salt: salt, parameters: parameters, policy: policy)
        let (commitment, wrapKey) = slotSubkeys(kek: kek, context: context)
        return (salt, nonce, commitment, wrapKey, context + commitment)
    }

    private static func makePasswordSlot(
        wrapping key: VaultKey,
        index: Int,
        passwordBytes: [UInt8],
        parameters: KDFParameters,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> PasswordSlot {
        // Argon2id runs here, outside the key's lock.
        let parts = try passwordSlotParts(
            index: index,
            vaultID: key.vaultID,
            epoch: key.epoch,
            keyID: key.keyID,
            passwordBytes: passwordBytes,
            parameters: parameters,
            policy: policy,
            entropy: &entropy
        )
        let sealed = try key.withUnsafeKeyMaterial { material in
            try AES.GCM.seal(material, using: parts.wrapKey, nonce: parts.nonce, authenticating: parts.aad)
        }
        return PasswordSlot(
            kdf: parameters,
            salt: parts.salt,
            nonce: Data(parts.nonce),
            commitment: parts.commitment,
            wrappedKey: sealed.ciphertext,
            tag: sealed.tag
        )
    }

    /// The vault key from password slot `index`, or nil if the password does not open it (the
    /// commitment differs or the tag fails; deliberately the same outcome).
    private static func openPasswordSlot(
        _ slot: PasswordSlot,
        index: Int,
        passwordBytes: [UInt8],
        vaultID: Data,
        epoch: UInt32,
        keyID: Data,
        policy: KDFPolicy
    ) throws -> SensitiveBytes? {
        let context = slotContext(vaultID: vaultID, epoch: epoch, keyID: keyID, index: index, kdf: slot.kdf, salt: slot.salt)
        let kek = try deriveKEK(passwordBytes: passwordBytes, salt: slot.salt, parameters: slot.kdf, policy: policy)
        let (commitment, wrapKey) = slotSubkeys(kek: kek, context: context)
        guard constantTimeEquals(commitment, slot.commitment) else { return nil }
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: slot.nonce),
                ciphertext: slot.wrappedKey,
                tag: slot.tag
            )
            var unwrapped = try AES.GCM.open(box, using: wrapKey, authenticating: context + slot.commitment)
            return SensitiveBytes(consuming: &unwrapped)
        } catch {
            return nil
        }
    }

    /// Argon2id through swift-sodium, called as `VaultCryptoService` does (32-byte output,
    /// `Argon2ID13`, output bytes zeroed afterwards). The parameters are checked against
    /// `policy` first, on every path.
    private static func deriveKEK(
        passwordBytes: [UInt8],
        salt: Data,
        parameters: KDFParameters,
        policy: KDFPolicy
    ) throws -> SymmetricKey {
        try policy.checkReadable(parameters)
        guard salt.count == kdfSaltLength, !passwordBytes.isEmpty else { throw VaultFormatV2Error.invalidArgument }
        #if DEBUG
        policy.willDerive?(parameters)
        #endif
        let sodium = Sodium()
        guard var resultBytes = sodium.pwHash.hash(
            outputLength: 32,
            passwd: passwordBytes,
            salt: Array(salt),
            opsLimit: Int(parameters.opsLimit),
            memLimit: parameters.memoryBytes,
            alg: .Argon2ID13
        ) else {
            throw VaultFormatV2Error.keyDerivationFailed
        }
        defer { SensitiveBytes.zero(&resultBytes) }
        return SymmetricKey(data: resultBytes)
    }

    #if DEBUG
    /// The KEK derivation alone, for tests. Not in release builds.
    static func testingDeriveKEK(
        password: String,
        salt: Data,
        parameters: KDFParameters,
        policy: KDFPolicy
    ) throws -> SymmetricKey {
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        return try deriveKEK(passwordBytes: bytes, salt: salt, parameters: parameters, policy: policy)
    }

    /// A password slot wrapping arbitrary bytes under an arbitrary binding, for building
    /// planted and forged slots in tests. Not in release builds.
    static func testingPasswordSlot(
        wrapping material: Data,
        index: Int,
        vaultID: Data,
        epoch: UInt32,
        keyID: Data,
        password: String,
        parameters: KDFParameters,
        policy: KDFPolicy
    ) throws -> PasswordSlot {
        var entropy = Entropy.system
        var bytes = try passwordBytes(password)
        defer { SensitiveBytes.zero(&bytes) }
        let parts = try passwordSlotParts(
            index: index,
            vaultID: vaultID,
            epoch: epoch,
            keyID: keyID,
            passwordBytes: bytes,
            parameters: parameters,
            policy: policy,
            entropy: &entropy
        )
        let sealed = try AES.GCM.seal(material, using: parts.wrapKey, nonce: parts.nonce, authenticating: parts.aad)
        return PasswordSlot(
            kdf: parameters,
            salt: parts.salt,
            nonce: Data(parts.nonce),
            commitment: parts.commitment,
            wrappedKey: sealed.ciphertext,
            tag: sealed.tag
        )
    }

    /// An `UnlockedVault` with any slot list, skipping the proof. Tests only; not in release
    /// builds.
    static func testingVault(key: VaultKey, slots: SlotList, provenSlotIndex: Int) throws -> UnlockedVault {
        try UnlockedVault(key: key, slots: slots, provenSlotIndex: provenSlotIndex)
    }
    #endif

    static func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var difference: UInt8 = 0
        for (left, right) in zip(lhs, rhs) { difference |= left ^ right }
        return difference == 0
    }
}

/// Printing, `dump()` or interpolation shows the epoch and keyID (both public), never the key.
nonisolated extension VaultFormatV2.VaultKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "VaultKey(epoch \(epoch), keyID \(keyID.v2LowercaseHex), redacted)" }
    var debugDescription: String { description }
    var customMirror: Mirror { Mirror(self, children: [], displayStyle: .class) }
}
