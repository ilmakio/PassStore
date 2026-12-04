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
///   and keyID it belongs to, so it cannot be used with another vault's file or slot.
/// - An `UnlockedVault` (key plus the slot that wraps it) can only come out of `create`,
///   `open`, `rotate` or `rewrap`, so a file is never sealed with a slot for another key.
/// - `rewrap` keeps the password: it proves the password against the current slot and has no
///   "new password" parameter. Changing the password is `rotate`, which also changes the key.
/// - KDF parameters are checked against `KDFPolicy` before every Argon2id run.
nonisolated extension VaultFormatV2 {

    // MARK: Labels

    /// Every domain-separation label, in one place. Each use of the vault key has its own.
    nonisolated enum Label: String, CaseIterable, Sendable {
        case passwordSlot = "PassStore/v2/slot"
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
    /// - `minimum` is the reader floor: the cheapest setting any v2 writer has ever used
    ///   (3 passes, 256 MiB in 2.0). It must never be raised, or vaults written by earlier
    ///   releases would stop opening.
    /// - The caps (16 passes; 1 GiB and at most a quarter of this Mac's memory) defend against
    ///   a hostile file in a synced folder making every unlock arbitrarily slow or large.
    /// - `writeParameters` is the release default. When a later release raises it, slots below
    ///   it still open and `needsRewrap` reports them, so they can be re-wrapped after a
    ///   password unlock.
    ///
    /// Release builds can only use `production`. Debug builds (the test suite) can build a
    /// cheaper policy with `testing`.
    nonisolated struct KDFPolicy: Sendable {
        let minimum: KDFParameters
        let maximumOpsLimit: UInt32
        let maximumMemoryKiB: UInt32
        let writeParameters: KDFParameters
        #if DEBUG
        /// Called just before Argon2id runs, so tests can prove it did not.
        let willDerive: (@Sendable (KDFParameters) -> Void)?
        #endif

        static let readerFloor = KDFParameters(opsLimit: 3, memoryKiB: 256 * 1_024)
        static let maximumOpsLimitCap: UInt32 = 16
        static let maximumMemoryKiBCap: UInt32 = 1_024 * 1_024

        static var production: KDFPolicy {
            let quarterOfMemoryKiB = ProcessInfo.processInfo.physicalMemory / 4 / 1_024
            return KDFPolicy(
                minimum: readerFloor,
                maximumOpsLimit: maximumOpsLimitCap,
                maximumMemoryKiB: UInt32(min(UInt64(maximumMemoryKiBCap), quarterOfMemoryKiB)),
                writeParameters: readerFloor
            )
        }

        private init(
            minimum: KDFParameters,
            maximumOpsLimit: UInt32,
            maximumMemoryKiB: UInt32,
            writeParameters: KDFParameters
        ) {
            self.minimum = minimum
            self.maximumOpsLimit = maximumOpsLimit
            self.maximumMemoryKiB = maximumMemoryKiB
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
            writeParameters: KDFParameters,
            willDerive: (@Sendable (KDFParameters) -> Void)?
        ) {
            self.minimum = minimum
            self.maximumOpsLimit = maximumOpsLimit
            self.maximumMemoryKiB = maximumMemoryKiB
            self.writeParameters = writeParameters
            self.willDerive = willDerive
        }

        /// A policy for tests. Not compiled into release builds.
        static func testing(
            minimum: KDFParameters = KDFParameters(opsLimit: 1, memoryKiB: 8),
            maximumOpsLimit: UInt32 = 4,
            maximumMemoryKiB: UInt32 = 1_024,
            writeParameters: KDFParameters = KDFParameters(opsLimit: 1, memoryKiB: 8),
            willDerive: (@Sendable (KDFParameters) -> Void)? = nil
        ) -> KDFPolicy {
            KDFPolicy(
                minimum: minimum,
                maximumOpsLimit: maximumOpsLimit,
                maximumMemoryKiB: maximumMemoryKiB,
                writeParameters: writeParameters,
                willDerive: willDerive
            )
        }
        #endif

        /// Throws unless `parameters` lie between the floor and the caps.
        func checkReadable(_ parameters: KDFParameters) throws {
            guard parameters.opsLimit >= minimum.opsLimit,
                  parameters.opsLimit <= maximumOpsLimit,
                  parameters.memoryKiB >= minimum.memoryKiB,
                  parameters.memoryKiB <= maximumMemoryKiB,
                  // libsodium's own lower bounds, should a test policy go below them.
                  parameters.opsLimit >= 1,
                  parameters.memoryKiB >= 8 else {
                throw VaultFormatV2Error.kdfParametersOutOfRange
            }
        }

        /// True when a readable slot is cheaper than this release writes.
        func needsRewrap(_ parameters: KDFParameters) -> Bool {
            parameters.opsLimit < writeParameters.opsLimit || parameters.memoryKiB < writeParameters.memoryKiB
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

        fileprivate func matches(_ header: Header) -> Bool {
            vaultID == header.vaultID && epoch == header.keyEpoch
                && VaultFormatV2.constantTimeEquals(keyID, header.keyID)
        }
    }

    /// A vault key together with the password slot that wraps it. Only this file can make one.
    /// (Printing one shows the slot, which is public, and a redacted key.)
    nonisolated struct UnlockedVault: Sendable {
        let key: VaultKey
        let slot: PasswordSlot

        fileprivate init(key: VaultKey, slot: PasswordSlot) {
            self.key = key
            self.slot = slot
        }

        var needsRewrap: Bool { needsRewrap(under: .production) }

        func needsRewrap(under policy: KDFPolicy) -> Bool { policy.needsRewrap(slot.kdf) }
    }

    nonisolated struct KeyRotation: Sendable {
        let vault: UnlockedVault
        /// Goes into the `previousKeyID` record of the first write under the new key.
        let previousKeyID: Data
    }

    // MARK: Writes and results

    /// What the caller decides about a vault write. Everything else (vault, epoch, keyID, slot,
    /// payload salt, nonce) comes from the key or is drawn fresh.
    nonisolated struct VaultWrite: Sendable {
        var generation: UInt64
        var writerID: UUID
        var savedAtMilliseconds: Int64
        var features: [Feature] = []
        var parentWrite: WriteIdentity?
        var previousKeyID: Data?
        var migratedFrom: MigrationRecord?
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

    nonisolated struct OpenedVault: Sendable {
        /// The key, with the slot this file carries.
        let vault: UnlockedVault
        /// Authenticated.
        let header: Header
        /// The decrypted payload. Overwrite it (`VaultCryptoService.overwrite`) when done.
        let plaintext: Data
    }

    nonisolated struct OpenedRollback: Sendable {
        let header: Header
        let plaintext: Data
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

    // MARK: Create

    /// A new vault: random vaultID, random key, epoch 1, and a slot for `password`.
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
        guard !password.isEmpty else { throw VaultFormatV2Error.invalidArgument }
        let identity = try vaultID ?? entropy.data(count: identifierLength)
        let key = try VaultKey(material: try entropy.secret(count: vaultKeyLength), vaultID: identity, epoch: 1)
        do {
            let slot = try makeSlot(for: key, password: password, policy: policy, entropy: &entropy)
            return UnlockedVault(key: key, slot: slot)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// The vaultID a v1 vault gets when it is upgraded: the first 16 bytes of
    /// HKDF-SHA256(K₁, no salt, info `PassStore/v2/vault-id-from-v1`).
    static func vaultID(fromV1Key v1Key: some ContiguousBytes) throws -> Data {
        let count = v1Key.withUnsafeBytes { $0.count }
        guard count == vaultKeyLength else { throw VaultFormatV2Error.invalidArgument }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: v1Key),
            info: Label.vaultIDFromV1.bytes,
            outputByteCount: identifierLength
        )
        return derived.withUnsafeBytes { Data($0) }
    }

    // MARK: Open

    /// Opens a vault file with the master password, verifying everything: KDF parameters
    /// (before Argon2id), the slot, the keyID, and the payload with every header byte.
    static func open(_ container: Container, password: String, policy: KDFPolicy = .production) throws -> OpenedVault {
        let header = container.unauthenticatedHeader
        guard container.kind == .vault, let slot = header.passwordSlot else { throw VaultFormatV2Error.wrongFileKind }
        let material = try unwrap(
            slot,
            password: password,
            vaultID: header.vaultID,
            epoch: header.keyEpoch,
            keyID: header.keyID,
            policy: policy
        )
        let key = try VaultKey(material: material, vaultID: header.vaultID, epoch: header.keyEpoch)
        do {
            // The slot authenticated keyID as AAD, so a mismatch is a bad writer, not a bad
            // password.
            guard key.matches(header) else { throw VaultFormatV2Error.keyMismatch }
            return try open(container, with: key)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// Opens a vault file with a key restored from the Keychain (Touch ID). A key for another
    /// epoch or vault fails with `keyMismatch` before any decryption: the caller should delete
    /// that Keychain item. `material` is copied; the caller still wipes its own buffer.
    static func open(_ container: Container, restoringKey material: SensitiveBytes) throws -> OpenedVault {
        let header = container.unauthenticatedHeader
        guard container.kind == .vault else { throw VaultFormatV2Error.wrongFileKind }
        guard material.count == vaultKeyLength, !material.isWiped else { throw VaultFormatV2Error.keyMismatch }
        let key = try VaultKey(
            material: material.slice(0..<vaultKeyLength),
            vaultID: header.vaultID,
            epoch: header.keyEpoch
        )
        do {
            guard key.matches(header) else { throw VaultFormatV2Error.keyMismatch }
            return try open(container, with: key)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// Opens a vault file with a key this session already holds (a reload, "Use the Other
    /// Version"). The result carries the file's slot, which may differ from the session's if
    /// another Mac re-wrapped the same key.
    static func open(_ container: Container, with key: VaultKey) throws -> OpenedVault {
        let header = container.unauthenticatedHeader
        guard container.kind == .vault, let slot = header.passwordSlot else { throw VaultFormatV2Error.wrongFileKind }
        guard key.matches(header) else { throw VaultFormatV2Error.keyMismatch }
        let plaintext = try decryptPayload(container, key: key)
        return OpenedVault(vault: UnlockedVault(key: key, slot: slot), header: header, plaintext: plaintext)
    }

    static func openRollback(_ container: Container, with key: VaultKey) throws -> OpenedRollback {
        let header = container.unauthenticatedHeader
        guard container.kind == .rollback else { throw VaultFormatV2Error.wrongFileKind }
        guard key.matches(header) else { throw VaultFormatV2Error.keyMismatch }
        return OpenedRollback(header: header, plaintext: try decryptPayload(container, key: key))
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
            passwordSlot: vault.slot,
            parentWrite: write.parentWrite,
            previousKeyID: write.previousKeyID,
            migratedFrom: write.migratedFrom,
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
            passwordSlot: nil,
            parentWrite: nil,
            previousKeyID: nil,
            migratedFrom: nil,
            unknownRecords: write.preservedRecords
        )
        return try seal(plaintext, header: header, key: key, entropy: &entropy)
    }

    // MARK: Rotate, rewrap, verify

    /// A new vault key for the same vault, at `newEpoch`, wrapped for `newPassword`. Proves
    /// `currentPassword` against the current slot first (two Argon2id runs in all).
    ///
    /// The caller picks `newEpoch` (max of the session's and this Mac's record, plus one); it
    /// must be above the current epoch. The first write under the new key carries
    /// `previousKeyID`. Pass the same password twice to rotate without changing it.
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
        guard newEpoch > vault.key.epoch, !newPassword.isEmpty else { throw VaultFormatV2Error.invalidArgument }
        try verifyPassword(currentPassword, for: vault, policy: policy)
        let key = try VaultKey(
            material: try entropy.secret(count: vaultKeyLength),
            vaultID: vault.key.vaultID,
            epoch: newEpoch
        )
        do {
            let slot = try makeSlot(for: key, password: newPassword, policy: policy, entropy: &entropy)
            return KeyRotation(vault: UnlockedVault(key: key, slot: slot), previousKeyID: vault.key.keyID)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// A new slot for the same key and the same password, with a fresh salt and this release's
    /// KDF parameters. For upgrading a slot below `KDFPolicy.writeParameters`. The password
    /// is proven against the current slot first, so this cannot change the password: a
    /// password change must rotate the key.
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
        let slot = try makeSlot(for: vault.key, password: password, policy: policy, entropy: &entropy)
        return UnlockedVault(key: vault.key, slot: slot)
    }

    /// Throws `incorrectPassword` unless `password` opens `vault.slot`, and `keyMismatch` if the
    /// slot opens to a different key than `vault.key`.
    static func verifyPassword(_ password: String, for vault: UnlockedVault, policy: KDFPolicy = .production) throws {
        let key = vault.key
        let unwrapped = try unwrap(
            vault.slot,
            password: password,
            vaultID: key.vaultID,
            epoch: key.epoch,
            keyID: key.keyID,
            policy: policy
        )
        defer { unwrapped.wipe() }
        let same = try key.withUnsafeKeyMaterial { unwrapped.constantTimeEquals($0) }
        guard same else { throw VaultFormatV2Error.keyMismatch }
    }

    // MARK: Derivations

    static func slotAAD(vaultID: Data, epoch: UInt32, keyID: Data, kdf: KDFParameters, salt: Data) -> Data {
        var aad = Label.passwordSlot.bytes
        aad.append(0)
        aad.append(vaultID)
        aad.v2AppendBigEndian(epoch)
        aad.append(keyID)
        aad.append(PasswordSlot.argon2id13)
        aad.v2AppendBigEndian(kdf.opsLimit)
        aad.v2AppendBigEndian(kdf.memoryKiB)
        aad.append(salt)
        return aad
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

    private static func decryptPayload(_ container: Container, key: VaultKey) throws -> Data {
        let subkey = try fileKey(for: key, kind: container.kind, payloadSalt: container.unauthenticatedHeader.payloadSalt)
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: container.nonce),
                ciphertext: container.ciphertext,
                tag: container.tag
            )
            return try AES.GCM.open(box, using: subkey, authenticating: container.headerBytes)
        } catch {
            throw VaultFormatV2Error.authenticationFailed
        }
    }

    private static func makeSlot(
        for key: VaultKey,
        password: String,
        policy: KDFPolicy,
        entropy: inout Entropy
    ) throws -> PasswordSlot {
        let parameters = policy.writeParameters
        let salt = try entropy.data(count: kdfSaltLength)
        let kek = try deriveKEK(password: password, salt: salt, parameters: parameters, policy: policy)
        let nonce = try AES.GCM.Nonce(data: try entropy.data(count: nonceLength))
        let aad = slotAAD(vaultID: key.vaultID, epoch: key.epoch, keyID: key.keyID, kdf: parameters, salt: salt)
        let sealed = try key.withUnsafeKeyMaterial { material in
            try AES.GCM.seal(material, using: kek, nonce: nonce, authenticating: aad)
        }
        return PasswordSlot(
            kdf: parameters,
            salt: salt,
            nonce: Data(nonce),
            wrappedKey: sealed.ciphertext,
            tag: sealed.tag
        )
    }

    private static func unwrap(
        _ slot: PasswordSlot,
        password: String,
        vaultID: Data,
        epoch: UInt32,
        keyID: Data,
        policy: KDFPolicy
    ) throws -> SensitiveBytes {
        let kek = try deriveKEK(password: password, salt: slot.salt, parameters: slot.kdf, policy: policy)
        let aad = slotAAD(vaultID: vaultID, epoch: epoch, keyID: keyID, kdf: slot.kdf, salt: slot.salt)
        var unwrapped: Data
        do {
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: slot.nonce),
                ciphertext: slot.wrappedKey,
                tag: slot.tag
            )
            unwrapped = try AES.GCM.open(box, using: kek, authenticating: aad)
        } catch {
            throw VaultFormatV2Error.incorrectPassword
        }
        return SensitiveBytes(consuming: &unwrapped)
    }

    /// Argon2id through swift-sodium, called exactly as `VaultCryptoService` does (32-byte
    /// output, `Argon2ID13`, password and output bytes zeroed afterwards). The parameters are
    /// checked against `policy` first, on every path.
    private static func deriveKEK(
        password: String,
        salt: Data,
        parameters: KDFParameters,
        policy: KDFPolicy
    ) throws -> SymmetricKey {
        try policy.checkReadable(parameters)
        guard salt.count == kdfSaltLength else { throw VaultFormatV2Error.invalidArgument }
        #if DEBUG
        policy.willDerive?(parameters)
        #endif
        var passwordBytes = Array(password.utf8)
        defer { SensitiveBytes.zero(&passwordBytes) }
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
    /// The KEK derivation alone, so tests can build hostile slots. Not in release builds.
    static func testingDeriveKEK(
        password: String,
        salt: Data,
        parameters: KDFParameters,
        policy: KDFPolicy
    ) throws -> SymmetricKey {
        try deriveKEK(password: password, salt: salt, parameters: parameters, policy: policy)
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
