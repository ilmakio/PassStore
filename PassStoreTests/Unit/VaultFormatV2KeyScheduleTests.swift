import CryptoKit
import Foundation
import Testing
@testable import PassStore

/// The v2 key schedule: labels, KDF policy, create/open, rotation, re-wrapping, restoring a key
/// from the Keychain, and wiping.
struct VaultFormatV2KeyScheduleTests {
    typealias V2 = VaultFormatV2
    typealias Tag = VaultFormatV2.Tag

    // MARK: - Labels

    @Test func labelsAreUniquePrefixFreeAndHaveNoZeroByte() {
        let labels = V2.Label.allCases.map(\.bytes)
        #expect(Set(labels).count == labels.count)
        for label in labels {
            #expect(!label.contains(0))
            #expect(label.starts(with: Data("PassStore/v2/".utf8)))
            for other in labels where other != label {
                #expect(!other.starts(with: label), "\(String(decoding: label, as: UTF8.self)) prefixes another label")
            }
        }
        #expect(V2.Label.allCases.count == 7)
    }

    @Test func eachPurposeGetsADifferentKey() throws {
        // Same K_v, same salt: the payload and rollback keys still differ because of the label.
        let vault = try V2Fixtures.makeVault()
        let salt = Data(repeating: 7, count: 32)
        let infos = [
            V2.fileKeyInfo(kind: .vault, vaultID: vault.key.vaultID, epoch: 1),
            V2.fileKeyInfo(kind: .rollback, vaultID: vault.key.vaultID, epoch: 1),
            V2.fileKeyInfo(kind: .vault, vaultID: vault.key.vaultID, epoch: 2),
            V2.fileKeyInfo(kind: .vault, vaultID: Data(count: 16), epoch: 1)
        ]
        let keys = try infos.map { info in
            try vault.key.withUnsafeKeyMaterial { material in
                HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: material), salt: salt, info: info, outputByteCount: 32)
                    .withUnsafeBytes { Data($0) }
            }
        }
        #expect(Set(keys).count == keys.count)
        #expect(!keys.contains(vault.key.keyID))
    }

    // MARK: - KDF policy

    @Test func productionPolicyIsTheDesignedFloorAndCaps() {
        let policy = V2.KDFPolicy.production
        #expect(policy.minimum == V2.KDFParameters(opsLimit: 3, memoryKiB: 262_144))
        #expect(policy.writeParameters == policy.minimum)
        #expect(policy.maximumOpsLimit == 16)
        #expect(policy.maximumMemoryKiB <= 1_048_576)
        #expect(UInt64(policy.maximumMemoryKiB) <= ProcessInfo.processInfo.physicalMemory / 4 / 1_024)
        #expect(!policy.needsRewrap(policy.minimum))
    }

    /// A file with the given slot parameters, built with a cheap key and then edited. It will not
    /// open (the parameters are in the slot AAD); it is for checking what happens before that.
    private func file(withKDF parameters: V2.KDFParameters) throws -> Data {
        var raw = V2RawFile(try V2Fixtures.sealedFile(try V2Fixtures.makeVault()))
        var slot = raw.value(of: Tag.passwordSlot)!
        slot.replaceSubrange(1..<5, with: Data.v2BigEndian(parameters.opsLimit))
        slot.replaceSubrange(5..<9, with: Data.v2BigEndian(parameters.memoryKiB))
        raw.replace(Tag.passwordSlot, with: slot)
        return raw.assembled()
    }

    @Test func parametersOutsideTheFloorAndCapsAreRefusedBeforeAnyDerivation() throws {
        let production = V2.KDFPolicy.production
        let counter = V2DerivationCounter()
        let policy = counter.policy(
            minimum: production.minimum,
            maximumOpsLimit: production.maximumOpsLimit,
            maximumMemoryKiB: production.maximumMemoryKiB,
            writeParameters: production.writeParameters
        )
        let refused: [V2.KDFParameters] = [
            .init(opsLimit: 2, memoryKiB: 262_144),
            .init(opsLimit: 3, memoryKiB: 262_143),
            .init(opsLimit: 17, memoryKiB: 262_144),
            .init(opsLimit: 3, memoryKiB: production.maximumMemoryKiB + 1),
            .init(opsLimit: 0, memoryKiB: 0),
            .init(opsLimit: 1, memoryKiB: 8),
            .init(opsLimit: .max, memoryKiB: .max)
        ]
        for parameters in refused {
            let data = try file(withKDF: parameters)
            #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
                try V2.open(V2.Container.parse(data), password: V2Fixtures.password, policy: policy)
            }
            // The real production policy too (without the counter, it would take minutes or
            // gigabytes if it ran).
            #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
                try V2.open(V2.Container.parse(data), password: V2Fixtures.password, policy: production)
            }
        }
        #expect(counter.count == 0)
    }

    @Test func parametersAtTheBoundsAreDerived() throws {
        let counter = V2DerivationCounter()
        let policy = counter.policy(minimum: .init(opsLimit: 1, memoryKiB: 8), maximumOpsLimit: 2, maximumMemoryKiB: 16)
        // The floor is what the fixture vault was written with, so that file opens.
        let atFloor = try file(withKDF: .init(opsLimit: 1, memoryKiB: 8))
        #expect(try V2.open(V2.Container.parse(atFloor), password: V2Fixtures.password, policy: policy).plaintext == V2Fixtures.plaintext)
        // Edited to the caps: Argon2id runs, then the slot fails as a wrong password (the
        // parameters are in its AAD).
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.open(V2.Container.parse(try file(withKDF: .init(opsLimit: 2, memoryKiB: 16))), password: V2Fixtures.password, policy: policy)
        }
        #expect(counter.count == 2)
    }

    @Test func writersRefuseParametersOutsideThePolicy() throws {
        let counter = V2DerivationCounter()
        let tooCheap = counter.policy(minimum: .init(opsLimit: 2, memoryKiB: 16), writeParameters: .init(opsLimit: 1, memoryKiB: 8))
        #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) { try V2.create(password: "x", policy: tooCheap) }
        let vault = try V2Fixtures.makeVault()
        #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
            try V2.rewrap(vault, password: V2Fixtures.password, policy: tooCheap)
        }
        #expect(counter.count == 0)
    }

    @Test func slotsBelowTheWriteParametersNeedARewrap() throws {
        let vault = try V2Fixtures.makeVault()
        let raised = V2.KDFPolicy.testing(writeParameters: .init(opsLimit: 2, memoryKiB: 16))
        #expect(vault.needsRewrap(under: raised))
        #expect(!vault.needsRewrap(under: V2Fixtures.policy))
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: raised)
        #expect(rewrapped.slot.kdf == raised.writeParameters)
        #expect(!rewrapped.needsRewrap(under: raised))
    }

    // MARK: - Create and open

    @Test func createDrawsFreshValuesEveryTime() throws {
        let first = try V2Fixtures.makeVault()
        let second = try V2Fixtures.makeVault()
        #expect(first.key.vaultID != second.key.vaultID)
        #expect(first.key.keyID != second.key.keyID)
        #expect(first.slot.salt != second.slot.salt)
        #expect(first.slot.nonce != second.slot.nonce)
        #expect(first.key.epoch == 1)
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.create(password: "", policy: V2Fixtures.policy) }
    }

    @Test func everyWriteUsesAFreshSaltAndNonce() throws {
        let vault = try V2Fixtures.makeVault()
        var salts = Set<Data>()
        var nonces = Set<Data>()
        for generation in 1...50 {
            let container = try V2.Container.parse(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(generation: UInt64(generation))))
            salts.insert(container.unauthenticatedHeader.payloadSalt)
            nonces.insert(container.nonce)
        }
        #expect(salts.count == 50)
        #expect(nonces.count == 50)
    }

    @Test func savesCopyTheSlotWithoutRunningArgon2id() throws {
        let counter = V2DerivationCounter()
        let vault = try V2.create(password: V2Fixtures.password, policy: counter.policy())
        #expect(counter.count == 1)
        let first = try V2.Container.parse(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(generation: 1)))
        let opened = try V2.open(first, with: vault.key)
        let second = try V2.Container.parse(V2Fixtures.sealedFile(opened.vault, write: V2Fixtures.write(generation: 2)))
        #expect(counter.count == 1)
        #expect(second.unauthenticatedHeader.passwordSlot == vault.slot)
    }

    @Test func wrongPasswordAndCorruptFileAreDifferentErrors() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(file, password: V2Fixtures.otherPassword)
        }
        var corrupt = file
        corrupt[corrupt.count - 1] ^= 1
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(corrupt) }
    }

    @Test func aSlotWhoseKeyDoesNotMatchTheKeyIDIsCorruptNotAWrongPassword() throws {
        // Someone who knows the password builds a slot that opens to a different key, with the
        // header's keyID in its AAD: the slot opens, the keyID check catches it.
        let vault = try V2Fixtures.makeVault()
        var raw = V2RawFile(try V2Fixtures.sealedFile(vault))
        let slot = vault.slot
        let foreignKey = SymmetricKey(size: .bits256)
        let kek = try deriveTestKEK(password: V2Fixtures.password, salt: slot.salt, kdf: slot.kdf)
        let aad = V2.slotAAD(vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID, kdf: slot.kdf, salt: slot.salt)
        let sealed = try foreignKey.withUnsafeBytes { try AES.GCM.seal($0, using: kek, nonce: AES.GCM.Nonce(), authenticating: aad) }
        var forged = Data([1]) + Data.v2BigEndian(slot.kdf.opsLimit) + Data.v2BigEndian(slot.kdf.memoryKiB) + slot.salt
        forged += Data(sealed.nonce) + sealed.ciphertext + sealed.tag
        raw.replace(Tag.passwordSlot, with: forged)
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2Fixtures.openWithPassword(raw.assembled()) }
    }

    /// The KEK for a forged slot, through the debug-only entry point to the same derivation.
    private func deriveTestKEK(password: String, salt: Data, kdf: V2.KDFParameters) throws -> SymmetricKey {
        try V2.testingDeriveKEK(password: password, salt: salt, parameters: kdf, policy: V2Fixtures.policy)
    }

    // MARK: - Rotation

    @Test func rotationChangesTheKeyAndRetiresTheOldPasswordForNewWrites() throws {
        let original = try V2Fixtures.makeVault()
        let oldFile = try V2Fixtures.sealedFile(original, write: V2Fixtures.write(generation: 1))
        let rotation = try V2.rotate(
            original,
            currentPassword: V2Fixtures.password,
            newPassword: V2Fixtures.otherPassword,
            newEpoch: 2,
            policy: V2Fixtures.policy
        )
        let key = rotation.vault.key
        #expect(key.vaultID == original.key.vaultID)
        #expect(key.epoch == 2)
        #expect(key.keyID != original.key.keyID)
        #expect(rotation.previousKeyID == original.key.keyID)
        #expect(rotation.vault.slot.salt != original.slot.salt)

        let newFile = try V2Fixtures.sealedFile(
            rotation.vault,
            write: V2Fixtures.write(generation: 2, previousKeyID: rotation.previousKeyID)
        )
        let opened = try V2Fixtures.openWithPassword(newFile, password: V2Fixtures.otherPassword)
        #expect(opened.header.previousKeyID == original.key.keyID)
        #expect(opened.header.keyEpoch == 2)
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2Fixtures.openWithPassword(newFile, password: V2Fixtures.password) }
        // The old key cannot open the new file, nor the new key the old one.
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(V2.Container.parse(newFile), with: original.key) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(V2.Container.parse(oldFile), with: key) }
        // An old copy still opens with the old password: rotation does not reach old copies.
        #expect(try V2Fixtures.openWithPassword(oldFile).header.keyEpoch == 1)
    }

    @Test func rotationChecksItsArguments() throws {
        let vault = try V2Fixtures.makeVault()
        let counter = V2DerivationCounter()
        #expect(throws: VaultFormatV2Error.invalidArgument) {
            try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: "n", newEpoch: 1, policy: counter.policy())
        }
        #expect(throws: VaultFormatV2Error.invalidArgument) {
            try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: "", newEpoch: 2, policy: counter.policy())
        }
        #expect(counter.count == 0)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.rotate(vault, currentPassword: V2Fixtures.otherPassword, newPassword: "n", newEpoch: 2, policy: counter.policy())
        }
        #expect(counter.count == 1)
    }

    @Test func rotatingWithTheSamePasswordStillChangesTheKey() throws {
        let vault = try V2Fixtures.makeVault()
        let rotation = try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password, newEpoch: 7, policy: V2Fixtures.policy)
        #expect(rotation.vault.key.keyID != vault.key.keyID)
        #expect(rotation.vault.key.epoch == 7)
        let file = try V2Fixtures.sealedFile(rotation.vault)
        #expect(try V2Fixtures.openWithPassword(file).header.keyID == rotation.vault.key.keyID)
    }

    // MARK: - Re-wrap

    @Test func rewrapKeepsKeyAndPasswordWithAFreshSlot() throws {
        let vault = try V2Fixtures.makeVault()
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(rewrapped.key === vault.key)
        #expect(rewrapped.slot.salt != vault.slot.salt)
        #expect(rewrapped.slot.wrappedKey != vault.slot.wrappedKey)
        let file = try V2Fixtures.sealedFile(rewrapped)
        let opened = try V2Fixtures.openWithPassword(file)
        #expect(opened.header.keyID == vault.key.keyID)
        #expect(opened.header.keyEpoch == vault.key.epoch)
        // The old slot in the re-wrapped file: it unwraps the same key, but the payload AAD
        // covers the slot, so the file is rejected.
        var raw = V2RawFile(file)
        raw.replace(Tag.passwordSlot, with: try vault.slot.serialized())
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(raw.assembled()) }
    }

    @Test func rewrapCannotChangeThePassword() throws {
        let vault = try V2Fixtures.makeVault()
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.rewrap(vault, password: V2Fixtures.otherPassword, policy: V2Fixtures.policy)
        }
    }

    @Test func verifyPasswordDetectsASlotForAnotherKey() throws {
        let vault = try V2Fixtures.makeVault()
        try V2.verifyPassword(V2Fixtures.password, for: vault, policy: V2Fixtures.policy)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.verifyPassword(V2Fixtures.otherPassword, for: vault, policy: V2Fixtures.policy)
        }
    }

    // MARK: - Keychain key and other-version opens

    @Test func restoredKeyOpensOnlyItsOwnEpoch() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2.Container.parse(V2Fixtures.sealedFile(vault))
        let material = try vault.key.withUnsafeKeyMaterial { SensitiveBytes(copying: $0) }
        let opened = try V2.open(file, restoringKey: material)
        #expect(opened.plaintext == V2Fixtures.plaintext)
        #expect(!material.isWiped)

        let rotation = try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password, newEpoch: 2, policy: V2Fixtures.policy)
        let rotatedFile = try V2.Container.parse(V2Fixtures.sealedFile(rotation.vault))
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(rotatedFile, restoringKey: material) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(file, restoringKey: SensitiveBytes(count: 31)) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(file, restoringKey: SensitiveBytes(count: 32)) }
    }

    @Test func openingWithASessionKeyAdoptsTheFilesSlot() throws {
        let vault = try V2Fixtures.makeVault()
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        let otherMacsFile = try V2.Container.parse(V2Fixtures.sealedFile(rewrapped, write: V2Fixtures.write(generation: 2)))
        let opened = try V2.open(otherMacsFile, with: vault.key)
        #expect(opened.vault.slot == rewrapped.slot)
    }

    @Test func vaultIDFromV1KeyIsDeterministicAndKeyed() throws {
        let key = Data(repeating: 0x42, count: 32)
        #expect(try V2.vaultID(fromV1Key: key) == V2.vaultID(fromV1Key: key))
        #expect(try V2.vaultID(fromV1Key: key) != V2.vaultID(fromV1Key: Data(repeating: 0x43, count: 32)))
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.vaultID(fromV1Key: Data(count: 16)) }
        let migrated = try V2.create(password: V2Fixtures.password, vaultID: try V2.vaultID(fromV1Key: key), policy: V2Fixtures.policy)
        #expect(migrated.key.vaultID == (try V2.vaultID(fromV1Key: key)))
    }

    // MARK: - Wiping

    @Test func wipingTheKeyZeroesItAndBlocksEveryUse() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2.Container.parse(V2Fixtures.sealedFile(vault))
        let key = vault.key
        let address = try key.withUnsafeKeyMaterial { UInt(bitPattern: $0.baseAddress) }
        #expect(try key.withUnsafeKeyMaterial { $0.contains { $0 != 0 } })

        key.wipe()
        #expect(key.isWiped)
        withExtendedLifetime(key) {
            // The buffer is still allocated (the key owns it until it is released); it must be
            // all zeros now.
            let pointer = UnsafeRawPointer(bitPattern: address)!
            #expect((0..<32).allSatisfy { pointer.load(fromByteOffset: $0, as: UInt8.self) == 0 })
        }
        #expect(throws: VaultFormatV2Error.keyWiped) { try key.withUnsafeKeyMaterial { _ in () } }
        #expect(throws: VaultFormatV2Error.keyWiped) { try V2.open(file, with: key) }
        #expect(throws: VaultFormatV2Error.keyWiped) { try V2Fixtures.sealedFile(vault) }
        #expect(throws: VaultFormatV2Error.keyWiped) {
            try V2.sealRollback(Data(), write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 0), using: key)
        }
        #expect(throws: VaultFormatV2Error.keyWiped) {
            try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        }
        key.wipe()
        #expect(key.isWiped)
    }

    @Test func keyDescriptionsNeverShowTheMaterial() throws {
        let vault = try V2Fixtures.makeVault()
        let hex = try vault.key.withUnsafeKeyMaterial { Data($0).v2LowercaseHex }
        for text in [String(describing: vault.key), String(reflecting: vault.key), String(describing: vault)] {
            #expect(!text.contains(hex))
        }
    }
}
