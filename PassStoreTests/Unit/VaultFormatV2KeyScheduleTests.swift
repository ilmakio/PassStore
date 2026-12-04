import CryptoKit
import Foundation
import Testing
@testable import PassStore

/// The v2 key schedule: labels, password bytes, KDF policy, slots and their commitment,
/// create/open, proven versus file slots, rotation, re-wrapping, the Keychain key, and wiping.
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
        #expect(V2.Label.allCases.count == 10)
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

        // The slot commitment and wrapping key differ from each other and depend on the index.
        let kek = SymmetricKey(size: .bits256)
        let context0 = V2.slotContext(vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID, index: 0, kdf: .init(opsLimit: 1, memoryKiB: 8), salt: Data(count: 16))
        let context1 = V2.slotContext(vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID, index: 1, kdf: .init(opsLimit: 1, memoryKiB: 8), salt: Data(count: 16))
        let parts0 = V2.slotSubkeys(kek: kek, context: context0)
        let parts1 = V2.slotSubkeys(kek: kek, context: context1)
        #expect(parts0.commitment != parts1.commitment)
        #expect(parts0.wrapKey.withUnsafeBytes { Data($0) } != parts0.commitment)
        #expect(parts0.wrapKey != parts1.wrapKey)
    }

    // MARK: - Password bytes (NFC)

    @Test func passwordsAreNormalisedToNFCAndNothingElse() throws {
        let decomposed = "Cafe\u{301}"
        let precomposed = "Caf\u{E9}"
        #expect(Array(decomposed.utf8) == [0x43, 0x61, 0x66, 0x65, 0xCC, 0x81])
        #expect(try V2.passwordBytes(decomposed) == [0x43, 0x61, 0x66, 0xC3, 0xA9])
        #expect(try V2.passwordBytes(precomposed) == [0x43, 0x61, 0x66, 0xC3, 0xA9])
        // No compatibility, case, width or whitespace mapping.
        #expect(try V2.passwordBytes("\u{FB01}") != V2.passwordBytes("fi"))
        #expect(try V2.passwordBytes("\u{FF21}") != V2.passwordBytes("A"))
        #expect(try V2.passwordBytes("Secret") != V2.passwordBytes("secret"))
        #expect(try V2.passwordBytes(" pw ") == Array(" pw ".utf8))
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.passwordBytes("") }

        // Same KEK, and either spelling opens a vault made with the other.
        let salt = Data(repeating: 9, count: 16)
        let kdf = V2.KDFParameters(opsLimit: 1, memoryKiB: 8)
        let first = try V2.testingDeriveKEK(password: decomposed, salt: salt, parameters: kdf, policy: V2Fixtures.policy)
        let second = try V2.testingDeriveKEK(password: precomposed, salt: salt, parameters: kdf, policy: V2Fixtures.policy)
        #expect(first == second)
        let vault = try V2Fixtures.makeVault(password: decomposed)
        let file = try V2Fixtures.sealedFile(vault)
        #expect(try V2Fixtures.openWithPassword(file, password: precomposed).plaintext.bytes == V2Fixtures.plaintext)
        try V2.verifyPassword(precomposed, for: vault, policy: V2Fixtures.policy)
    }

    @Test func emptyPasswordsAreRejectedBeforeAnyDerivation() throws {
        let counter = V2DerivationCounter()
        let vault = try V2Fixtures.makeVault()
        let file = try V2.Container.parse(V2Fixtures.sealedFile(vault))
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.create(password: "", policy: counter.policy()) }
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.open(file, password: "", policy: counter.policy()) }
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.rewrap(vault, password: "", policy: counter.policy()) }
        #expect(throws: VaultFormatV2Error.invalidArgument) { try V2.verifyPassword("", for: vault, policy: counter.policy()) }
        #expect(counter.count == 0)
    }

    // MARK: - KDF policy

    @Test func productionPolicyIsTheDesignedFloorAndCaps() {
        let policy = V2.KDFPolicy.production
        #expect(policy.minimum == V2.KDFParameters(opsLimit: 3, memoryKiB: 262_144))
        #expect(policy.writeParameters == policy.minimum)
        #expect(policy.maximumOpsLimit == 16)
        #expect(policy.maximumMemoryKiB <= 1_048_576)
        #expect(UInt64(policy.maximumMemoryKiB) <= ProcessInfo.processInfo.physicalMemory / 4 / 1_024)
        #expect(policy.maximumCost == 4_096 * 1_024)
        #expect(!policy.needsRewrap(policy.minimum))
    }

    /// A file whose password slot claims `parameters`. It will not open (the parameters are in
    /// the slot context); it is for checking what happens before that.
    private func file(withKDF parameters: V2.KDFParameters) throws -> Data {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        var slots = try V2Fixtures.slots(of: file)
        guard case var .password(slot) = slots.slots[0] else { throw VaultFormatV2Error.invalidArgument }
        slot.kdf = parameters
        slots.slots[0] = .password(slot)
        return try V2Fixtures.replacingSlots(in: file, with: slots)
    }

    @Test func parametersOutsideTheFloorAndCapsAreRefusedBeforeAnyDerivation() throws {
        let production = V2.KDFPolicy.production
        let counter = V2DerivationCounter()
        let policy = counter.policy(
            minimum: production.minimum,
            maximumOpsLimit: production.maximumOpsLimit,
            maximumMemoryKiB: production.maximumMemoryKiB,
            maximumCost: production.maximumCost,
            writeParameters: production.writeParameters
        )
        var refused: [V2.KDFParameters] = [
            .init(opsLimit: 2, memoryKiB: 262_144),
            .init(opsLimit: 3, memoryKiB: 262_143),
            .init(opsLimit: 17, memoryKiB: 262_144),
            .init(opsLimit: 3, memoryKiB: production.maximumMemoryKiB + 1),
            .init(opsLimit: 0, memoryKiB: 0),
            .init(opsLimit: 1, memoryKiB: 2 * 1_048_576),
            .init(opsLimit: .max, memoryKiB: .max),
            // Within each cap, over the 4,096 pass·MiB cost limit.
            .init(opsLimit: 16, memoryKiB: 262_144 + 1_024)
        ]
        if production.maximumMemoryKiB == 1_048_576 {
            refused.append(.init(opsLimit: 5, memoryKiB: 1_048_576))
        }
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
        #expect(try V2.open(V2.Container.parse(atFloor), password: V2Fixtures.password, policy: policy).plaintext.bytes == V2Fixtures.plaintext)
        // Edited to the caps: Argon2id runs, then the slot fails as a wrong password (the
        // parameters are in its context).
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.open(V2.Container.parse(try file(withKDF: .init(opsLimit: 2, memoryKiB: 16))), password: V2Fixtures.password, policy: policy)
        }
        #expect(counter.count == 2)
    }

    @Test func costLimitBoundsOneSlotAndAllSlotsTogether() throws {
        let counter = V2DerivationCounter()
        let policy = counter.policy(maximumOpsLimit: 4, maximumMemoryKiB: 1_024, maximumCost: 64)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.open(V2.Container.parse(try file(withKDF: .init(opsLimit: 4, memoryKiB: 16))), password: V2Fixtures.password, policy: policy)
        }
        #expect(counter.count == 1)
        for parameters in [V2.KDFParameters(opsLimit: 4, memoryKiB: 17), V2.KDFParameters(opsLimit: 2, memoryKiB: 33)] {
            #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
                try V2.open(V2.Container.parse(try file(withKDF: parameters)), password: V2Fixtures.password, policy: policy)
            }
        }
        #expect(counter.count == 1)

        // Two password slots of 8 pass·KiB each: 16 in total.
        let vault = try V2Fixtures.makeVault()
        let second = try V2.testingPasswordSlot(
            wrapping: try vault.key.withUnsafeKeyMaterial { Data($0) },
            index: 1, vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID,
            password: V2Fixtures.otherPassword, parameters: .init(opsLimit: 1, memoryKiB: 8), policy: V2Fixtures.policy
        )
        let twoSlots = try V2Fixtures.sealedFile(key: vault.key, slots: V2.SlotList(slots: vault.slots.slots + [.password(second)]))
        let tight = counter.policy(maximumCost: 15)
        #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
            try V2.open(V2.Container.parse(twoSlots), password: V2Fixtures.otherPassword, policy: tight)
        }
        #expect(counter.count == 1)
        let opened = try V2.open(V2.Container.parse(twoSlots), password: V2Fixtures.otherPassword, policy: counter.policy(maximumCost: 16))
        #expect(opened.vault?.provenSlotIndex == 1)
        #expect(counter.count == 3)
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
        #expect(rewrapped.provenSlot.kdf == raised.writeParameters)
        #expect(!rewrapped.needsRewrap(under: raised))
    }

    @Test func rotatingOrRewrappingNeverLowersTheCost() throws {
        // A vault a "later release" wrapped at 3 passes / 64 KiB, handled by one whose default is
        // 1 / 8.
        let later = V2.KDFPolicy.testing(writeParameters: .init(opsLimit: 3, memoryKiB: 64))
        let vault = try V2.create(password: V2Fixtures.password, policy: later)
        let rotation = try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.otherPassword, newEpoch: 2, policy: V2Fixtures.policy)
        #expect(rotation.vault.provenSlot.kdf == V2.KDFParameters(opsLimit: 3, memoryKiB: 64))
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(rewrapped.provenSlot.kdf == V2.KDFParameters(opsLimit: 3, memoryKiB: 64))

        // Field by field: a default with more memory but fewer passes takes the maximum of each.
        let moreMemory = V2.KDFPolicy.testing(writeParameters: .init(opsLimit: 1, memoryKiB: 128))
        #expect(try V2.rewrap(vault, password: V2Fixtures.password, policy: moreMemory).provenSlot.kdf == V2.KDFParameters(opsLimit: 3, memoryKiB: 128))

        // Clamped to the caps, and to the cost limit by keeping the costlier input.
        let policy = V2.KDFPolicy.testing(maximumOpsLimit: 4, maximumMemoryKiB: 64, maximumCost: 192, writeParameters: .init(opsLimit: 1, memoryKiB: 64))
        #expect(policy.parameters(replacing: .init(opsLimit: 3, memoryKiB: 8)) == V2.KDFParameters(opsLimit: 3, memoryKiB: 64))
        #expect(policy.parameters(replacing: .init(opsLimit: 2, memoryKiB: 32)) == V2.KDFParameters(opsLimit: 2, memoryKiB: 64))
        #expect(policy.parameters(replacing: .init(opsLimit: 1, memoryKiB: 8)) == V2.KDFParameters(opsLimit: 1, memoryKiB: 64))
        // 4 × 64 is over the limit: keep whichever input costs more.
        #expect(policy.parameters(replacing: .init(opsLimit: 4, memoryKiB: 8)) == V2.KDFParameters(opsLimit: 1, memoryKiB: 64))
        #expect(policy.parameters(replacing: .init(opsLimit: 4, memoryKiB: 48)) == V2.KDFParameters(opsLimit: 4, memoryKiB: 48))
    }

    // MARK: - Create and open

    @Test func createDrawsFreshValuesEveryTime() throws {
        let first = try V2Fixtures.makeVault()
        let second = try V2Fixtures.makeVault()
        #expect(first.key.vaultID != second.key.vaultID)
        #expect(first.key.keyID != second.key.keyID)
        #expect(first.provenSlot.salt != second.provenSlot.salt)
        #expect(first.provenSlot.nonce != second.provenSlot.nonce)
        #expect(first.key.epoch == 1)
        #expect(first.slots.slots.count == 1)
        #expect(first.provenSlotIndex == 0)
    }

    @Test func everyWriteUsesAFreshSaltAndNonce() throws {
        let vault = try V2Fixtures.makeVault()
        var salts = Set<Data>()
        var nonces = Set<Data>()
        for generation in 1...50 {
            let container = try V2.Container.parse(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(generation: UInt64(generation))))
            salts.insert(container.preamble.payloadSalt)
            nonces.insert(container.nonce)
        }
        #expect(salts.count == 50)
        #expect(nonces.count == 50)
    }

    @Test func savesCopyTheSlotsWithoutRunningArgon2id() throws {
        let counter = V2DerivationCounter()
        let vault = try V2.create(password: V2Fixtures.password, policy: counter.policy())
        #expect(counter.count == 1)
        let first = try V2.Container.parse(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(generation: 1)))
        let opened = try V2.open(first, with: vault)
        let second = try V2.Container.parse(V2Fixtures.sealedFile(try #require(opened.vault), write: V2Fixtures.write(generation: 2)))
        #expect(counter.count == 1)
        #expect(second.preamble.keySlots == vault.slots)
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

    @Test func aFailedCommitmentIsTheSameOutcomeAsAWrongPassword() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        let slots = try V2Fixtures.slots(of: file)
        guard case let .password(original) = slots.slots[0] else { throw VaultFormatV2Error.invalidArgument }
        for field in 0..<5 {
            var slot = original
            switch field {
            case 0: slot.commitment[0] ^= 1
            case 1: slot.commitment[31] ^= 0x80
            case 2: slot.wrappedKey[0] ^= 1
            case 3: slot.tag[15] ^= 1
            default: slot.nonce[0] ^= 1
            }
            let edited = try V2Fixtures.replacingSlots(in: file, with: V2.SlotList(slots: [.password(slot)]))
            #expect(throws: VaultFormatV2Error.incorrectPassword, "field \(field)") { try V2Fixtures.openWithPassword(edited) }
        }
    }

    @Test func aSlotWhoseKeyDoesNotMatchTheKeyIDIsCorruptNotAWrongPassword() throws {
        // Someone who knows the password builds a slot that opens to a different key, bound to
        // the header's keyID: commitment and tag pass, the keyID check catches it.
        let vault = try V2Fixtures.makeVault()
        let forged = try V2.testingPasswordSlot(
            wrapping: Data(repeating: 0x5A, count: 32),
            index: 0, vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID,
            password: V2Fixtures.password, parameters: .init(opsLimit: 1, memoryKiB: 8), policy: V2Fixtures.policy
        )
        let file = try V2Fixtures.replacingSlots(in: try V2Fixtures.sealedFile(vault), with: V2.SlotList(slots: [.password(forged)]))
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2Fixtures.openWithPassword(file) }
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2Fixtures.openWithPassword(file, password: V2Fixtures.otherPassword) }
    }

    // MARK: - Slot lists

    @Test func unknownSlotsAreSkippedKeptOnSaveAndRewrapAndDroppedOnRotation() throws {
        let vault = try V2Fixtures.makeVault()
        let unknown = V2.KeySlot.unknown(type: 0x42, body: Data("recovery".utf8))
        // A newer writer put the unknown slot first.
        let list = V2.SlotList(slots: [unknown, .password(try V2.testingPasswordSlot(
            wrapping: try vault.key.withUnsafeKeyMaterial { Data($0) },
            index: 1, vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID,
            password: V2Fixtures.password, parameters: .init(opsLimit: 1, memoryKiB: 8), policy: V2Fixtures.policy
        ))])
        let file = try V2Fixtures.sealedFile(key: vault.key, slots: list)

        let opened = try V2Fixtures.openWithPassword(file)
        let proven = try #require(opened.vault)
        #expect(proven.provenSlotIndex == 1)
        #expect(proven.slots == list)

        let saved = try V2.Container.parse(V2Fixtures.sealedFile(proven, write: V2Fixtures.write(generation: 2)))
        #expect(saved.preamble.keySlots == list)

        let rewrapped = try V2.rewrap(proven, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(rewrapped.slots.slots[0] == unknown)
        #expect(rewrapped.slots.slots[1] != list.slots[1])
        #expect(try V2Fixtures.openWithPassword(V2Fixtures.sealedFile(rewrapped)).vault?.provenSlotIndex == 1)

        let rotation = try V2.rotate(proven, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.otherPassword, newEpoch: 2, policy: V2Fixtures.policy)
        #expect(rotation.vault.slots.slots.count == 1)
        #expect(rotation.slotsRemoved == V2.SlotsRemovedNote(epoch: 2, slotTypes: [0x42]))
    }

    @Test func rotationDropsOtherPasswordSlotsToo() throws {
        let vault = try V2Fixtures.makeVault()
        let second = try V2.testingPasswordSlot(
            wrapping: try vault.key.withUnsafeKeyMaterial { Data($0) },
            index: 1, vaultID: vault.key.vaultID, epoch: 1, keyID: vault.key.keyID,
            password: V2Fixtures.otherPassword, parameters: .init(opsLimit: 1, memoryKiB: 8), policy: V2Fixtures.policy
        )
        let file = try V2Fixtures.sealedFile(key: vault.key, slots: V2.SlotList(slots: vault.slots.slots + [.password(second)]))
        let viaSecond = try #require(try V2Fixtures.openWithPassword(file, password: V2Fixtures.otherPassword).vault)
        #expect(viaSecond.provenSlotIndex == 1)
        let rotation = try V2.rotate(viaSecond, currentPassword: V2Fixtures.otherPassword, newPassword: "third-password", newEpoch: 2, policy: V2Fixtures.policy)
        #expect(rotation.slotsRemoved == V2.SlotsRemovedNote(epoch: 2, slotTypes: [V2.SlotType.password]))
        let rotated = try V2Fixtures.sealedFile(rotation.vault)
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2Fixtures.openWithPassword(rotated, password: V2Fixtures.password) }
    }

    @Test func slotsCannotBeReorderedOrMovedToAnotherIndex() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        let unknown = V2.KeySlot.unknown(type: 0x42, body: Data())
        // The index-0 slot moved behind an unknown slot: its context now says index 1.
        let moved = try V2Fixtures.replacingSlots(in: file, with: V2.SlotList(slots: [unknown] + vault.slots.slots))
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2Fixtures.openWithPassword(moved) }
        // A file with only unknown slots cannot be opened with a password at all.
        let none = try V2Fixtures.replacingSlots(in: file, with: V2.SlotList(slots: [unknown]))
        #expect(throws: VaultFormatV2Error.newerVersionOrDamaged) { try V2Fixtures.openWithPassword(none) }
    }

    // MARK: - Proven versus file slots

    @Test func aPlantedSlotIsNeverAdoptedWithoutThePassword() throws {
        // The owner's session, and an attacker who holds the vault key (a stale Keychain item,
        // a buggy writer) and replaces the owner's slot with one for their own password.
        let session = try V2Fixtures.makeVault()
        let planted = try V2.testingPasswordSlot(
            wrapping: try session.key.withUnsafeKeyMaterial { Data($0) },
            index: 0, vaultID: session.key.vaultID, epoch: 1, keyID: session.key.keyID,
            password: "attacker-password", parameters: .init(opsLimit: 1, memoryKiB: 8), policy: V2Fixtures.policy
        )
        let plantedFile = try V2.Container.parse(V2Fixtures.sealedFile(key: session.key, slots: V2.SlotList(slots: [.password(planted)]), write: V2Fixtures.write(generation: 2)))

        // A reload with the session key reads the data but does not take the slots.
        let reloaded = try V2.open(plantedFile, with: session)
        #expect(reloaded.plaintext.bytes == V2Fixtures.plaintext)
        guard case .unproven = reloaded.slotState else {
            Issue.record("a planted slot list was adopted")
            return
        }
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2.adoptSlots(reloaded, password: V2Fixtures.password, policy: V2Fixtures.policy) }

        // A Touch ID open with this Mac's proof (or none) does not take them either.
        let material = try session.key.withUnsafeKeyMaterial { SensitiveBytes(copying: $0) }
        #expect(try V2.open(plantedFile, restoringKey: material, slotProof: session.slotProof).vault == nil)
        #expect(try V2.open(plantedFile, restoringKey: material, slotProof: nil).vault == nil)

        // The session keeps writing its own proven slot, so the owner's password still works,
        // and verification, re-wrapping and rotation use the proven slot.
        let next = try V2Fixtures.sealedFile(session, write: V2Fixtures.write(generation: 3))
        #expect(try V2Fixtures.openWithPassword(next).vault != nil)
        try V2.verifyPassword(V2Fixtures.password, for: session, policy: V2Fixtures.policy)
        _ = try V2.rewrap(session, password: V2Fixtures.password, policy: V2Fixtures.policy)
        _ = try V2.rotate(session, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.otherPassword, newEpoch: 2, policy: V2Fixtures.policy)
    }

    @Test func aSlotListChangedByAnotherMacIsAdoptedWithThePassword() throws {
        let vault = try V2Fixtures.makeVault()
        // Another Mac re-wrapped the same key with the same password.
        let otherMac = try V2.rewrap(vault, password: V2Fixtures.password, policy: .testing(writeParameters: .init(opsLimit: 2, memoryKiB: 16)))
        let file = try V2.Container.parse(V2Fixtures.sealedFile(otherMac, write: V2Fixtures.write(generation: 2)))
        let opened = try V2.open(file, with: vault)
        #expect(opened.vault == nil)
        let adopted = try V2.adoptSlots(opened, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(adopted.slots == otherMac.slots)
        #expect(adopted.provenSlot.kdf == V2.KDFParameters(opsLimit: 2, memoryKiB: 16))
        // The same file through the session that wrote it is proven straight away.
        #expect(try V2.open(file, with: otherMac).vault != nil)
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
        #expect(rotation.vault.provenSlot.salt != original.provenSlot.salt)
        #expect(rotation.slotsRemoved == nil)

        let newFile = try V2Fixtures.sealedFile(
            rotation.vault,
            write: V2Fixtures.write(generation: 2, previousKeyID: rotation.previousKeyID)
        )
        let opened = try V2Fixtures.openWithPassword(newFile, password: V2Fixtures.otherPassword)
        #expect(opened.header.previousKeyID == original.key.keyID)
        #expect(opened.header.keyEpoch == 2)
        #expect(throws: VaultFormatV2Error.incorrectPassword) { try V2Fixtures.openWithPassword(newFile, password: V2Fixtures.password) }
        // The old key cannot open the new file, nor the new key the old one.
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(V2.Container.parse(newFile), with: original) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(V2.Container.parse(oldFile), with: rotation.vault) }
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
        #expect(rewrapped.provenSlot.salt != vault.provenSlot.salt)
        #expect(rewrapped.provenSlot.wrappedKey != vault.provenSlot.wrappedKey)
        let file = try V2Fixtures.sealedFile(rewrapped)
        let opened = try V2Fixtures.openWithPassword(file)
        #expect(opened.header.keyID == vault.key.keyID)
        #expect(opened.header.keyEpoch == vault.key.epoch)
        // The old slot in the re-wrapped file: it unwraps the same key, but the payload AAD
        // covers the slots, so the file is rejected.
        let oldSlots = try V2Fixtures.replacingSlots(in: file, with: vault.slots)
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(oldSlots) }
    }

    @Test func rewrapCannotChangeThePassword() throws {
        let vault = try V2Fixtures.makeVault()
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.rewrap(vault, password: V2Fixtures.otherPassword, policy: V2Fixtures.policy)
        }
    }

    @Test func verifyPasswordUsesTheProvenSlot() throws {
        let vault = try V2Fixtures.makeVault()
        try V2.verifyPassword(V2Fixtures.password, for: vault, policy: V2Fixtures.policy)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2.verifyPassword(V2Fixtures.otherPassword, for: vault, policy: V2Fixtures.policy)
        }
    }

    // MARK: - Keychain key

    @Test func restoredKeyOpensOnlyItsOwnEpochAndProvesOnlyWithAMatchingProof() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2.Container.parse(V2Fixtures.sealedFile(vault))
        let material = try vault.key.withUnsafeKeyMaterial { SensitiveBytes(copying: $0) }
        let withProof = try V2.open(file, restoringKey: material, slotProof: vault.slotProof)
        #expect(withProof.plaintext.bytes == V2Fixtures.plaintext)
        #expect(withProof.vault?.slots == vault.slots)
        #expect(withProof.vault?.provenSlotIndex == 0)
        #expect(try V2.open(file, restoringKey: material, slotProof: nil).vault == nil)
        #expect(!material.isWiped)

        // The proof round-trips through its bytes, and is specific to the slot list and index.
        #expect(V2.SlotProof(bytes: vault.slotProof.bytes) == vault.slotProof)
        #expect(V2.SlotProof(bytes: Data(count: 32)) == nil)
        let rewrapped = try V2.rewrap(vault, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(rewrapped.slotProof != vault.slotProof)
        var wrongIndex = vault.slotProof.bytes
        wrongIndex[0] = 1
        #expect(try V2.open(file, restoringKey: material, slotProof: V2.SlotProof(bytes: wrongIndex)).vault == nil)

        let rotation = try V2.rotate(vault, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password, newEpoch: 2, policy: V2Fixtures.policy)
        let rotatedFile = try V2.Container.parse(V2Fixtures.sealedFile(rotation.vault))
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(rotatedFile, restoringKey: material, slotProof: nil) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(file, restoringKey: SensitiveBytes(count: 31), slotProof: nil) }
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.open(file, restoringKey: SensitiveBytes(count: 32), slotProof: nil) }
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
        #expect(throws: VaultFormatV2Error.keyWiped) { try V2.open(file, with: vault) }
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
