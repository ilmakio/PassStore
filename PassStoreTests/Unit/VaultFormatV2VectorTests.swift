import Foundation
import Testing
@testable import PassStore

private final class V2VectorBundleToken {}

/// Known-answer vectors for vault format v2. `Golden/vault-format-v2-vectors.json` was produced
/// by `Golden/vault_format_v2_vectors.py`, an independent implementation of the format text in
/// Python (`cryptography`, `argon2-cffi`). Every file in it is rebuilt here by the Swift code from
/// the same fixed inputs and must match byte for byte, then opened.
struct VaultFormatV2VectorTests {
    typealias V2 = VaultFormatV2

    private struct Vectors: Decodable {
        struct Feature: Decodable {
            let level: UInt8
            let name: String
            let min_app_version: String
        }

        struct Minimal: Decodable {
            let vault_id, vault_key, slot_salt, slot_nonce, payload_salt, payload_nonce, writer_id: String
            let kdf_ops, kdf_mem_kib: UInt32
            let generation: UInt64
            let saved_at_ms: Int64
            let plaintext, key_id, header, file: String
        }

        struct MigratedFrom: Decodable {
            let v1_write_counter: UInt64
            let v1_package_digest: String
            let migration_epoch: UInt32
        }

        struct UnknownRecord: Decodable {
            let tag: UInt16
            let value: String
        }

        struct Rotated: Decodable {
            let new_password, vault_key, slot_salt, slot_nonce, payload_salt, payload_nonce, writer_id: String
            let write_ops, write_mem_kib, kdf_ops, kdf_mem_kib, epoch: UInt32
            let generation, parent_generation: UInt64
            let saved_at_ms: Int64
            let features: [Feature]
            let previous_key_id: String
            let migrated_from: MigratedFrom
            let unknown_record: UnknownRecord
            let plaintext, key_id, file: String
        }

        struct Rollback: Decodable {
            let payload_salt, payload_nonce, plaintext, file: String
            let generation: UInt64
            let saved_at_ms: Int64
        }

        struct Write: Decodable {
            let generation: UInt64
            let saved_at_ms: Int64
            let payload_salt, payload_nonce, file: String
        }

        struct SlotRotation: Decodable {
            let new_password, vault_key, slot_salt, slot_nonce, payload_salt, payload_nonce, file: String
            let write_ops, write_mem_kib, kdf_ops, kdf_mem_kib, epoch: UInt32
            let generation: UInt64
            let saved_at_ms: Int64
        }

        struct UnknownSlot: Decodable {
            let unknown_type: UInt8
            let unknown_body: String
            let input: Write
            let saved: Write
            let rotated: SlotRotation
        }

        struct FromV1: Decodable {
            let v1_key, vault_id: String
        }

        struct Stub: Decodable {
            let vault_id, writer_id, json: String
            let saved_at_reference_seconds: Double
        }

        let password_typed, password_typed_utf8, password_nfc_utf8: String
        let minimal: Minimal
        let rotated: Rotated
        let rollback: Rollback
        let unknown_slot: UnknownSlot
        let vault_id_from_v1: FromV1
        let stub: Stub
    }

    private static func loadVectors() throws -> Vectors {
        let bundle = Bundle(for: V2VectorBundleToken.self)
        let url = try #require(bundle.url(forResource: "vault-format-v2-vectors", withExtension: "json"))
        return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }

    private static func hex(_ text: String) -> Data { V2Fixtures.hex(text) }

    private static func uuid(_ hexBytes: String) -> UUID {
        let bytes = hex(hexBytes)
        return UUID(uuid: bytes.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) })
    }

    private static func replay(_ parts: String...) -> V2.Entropy {
        .replaying(Array(parts.map(hex).reduce(Data(), +)))
    }

    /// The minimal vault's creation, replayed: vaultID, vault key, salt, nonce.
    private static func createMinimal(_ vectors: Vectors) throws -> V2.UnlockedVault {
        let m = vectors.minimal
        var entropy = replay(m.vault_id, m.vault_key, m.slot_salt, m.slot_nonce)
        let vault = try V2.create(
            password: vectors.password_typed,
            vaultID: nil,
            policy: .testing(writeParameters: .init(opsLimit: m.kdf_ops, memoryKiB: m.kdf_mem_kib)),
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        return vault
    }

    @Test func passwordIsHashedAsNFC() throws {
        let vectors = try Self.loadVectors()
        #expect(Data(vectors.password_typed.utf8) == Self.hex(vectors.password_typed_utf8))
        #expect(Self.hex(vectors.password_typed_utf8) != Self.hex(vectors.password_nfc_utf8))
        #expect(Data(try V2.passwordBytes(vectors.password_typed)) == Self.hex(vectors.password_nfc_utf8))
    }

    @Test func minimalVaultMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let m = vectors.minimal
        let vault = try Self.createMinimal(vectors)
        #expect(vault.key.keyID == Self.hex(m.key_id))

        var entropy = Self.replay(m.payload_salt, m.payload_nonce)
        let sealed = try V2.sealVault(
            Self.hex(m.plaintext),
            write: V2.VaultWrite(generation: m.generation, writerID: Self.uuid(m.writer_id), savedAtMilliseconds: m.saved_at_ms),
            using: vault,
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        #expect(sealed.bytes == Self.hex(m.file))

        let container = try V2.Container.parse(Self.hex(m.file))
        #expect(container.headerBytes == Self.hex(m.header))
        // The NFD spelling it was created with and the NFC spelling both open it.
        let nfc = String(decoding: Self.hex(vectors.password_nfc_utf8), as: UTF8.self)
        for password in [vectors.password_typed, nfc] {
            let opened = try V2.open(container, password: password, policy: V2Fixtures.policy)
            #expect(opened.plaintext.bytes == Self.hex(m.plaintext))
            #expect(opened.header == sealed.header)
            #expect(opened.vault != nil)
        }
    }

    @Test func rotatedVaultWithEveryRecordMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let r = vectors.rotated
        let original = try Self.createMinimal(vectors)

        var rotationEntropy = Self.replay(r.vault_key, r.slot_salt, r.slot_nonce)
        let rotation = try V2.rotate(
            original,
            currentPassword: vectors.password_typed,
            newPassword: r.new_password,
            newEpoch: r.epoch,
            policy: .testing(writeParameters: .init(opsLimit: r.write_ops, memoryKiB: r.write_mem_kib)),
            entropy: &rotationEntropy
        )
        #expect(rotationEntropy.isExhausted)
        #expect(rotation.previousKeyID == Self.hex(r.previous_key_id))
        #expect(rotation.vault.key.keyID == Self.hex(r.key_id))
        #expect(rotation.slotsRemoved == nil)
        // Field-wise maximum of the old slot (2 / 64) and the policy default (1 / 128).
        #expect(rotation.vault.provenSlot.kdf == V2.KDFParameters(opsLimit: r.kdf_ops, memoryKiB: r.kdf_mem_kib))

        let write = V2.VaultWrite(
            generation: r.generation,
            writerID: Self.uuid(r.writer_id),
            savedAtMilliseconds: r.saved_at_ms,
            features: r.features.map { V2.Feature(level: $0.level, name: $0.name, minimumAppVersion: $0.min_app_version) },
            parentWrite: V2.WriteIdentity(generation: r.parent_generation, payloadSalt: Self.hex(vectors.minimal.payload_salt)),
            previousKeyID: rotation.previousKeyID,
            migratedFrom: V2.MigrationRecord(
                v1WriteCounter: r.migrated_from.v1_write_counter,
                v1PackageDigest: Self.hex(r.migrated_from.v1_package_digest),
                migrationEpoch: r.migrated_from.migration_epoch
            ),
            preservedRecords: [V2.UnknownRecord(tag: r.unknown_record.tag, value: Self.hex(r.unknown_record.value))]
        )
        var sealEntropy = Self.replay(r.payload_salt, r.payload_nonce)
        let sealed = try V2.sealVault(Self.hex(r.plaintext), write: write, using: rotation.vault, entropy: &sealEntropy)
        #expect(sealEntropy.isExhausted)
        #expect(sealed.bytes == Self.hex(r.file))

        let opened = try V2Fixtures.openWithPassword(Self.hex(r.file), password: r.new_password)
        #expect(opened.plaintext.bytes == Self.hex(r.plaintext))
        #expect(opened.header.savedAtMilliseconds == -1_234)
        #expect(opened.header.unknownRecords == write.preservedRecords)
        #expect(opened.header.features == write.features)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(Self.hex(r.file), password: vectors.password_typed)
        }
    }

    @Test func rollbackCopyMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let b = vectors.rollback
        let vault = try Self.createMinimal(vectors)
        var entropy = Self.replay(b.payload_salt, b.payload_nonce)
        let sealed = try V2.sealRollback(
            Self.hex(b.plaintext),
            write: V2.RollbackWrite(generation: b.generation, savedAtMilliseconds: b.saved_at_ms),
            using: vault.key,
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        #expect(sealed.bytes == Self.hex(b.file))
        let opened = try V2.openRollback(V2.Container.parse(Self.hex(b.file)), with: vault.key)
        #expect(opened.plaintext.bytes == Self.hex(b.plaintext))
    }

    @Test func unknownSlotSurvivesASaveAndIsDroppedByARotation() throws {
        let vectors = try Self.loadVectors()
        let u = vectors.unknown_slot
        let writer = Self.uuid(vectors.minimal.writer_id)
        let plaintext = Self.hex(vectors.minimal.plaintext)

        // A newer writer's file: password slot at 0, unknown slot at 1. The password opens it.
        let input = try V2.Container.parse(Self.hex(u.input.file))
        let opened = try V2.open(input, password: vectors.password_typed, policy: V2Fixtures.policy)
        let vault = try #require(opened.vault)
        #expect(vault.provenSlotIndex == 0)
        #expect(vault.slots.slots.count == 2)
        #expect(vault.slots.slots[1] == .unknown(type: u.unknown_type, body: Self.hex(u.unknown_body)))

        // A plain save keeps it byte-for-byte.
        var saveEntropy = Self.replay(u.saved.payload_salt, u.saved.payload_nonce)
        let saved = try V2.sealVault(
            plaintext,
            write: V2.VaultWrite(
                generation: u.saved.generation,
                writerID: writer,
                savedAtMilliseconds: u.saved.saved_at_ms,
                parentWrite: opened.header.writeIdentity
            ),
            using: vault,
            entropy: &saveEntropy
        )
        #expect(saveEntropy.isExhausted)
        #expect(saved.bytes == Self.hex(u.saved.file))

        // A rotation drops it and says so.
        let savedOpen = try V2.open(V2.Container.parse(saved.bytes), with: vault)
        let savedVault = try #require(savedOpen.vault)
        let rot = u.rotated
        var rotationEntropy = Self.replay(rot.vault_key, rot.slot_salt, rot.slot_nonce)
        let rotation = try V2.rotate(
            savedVault,
            currentPassword: vectors.password_typed,
            newPassword: rot.new_password,
            newEpoch: rot.epoch,
            policy: .testing(writeParameters: .init(opsLimit: rot.write_ops, memoryKiB: rot.write_mem_kib)),
            entropy: &rotationEntropy
        )
        #expect(rotationEntropy.isExhausted)
        #expect(rotation.slotsRemoved == V2.SlotsRemovedNote(epoch: rot.epoch, slotTypes: [u.unknown_type]))
        #expect(rotation.vault.slots.slots.count == 1)
        #expect(rotation.vault.provenSlot.kdf == V2.KDFParameters(opsLimit: rot.kdf_ops, memoryKiB: rot.kdf_mem_kib))

        var sealEntropy = Self.replay(rot.payload_salt, rot.payload_nonce)
        let rotated = try V2.sealVault(
            plaintext,
            write: V2.VaultWrite(
                generation: rot.generation,
                writerID: writer,
                savedAtMilliseconds: rot.saved_at_ms,
                parentWrite: savedOpen.header.writeIdentity,
                previousKeyID: rotation.previousKeyID,
                slotsRemoved: rotation.slotsRemoved
            ),
            using: rotation.vault,
            entropy: &sealEntropy
        )
        #expect(sealEntropy.isExhausted)
        #expect(rotated.bytes == Self.hex(rot.file))
        let reopened = try V2Fixtures.openWithPassword(rotated.bytes, password: rot.new_password)
        #expect(reopened.header.slotsRemoved == rotation.slotsRemoved)
    }

    @Test func vaultIDFromAV1KeyMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        #expect(try V2.vaultID(fromV1Key: Self.hex(vectors.vault_id_from_v1.v1_key)) == Self.hex(vectors.vault_id_from_v1.vault_id))
    }

    @Test func stubMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let stub = V2.Stub(
            vaultID: Self.hex(vectors.stub.vault_id),
            writerID: try #require(UUID(uuidString: vectors.stub.writer_id)),
            savedAt: Date(timeIntervalSinceReferenceDate: vectors.stub.saved_at_reference_seconds)
        )
        #expect(String(decoding: try stub.encoded(), as: UTF8.self) == vectors.stub.json)
        #expect(V2.Stub.decode(Data(vectors.stub.json.utf8)) == stub)
    }

    @Test func productionPolicyRefusesTheVectorsCheapParameters() throws {
        let vectors = try Self.loadVectors()
        #expect(throws: VaultFormatV2Error.kdfParametersOutOfRange) {
            try V2.open(V2.Container.parse(Self.hex(vectors.minimal.file)), password: vectors.password_typed, policy: .production)
        }
    }
}
