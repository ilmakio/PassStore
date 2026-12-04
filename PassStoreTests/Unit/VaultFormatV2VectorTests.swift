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

        struct VaultInputs: Decodable {
            let vault_id: String
            let vault_key: String
            let slot_salt: String
            let slot_nonce: String
            let payload_salt: String
            let payload_nonce: String
            let writer_id: String
            let epoch: UInt32
            let generation: UInt64
            let saved_at_ms: Int64
            let features: [Feature]
            let plaintext: String
        }

        struct Derived: Decodable {
            let key_id: String
            let header: String
        }

        struct Minimal: Decodable {
            let inputs: VaultInputs
            let derived: Derived
            let file: String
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
            let inputs: VaultInputs
            let kdf_ops: UInt32
            let kdf_mem_kib: UInt32
            let previous_key_id: String
            let parent_generation: UInt64
            let migrated_from: MigratedFrom
            let unknown_record: UnknownRecord
            let derived: Derived
            let file: String
        }

        struct RollbackInputs: Decodable {
            let payload_salt: String
            let payload_nonce: String
            let generation: UInt64
            let saved_at_ms: Int64
        }

        struct Rollback: Decodable {
            let inputs: RollbackInputs
            let plaintext: String
            let file: String
        }

        struct FromV1: Decodable {
            let v1_key: String
            let vault_id: String
        }

        struct Stub: Decodable {
            let vault_id: String
            let writer_id: String
            let saved_at_reference_seconds: Double
            let json: String
        }

        let password: String
        let password_utf8: String
        let new_password: String
        let minimal: Minimal
        let rotated: Rotated
        let rollback: Rollback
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

    /// The minimal vault's creation, replayed: vaultID, vault key, salt, nonce.
    private static func createMinimal(_ vectors: Vectors) throws -> V2.UnlockedVault {
        let inputs = vectors.minimal.inputs
        var entropy = V2.Entropy.replaying(Array(
            hex(inputs.vault_id) + hex(inputs.vault_key) + hex(inputs.slot_salt) + hex(inputs.slot_nonce)
        ))
        let vault = try V2.create(
            password: vectors.password,
            vaultID: nil,
            policy: .testing(writeParameters: .init(opsLimit: 2, memoryKiB: 64)),
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        return vault
    }

    @Test func passwordBytesAreTheUTF8OfTheText() throws {
        let vectors = try Self.loadVectors()
        #expect(Data(vectors.password.utf8) == Self.hex(vectors.password_utf8))
    }

    @Test func minimalVaultMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let inputs = vectors.minimal.inputs
        let vault = try Self.createMinimal(vectors)
        #expect(vault.key.keyID == Self.hex(vectors.minimal.derived.key_id))

        var entropy = V2.Entropy.replaying(Array(Self.hex(inputs.payload_salt) + Self.hex(inputs.payload_nonce)))
        let sealed = try V2.sealVault(
            Self.hex(inputs.plaintext),
            write: V2.VaultWrite(
                generation: inputs.generation,
                writerID: Self.uuid(inputs.writer_id),
                savedAtMilliseconds: inputs.saved_at_ms
            ),
            using: vault,
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        #expect(sealed.bytes == Self.hex(vectors.minimal.file))

        let container = try V2.Container.parse(Self.hex(vectors.minimal.file))
        #expect(container.headerBytes == Self.hex(vectors.minimal.derived.header))
        let opened = try V2.open(container, password: vectors.password, policy: V2Fixtures.policy)
        #expect(opened.plaintext == Self.hex(inputs.plaintext))
        #expect(opened.header == sealed.header)
        #expect(opened.header.keyEpoch == 1)
        #expect(opened.header.writerUUID == Self.uuid(inputs.writer_id))
    }

    @Test func rotatedVaultWithEveryRecordMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let rotatedInputs = vectors.rotated.inputs
        let original = try Self.createMinimal(vectors)

        var rotationEntropy = V2.Entropy.replaying(Array(
            Self.hex(rotatedInputs.vault_key) + Self.hex(rotatedInputs.slot_salt) + Self.hex(rotatedInputs.slot_nonce)
        ))
        let rotation = try V2.rotate(
            original,
            currentPassword: vectors.password,
            newPassword: vectors.new_password,
            newEpoch: rotatedInputs.epoch,
            policy: .testing(writeParameters: .init(opsLimit: vectors.rotated.kdf_ops, memoryKiB: vectors.rotated.kdf_mem_kib)),
            entropy: &rotationEntropy
        )
        #expect(rotationEntropy.isExhausted)
        #expect(rotation.previousKeyID == Self.hex(vectors.rotated.previous_key_id))
        #expect(rotation.vault.key.keyID == Self.hex(vectors.rotated.derived.key_id))

        let write = V2.VaultWrite(
            generation: rotatedInputs.generation,
            writerID: Self.uuid(rotatedInputs.writer_id),
            savedAtMilliseconds: rotatedInputs.saved_at_ms,
            features: rotatedInputs.features.map {
                V2.Feature(level: $0.level, name: $0.name, minimumAppVersion: $0.min_app_version)
            },
            parentWrite: V2.WriteIdentity(
                generation: vectors.rotated.parent_generation,
                payloadSalt: Self.hex(vectors.minimal.inputs.payload_salt)
            ),
            previousKeyID: rotation.previousKeyID,
            migratedFrom: V2.MigrationRecord(
                v1WriteCounter: vectors.rotated.migrated_from.v1_write_counter,
                v1PackageDigest: Self.hex(vectors.rotated.migrated_from.v1_package_digest),
                migrationEpoch: vectors.rotated.migrated_from.migration_epoch
            ),
            preservedRecords: [V2.UnknownRecord(
                tag: vectors.rotated.unknown_record.tag,
                value: Self.hex(vectors.rotated.unknown_record.value)
            )]
        )
        var sealEntropy = V2.Entropy.replaying(Array(
            Self.hex(rotatedInputs.payload_salt) + Self.hex(rotatedInputs.payload_nonce)
        ))
        let sealed = try V2.sealVault(
            Self.hex(rotatedInputs.plaintext),
            write: write,
            using: rotation.vault,
            entropy: &sealEntropy
        )
        #expect(sealEntropy.isExhausted)
        #expect(sealed.bytes == Self.hex(vectors.rotated.file))

        let opened = try V2Fixtures.openWithPassword(Self.hex(vectors.rotated.file), password: vectors.new_password)
        #expect(opened.plaintext == Self.hex(rotatedInputs.plaintext))
        #expect(opened.header.savedAtMilliseconds == -1_234)
        #expect(opened.header.unknownRecords == write.preservedRecords)
        #expect(opened.header.features == write.features)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(Self.hex(vectors.rotated.file), password: vectors.password)
        }
    }

    @Test func rollbackCopyMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let inputs = vectors.rollback.inputs
        let vault = try Self.createMinimal(vectors)
        var entropy = V2.Entropy.replaying(Array(Self.hex(inputs.payload_salt) + Self.hex(inputs.payload_nonce)))
        let sealed = try V2.sealRollback(
            Self.hex(vectors.rollback.plaintext),
            write: V2.RollbackWrite(generation: inputs.generation, savedAtMilliseconds: inputs.saved_at_ms),
            using: vault.key,
            entropy: &entropy
        )
        #expect(entropy.isExhausted)
        #expect(sealed.bytes == Self.hex(vectors.rollback.file))

        let opened = try V2.openRollback(V2.Container.parse(Self.hex(vectors.rollback.file)), with: vault.key)
        #expect(opened.plaintext == Self.hex(vectors.rollback.plaintext))
    }

    @Test func vaultIDFromAV1KeyMatchesTheIndependentImplementation() throws {
        let vectors = try Self.loadVectors()
        let derived = try V2.vaultID(fromV1Key: Self.hex(vectors.vault_id_from_v1.v1_key))
        #expect(derived == Self.hex(vectors.vault_id_from_v1.vault_id))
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
            try V2.open(V2.Container.parse(Self.hex(vectors.minimal.file)), password: vectors.password, policy: .production)
        }
    }
}
