import CryptoKit
import Foundation

/// # PassStore vault format, version 2
///
/// The on-disk form of a vault from PassStore 2.0 on. This comment is the specification; the
/// key schedule is in `VaultFormatV2KeySchedule.swift` and the 1.x stub in
/// `VaultFormatV2Stub.swift`. Nothing in the app reads or writes these files yet.
///
/// ## Files
///
/// | Name                | Content                                                                    |
/// |---------------------|----------------------------------------------------------------------------|
/// | `vault.v2`          | The vault: a container with magic `PSVAULT\n` and a password slot.          |
/// | `vault.v2.rollback` | The undo copy taken before an import: magic `PSRBACK\n`, no password slot.  |
/// | `vault.package`     | A stub that PassStore 1.x decodes but refuses to open. Never holds data.    |
///
/// ## Container
///
/// All integers are unsigned big-endian unless stated otherwise.
///
/// | Offset   | Size | Field                                                                        |
/// |---------:|-----:|------------------------------------------------------------------------------|
/// |        0 |    8 | magic: `PSVAULT\n` (vault) or `PSRBACK\n` (rollback)                          |
/// |        8 |    2 | format major, `2`. Larger means "needs a newer PassStore"; smaller is invalid |
/// |       10 |    2 | format minor. Written as `0`, accepted with any value (informational)        |
/// |       12 |    4 | `H`, the length of the header records, 32 ≤ H ≤ 65,536                        |
/// |       16 |    H | header records                                                               |
/// |   16 + H |   12 | AES-256-GCM nonce                                                            |
/// |   28 + H |    n | ciphertext                                                                   |
/// | end − 16 |   16 | AES-256-GCM tag                                                              |
///
/// The whole file is at most 256 MiB, checked before anything else is read. There is no
/// ciphertext length field: the ciphertext is whatever lies between the nonce and the last 16
/// bytes, so bytes appended to a file become ciphertext and fail the tag.
///
/// ## Header records
///
/// Each record is `tag u16 ‖ length u32 ‖ value`. The records fill exactly `H` bytes. Tags are
/// strictly increasing, so each appears at most once and a header has one byte form. Every
/// known tag has a fixed length except `features`.
///
/// A tag with the high bit set (≥ `0x8000`) is **critical**: a reader that does not know it
/// refuses the file as "needs a newer PassStore". An unknown tag below `0x8000` is kept
/// byte-for-byte, in order, and written back on the next save; it is covered by the payload
/// AAD like every other record.
///
/// | Tag    | Name          | Size | Value                                                         | Vault    | Rollback |
/// |--------|---------------|-----:|---------------------------------------------------------------|----------|----------|
/// | 0x0001 | parentWrite   |   40 | `generation u64 ‖ payloadSalt[32]` of the write this one replaced | optional | —        |
/// | 0x0002 | previousKeyID |   16 | keyID of the previous epoch; only in the first write of an epoch | optional | —        |
/// | 0x0003 | migratedFrom  |   44 | `v1 writeCounter u64 ‖ SHA-256(v1 vault.package) ‖ migrationEpoch u32` | optional | — |
/// | 0x8001 | vaultID       |   16 | the vault's identity, never changes                            | required | required |
/// | 0x8002 | keyEpoch      |    4 | u32, 1 for a new vault, +1 on every key rotation; 0 is invalid | required | required |
/// | 0x8003 | keyID         |   16 | public identifier of the vault key, see "Key schedule"         | required | required |
/// | 0x8004 | generation    |    8 | u64 write counter (for a rollback: the vault's, when taken)    | required | required |
/// | 0x8005 | writerID      |   16 | the writing install's UUID, raw bytes                          | required | —        |
/// | 0x8006 | savedAt       |    8 | i64 (two's complement) milliseconds since 1970, writer's clock | required | required |
/// | 0x8007 | features      |  var | see below; an empty list is `00`                               | required | required |
/// | 0x8008 | payloadSalt   |   32 | random, fresh on every write                                  | required | required |
/// | 0x8010 | passwordSlot  |   85 | see below                                                     | required | —        |
///
/// "—" means the tag is known and not allowed in that kind of file. A missing required tag, a
/// tag that is not allowed, a wrong length, or trailing bytes inside a record make the file
/// invalid.
///
/// **Write identity** = (generation, payloadSalt). It is unique per write.
///
/// ### features (0x8007)
///
/// `count u8` (≤ 64), then `count` entries of
/// `level u8 ‖ nameLength u8 ‖ name ‖ versionLength u8 ‖ minimumAppVersion`:
///
/// - `name`: 1–64 bytes of `[a-z0-9.-]`. Entries are sorted by name, byte-wise, with no
///   duplicates.
/// - `minimumAppVersion`: 1–32 bytes of `[0-9.]`, shown to the user ("needs PassStore 2.3").
/// - `level` says what a reader that does **not** know the feature must do: `0` open
///   read-write and preserve the data, `1` open read-only, `2` refuse. Any other value is
///   treated as `2`. A reader that knows a feature ignores its level.
///
/// ### passwordSlot (0x8010)
///
/// | Size | Field                                                    |
/// |-----:|----------------------------------------------------------|
/// |    1 | `kdfAlg`: `1` = Argon2id v1.3 (`0x13`), parallelism 1      |
/// |    4 | `ops`: Argon2id passes                                   |
/// |    4 | `memKiB`: Argon2id memory in KiB                         |
/// |   16 | Argon2id salt                                            |
/// |   12 | AES-GCM nonce                                            |
/// |   32 | the wrapped vault key                                    |
/// |   16 | AES-GCM tag                                              |
///
/// `kdfAlg` 0 is invalid; any other unknown value means "needs a newer PassStore". The
/// parameters are untrusted until the slot opens, and are checked against `KDFPolicy` before
/// Argon2id runs.
///
/// ## Key schedule
///
/// Labels are ASCII, contain no `00` byte, and none is a prefix of another (`Label`).
///
///     KEK   = Argon2id(password UTF-8, salt, ops, memKiB · 1024 bytes, 32 bytes)
///     slot  = AES-256-GCM(key KEK, nonce, plaintext K_v,
///                         AAD "PassStore/v2/slot" ‖ 00 ‖ vaultID ‖ epoch u32 ‖ keyID ‖
///                             kdfAlg u8 ‖ ops u32 ‖ memKiB u32 ‖ salt)
///     keyID = HKDF-SHA256(K_v, salt vaultID,     info "PassStore/v2/key-id",                         16 bytes)
///     K_p   = HKDF-SHA256(K_v, salt payloadSalt, info "PassStore/v2/payload"  ‖ 00 ‖ vaultID ‖ epoch u32, 32 bytes)
///     K_r   = HKDF-SHA256(K_v, salt payloadSalt, info "PassStore/v2/rollback" ‖ 00 ‖ vaultID ‖ epoch u32, 32 bytes)
///     vaultID from a v1 key K₁ = HKDF-SHA256(K₁, no salt, info "PassStore/v2/vault-id-from-v1", 16 bytes)
///
/// `K_v` is the 32-byte random vault key. It is never used as a cipher key: the payload of a
/// vault file is sealed under `K_p` and that of a rollback file under `K_r`, each with
/// AAD = the file's bytes `[0, 16 + H)` (magic, versions, `H` and every record, slot included)
/// and a random 12-byte nonce. The writer builds the header once, seals with those exact
/// bytes as AAD and writes the same buffer; the reader passes the bytes it read.
///
/// `"PassStore/v2/access-log"` and `"PassStore/v2/local-state"` are reserved for later use.
/// Every new use of `K_v` needs a new label.
///
/// ## Nonces and key use
///
/// Each write draws a fresh 32-byte `payloadSalt`, so `K_p`/`K_r` encrypt exactly one message
/// each and the random-nonce limit for AES-GCM never comes into play. Each slot draws a fresh
/// Argon2id salt, so each KEK wraps exactly once. Callers never supply a salt or a nonce.
///
/// ## What is authenticated, and when
///
/// Opening with a password, in order:
///
/// 1. Parse: size cap, magic, format major, `H`, record framing, unknown critical tags, then
///    each known record. Every length is checked against the bytes actually present before
///    anything is copied, and no copy exceeds the header.
/// 2. Check the slot's KDF parameters against the policy floor and caps. Nothing has been
///    derived yet.
/// 3. Argon2id, then open the slot. Failure means a wrong password (or tampered parameters,
///    which is indistinguishable). Success authenticates vaultID, epoch, keyID and the KDF
///    parameters as written by someone who knew the password.
/// 4. Recompute keyID from `K_v`. A mismatch means a corrupt file, not a wrong password.
/// 5. Derive `K_p` and open the payload. This authenticates every header byte. A failure means
///    a corrupt or tampered file, not a wrong password.
///
/// Before step 5 the header is unauthenticated, which is why `Container` calls it
/// `unauthenticatedHeader`. Only `OpenedVault.header` / `OpenedRollback.header` are
/// authenticated.
///
/// ## Errors
///
/// Every failure is a `VaultFormatV2Error`. The header is plaintext, so structural errors say
/// what was wrong; they reveal nothing an attacker cannot read from the file. Cryptographic
/// failures are only `incorrectPassword` (slot), `keyMismatch` (keyID) and
/// `authenticationFailed` (payload).
nonisolated enum VaultFormatV2 {
    static let vaultMagic = Data("PSVAULT\n".utf8)
    static let rollbackMagic = Data("PSRBACK\n".utf8)
    static let formatMajor: UInt16 = 2
    static let writtenFormatMinor: UInt16 = 0

    static let prefixLength = 16
    static let headerLengthRange = 32...65_536
    static let nonceLength = 12
    static let tagLength = 16
    static let maximumFileLength = 256 * 1_024 * 1_024
    /// The smallest possible file: prefix, the smallest header, nonce, empty ciphertext, tag.
    static let minimumFileLength = prefixLength + 32 + nonceLength + tagLength

    static let identifierLength = 16
    static let payloadSaltLength = 32
    static let vaultKeyLength = 32
    static let kdfSaltLength = 16

    static let maximumFeatureCount = 64
    static let featureNameLengthRange = 1...64
    static let featureVersionLengthRange = 1...32

    // MARK: File kinds

    nonisolated enum FileKind: Sendable, Equatable {
        case vault
        case rollback

        var magic: Data { self == .vault ? VaultFormatV2.vaultMagic : VaultFormatV2.rollbackMagic }

        var requiredTags: Set<UInt16> {
            switch self {
            case .vault:
                [Tag.vaultID, Tag.keyEpoch, Tag.keyID, Tag.generation, Tag.writerID, Tag.savedAt,
                 Tag.features, Tag.payloadSalt, Tag.passwordSlot]
            case .rollback:
                [Tag.vaultID, Tag.keyEpoch, Tag.keyID, Tag.generation, Tag.savedAt, Tag.features,
                 Tag.payloadSalt]
            }
        }

        var allowedTags: Set<UInt16> {
            switch self {
            case .vault: requiredTags.union([Tag.parentWrite, Tag.previousKeyID, Tag.migratedFrom])
            case .rollback: requiredTags
            }
        }
    }

    /// The kind of v2 file `data` claims to be, from its magic alone. For classifying a folder;
    /// says nothing about whether the file is valid.
    static func kind(of data: Data) -> FileKind? {
        guard data.count >= vaultMagic.count else { return nil }
        let magic = data.prefix(vaultMagic.count)
        if magic.elementsEqual(vaultMagic) { return .vault }
        if magic.elementsEqual(rollbackMagic) { return .rollback }
        return nil
    }

    // MARK: Tags

    nonisolated enum Tag {
        static let parentWrite: UInt16 = 0x0001
        static let previousKeyID: UInt16 = 0x0002
        static let migratedFrom: UInt16 = 0x0003
        static let vaultID: UInt16 = 0x8001
        static let keyEpoch: UInt16 = 0x8002
        static let keyID: UInt16 = 0x8003
        static let generation: UInt16 = 0x8004
        static let writerID: UInt16 = 0x8005
        static let savedAt: UInt16 = 0x8006
        static let features: UInt16 = 0x8007
        static let payloadSalt: UInt16 = 0x8008
        static let passwordSlot: UInt16 = 0x8010

        static let known: Set<UInt16> = [
            parentWrite, previousKeyID, migratedFrom, vaultID, keyEpoch, keyID, generation,
            writerID, savedAt, features, payloadSalt, passwordSlot
        ]

        static func isCritical(_ tag: UInt16) -> Bool { tag & 0x8000 != 0 }

        /// The fixed value length of a known tag; nil for `features` and unknown tags.
        static func fixedLength(of tag: UInt16) -> Int? {
            switch tag {
            case parentWrite: 8 + VaultFormatV2.payloadSaltLength
            case previousKeyID, vaultID, keyID, writerID: VaultFormatV2.identifierLength
            case migratedFrom: 8 + 32 + 4
            case keyEpoch: 4
            case generation, savedAt: 8
            case payloadSalt: VaultFormatV2.payloadSaltLength
            case passwordSlot: PasswordSlot.encodedLength
            default: nil
            }
        }
    }

    // MARK: Values

    /// Argon2id cost parameters as stored in a slot.
    nonisolated struct KDFParameters: Equatable, Hashable, Sendable {
        var opsLimit: UInt32
        var memoryKiB: UInt32

        var memoryBytes: Int { Int(memoryKiB) * 1_024 }
    }

    nonisolated struct PasswordSlot: Equatable, Sendable {
        static let encodedLength = 1 + 4 + 4 + 16 + 12 + 32 + 16
        static let argon2id13: UInt8 = 1

        var kdf: KDFParameters
        var salt: Data
        var nonce: Data
        var wrappedKey: Data
        var tag: Data

        func serialized() throws -> Data {
            guard salt.count == VaultFormatV2.kdfSaltLength,
                  nonce.count == VaultFormatV2.nonceLength,
                  wrappedKey.count == VaultFormatV2.vaultKeyLength,
                  tag.count == VaultFormatV2.tagLength else {
                throw VaultFormatV2Error.malformed(.invalidValue(Tag.passwordSlot))
            }
            var data = Data(capacity: Self.encodedLength)
            data.append(Self.argon2id13)
            data.v2AppendBigEndian(kdf.opsLimit)
            data.v2AppendBigEndian(kdf.memoryKiB)
            data.append(salt)
            data.append(nonce)
            data.append(wrappedKey)
            data.append(tag)
            return data
        }

        static func parse(_ value: Data) throws -> PasswordSlot {
            var reader = V2ByteReader(value)
            guard value.count == encodedLength else {
                throw VaultFormatV2Error.malformed(.recordLength(Tag.passwordSlot))
            }
            switch try reader.readByte() {
            case argon2id13: break
            case 0: throw VaultFormatV2Error.malformed(.invalidValue(Tag.passwordSlot))
            default: throw VaultFormatV2Error.requiresNewerVersion
            }
            let ops = try reader.readUInt32()
            let memory = try reader.readUInt32()
            return PasswordSlot(
                kdf: KDFParameters(opsLimit: ops, memoryKiB: memory),
                salt: try reader.read(count: VaultFormatV2.kdfSaltLength),
                nonce: try reader.read(count: VaultFormatV2.nonceLength),
                wrappedKey: try reader.read(count: VaultFormatV2.vaultKeyLength),
                tag: try reader.read(count: VaultFormatV2.tagLength)
            )
        }
    }

    nonisolated struct Feature: Equatable, Sendable {
        nonisolated enum Level {
            static let preserve: UInt8 = 0
            static let write: UInt8 = 1
            static let read: UInt8 = 2
        }

        /// Kept as the raw byte so an unknown level survives a round trip.
        var level: UInt8
        var name: String
        var minimumAppVersion: String

        static func isValidName(_ name: String) -> Bool {
            VaultFormatV2.featureNameLengthRange.contains(name.utf8.count)
                && name.utf8.allSatisfy { byte in
                    (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte) || byte == 0x2E || byte == 0x2D
                }
        }

        static func isValidVersion(_ version: String) -> Bool {
            VaultFormatV2.featureVersionLengthRange.contains(version.utf8.count)
                && version.utf8.allSatisfy { (0x30...0x39).contains($0) || $0 == 0x2E }
        }
    }

    /// What a reader may do with a file, given the features it knows.
    nonisolated enum Compatibility: Equatable, Sendable {
        case readWrite
        /// An unknown level-1 feature: view only.
        case readOnly(Feature)
        /// An unknown feature of level 2 or an unknown level: refuse.
        case refused(Feature)
    }

    /// Applies the feature levels. "Refused" wins over "read-only"; within a level the first
    /// feature in file order is reported.
    static func compatibility(of features: [Feature], knownFeatureNames: Set<String>) -> Compatibility {
        let unknown = features.filter { !knownFeatureNames.contains($0.name) }
        if let refused = unknown.first(where: { $0.level >= Feature.Level.read }) {
            return .refused(refused)
        }
        if let readOnly = unknown.first(where: { $0.level == Feature.Level.write }) {
            return .readOnly(readOnly)
        }
        return .readWrite
    }

    nonisolated struct WriteIdentity: Equatable, Hashable, Sendable {
        var generation: UInt64
        var payloadSalt: Data
    }

    nonisolated struct MigrationRecord: Equatable, Sendable {
        var v1WriteCounter: UInt64
        /// SHA-256 of the v1 `vault.package` bytes that were migrated.
        var v1PackageDigest: Data
        var migrationEpoch: UInt32
    }

    /// A record this version does not know, kept so it can be written back unchanged.
    nonisolated struct UnknownRecord: Equatable, Sendable {
        var tag: UInt16
        var value: Data
    }

    // MARK: Header

    /// The logical content of a header. `serialized()` and `parse` are exact inverses: one
    /// logical header has exactly one byte form.
    nonisolated struct Header: Equatable, Sendable {
        var kind: FileKind
        var formatMinor: UInt16
        var vaultID: Data
        var keyEpoch: UInt32
        var keyID: Data
        var generation: UInt64
        /// Vault files only.
        var writerID: Data?
        var savedAtMilliseconds: Int64
        var features: [Feature]
        var payloadSalt: Data
        /// Vault files only.
        var passwordSlot: PasswordSlot?
        var parentWrite: WriteIdentity?
        var previousKeyID: Data?
        var migratedFrom: MigrationRecord?
        /// Unknown non-critical records, in tag order.
        var unknownRecords: [UnknownRecord]

        var writeIdentity: WriteIdentity { WriteIdentity(generation: generation, payloadSalt: payloadSalt) }

        var writerUUID: UUID? {
            guard let writerID, writerID.count == 16 else { return nil }
            return UUID(uuid: writerID.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) })
        }

        var savedAt: Date { Date(timeIntervalSince1970: Double(savedAtMilliseconds) / 1_000) }

        /// The records as (tag, value), sorted by tag. Validates every field.
        func records() throws -> [(tag: UInt16, value: Data)] {
            func invalid(_ tag: UInt16) -> VaultFormatV2Error { .malformed(.invalidValue(tag)) }
            guard vaultID.count == VaultFormatV2.identifierLength else { throw invalid(Tag.vaultID) }
            guard keyEpoch >= 1 else { throw invalid(Tag.keyEpoch) }
            guard keyID.count == VaultFormatV2.identifierLength else { throw invalid(Tag.keyID) }
            guard payloadSalt.count == VaultFormatV2.payloadSaltLength else { throw invalid(Tag.payloadSalt) }

            var records: [(tag: UInt16, value: Data)] = []
            records.append((Tag.vaultID, vaultID))
            records.append((Tag.keyEpoch, Data.v2BigEndian(keyEpoch)))
            records.append((Tag.keyID, keyID))
            records.append((Tag.generation, Data.v2BigEndian(generation)))
            records.append((Tag.savedAt, Data.v2BigEndian(UInt64(bitPattern: savedAtMilliseconds))))
            records.append((Tag.features, try Self.encodeFeatures(features)))
            records.append((Tag.payloadSalt, payloadSalt))

            if let writerID {
                guard writerID.count == VaultFormatV2.identifierLength else { throw invalid(Tag.writerID) }
                records.append((Tag.writerID, writerID))
            }
            if let passwordSlot {
                records.append((Tag.passwordSlot, try passwordSlot.serialized()))
            }
            if let parentWrite {
                guard parentWrite.payloadSalt.count == VaultFormatV2.payloadSaltLength else {
                    throw invalid(Tag.parentWrite)
                }
                var value = Data.v2BigEndian(parentWrite.generation)
                value.append(parentWrite.payloadSalt)
                records.append((Tag.parentWrite, value))
            }
            if let previousKeyID {
                guard previousKeyID.count == VaultFormatV2.identifierLength else { throw invalid(Tag.previousKeyID) }
                records.append((Tag.previousKeyID, previousKeyID))
            }
            if let migratedFrom {
                guard migratedFrom.v1PackageDigest.count == 32 else { throw invalid(Tag.migratedFrom) }
                var value = Data.v2BigEndian(migratedFrom.v1WriteCounter)
                value.append(migratedFrom.v1PackageDigest)
                value.v2AppendBigEndian(migratedFrom.migrationEpoch)
                records.append((Tag.migratedFrom, value))
            }

            let present = Set(records.map(\.tag))
            guard present.isSuperset(of: kind.requiredTags) else {
                throw VaultFormatV2Error.malformed(.missingRecord(kind.requiredTags.subtracting(present).min()!))
            }
            if let extra = present.subtracting(kind.allowedTags).min() {
                throw VaultFormatV2Error.malformed(.unexpectedRecord(extra))
            }

            var previousUnknown: UInt16?
            for record in unknownRecords {
                guard !Tag.isCritical(record.tag), !Tag.known.contains(record.tag) else {
                    throw VaultFormatV2Error.malformed(.unexpectedRecord(record.tag))
                }
                if let previousUnknown, record.tag <= previousUnknown {
                    throw VaultFormatV2Error.malformed(.recordOrder)
                }
                previousUnknown = record.tag
                records.append((record.tag, record.value))
            }
            return records.sorted { $0.tag < $1.tag }
        }

        /// Prefix and records: the bytes `[0, 16 + H)` of a file, which are also the payload AAD.
        func serialized() throws -> Data {
            let records = try records()
            var body = Data()
            for record in records {
                guard record.value.count <= VaultFormatV2.headerLengthRange.upperBound else {
                    throw VaultFormatV2Error.malformed(.headerLength)
                }
                body.v2AppendBigEndian(record.tag)
                body.v2AppendBigEndian(UInt32(record.value.count))
                body.append(record.value)
            }
            guard VaultFormatV2.headerLengthRange.contains(body.count) else {
                throw VaultFormatV2Error.malformed(.headerLength)
            }
            var data = Data(capacity: VaultFormatV2.prefixLength + body.count)
            data.append(kind.magic)
            data.v2AppendBigEndian(VaultFormatV2.formatMajor)
            data.v2AppendBigEndian(formatMinor)
            data.v2AppendBigEndian(UInt32(body.count))
            data.append(body)
            return data
        }

        static func encodeFeatures(_ features: [Feature]) throws -> Data {
            guard features.count <= VaultFormatV2.maximumFeatureCount else {
                throw VaultFormatV2Error.malformed(.invalidValue(Tag.features))
            }
            var data = Data([UInt8(features.count)])
            var previousName: String?
            for feature in features {
                guard Feature.isValidName(feature.name), Feature.isValidVersion(feature.minimumAppVersion) else {
                    throw VaultFormatV2Error.malformed(.invalidValue(Tag.features))
                }
                if let previousName, !previousName.utf8.lexicographicallyPrecedes(feature.name.utf8) {
                    throw VaultFormatV2Error.malformed(.invalidValue(Tag.features))
                }
                previousName = feature.name
                data.append(feature.level)
                data.append(UInt8(feature.name.utf8.count))
                data.append(contentsOf: feature.name.utf8)
                data.append(UInt8(feature.minimumAppVersion.utf8.count))
                data.append(contentsOf: feature.minimumAppVersion.utf8)
            }
            return data
        }

        static func decodeFeatures(_ value: Data) throws -> [Feature] {
            let failure = VaultFormatV2Error.malformed(.invalidValue(Tag.features))
            do {
                var reader = V2ByteReader(value)
                let count = Int(try reader.readByte())
                guard count <= VaultFormatV2.maximumFeatureCount else { throw failure }
                var features: [Feature] = []
                features.reserveCapacity(count)
                for _ in 0..<count {
                    let level = try reader.readByte()
                    let nameLength = Int(try reader.readByte())
                    guard VaultFormatV2.featureNameLengthRange.contains(nameLength) else { throw failure }
                    let name = String(decoding: try reader.read(count: nameLength), as: UTF8.self)
                    let versionLength = Int(try reader.readByte())
                    guard VaultFormatV2.featureVersionLengthRange.contains(versionLength) else { throw failure }
                    let version = String(decoding: try reader.read(count: versionLength), as: UTF8.self)
                    guard Feature.isValidName(name), Feature.isValidVersion(version) else { throw failure }
                    if let previous = features.last, !previous.name.utf8.lexicographicallyPrecedes(name.utf8) {
                        throw failure
                    }
                    features.append(Feature(level: level, name: name, minimumAppVersion: version))
                }
                guard reader.remaining == 0 else { throw failure }
                return features
            } catch {
                // A short read inside the record is a bad value, not a truncated file.
                throw failure
            }
        }
    }

    // MARK: Container

    /// Counts the bytes the parser copies, so tests can check that no declared length is ever
    /// trusted for an allocation.
    nonisolated struct ParseStatistics: Sendable {
        var largestCopy = 0
        var totalCopied = 0

        mutating func record(_ count: Int) {
            largestCopy = max(largestCopy, count)
            totalCopied += count
        }
    }

    /// A parsed file. Structurally valid, not yet authenticated.
    nonisolated struct Container: Sendable {
        let kind: FileKind
        /// Not authenticated until the payload opens. Before that, use it only for the KDF
        /// parameters, the Touch ID decision (keyID), change detection and folder classification.
        let unauthenticatedHeader: Header
        /// The file's bytes `[0, 16 + H)`, exactly as read: the payload AAD.
        let headerBytes: Data
        let nonce: Data
        /// A slice of the parsed input (not a copy), so a large vault is not held twice.
        let ciphertext: Data
        let tag: Data

        var serialized: Data {
            var data = Data(capacity: headerBytes.count + nonce.count + ciphertext.count + tag.count)
            data.append(headerBytes)
            data.append(nonce)
            data.append(ciphertext)
            data.append(tag)
            return data
        }

        static func parse(_ data: Data) throws -> Container {
            var statistics = ParseStatistics()
            return try parse(data, statistics: &statistics)
        }

        static func parse(_ data: Data, statistics: inout ParseStatistics) throws -> Container {
            guard let kind = VaultFormatV2.kind(of: data) else { throw VaultFormatV2Error.notVaultV2File }
            guard data.count <= VaultFormatV2.maximumFileLength else { throw VaultFormatV2Error.malformed(.tooLarge) }
            var reader = V2ByteReader(data)
            try reader.skip(count: VaultFormatV2.vaultMagic.count)
            let major = try reader.readUInt16()
            guard major == VaultFormatV2.formatMajor else {
                throw major > VaultFormatV2.formatMajor
                    ? VaultFormatV2Error.requiresNewerVersion
                    : VaultFormatV2Error.malformed(.formatVersion)
            }
            let minor = try reader.readUInt16()
            let headerLength = Int(try reader.readUInt32())
            guard VaultFormatV2.headerLengthRange.contains(headerLength) else {
                throw VaultFormatV2Error.malformed(.headerLength)
            }
            guard reader.remaining >= headerLength + VaultFormatV2.nonceLength + VaultFormatV2.tagLength else {
                throw VaultFormatV2Error.malformed(.truncated)
            }

            // Pass 1: framing only. Nothing is copied.
            let recordsEnd = reader.offset + headerLength
            var frames: [(tag: UInt16, start: Int, length: Int)] = []
            var previousTag: UInt16?
            while reader.offset < recordsEnd {
                guard recordsEnd - reader.offset >= 6 else { throw VaultFormatV2Error.malformed(.recordFraming) }
                let tag = try reader.readUInt16()
                let length = Int(try reader.readUInt32())
                guard length <= recordsEnd - reader.offset else { throw VaultFormatV2Error.malformed(.recordFraming) }
                if let previousTag, tag <= previousTag { throw VaultFormatV2Error.malformed(.recordOrder) }
                previousTag = tag
                frames.append((tag, reader.offset, length))
                try reader.skip(count: length)
            }

            // An unknown critical record changes what the file means: stop before interpreting
            // anything else.
            if frames.contains(where: { Tag.isCritical($0.tag) && !Tag.known.contains($0.tag) }) {
                throw VaultFormatV2Error.requiresNewerVersion
            }

            // Pass 2: values. Each copy is bounded by H, which is bounded above.
            var header = Header(
                kind: kind, formatMinor: minor, vaultID: Data(), keyEpoch: 0, keyID: Data(), generation: 0,
                writerID: nil, savedAtMilliseconds: 0, features: [], payloadSalt: Data(), passwordSlot: nil,
                parentWrite: nil, previousKeyID: nil, migratedFrom: nil, unknownRecords: []
            )
            var present = Set<UInt16>()
            for frame in frames {
                if !Tag.known.contains(frame.tag) {
                    let value = reader.copy(start: frame.start, count: frame.length, statistics: &statistics)
                    header.unknownRecords.append(UnknownRecord(tag: frame.tag, value: value))
                    continue
                }
                guard kind.allowedTags.contains(frame.tag) else {
                    throw VaultFormatV2Error.malformed(.unexpectedRecord(frame.tag))
                }
                if let expected = Tag.fixedLength(of: frame.tag), expected != frame.length {
                    throw VaultFormatV2Error.malformed(.recordLength(frame.tag))
                }
                let value = reader.copy(start: frame.start, count: frame.length, statistics: &statistics)
                var field = V2ByteReader(value)
                switch frame.tag {
                case Tag.vaultID: header.vaultID = value
                case Tag.keyEpoch:
                    header.keyEpoch = try field.readUInt32()
                    guard header.keyEpoch >= 1 else { throw VaultFormatV2Error.malformed(.invalidValue(Tag.keyEpoch)) }
                case Tag.keyID: header.keyID = value
                case Tag.generation: header.generation = try field.readUInt64()
                case Tag.writerID: header.writerID = value
                case Tag.savedAt: header.savedAtMilliseconds = Int64(bitPattern: try field.readUInt64())
                case Tag.features: header.features = try Header.decodeFeatures(value)
                case Tag.payloadSalt: header.payloadSalt = value
                case Tag.passwordSlot: header.passwordSlot = try PasswordSlot.parse(value)
                case Tag.parentWrite:
                    header.parentWrite = WriteIdentity(
                        generation: try field.readUInt64(),
                        payloadSalt: try field.read(count: VaultFormatV2.payloadSaltLength)
                    )
                case Tag.previousKeyID: header.previousKeyID = value
                case Tag.migratedFrom:
                    header.migratedFrom = MigrationRecord(
                        v1WriteCounter: try field.readUInt64(),
                        v1PackageDigest: try field.read(count: 32),
                        migrationEpoch: try field.readUInt32()
                    )
                default:
                    throw VaultFormatV2Error.malformed(.unexpectedRecord(frame.tag))
                }
                present.insert(frame.tag)
            }
            if let missing = kind.requiredTags.subtracting(present).min() {
                throw VaultFormatV2Error.malformed(.missingRecord(missing))
            }

            let headerEnd = VaultFormatV2.prefixLength + headerLength
            let headerBytes = reader.copy(start: 0, count: headerEnd, statistics: &statistics)
            let nonce = reader.copy(start: headerEnd, count: VaultFormatV2.nonceLength, statistics: &statistics)
            let tagStart = data.count - VaultFormatV2.tagLength
            let ciphertextStart = headerEnd + VaultFormatV2.nonceLength
            let ciphertext = reader.slice(start: ciphertextStart, count: tagStart - ciphertextStart)
            let tag = reader.copy(start: tagStart, count: VaultFormatV2.tagLength, statistics: &statistics)
            return Container(
                kind: kind,
                unauthenticatedHeader: header,
                headerBytes: headerBytes,
                nonce: nonce,
                ciphertext: ciphertext,
                tag: tag
            )
        }
    }
}

// MARK: - Errors

nonisolated enum VaultFormatV2Error: Error, Equatable, Sendable {
    /// Not a v2 container (unknown magic, or shorter than the magic).
    case notVaultV2File
    /// Structurally invalid.
    case malformed(Malformation)
    /// A newer format major, an unknown critical record or an unknown KDF algorithm.
    case requiresNewerVersion
    /// A rollback container where a vault container is needed, or the reverse.
    case wrongFileKind
    /// KDF parameters below the floor or above the caps. Refused before any derivation.
    case kdfParametersOutOfRange
    /// The password slot did not open.
    case incorrectPassword
    /// The key does not belong to this file (vault, epoch or keyID differ), or the keyID
    /// recomputed from an unwrapped key differs from the header's.
    case keyMismatch
    /// The payload did not authenticate: the file is corrupt or was altered.
    case authenticationFailed
    case keyWiped
    /// A caller passed something the format cannot express (a bad epoch, an empty password).
    case invalidArgument
    case plaintextTooLarge
    case randomnessUnavailable
    case keyDerivationFailed

    nonisolated enum Malformation: Equatable, Sendable {
        case tooLarge
        case truncated
        case formatVersion
        case headerLength
        case recordFraming
        case recordOrder
        case recordLength(UInt16)
        case missingRecord(UInt16)
        case unexpectedRecord(UInt16)
        case invalidValue(UInt16)
    }
}

// MARK: - Byte helpers

/// Bounds-checked big-endian reader over `Data` (slices included).
nonisolated struct V2ByteReader {
    private let data: Data
    private let base: Int
    private(set) var offset = 0

    init(_ data: Data) {
        self.data = data
        self.base = data.startIndex
    }

    var remaining: Int { data.count - offset }

    mutating func skip(count: Int) throws {
        guard count >= 0, count <= remaining else { throw VaultFormatV2Error.malformed(.truncated) }
        offset += count
    }

    mutating func read(count: Int) throws -> Data {
        guard count >= 0, count <= remaining else { throw VaultFormatV2Error.malformed(.truncated) }
        defer { offset += count }
        return Data(data[(base + offset)..<(base + offset + count)])
    }

    mutating func readByte() throws -> UInt8 {
        guard remaining >= 1 else { throw VaultFormatV2Error.malformed(.truncated) }
        defer { offset += 1 }
        return data[base + offset]
    }

    mutating func readUInt16() throws -> UInt16 {
        let high = UInt16(try readByte())
        return high << 8 | UInt16(try readByte())
    }

    mutating func readUInt32() throws -> UInt32 {
        let high = UInt32(try readUInt16())
        return high << 16 | UInt32(try readUInt16())
    }

    mutating func readUInt64() throws -> UInt64 {
        let high = UInt64(try readUInt32())
        return high << 32 | UInt64(try readUInt32())
    }

    /// A copy of an absolute range the caller has already bounds-checked.
    func copy(start: Int, count: Int, statistics: inout VaultFormatV2.ParseStatistics) -> Data {
        precondition(start >= 0 && count >= 0 && start + count <= data.count)
        statistics.record(count)
        return Data(data[(base + start)..<(base + start + count)])
    }

    /// A non-copying slice of an absolute range the caller has already bounds-checked.
    func slice(start: Int, count: Int) -> Data {
        precondition(start >= 0 && count >= 0 && start + count <= data.count)
        return data[(base + start)..<(base + start + count)]
    }
}

nonisolated extension Data {
    mutating func v2AppendBigEndian(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }

    mutating func v2AppendBigEndian(_ value: UInt32) {
        v2AppendBigEndian(UInt16(truncatingIfNeeded: value >> 16))
        v2AppendBigEndian(UInt16(truncatingIfNeeded: value))
    }

    mutating func v2AppendBigEndian(_ value: UInt64) {
        v2AppendBigEndian(UInt32(truncatingIfNeeded: value >> 32))
        v2AppendBigEndian(UInt32(truncatingIfNeeded: value))
    }

    static func v2BigEndian(_ value: UInt32) -> Data {
        var data = Data(capacity: 4)
        data.v2AppendBigEndian(value)
        return data
    }

    static func v2BigEndian(_ value: UInt64) -> Data {
        var data = Data(capacity: 8)
        data.v2AppendBigEndian(value)
        return data
    }
}
