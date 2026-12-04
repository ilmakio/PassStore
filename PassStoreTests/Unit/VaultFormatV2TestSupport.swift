import Foundation
import Testing
@testable import PassStore

/// Shared fixtures for the vault format v2 tests. Argon2id runs with 1 pass and 8 KiB here; the
/// production floor is checked separately.
enum V2Fixtures {
    typealias V2 = VaultFormatV2

    static let password = "v2-test-password"
    static let otherPassword = "v2-other-password"
    static let policy = V2.KDFPolicy.testing()
    static let writerA = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    static let writerB = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
    static let plaintext = Data(#"{"items":[]}"#.utf8)

    static func makeVault(password: String = password) throws -> V2.UnlockedVault {
        try V2.create(password: password, policy: policy)
    }

    static func write(
        generation: UInt64 = 1,
        writer: UUID = writerA,
        savedAt: Int64 = 1_764_806_400_000,
        features: [V2.Feature] = [],
        previousKeyID: Data? = nil,
        preserved: [V2.UnknownRecord] = []
    ) -> V2.VaultWrite {
        V2.VaultWrite(
            generation: generation,
            writerID: writer,
            savedAtMilliseconds: savedAt,
            features: features,
            previousKeyID: previousKeyID,
            preservedRecords: preserved
        )
    }

    static func sealedFile(
        _ vault: V2.UnlockedVault,
        plaintext: Data = plaintext,
        write: V2.VaultWrite = write()
    ) throws -> Data {
        try V2.sealVault(plaintext, write: write, using: vault).bytes
    }

    /// Parses and opens with the password, the way the reader will.
    @discardableResult
    static func openWithPassword(
        _ file: Data,
        password: String = password,
        policy: V2.KDFPolicy = policy
    ) throws -> V2.OpenedVault {
        try V2.open(try V2.Container.parse(file), password: password, policy: policy)
    }

    static func hex(_ text: String) -> Data {
        Data(v2LowercaseHex: text)!
    }

    static func slots(of file: Data) throws -> V2.SlotList {
        try #require(try V2.Container.parse(file).preamble.keySlots)
    }

    /// `file` with its keySlots record replaced (the payload tag no longer matches unless the
    /// list is unchanged).
    static func replacingSlots(in file: Data, with slots: V2.SlotList) throws -> Data {
        var raw = V2RawFile(file)
        raw.replace(V2.Tag.keySlots, with: try slots.serialized())
        return raw.assembled()
    }

    /// A vault file sealed by someone holding `key`, with any slot list (a newer writer, or an
    /// attacker with the key).
    static func sealedFile(key: V2.VaultKey, slots: V2.SlotList, write: V2.VaultWrite = write()) throws -> Data {
        let vault = try V2.testingVault(key: key, slots: slots, provenSlotIndex: slots.passwordSlots.first!.index)
        return try V2.sealVault(plaintext, write: write, using: vault).bytes
    }
}

/// SplitMix64: a tiny, seedable generator, so property tests are reproducible without a new
/// dependency.
struct V2SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func bytes(_ count: Int) -> Data {
        Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &self) })
    }
}

/// A file cut into prefix, raw records and trailer, so tests can reorder, duplicate or
/// transplant records and put the file back together with a correct `H`. Assumes the framing of
/// the input is valid.
struct V2RawFile {
    var magic: Data
    var major: UInt16
    var minor: UInt16
    var records: [(tag: UInt16, value: Data)]
    var trailer: Data

    init(_ data: Data) {
        let bytes = [UInt8](data)
        func u16(_ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }
        func u32(_ at: Int) -> Int { Int(u16(at)) << 16 | Int(u16(at + 2)) }
        magic = Data(bytes[0..<8])
        major = u16(8)
        minor = u16(10)
        let headerLength = u32(12)
        var offset = 16
        records = []
        while offset < 16 + headerLength {
            let tag = u16(offset)
            let length = u32(offset + 2)
            records.append((tag, Data(bytes[(offset + 6)..<(offset + 6 + length)])))
            offset += 6 + length
        }
        trailer = Data(bytes[offset...])
    }

    func value(of tag: UInt16) -> Data? { records.first { $0.tag == tag }?.value }

    mutating func replace(_ tag: UInt16, with value: Data) {
        let index = records.firstIndex { $0.tag == tag }!
        records[index].value = value
    }

    /// Inserts keeping tag order.
    mutating func insert(tag: UInt16, value: Data) {
        let index = records.firstIndex { $0.tag > tag } ?? records.count
        records.insert((tag, value), at: index)
    }

    func assembled() -> Data {
        var body = Data()
        for record in records {
            body.v2AppendBigEndian(record.tag)
            body.v2AppendBigEndian(UInt32(record.value.count))
            body.append(record.value)
        }
        var data = magic
        data.v2AppendBigEndian(major)
        data.v2AppendBigEndian(minor)
        data.v2AppendBigEndian(UInt32(body.count))
        data.append(body)
        data.append(trailer)
        return data
    }
}

/// Counts Argon2id runs through `KDFPolicy.willDerive`.
final class V2DerivationCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    var count: Int { lock.withLock { value } }

    func increment() { lock.withLock { value += 1 } }

    func policy(
        minimum: VaultFormatV2.KDFParameters = VaultFormatV2.KDFPolicy.testing().minimum,
        maximumOpsLimit: UInt32 = 4,
        maximumMemoryKiB: UInt32 = 1_024,
        maximumCost: UInt64 = 4 * 1_024,
        writeParameters: VaultFormatV2.KDFParameters = VaultFormatV2.KDFPolicy.testing().writeParameters
    ) -> VaultFormatV2.KDFPolicy {
        .testing(
            minimum: minimum,
            maximumOpsLimit: maximumOpsLimit,
            maximumMemoryKiB: maximumMemoryKiB,
            maximumCost: maximumCost,
            writeParameters: writeParameters,
            willDerive: { [self] _ in increment() }
        )
    }
}

extension SensitiveBytes {
    /// A copy of the bytes, for comparisons in tests.
    var bytes: Data { withUnsafeBytes { Data($0) } }
}
