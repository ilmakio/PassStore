import Foundation
import Testing
@testable import PassStore

/// The container and header codec: strict parsing, one byte form per header, forward
/// compatibility, and tamper detection over whole files.
struct VaultFormatV2CodecTests {
    typealias V2 = VaultFormatV2
    typealias Tag = VaultFormatV2.Tag

    // MARK: - Round trips

    @Test func vaultFileRoundTripsByteForByte() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        let container = try V2.Container.parse(file)
        #expect(container.kind == .vault)
        #expect(container.serialized == file)
        #expect(try container.decodeHeaderBeforeAuthentication().serialized() == container.headerBytes)
        let opened = try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(opened.plaintext.bytes == V2Fixtures.plaintext)
        #expect(try opened.header.serialized() == container.headerBytes)
        #expect(opened.header.writerUUID == V2Fixtures.writerA)
        #expect(opened.header.features.isEmpty)
        #expect(opened.header.formatMinor == 0)
    }

    @Test func rollbackFileRoundTripsAndOpensOnlyWithTheKey() throws {
        let vault = try V2Fixtures.makeVault()
        let sealed = try V2.sealRollback(
            V2Fixtures.plaintext,
            write: V2.RollbackWrite(generation: 4, savedAtMilliseconds: 99),
            using: vault.key
        )
        let container = try V2.Container.parse(sealed.bytes)
        #expect(container.kind == .rollback)
        #expect(container.serialized == sealed.bytes)
        #expect(container.preamble.keySlots == nil)
        #expect(try container.decodeHeaderBeforeAuthentication().writerID == nil)
        #expect(try V2.openRollback(container, with: vault.key).plaintext.bytes == V2Fixtures.plaintext)
        #expect(throws: VaultFormatV2Error.wrongFileKind) {
            try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy)
        }
        let vaultFile = try V2.Container.parse(try V2Fixtures.sealedFile(vault))
        #expect(throws: VaultFormatV2Error.wrongFileKind) { try V2.openRollback(vaultFile, with: vault.key) }
    }

    @Test func emptyPlaintextIsAllowed() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault, plaintext: Data())
        #expect(try V2Fixtures.openWithPassword(file).plaintext.bytes.isEmpty)
    }

    // MARK: - Exhaustive tampering

    @Test func everySingleBitFlipInAVaultFileIsRejected() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault, plaintext: Data("{}".utf8))
        var accepted: [Int] = []
        var unexpectedErrors: [String] = []
        for bit in 0..<(file.count * 8) {
            var mutated = file
            mutated[bit / 8] ^= 1 << UInt8(bit % 8)
            do {
                try V2Fixtures.openWithPassword(mutated)
                accepted.append(bit)
            } catch is VaultFormatV2Error {
            } catch {
                unexpectedErrors.append("\(bit): \(error)")
            }
        }
        #expect(accepted.isEmpty, "bit flips accepted: \(accepted)")
        #expect(unexpectedErrors.isEmpty)
    }

    @Test func everySingleBitFlipInARollbackFileIsRejected() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2.sealRollback(
            Data("{}".utf8),
            write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 1),
            using: vault.key
        ).bytes
        var accepted: [Int] = []
        for bit in 0..<(file.count * 8) {
            var mutated = file
            mutated[bit / 8] ^= 1 << UInt8(bit % 8)
            if (try? V2.openRollback(V2.Container.parse(mutated), with: vault.key)) != nil {
                accepted.append(bit)
            }
        }
        #expect(accepted.isEmpty, "bit flips accepted: \(accepted)")
    }

    @Test func truncationAtEveryLengthIsRejected() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        for length in 0..<file.count {
            #expect(throws: VaultFormatV2Error.self, "length \(length)") {
                try V2Fixtures.openWithPassword(file.prefix(length))
            }
        }
    }

    @Test func appendedBytesAreRejected() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        var generator = V2SeededGenerator(seed: 0xA11E)
        for count in [1, 2, 15, 16, 17, 100] {
            var extended = file
            extended.append(generator.bytes(count))
            #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(extended) }
        }
        var zeros = file
        zeros.append(Data(count: 16))
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(zeros) }
    }

    // MARK: - Record order, duplicates, lengths

    @Test func reorderedRecordsAreRejected() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        let raw = V2RawFile(file)
        for index in 0..<(raw.records.count - 1) {
            var swapped = raw
            swapped.records.swapAt(index, index + 1)
            #expect(throws: VaultFormatV2Error.malformed(.recordOrder)) {
                try V2.Container.parse(swapped.assembled())
            }
        }
    }

    @Test func duplicatedRecordsAreRejected() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        let raw = V2RawFile(file)
        for index in raw.records.indices {
            var duplicated = raw
            duplicated.records.insert(raw.records[index], at: index + 1)
            #expect(throws: VaultFormatV2Error.malformed(.recordOrder)) {
                try V2.Container.parse(duplicated.assembled())
            }
        }
    }

    @Test func knownRecordsOfTheWrongLengthAreRejected() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        let raw = V2RawFile(file)
        for record in raw.records where Tag.fixedLength(of: record.tag) != nil {
            var longer = raw
            longer.replace(record.tag, with: record.value + Data([0]))
            #expect(throws: VaultFormatV2Error.malformed(.recordLength(record.tag))) {
                try V2.Container.parse(longer.assembled())
            }
            var shorter = raw
            shorter.replace(record.tag, with: record.value.dropLast())
            #expect(throws: VaultFormatV2Error.malformed(.recordLength(record.tag))) {
                try V2.Container.parse(shorter.assembled())
            }
        }
        // Variable-length records: features are decoded only after authentication, the slot list
        // before it.
        var trailingFeatureByte = raw
        trailingFeatureByte.replace(Tag.features, with: Data([0, 0]))
        let parsed = try V2.Container.parse(trailingFeatureByte.assembled())
        #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.features))) {
            try parsed.decodeHeaderBeforeAuthentication()
        }
        #expect(throws: VaultFormatV2Error.authenticationFailed) {
            try V2.open(parsed, password: V2Fixtures.password, policy: V2Fixtures.policy)
        }
        var trailingSlotByte = raw
        trailingSlotByte.replace(Tag.keySlots, with: raw.value(of: Tag.keySlots)! + Data([0]))
        #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.keySlots))) {
            try V2.Container.parse(trailingSlotByte.assembled())
        }
    }

    @Test func headerFramingErrorsAreRejected() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        let headerLength = Int(file[12]) << 24 | Int(file[13]) << 16 | Int(file[14]) << 8 | Int(file[15])

        func withHeaderLength(_ value: Int) -> Data {
            var data = file
            data.replaceSubrange(12..<16, with: Data.v2BigEndian(UInt32(truncatingIfNeeded: value)))
            return data
        }
        // H cuts the last record short, or reaches into the nonce.
        #expect(throws: VaultFormatV2Error.malformed(.recordFraming)) { try V2.Container.parse(withHeaderLength(headerLength - 1)) }
        #expect(throws: VaultFormatV2Error.malformed(.recordFraming)) { try V2.Container.parse(withHeaderLength(headerLength + 3)) }
        #expect(throws: VaultFormatV2Error.malformed(.headerLength)) { try V2.Container.parse(withHeaderLength(31)) }
        #expect(throws: VaultFormatV2Error.malformed(.headerLength)) { try V2.Container.parse(withHeaderLength(65_537)) }
        #expect(throws: VaultFormatV2Error.malformed(.headerLength)) { try V2.Container.parse(withHeaderLength(Int(UInt32.max))) }
        #expect(throws: VaultFormatV2Error.malformed(.truncated)) { try V2.Container.parse(withHeaderLength(65_536)) }

        // A record whose declared length runs past H.
        var raw = V2RawFile(file)
        var body = raw.assembled()
        let firstLength = 16 + 2
        body.replaceSubrange(firstLength..<(firstLength + 4), with: Data.v2BigEndian(UInt32.max))
        #expect(throws: VaultFormatV2Error.malformed(.recordFraming)) { try V2.Container.parse(body) }

        // Bytes after the last record that do not form a record.
        raw.records.append((0x7FFF, Data()))
        var tail = raw.assembled()
        tail.replaceSubrange(12..<16, with: Data.v2BigEndian(UInt32(headerLength + 3)))
        let start = 16 + headerLength
        tail.replaceSubrange(start..<(start + 6), with: Data([0x7F, 0xFF, 0x00]))
        #expect(throws: VaultFormatV2Error.malformed(.recordFraming)) { try V2.Container.parse(tail) }
    }

    @Test func missingAndMisplacedRecordsAreRejected() throws {
        let vault = try V2Fixtures.makeVault()
        let vaultRaw = V2RawFile(try V2Fixtures.sealedFile(vault))
        for record in vaultRaw.records {
            var missing = vaultRaw
            missing.records.removeAll { $0.tag == record.tag }
            #expect(throws: VaultFormatV2Error.malformed(.missingRecord(record.tag))) {
                try V2.Container.parse(missing.assembled())
            }
        }
        let rollback = try V2.sealRollback(
            V2Fixtures.plaintext,
            write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 1),
            using: vault.key
        ).bytes
        for tag in [Tag.keySlots, Tag.writerID, Tag.parentWrite, Tag.previousKeyID, Tag.migratedFrom, Tag.slotsRemoved] {
            var misplaced = V2RawFile(rollback)
            misplaced.insert(tag: tag, value: Data(count: Tag.fixedLength(of: tag) ?? 6))
            #expect(throws: VaultFormatV2Error.malformed(.unexpectedRecord(tag))) {
                try V2.Container.parse(misplaced.assembled())
            }
        }
    }

    @Test func formatVersionsAndMagic() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        var newer = V2RawFile(file)
        newer.major = 3
        #expect(throws: VaultFormatV2Error.newerVersionOrDamaged) { try V2.Container.parse(newer.assembled()) }
        var older = V2RawFile(file)
        older.major = 1
        #expect(throws: VaultFormatV2Error.malformed(.formatVersion)) { try V2.Container.parse(older.assembled()) }

        // A different minor parses (it is informational) but is authenticated.
        var minor = V2RawFile(file)
        minor.minor = 7
        let container = try V2.Container.parse(minor.assembled())
        #expect(try container.decodeHeaderBeforeAuthentication().formatMinor == 7)
        #expect(throws: VaultFormatV2Error.authenticationFailed) {
            try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy)
        }

        var magic = file
        magic[7] = 0x00
        #expect(throws: VaultFormatV2Error.notVaultV2File) { try V2.Container.parse(magic) }
        #expect(throws: VaultFormatV2Error.notVaultV2File) { try V2.Container.parse(Data("PSVAU".utf8)) }
        #expect(throws: VaultFormatV2Error.notVaultV2File) { try V2.Container.parse(Data(#"{"metadata":{}}"#.utf8)) }
        #expect(V2.kind(of: file) == .vault)
        #expect(V2.kind(of: V2.rollbackMagic) == .rollback)
        #expect(V2.kind(of: Data()) == nil)
    }

    @Test func oversizedInputIsRejectedBeforeParsing() throws {
        var huge = Data(count: V2.maximumFileLength + 1)
        huge.replaceSubrange(0..<8, with: V2.vaultMagic)
        var statistics = V2.ParseStatistics()
        #expect(throws: VaultFormatV2Error.malformed(.tooLarge)) { try V2.Container.parse(huge, statistics: &statistics) }
        #expect(statistics.totalCopied == 0)
    }

    @Test func passwordSlotAlgorithmByteMustBeOne() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        for algorithm: UInt8 in [0, 2, 0xFF] {
            var raw = V2RawFile(file)
            var value = raw.value(of: Tag.keySlots)!
            // count, type, length (2), then the body, which starts with kdfAlg.
            value[value.startIndex + 4] = algorithm
            raw.replace(Tag.keySlots, with: value)
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.keySlots))) {
                try V2.Container.parse(raw.assembled())
            }
        }
    }

    @Test func slotListIsStrict() throws {
        let vault = try V2Fixtures.makeVault()
        let file = try V2Fixtures.sealedFile(vault)
        let password = try V2Fixtures.slots(of: file).slots[0]
        let unknown = V2.KeySlot.unknown(type: 0x42, body: Data("x".utf8))
        let valid: [[V2.KeySlot]] = [[password], [password, unknown], [unknown, password], Array(repeating: unknown, count: 7) + [password]]
        for slots in valid {
            let list = V2.SlotList(slots: slots)
            #expect(try V2.SlotList.parse(list.serialized()) == list)
        }
        let invalidLists: [[V2.KeySlot]] = [
            [],
            Array(repeating: unknown, count: 8) + [password],
            [.unknown(type: 0, body: Data())],
            [.unknown(type: 1, body: Data(count: 117))],
            [password, .unknown(type: 0x42, body: Data(count: 4_000))]
        ]
        for slots in invalidLists {
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.keySlots))) { try V2.SlotList(slots: slots).serialized() }
        }
        let badValues: [Data] = [
            Data(),
            Data([0]),
            Data([9]) + Data(repeating: 0x42, count: 27),
            Data([1, 0x42, 0x00, 0x05, 1, 2]),                // body shorter than its length
            Data([1, 0x00, 0x00, 0x00]),                      // type 0
            Data([1, 0x01, 0x00, 0x01, 0x01]),                // password body of 1 byte
            Data([1, 0x42, 0x00, 0x00, 0xFF]),                // trailing byte
            Data([1, 0x42, 0x10, 0x00]) + Data(count: 4_096)  // over 4,096 bytes
        ]
        for value in badValues {
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.keySlots))) { try V2.SlotList.parse(value) }
        }
    }

    @Test func slotsRemovedNoteIsStrict() throws {
        let note = V2.SlotsRemovedNote(epoch: 3, slotTypes: [1, 0x42])
        #expect(try V2.SlotsRemovedNote.parse(note.serialized()) == note)
        for invalid in [V2.SlotsRemovedNote(epoch: 0, slotTypes: [1]), V2.SlotsRemovedNote(epoch: 1, slotTypes: []),
                        V2.SlotsRemovedNote(epoch: 1, slotTypes: [0]), V2.SlotsRemovedNote(epoch: 1, slotTypes: Array(repeating: 2, count: 9))] {
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.slotsRemoved))) { try invalid.serialized() }
        }
        for value in [Data([0, 0, 0, 1, 1]), Data([0, 0, 0, 1, 1, 2, 3]), Data([0, 0, 0, 1, 0])] {
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.slotsRemoved))) { try V2.SlotsRemovedNote.parse(value) }
        }
    }

    @Test func epochZeroIsRejected() throws {
        var raw = V2RawFile(try V2Fixtures.sealedFile(try V2Fixtures.makeVault()))
        raw.replace(Tag.keyEpoch, with: Data(count: 4))
        #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.keyEpoch))) {
            try V2.Container.parse(raw.assembled())
        }
    }

    // MARK: - Transplants between vaults and epochs

    @Test func recordsTransplantedBetweenTwoVaultsAreRejected() throws {
        // Same password on purpose: the binding must not depend on the passwords differing.
        let vaultA = try V2Fixtures.makeVault()
        let vaultB = try V2Fixtures.makeVault()
        let fileA = V2RawFile(try V2Fixtures.sealedFile(vaultA, write: V2Fixtures.write(generation: 3, writer: V2Fixtures.writerA, savedAt: 10)))
        let fileB = V2RawFile(try V2Fixtures.sealedFile(vaultB, write: V2Fixtures.write(generation: 4, writer: V2Fixtures.writerB, savedAt: 20)))
        var checked = 0
        for record in fileA.records {
            guard let other = fileB.value(of: record.tag), other != record.value else { continue }
            var mixed = fileA
            mixed.replace(record.tag, with: other)
            #expect(throws: VaultFormatV2Error.self, "tag \(record.tag)") {
                try V2Fixtures.openWithPassword(mixed.assembled())
            }
            checked += 1
        }
        #expect(checked >= 7)

        // The whole trailer (nonce, ciphertext, tag) of B under A's header.
        var trailer = fileA
        trailer.trailer = fileB.trailer
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(trailer.assembled()) }
    }

    @Test func aSlotFromVaultAIsRejectedInVaultB() throws {
        let vaultA = try V2Fixtures.makeVault()
        let vaultB = try V2Fixtures.makeVault(password: V2Fixtures.otherPassword)
        var fileB = V2RawFile(try V2Fixtures.sealedFile(vaultB))
        let slotA = V2RawFile(try V2Fixtures.sealedFile(vaultA)).value(of: Tag.keySlots)!
        fileB.replace(Tag.keySlots, with: slotA)
        let transplanted = fileB.assembled()
        // A's password opens A's slot only together with A's vaultID, epoch and keyID.
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(transplanted, password: V2Fixtures.password)
        }
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(transplanted, password: V2Fixtures.otherPassword)
        }

        // Moving A's vaultID and keyID along with the slot gets past the slot, but not keyID's
        // or the payload's checks.
        fileB.replace(Tag.vaultID, with: V2RawFile(try V2Fixtures.sealedFile(vaultA)).value(of: Tag.vaultID)!)
        fileB.replace(Tag.keyID, with: vaultA.key.keyID)
        #expect(throws: VaultFormatV2Error.authenticationFailed) {
            try V2Fixtures.openWithPassword(fileB.assembled(), password: V2Fixtures.password)
        }
    }

    @Test func recordsTransplantedBetweenTwoEpochsAreRejected() throws {
        let epoch1 = try V2Fixtures.makeVault()
        let rotation = try V2.rotate(
            epoch1,
            currentPassword: V2Fixtures.password,
            newPassword: V2Fixtures.otherPassword,
            newEpoch: 2,
            policy: V2Fixtures.policy
        )
        let file1 = V2RawFile(try V2Fixtures.sealedFile(epoch1, write: V2Fixtures.write(generation: 5)))
        let file2 = V2RawFile(try V2Fixtures.sealedFile(
            rotation.vault,
            write: V2Fixtures.write(generation: 6, previousKeyID: rotation.previousKeyID)
        ))
        for record in file1.records {
            guard let other = file2.value(of: record.tag), other != record.value else { continue }
            var into1 = file1
            into1.replace(record.tag, with: other)
            var into2 = file2
            into2.replace(record.tag, with: record.value)
            for password in [V2Fixtures.password, V2Fixtures.otherPassword] {
                #expect(throws: VaultFormatV2Error.self) { try V2Fixtures.openWithPassword(into1.assembled(), password: password) }
                #expect(throws: VaultFormatV2Error.self) { try V2Fixtures.openWithPassword(into2.assembled(), password: password) }
            }
        }
        // The epoch-1 slot in the epoch-2 file, with the epoch-1 password.
        var oldSlot = file2
        oldSlot.replace(Tag.keySlots, with: file1.value(of: Tag.keySlots)!)
        #expect(throws: VaultFormatV2Error.incorrectPassword) {
            try V2Fixtures.openWithPassword(oldSlot.assembled(), password: V2Fixtures.password)
        }
        // previousKeyID added to the epoch-1 file.
        var added = file1
        added.insert(tag: Tag.previousKeyID, value: file2.value(of: Tag.previousKeyID)!)
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(added.assembled()) }
    }

    @Test func aRollbackOfAnotherVaultOrEpochDoesNotOpen() throws {
        let vaultA = try V2Fixtures.makeVault()
        let vaultB = try V2Fixtures.makeVault()
        let rollbackA = try V2.Container.parse(V2.sealRollback(
            V2Fixtures.plaintext,
            write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 1),
            using: vaultA.key
        ).bytes)
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.openRollback(rollbackA, with: vaultB.key) }
        let rotated = try V2.rotate(vaultA, currentPassword: V2Fixtures.password, newPassword: V2Fixtures.password, newEpoch: 2, policy: V2Fixtures.policy)
        #expect(throws: VaultFormatV2Error.keyMismatch) { try V2.openRollback(rollbackA, with: rotated.vault.key) }

        // A vault file's header with the rollback magic: different subkey label, so it fails.
        var relabelled = V2RawFile(try V2Fixtures.sealedFile(vaultA))
        relabelled.magic = V2.rollbackMagic
        #expect(throws: VaultFormatV2Error.malformed(.unexpectedRecord(Tag.writerID))) {
            try V2.Container.parse(relabelled.assembled())
        }
    }

    // MARK: - Forward compatibility

    @Test func unknownNonCriticalRecordIsPreservedAndAuthenticated() throws {
        let vault = try V2Fixtures.makeVault()
        let unknown = [
            V2.UnknownRecord(tag: 0x0042, value: Data("from a newer writer".utf8)),
            V2.UnknownRecord(tag: 0x7FFF, value: Data())
        ]
        let file = try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(preserved: unknown))
        let container = try V2.Container.parse(file)
        #expect(try container.decodeHeaderBeforeAuthentication().unknownRecords == unknown)
        #expect(container.serialized == file)
        #expect(try container.decodeHeaderBeforeAuthentication().serialized() == container.headerBytes)
        let opened = try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy)
        #expect(opened.header.unknownRecords == unknown)

        // Written back on the next save.
        let resaved = try V2.Container.parse(V2Fixtures.sealedFile(
            try #require(opened.vault),
            write: V2Fixtures.write(generation: 2, preserved: opened.header.unknownRecords)
        ))
        #expect(try resaved.decodeHeaderBeforeAuthentication().unknownRecords == unknown)

        // Any change to it is caught by the payload tag.
        var tampered = V2RawFile(file)
        var value = tampered.value(of: 0x0042)!
        value[0] ^= 0x01
        tampered.replace(0x0042, with: value)
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(tampered.assembled()) }
        var removed = V2RawFile(file)
        removed.records.removeAll { $0.tag == 0x0042 }
        #expect(throws: VaultFormatV2Error.authenticationFailed) { try V2Fixtures.openWithPassword(removed.assembled()) }
    }

    @Test func unknownCriticalRecordRefusesAsNewerVersion() throws {
        let file = try V2Fixtures.sealedFile(try V2Fixtures.makeVault())
        for tag: UInt16 in [0x8000, 0x8009, 0x8042, 0xFFFF] {
            var raw = V2RawFile(file)
            raw.insert(tag: tag, value: Data("?".utf8))
            #expect(throws: VaultFormatV2Error.newerVersionOrDamaged) { try V2.Container.parse(raw.assembled()) }
        }
    }

    @Test func writerRefusesToPreserveKnownOrCriticalTags() throws {
        let vault = try V2Fixtures.makeVault()
        for tag in [Tag.parentWrite, Tag.vaultID, 0x8042] {
            #expect(throws: VaultFormatV2Error.malformed(.unexpectedRecord(tag))) {
                try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(preserved: [V2.UnknownRecord(tag: tag, value: Data())]))
            }
        }
        let unsorted = [V2.UnknownRecord(tag: 0x0050, value: Data()), V2.UnknownRecord(tag: 0x0040, value: Data())]
        #expect(throws: VaultFormatV2Error.malformed(.recordOrder)) {
            try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(preserved: unsorted))
        }
        let tooLarge = [V2.UnknownRecord(tag: 0x0050, value: Data(count: 65_536))]
        #expect(throws: VaultFormatV2Error.malformed(.headerLength)) {
            try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(preserved: tooLarge))
        }
    }

    @Test func featuresEncodeStrictly() throws {
        let vault = try V2Fixtures.makeVault()
        func feature(_ name: String, level: UInt8 = 0, version: String = "2.1") -> V2.Feature {
            V2.Feature(level: level, name: name, minimumAppVersion: version)
        }
        let valid = [feature("a"), feature("b.c-d", level: 1), feature("z9", level: 200, version: "10.0.1")]
        let opened = try V2Fixtures.openWithPassword(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(features: valid)))
        #expect(opened.header.features == valid)

        let invalid: [[V2.Feature]] = [
            [feature("b"), feature("a")],
            [feature("a"), feature("a", level: 1)],
            [feature("")],
            [feature("Upper")],
            [feature("spa ce")],
            [feature(String(repeating: "a", count: 65))],
            [feature("a", version: "")],
            [feature("a", version: "2.1-beta")],
            [feature("a", version: String(repeating: "1", count: 33))],
            (0..<65).map { feature(String(format: "f%03d", $0)) }
        ]
        for features in invalid {
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.features))) {
                try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(features: features))
            }
        }
        let sixtyFour = (0..<64).map { feature(String(format: "f%03d", $0)) }
        #expect(try V2Fixtures.openWithPassword(V2Fixtures.sealedFile(vault, write: V2Fixtures.write(features: sixtyFour))).header.features == sixtyFour)

        // A reader rejects the same mistakes in a file, after authentication: features are not
        // decoded before the tag verifies, so an altered record fails the tag first.
        let raw = V2RawFile(try V2Fixtures.sealedFile(vault))
        let badValues: [Data] = [
            Data([2, 0, 1, 0x62, 1, 0x31]),                                               // count says 2, one entry
            Data([2, 0, 1, 0x62, 1, 0x31, 0, 1, 0x61, 1, 0x31]),                          // unsorted
            Data([1, 0, 1, 0x41, 1, 0x31]),                                               // uppercase name
            Data([1, 0, 0, 1, 0x31]),                                                     // empty name
            Data([65]) + Data(repeating: 0, count: 10)                                    // too many
        ]
        for value in badValues {
            var mutated = raw
            mutated.replace(Tag.features, with: value)
            let container = try V2.Container.parse(mutated.assembled())
            #expect(throws: VaultFormatV2Error.malformed(.invalidValue(Tag.features))) {
                try container.decodeHeaderBeforeAuthentication()
            }
            #expect(throws: VaultFormatV2Error.authenticationFailed) {
                try V2.open(container, password: V2Fixtures.password, policy: V2Fixtures.policy)
            }
        }
    }

    @Test func featureLevelsDecideCompatibility() {
        func feature(_ name: String, _ level: UInt8) -> V2.Feature {
            V2.Feature(level: level, name: name, minimumAppVersion: "2.5")
        }
        #expect(V2.compatibility(of: [], knownFeatureNames: []) == .readWrite)
        #expect(V2.compatibility(of: [feature("a", 0)], knownFeatureNames: []) == .readWrite)
        #expect(V2.compatibility(of: [feature("a", 1)], knownFeatureNames: []) == .readOnly(feature("a", 1)))
        #expect(V2.compatibility(of: [feature("a", 2)], knownFeatureNames: []) == .refused(feature("a", 2)))
        #expect(V2.compatibility(of: [feature("a", 9)], knownFeatureNames: []) == .refused(feature("a", 9)))
        #expect(V2.compatibility(of: [feature("a", 1), feature("b", 2)], knownFeatureNames: []) == .refused(feature("b", 2)))
        #expect(V2.compatibility(of: [feature("a", 2), feature("b", 1)], knownFeatureNames: ["a"]) == .readOnly(feature("b", 1)))
        #expect(V2.compatibility(of: [feature("a", 2)], knownFeatureNames: ["a"]) == .readWrite)
    }

    // MARK: - Properties

    /// A random valid logical header.
    static func randomHeader(_ generator: inout V2SeededGenerator) -> V2.Header {
        let kind: V2.FileKind = Bool.random(using: &generator) ? .vault : .rollback
        var featureNames = Set<String>()
        for _ in 0..<Int.random(in: 0...4, using: &generator) {
            let alphabet = Array("abcdefghijklmnopqrstuvwxyz0123456789.-")
            featureNames.insert(String((0..<Int.random(in: 1...12, using: &generator)).map { _ in alphabet.randomElement(using: &generator)! }))
        }
        let features = featureNames.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) }.map { name in
            V2.Feature(
                level: UInt8.random(in: 0...255, using: &generator),
                name: name,
                minimumAppVersion: "\(Int.random(in: 0...99, using: &generator)).\(Int.random(in: 0...99, using: &generator))"
            )
        }
        var unknownTags = Set<UInt16>()
        for _ in 0..<Int.random(in: 0...3, using: &generator) {
            unknownTags.insert(UInt16.random(in: 0x0004...0x7FFF, using: &generator))
        }
        let unknown = unknownTags.sorted().map { tag in
            V2.UnknownRecord(tag: tag, value: generator.bytes(Int.random(in: 0...40, using: &generator)))
        }
        let isVault = kind == .vault
        return V2.Header(
            kind: kind,
            formatMinor: UInt16.random(in: 0...UInt16.max, using: &generator),
            vaultID: generator.bytes(16),
            keyEpoch: UInt32.random(in: 1...UInt32.max, using: &generator),
            keyID: generator.bytes(16),
            generation: UInt64.random(in: 0...UInt64.max, using: &generator),
            writerID: isVault ? generator.bytes(16) : nil,
            savedAtMilliseconds: Int64.random(in: Int64.min...Int64.max, using: &generator),
            features: features,
            payloadSalt: generator.bytes(32),
            keySlots: isVault ? randomSlots(&generator) : nil,
            parentWrite: isVault && Bool.random(using: &generator)
                ? V2.WriteIdentity(generation: UInt64.random(in: 0...UInt64.max, using: &generator), payloadSalt: generator.bytes(32))
                : nil,
            previousKeyID: isVault && Bool.random(using: &generator) ? generator.bytes(16) : nil,
            migratedFrom: isVault && Bool.random(using: &generator)
                ? V2.MigrationRecord(
                    v1WriteCounter: UInt64.random(in: 0...UInt64.max, using: &generator),
                    v1PackageDigest: generator.bytes(32),
                    migrationEpoch: UInt32.random(in: 0...UInt32.max, using: &generator)
                )
                : nil,
            slotsRemoved: isVault && Bool.random(using: &generator)
                ? V2.SlotsRemovedNote(
                    epoch: UInt32.random(in: 1...UInt32.max, using: &generator),
                    slotTypes: (0..<Int.random(in: 1...8, using: &generator)).map { _ in UInt8.random(in: 1...255, using: &generator) }
                )
                : nil,
            unknownRecords: unknown
        )
    }

    static func randomPasswordSlot(_ generator: inout V2SeededGenerator) -> V2.PasswordSlot {
        V2.PasswordSlot(
            kdf: V2.KDFParameters(
                opsLimit: UInt32.random(in: 0...UInt32.max, using: &generator),
                memoryKiB: UInt32.random(in: 0...UInt32.max, using: &generator)
            ),
            salt: generator.bytes(16),
            nonce: generator.bytes(12),
            commitment: generator.bytes(32),
            wrappedKey: generator.bytes(32),
            tag: generator.bytes(16)
        )
    }

    static func randomSlots(_ generator: inout V2SeededGenerator) -> V2.SlotList {
        let slots: [V2.KeySlot] = (0..<Int.random(in: 1...4, using: &generator)).map { _ in
            Bool.random(using: &generator)
                ? .password(randomPasswordSlot(&generator))
                : .unknown(type: UInt8.random(in: 2...255, using: &generator), body: generator.bytes(Int.random(in: 0...40, using: &generator)))
        }
        return V2.SlotList(slots: slots)
    }

    /// Header bytes plus a dummy nonce, empty ciphertext and tag: enough for `Container.parse`.
    static func framed(_ headerBytes: Data) -> Data {
        headerBytes + Data(count: V2.nonceLength + V2.tagLength)
    }

    @Test func headerEncodingIsBijective() throws {
        var generator = V2SeededGenerator(seed: 0x5EED_0001)
        var seen: [Data: V2.Header] = [:]
        for _ in 0..<3_000 {
            let header = Self.randomHeader(&generator)
            let bytes = try header.serialized()
            let parsed = try V2.Container.parse(Self.framed(bytes))
            #expect(try parsed.decodeHeaderBeforeAuthentication() == header)
            #expect(parsed.headerBytes == bytes)
            #expect(parsed.preamble.vaultID == header.vaultID)
            #expect(parsed.preamble.keyID == header.keyID)
            #expect(parsed.preamble.keyEpoch == header.keyEpoch)
            #expect(parsed.preamble.payloadSalt == header.payloadSalt)
            #expect(parsed.preamble.keySlots == header.keySlots)
            if let earlier = seen[bytes] {
                #expect(earlier == header, "two logical headers share one encoding")
            }
            seen[bytes] = header
        }
    }

    /// Two different logical headers never produce the same AAD: change any one field and the
    /// bytes change.
    @Test func everyFieldChangesTheAAD() throws {
        var generator = V2SeededGenerator(seed: 0x5EED_0002)
        for _ in 0..<500 {
            var header = Self.randomHeader(&generator)
            header.kind = .vault
            header.writerID = generator.bytes(16)
            header.keySlots = V2.SlotList(slots: [.password(Self.randomPasswordSlot(&generator))])
            let original = try header.serialized()
            var variants: [V2.Header] = []
            func variant(_ change: (inout V2.Header) -> Void) {
                var copy = header
                change(&copy)
                if copy != header { variants.append(copy) }
            }
            variant { $0.formatMinor &+= 1 }
            variant { $0.vaultID[Int.random(in: 0..<16, using: &generator)] ^= 1 }
            variant { $0.keyEpoch = $0.keyEpoch == UInt32.max ? 1 : $0.keyEpoch + 1 }
            variant { $0.keyID[0] ^= 0x80 }
            variant { $0.generation &+= 1 }
            variant { $0.writerID![15] ^= 1 }
            variant { $0.savedAtMilliseconds &+= 1 }
            variant { $0.payloadSalt[31] ^= 1 }
            func slot(_ change: (inout V2.PasswordSlot) -> Void) {
                variant { header in
                    guard case var .password(password) = header.keySlots!.slots[0] else { return }
                    change(&password)
                    header.keySlots!.slots[0] = .password(password)
                }
            }
            slot { $0.kdf.opsLimit &+= 1 }
            slot { $0.kdf.memoryKiB &+= 1 }
            slot { $0.salt[0] ^= 1 }
            slot { $0.nonce[0] ^= 1 }
            slot { $0.commitment[0] ^= 1 }
            slot { $0.wrappedKey[0] ^= 1 }
            slot { $0.tag[0] ^= 1 }
            variant { $0.keySlots!.slots.append(.unknown(type: 9, body: Data())) }
            variant { $0.slotsRemoved = $0.slotsRemoved == nil ? V2.SlotsRemovedNote(epoch: 1, slotTypes: [1]) : nil }
            variant { $0.parentWrite = $0.parentWrite == nil ? V2.WriteIdentity(generation: 0, payloadSalt: Data(count: 32)) : nil }
            variant { $0.previousKeyID = $0.previousKeyID == nil ? Data(count: 16) : nil }
            variant { $0.migratedFrom = $0.migratedFrom == nil ? V2.MigrationRecord(v1WriteCounter: 0, v1PackageDigest: Data(count: 32), migrationEpoch: 0) : nil }
            variant { $0.features = $0.features.isEmpty ? [V2.Feature(level: 0, name: "x", minimumAppVersion: "1")] : Array($0.features.dropLast()) }
            variant { $0.unknownRecords = $0.unknownRecords.isEmpty ? [V2.UnknownRecord(tag: 0x0100, value: Data())] : Array($0.unknownRecords.dropLast()) }
            for changed in variants {
                #expect(try changed.serialized() != original)
            }
        }
    }

    @Test func slotContextIsInjective() throws {
        var generator = V2SeededGenerator(seed: 0x5EED_0003)
        let label = V2.Label.slotContext.bytes + Data([0])
        var seen = Set<Data>()
        for _ in 0..<5_000 {
            let vaultID = generator.bytes(16)
            let epoch = UInt32.random(in: 1...UInt32.max, using: &generator)
            let keyID = generator.bytes(16)
            let index = Int.random(in: 0..<V2.maximumSlotCount, using: &generator)
            let kdf = V2.KDFParameters(
                opsLimit: UInt32.random(in: 0...UInt32.max, using: &generator),
                memoryKiB: UInt32.random(in: 0...UInt32.max, using: &generator)
            )
            let salt = generator.bytes(16)
            let aad = V2.slotContext(vaultID: vaultID, epoch: epoch, keyID: keyID, index: index, kdf: kdf, salt: salt)
            // Fixed layout: every input can be read back, so different inputs cannot collide.
            #expect(aad.count == label.count + 16 + 4 + 16 + 1 + 1 + 1 + 4 + 4 + 16)
            #expect(aad.prefix(label.count) == label)
            var rest = V2ByteReader(aad.dropFirst(label.count))
            #expect(try rest.read(count: 16) == vaultID)
            #expect(try rest.readUInt32() == epoch)
            #expect(try rest.read(count: 16) == keyID)
            #expect(try rest.readByte() == UInt8(index))
            #expect(try rest.readByte() == 1)
            #expect(try rest.readByte() == 1)
            #expect(try rest.readUInt32() == kdf.opsLimit)
            #expect(try rest.readUInt32() == kdf.memoryKiB)
            #expect(try rest.read(count: 16) == salt)
            #expect(seen.insert(aad).inserted)
        }
    }

    @Test func parserIsRobustOnRandomAndMutatedInput() throws {
        let vault = try V2Fixtures.makeVault()
        let seeds = [
            try V2Fixtures.sealedFile(vault),
            try V2Fixtures.sealedFile(vault, write: V2Fixtures.write(
                features: [V2.Feature(level: 1, name: "f", minimumAppVersion: "2")],
                preserved: [V2.UnknownRecord(tag: 0x0010, value: Data("x".utf8))]
            )),
            try V2.sealRollback(V2Fixtures.plaintext, write: V2.RollbackWrite(generation: 1, savedAtMilliseconds: 1), using: vault.key).bytes
        ]
        var generator = V2SeededGenerator(seed: 0x5EED_0004)
        let headerCap = V2.prefixLength + V2.headerLengthRange.upperBound
        let started = ContinuousClock.now
        var parsedCount = 0

        func check(_ input: Data) {
            var statistics = V2.ParseStatistics()
            do {
                let container = try V2.Container.parse(input, statistics: &statistics)
                parsedCount += 1
                // Anything accepted is canonical.
                #expect(container.serialized == input)
                if let header = try? container.decodeHeaderBeforeAuthentication() {
                    #expect((try? header.serialized()) == container.headerBytes)
                }
            } catch is VaultFormatV2Error {
            } catch {
                Issue.record("unexpected error \(error)")
            }
            // No copy larger than the header, and nothing copied twice beyond the AAD.
            #expect(statistics.largestCopy <= headerCap)
            #expect(statistics.totalCopied <= 2 * min(input.count, headerCap) + V2.nonceLength + V2.tagLength)
        }

        for _ in 0..<4_000 {
            // Random bytes behind a plausible prefix.
            var input = Bool.random(using: &generator) ? V2.vaultMagic : V2.rollbackMagic
            input.v2AppendBigEndian(UInt16(Int.random(in: 0...3, using: &generator)))
            input.v2AppendBigEndian(UInt16.random(in: 0...UInt16.max, using: &generator))
            input.v2AppendBigEndian(Bool.random(using: &generator)
                ? UInt32.random(in: 0...400, using: &generator)
                : UInt32.random(in: 0...UInt32.max, using: &generator))
            input.append(generator.bytes(Int.random(in: 0...600, using: &generator)))
            check(input)
            check(generator.bytes(Int.random(in: 0...64, using: &generator)))
        }

        for _ in 0..<12_000 {
            var input = seeds.randomElement(using: &generator)!
            switch Int.random(in: 0...4, using: &generator) {
            case 0:
                for _ in 0..<Int.random(in: 1...8, using: &generator) {
                    input[Int.random(in: 0..<input.count, using: &generator)] = UInt8.random(in: 0...255, using: &generator)
                }
            case 1:
                let at = Int.random(in: 0...input.count, using: &generator)
                input.insert(contentsOf: generator.bytes(Int.random(in: 1...16, using: &generator)), at: at)
            case 2:
                let at = Int.random(in: 0..<input.count, using: &generator)
                input.removeSubrange(at..<min(input.count, at + Int.random(in: 1...16, using: &generator)))
            case 3:
                // A length field set to something huge.
                let at = Int.random(in: 12..<min(input.count - 4, 300), using: &generator)
                input.replaceSubrange(at..<(at + 4), with: Data.v2BigEndian(UInt32.random(in: 0xFFFF_0000...UInt32.max, using: &generator)))
            default:
                // Splice a run of bytes from another file.
                let other = seeds.randomElement(using: &generator)!
                let from = Int.random(in: 0..<other.count, using: &generator)
                let run = other[from..<min(other.count, from + Int.random(in: 1...40, using: &generator))]
                let at = Int.random(in: 0..<input.count, using: &generator)
                input.replaceSubrange(at..<min(input.count, at + run.count), with: run)
            }
            check(input)
        }

        #expect(parsedCount > 0)
        #expect(ContinuousClock.now - started < .seconds(120))
    }
}
