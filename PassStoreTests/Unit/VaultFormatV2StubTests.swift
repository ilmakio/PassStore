import Foundation
import Testing
@testable import PassStore

/// The `vault.package` stub, checked against the real v1 types and code paths on `main`, which
/// are what PassStore 1.4.x runs: `FileEncryptedVaultStore` (and its private `PrimaryPackage`),
/// `VaultMetadata`, `VaultEnvelope`, `VaultCryptoService` and `VaultSessionManager`.
@MainActor
struct VaultFormatV2StubTests {
    typealias V2 = VaultFormatV2

    private static func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("passstore-v2-stub-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func stub(vaultID: Data = Data((0..<16).map { UInt8($0) })) -> V2.Stub {
        V2.Stub(
            vaultID: vaultID,
            writerID: V2Fixtures.writerA,
            savedAt: Date(timeIntervalSinceReferenceDate: 786_000_000.75)
        )
    }

    private static func directoryHoldingStub(_ stub: V2.Stub) throws -> URL {
        let directory = try temporaryDirectory()
        try stub.encoded().write(to: directory.appendingPathComponent(V2.Stub.fileName))
        return directory
    }

    @Test func stubRoundTrips() throws {
        let stub = Self.stub()
        #expect(stub.savedAt.timeIntervalSinceReferenceDate == 786_000_000)
        #expect(V2.Stub.decode(try stub.encoded()) == stub)
        #expect(try stub.encoded() == stub.encoded())
    }

    @Test func decodeRecognisesOnlyTheStub() throws {
        let valid = try JSONSerialization.jsonObject(with: Self.stub().encoded()) as! [String: Any]
        func mutated(_ change: (inout [String: Any]) -> Void) throws -> Data {
            var object = valid
            change(&object)
            return try JSONSerialization.data(withJSONObject: object)
        }
        #expect(V2.Stub.decode(Data()) == nil)
        #expect(V2.Stub.decode(Data("not json".utf8)) == nil)
        #expect(V2.Stub.decode(try mutated { $0["upgradedTo"] = nil }) == nil)
        #expect(V2.Stub.decode(try mutated { object in
            var metadata = object["metadata"] as! [String: Any]
            metadata["version"] = 1
            object["metadata"] = metadata
        }) == nil)
        #expect(V2.Stub.decode(try mutated { object in
            var upgradedTo = object["upgradedTo"] as! [String: Any]
            upgradedTo["vaultID"] = "000102030405060708090A0B0C0D0E0F"
            object["upgradedTo"] = upgradedTo
        }) == nil)
        #expect(V2.Stub.decode(try mutated { object in
            var upgradedTo = object["upgradedTo"] as! [String: Any]
            upgradedTo["format"] = 3
            object["upgradedTo"] = upgradedTo
        }) == nil)
        var padded = try Self.stub().encoded()
        padded.append(Data(repeating: 0x20, count: V2.Stub.maximumLength))
        #expect(V2.Stub.decode(padded) == nil)
    }

    @Test func aV1PackageIsNotAStub() throws {
        let directory = try Self.temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: directory) }
        let store = FileEncryptedVaultStore(baseDirectory: directory)
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        let key = crypto.generateVaultKey()
        try store.save(
            metadata: VaultMetadata(
                version: 1,
                wrappedVaultKey: try crypto.wrapVaultKey(key, password: V2Fixtures.password),
                biometricUnlockEnabled: false,
                updatedAt: .now
            ),
            envelope: try crypto.encryptVault(.empty, using: key)
        )
        let package = try Data(contentsOf: directory.appendingPathComponent("vault.package"))
        #expect(V2.Stub.decode(package) == nil)
    }

    @Test func theV1StoreReadsTheStubAsAVersionTwoVault() throws {
        let stub = Self.stub()
        let directory = try Self.directoryHoldingStub(stub)
        defer { try? FileManager.default.removeItem(at: directory) }

        let store = FileEncryptedVaultStore(baseDirectory: directory)
        #expect(store.hasVault())
        let metadata = try store.loadMetadata()
        #expect(metadata.version == 2)
        #expect(metadata.writeCounter == 1 << 52)
        #expect(metadata.writeCounter + 1 > metadata.writeCounter)
        #expect(metadata.biometricUnlockEnabled)
        #expect(metadata.lastWriterID == V2Fixtures.writerA.uuidString)
        #expect(metadata.updatedAt == stub.savedAt)
        #expect(metadata.wrappedVaultKey.kdfAlgorithm == "argon2id")
        let envelope = try store.loadEnvelope()
        #expect(envelope.version == 2)
        #expect(envelope.createdAt == stub.savedAt)

        // The version check comes before any cryptography.
        let crypto = VaultCryptoService(defaultIterations: 20_000, defaultOpsLimit: 1, defaultMemLimit: 8_192)
        #expect(throws: VaultCryptoError.unsupportedVaultVersion) {
            try crypto.decryptVault(envelope, using: Data(count: 32))
        }
    }

    /// The format 1 code still reads the stub as a version 2 package (what PassStore 1.x refuses
    /// with "created by a newer PassStore version"). The session, which now reads format 2,
    /// reports a stub without `vault.v2` as P5 (design §7.3) instead.
    @Test func aStubWithoutItsDataFileIsRefusedAndNothingIsWritten() throws {
        let directory = try Self.directoryHoldingStub(Self.stub())
        defer { try? FileManager.default.removeItem(at: directory) }
        let suite = "VaultFormatV2StubTests-\(UUID().uuidString)"
        let container = AppContainer(
            inMemory: true,
            defaults: UserDefaults(suiteName: suite)!,
            keyStore: InMemoryVaultKeyStore(isBiometricHardwareAvailable: false),
            encryptedVaultStore: FileEncryptedVaultStore(baseDirectory: directory),
            locationStore: VaultLocationStore(
                defaults: UserDefaults(suiteName: suite + "-location")!,
                defaultDirectory: directory,
                makeBookmark: { Data($0.path.utf8) },
                resolveBookmark: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                beginAccess: { _ in true },
                endAccess: { _ in }
            )
        )
        #expect(try FileEncryptedVaultStore(baseDirectory: directory).loadMetadata().version == 2)
        let session = container.sessionManager
        // A vault is there (not the setup screen), and it does not open.
        #expect(session.lockState == .locked)
        #expect(!session.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.lockState == .locked)
        #expect(session.lastErrorMessage == VaultCryptoError.vaultDataFileMissing.errorDescription)
        // It is not counted as a wrong password: a second try gives the same message, not a
        // lockout.
        #expect(!session.unlockWithPasswordSynchronously(V2Fixtures.password))
        #expect(session.lastErrorMessage == VaultCryptoError.vaultDataFileMissing.errorDescription)
        // Nothing was written.
        let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        #expect(names == [V2.Stub.fileName])
    }

    @Test func theStubCarriesNoSecret() throws {
        let vault = try V2Fixtures.makeVault()
        let stub = V2.Stub(vaultID: vault.key.vaultID, writerID: V2Fixtures.writerB, savedAt: .now)
        let json = String(decoding: try stub.encoded(), as: UTF8.self)

        let material = try vault.key.withUnsafeKeyMaterial { Data($0) }
        for secretish in [material, vault.key.keyID, vault.provenSlot.salt, vault.provenSlot.commitment, vault.provenSlot.wrappedKey, vault.provenSlot.tag] {
            #expect(!json.contains(secretish.v2LowercaseHex))
            #expect(!json.contains(secretish.base64EncodedString()))
        }

        // Every string value is empty or one of the three public values; every number is a
        // constant or the date.
        let object = try JSONSerialization.jsonObject(with: try stub.encoded())
        var strings: [String] = []
        var numbers: [Double] = []
        func collect(_ value: Any) {
            switch value {
            case let dictionary as [String: Any]: dictionary.values.forEach(collect)
            case let array as [Any]: array.forEach(collect)
            case let string as String: strings.append(string)
            case let number as NSNumber: numbers.append(number.doubleValue)
            default: break
            }
        }
        collect(object)
        let allowedStrings: Set<String> = [
            "", "argon2id", "vault.v2", V2.Stub.notice,
            vault.key.vaultID.v2LowercaseHex, V2Fixtures.writerB.uuidString
        ]
        #expect(strings.allSatisfy(allowedStrings.contains))
        let allowedNumbers: Set<Double> = [
            0, 1, 2, 8_192, Double(V2.Stub.writeCounter), stub.savedAt.timeIntervalSinceReferenceDate
        ]
        #expect(numbers.allSatisfy(allowedNumbers.contains))
    }
}
