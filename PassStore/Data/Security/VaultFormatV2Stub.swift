import Foundation

nonisolated extension VaultFormatV2 {
    /// # The stub in `vault.package`
    ///
    /// Once a vault is upgraded, `vault.package` holds this stub instead of data. It is a valid
    /// PassStore 1.x `PrimaryPackage`, so 1.x finds a vault, does not mistake the folder for an
    /// empty one, and does not overwrite it silently. Its `version` of 2 makes every 1.2–1.4 entry
    /// point refuse it before any cryptography with "This vault was created by a newer PassStore
    /// version. Update PassStore before opening it."
    ///
    /// JSON with sorted keys, no whitespace, dates as `JSONDecoder`'s default (seconds since
    /// 2001-01-01 as a number, written here as a whole number):
    ///
    ///     {"envelope":{"ciphertext":"","createdAt":<t>,"nonce":"","tag":"","version":2},
    ///      "metadata":{"biometricUnlockEnabled":true,"lastWriterID":"<install UUID>",
    ///        "updatedAt":<t>,"version":2,
    ///        "wrappedVaultKey":{"ciphertext":"","iterations":1,"kdfAlgorithm":"argon2id",
    ///                           "memoryLimit":8192,"nonce":"","salt":"","tag":""},
    ///        "writeCounter":4503599627370496},
    ///      "notice":"This vault was upgraded to the PassStore 2 format. …",
    ///      "upgradedTo":{"file":"vault.v2","format":2,"vaultID":"<32 lowercase hex>"}}
    ///
    /// - The counter, 2⁵², never equals a real 1.x counter, and 1.x's `max(…) + 1` cannot
    ///   overflow on it.
    /// - `biometricUnlockEnabled: true` makes 1.4.x's automatic Touch ID attempt stop at the
    ///   same version check, so the message appears without typing a password.
    /// - It carries no secret: the only variable values are the vaultID and the writer's install
    ///   UUID (both already in the clear in `vault.v2`) and a date.
    ///
    /// `decode` recognises a stub by `upgradedTo` and the two `version: 2` fields; it does not
    /// require the rest to be byte-identical.
    nonisolated struct Stub: Equatable, Sendable {
        static let fileName = "vault.package"
        static let dataFileName = "vault.v2"
        static let writeCounter = 1 << 52
        static let maximumLength = 64 * 1_024
        static let notice = "This vault was upgraded to the PassStore 2 format. Its data is in vault.v2. Open it with PassStore 2.0 or later."

        let vaultID: Data
        let writerID: UUID
        /// Whole seconds.
        let savedAt: Date

        init(vaultID: Data, writerID: UUID, savedAt: Date) {
            self.vaultID = vaultID
            self.writerID = writerID
            self.savedAt = Date(timeIntervalSinceReferenceDate: savedAt.timeIntervalSinceReferenceDate.rounded(.down))
        }

        func encoded() throws -> Data {
            guard vaultID.count == VaultFormatV2.identifierLength else { throw VaultFormatV2Error.invalidArgument }
            let package = StubPackage(
                envelope: .init(ciphertext: "", createdAt: savedAt, nonce: "", tag: "", version: 2),
                metadata: .init(
                    biometricUnlockEnabled: true,
                    lastWriterID: writerID.uuidString,
                    updatedAt: savedAt,
                    version: 2,
                    writeCounter: Self.writeCounter,
                    wrappedVaultKey: .init(
                        ciphertext: "",
                        iterations: 1,
                        kdfAlgorithm: "argon2id",
                        memoryLimit: 8_192,
                        nonce: "",
                        salt: "",
                        tag: ""
                    )
                ),
                notice: Self.notice,
                upgradedTo: .init(file: Self.dataFileName, format: 2, vaultID: vaultID.v2LowercaseHex)
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            return try encoder.encode(package)
        }

        /// The stub in `data`, or nil if `data` is anything else (a v1 vault, garbage).
        static func decode(_ data: Data) -> Stub? {
            guard data.count <= maximumLength,
                  let package = try? JSONDecoder().decode(StubPackage.self, from: data),
                  package.metadata.version == 2,
                  package.envelope.version == 2,
                  package.upgradedTo.format == 2,
                  package.upgradedTo.file == dataFileName,
                  let vaultID = Data(v2LowercaseHex: package.upgradedTo.vaultID),
                  vaultID.count == VaultFormatV2.identifierLength,
                  let writerID = UUID(uuidString: package.metadata.lastWriterID) else {
                return nil
            }
            return Stub(vaultID: vaultID, writerID: writerID, savedAt: package.metadata.updatedAt)
        }
    }

    private nonisolated struct StubPackage: Codable {
        nonisolated struct Envelope: Codable {
            let ciphertext: String
            let createdAt: Date
            let nonce: String
            let tag: String
            let version: Int
        }

        nonisolated struct WrappedKey: Codable {
            let ciphertext: String
            let iterations: Int
            let kdfAlgorithm: String
            let memoryLimit: Int
            let nonce: String
            let salt: String
            let tag: String
        }

        nonisolated struct Metadata: Codable {
            let biometricUnlockEnabled: Bool
            let lastWriterID: String
            let updatedAt: Date
            let version: Int
            let writeCounter: Int
            let wrappedVaultKey: WrappedKey
        }

        nonisolated struct UpgradedTo: Codable {
            let file: String
            let format: Int
            let vaultID: String
        }

        let envelope: Envelope
        let metadata: Metadata
        let notice: String
        let upgradedTo: UpgradedTo
    }
}

nonisolated extension Data {
    var v2LowercaseHex: String {
        let digits = Array("0123456789abcdef".utf8)
        var characters: [UInt8] = []
        characters.reserveCapacity(count * 2)
        for byte in self {
            characters.append(digits[Int(byte >> 4)])
            characters.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: characters, as: UTF8.self)
    }

    /// Strict lowercase hex: even length, `[0-9a-f]` only.
    init?(v2LowercaseHex text: String) {
        let bytes = Array(text.utf8)
        guard bytes.count % 2 == 0 else { return nil }
        func value(_ byte: UInt8) -> UInt8? {
            switch byte {
            case 0x30...0x39: byte - 0x30
            case 0x61...0x66: byte - 0x61 + 10
            default: nil
            }
        }
        var data = Data(capacity: bytes.count / 2)
        var index = 0
        while index < bytes.count {
            guard let high = value(bytes[index]), let low = value(bytes[index + 1]) else { return nil }
            data.append(high << 4 | low)
            index += 2
        }
        self = data
    }
}
