import Foundation
@testable import SSHAgentCore
import Testing

/// `bcrypt_pbkdf` against known answers from three independent sources.
@Suite("bcrypt_pbkdf")
struct BcryptPBKDFTests {
    struct Vector: Sendable, CustomTestStringConvertible {
        let password: String
        let salt: String
        let rounds: UInt32
        let key: String
        var testDescription: String { "rounds \(rounds), \(key.count / 2)-byte key" }
    }

    static func derive(password: [UInt8], salt: [UInt8], rounds: UInt32, keyLength: Int) throws(BcryptPBKDFError) -> [UInt8] {
        let derived = password.withUnsafeBytes { secret in
            salt.withUnsafeBytes { saltBytes in
                Result { () throws(BcryptPBKDFError) in
                    try BcryptPBKDF.deriveKey(passphrase: secret, salt: saltBytes, rounds: rounds, keyLength: keyLength)
                }
            }
        }
        return try derived.get().copyBytes()
    }

    static func check(_ vector: Vector) throws {
        let expected = Hex.bytes(vector.key)
        let key = try derive(password: Hex.bytes(vector.password), salt: Hex.bytes(vector.salt), rounds: vector.rounds, keyLength: expected.count)
        #expect(Hex.string(key) == vector.key)
    }

    @Test(arguments: openBSD) func openBSDRegressionVectors(_ vector: Vector) throws { try Self.check(vector) }
    @Test(arguments: go) func goVectors(_ vector: Vector) throws { try Self.check(vector) }
    @Test(arguments: pyca) func pycaCrossCheckVectors(_ vector: Vector) throws { try Self.check(vector) }

    /// `bcrypt_hash` alone, against Go's vector.
    @Test func bcryptHashVector() {
        let pass = (0..<64).map { UInt8($0) }
        let salt = (64..<128).map { UInt8($0) }
        var output = [UInt8](repeating: 0, count: 32)
        pass.withUnsafeBytes { passBytes in
            salt.withUnsafeBytes { saltBytes in
                output.withUnsafeMutableBytes { BcryptPBKDF.bcryptHash(sha2Pass: passBytes, sha2Salt: saltBytes, into: $0) }
            }
        }
        #expect(Hex.string(output) == Self.goBcryptHash)
    }

    /// Shorter outputs are not prefixes of longer ones (the stride interleaving), and the key
    /// is exactly as long as asked: OpenBSD's regress test checks an 88-byte key does not write
    /// past its end; here the result's length is the request's.
    @Test func strideMakesLengthsIndependent() throws {
        let password = Array("password".utf8)
        let salt = Array("salt".utf8)
        let long = try Self.derive(password: password, salt: salt, rounds: 4, keyLength: 88)
        #expect(long.count == 88)
        let short = try Self.derive(password: password, salt: salt, rounds: 4, keyLength: 32)
        #expect(Hex.string(short) == Self.openBSD[0].key)
        #expect(Array(long.prefix(32)) != short)
        // With a stride of 3, block 1 lands at bytes 0, 3, 6, …: those of an 88-byte key
        // equal the first 30 of block 1, i.e. of the 32-byte key's single block.
        #expect(stride(from: 0, to: 88, by: 3).map { long[$0] } == Array(short.prefix(30)))
    }

    /// The parameters OpenBSD's `bcrypt_pbkdf` refuses are refused here.
    @Test func invalidParametersAreRefused() {
        let password = Array("password".utf8)
        let salt = Array("salt".utf8)
        for (password, salt, rounds, length) in [
            (password, salt, UInt32(0), 32),
            ([], salt, 1, 32),
            (password, [], 1, 32),
            (password, salt, 1, 0),
            (password, salt, 1, BcryptPBKDF.maximumKeyLength + 1),
            (password, [UInt8](repeating: 1, count: BcryptPBKDF.maximumSaltLength + 1), 1, 32),
        ] as [([UInt8], [UInt8], UInt32, Int)] {
            #expect(throws: BcryptPBKDFError.invalidParameters) {
                try Self.derive(password: password, salt: salt, rounds: rounds, keyLength: length)
            }
        }
        #expect(throws: Never.self) { try Self.derive(password: password, salt: salt, rounds: 1, keyLength: BcryptPBKDF.maximumKeyLength) }
    }

    /// Cancellation is polled before every `bcrypt_hash`.
    @Test func cancellationStopsTheDerivation() {
        var polls = 0
        let password = Array("password".utf8)
        let salt = Array("salt".utf8)
        let result = password.withUnsafeBytes { secret in
            salt.withUnsafeBytes { saltBytes in
                Result { () throws(BcryptPBKDFError) in
                    try BcryptPBKDF.deriveKey(passphrase: secret, salt: saltBytes, rounds: 1_000_000, keyLength: 48) {
                        polls += 1
                        return polls > 3
                    }
                }
            }
        }
        #expect(throws: BcryptPBKDFError.cancelled) { try result.get() }
        #expect(polls == 4)
    }

    /// OpenBSD `regress/lib/libutil/bcrypt_pbkdf/bcrypt_pbkdf_test.c` (rev 1.7), every entry,
    /// transcribed by a script. Lengths are explicit there and are what count: some entries
    /// include the C string's terminating NUL, others stop inside the visible string.
    static let openBSD: [Vector] = [
        Vector(password: "70617373776f7264", salt: "73616c74", rounds: 4, key: "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9"),
        Vector(password: "70617373776f7264", salt: "00", rounds: 4, key: "c12b566235eee04c212598970a579a67"),
        Vector(password: "00", salt: "73616c74", rounds: 4, key: "6051be18c2f4f82cbf0efee5471b4bb9"),
        Vector(password: "70617373776f726400", salt: "73616c7400", rounds: 4, key: "7410e44cf4fa07bfaac8a928b1727fac001375e7bf7384370f48efd121743050"),
        Vector(password: "7061737300776f72", salt: "7361006c", rounds: 4, key: "c2bffd9db38f6569efef4372f4de83c0"),
        Vector(password: "7061737300776f7264", salt: "7361006c74", rounds: 4, key: "4ba4ac3925c0e8d7f0cdb6bb1684a56f"),
        Vector(password: "70617373776f7264", salt: "73616c74", rounds: 8, key: "e1367ec5151a33faac4cc1c144cd23fa15d5548493ecc99b9b5d9c0d3b27bec76227ea66088b849b20ab7aa478010246e74bba51723fefa9f9474d6508845e8d"),
        Vector(password: "70617373776f7264", salt: "73616c74", rounds: 42, key: "833cf0dcf56db65608e8f0dc0ce882bd"),
        Vector(password: "4c6f72656d20697073756d20646f6c6f722073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c69742c2073656420646f20656975736d6f642074656d706f7220696e6369646964756e74207574206c61626f726520657420646f6c6f7265206d61676e6120616c697175612e20557420656e696d206164206d696e696d2076656e69616d2c2071756973206e6f737472756420657865726369746174696f6e20756c6c616d636f206c61626f726973206e69736920757420616c697175697020657820656120636f6d6d6f646f20636f6e7365717561742e2044756973206175746520697275726520646f6c6f7220696e20726570726568656e646572697420696e20766f6c7570746174652076656c697420657373652063696c6c756d20646f6c6f726520657520667567696174206e756c6c612070617269617475722e204578636570746575722073696e74206f6363616563617420637570696461746174206e6f6e2070726f6964656e742c2073756e7420696e2063756c706120717569206f666669636961206465736572756e74206d6f6c6c697420616e696d20696420657374206c61626f72756d2e", salt: "73616c697300", rounds: 8, key: "10978b07253df57f71a162eb0e8ad30a"),
        Vector(password: "0db3ac94b3ee53284f4a22893b3c24ae", salt: "3a62f0f0dbcef823cfcc854856ea1028", rounds: 8, key: "204438175eee7ce136c91b49a67923ff"),
        Vector(password: "0db3ac94b3ee53284f4a22893b3c24ae", salt: "3a62f0f0dbcef823cfcc854856ea1028", rounds: 8, key: "2054b9fff34e3721440334746828e9ed38de4b72e0a69adc170a13b5e8d646385ea4034ae6d26600ee2332c5ed40ad557c86e3403fbb30e4e1dc1ae06b99a071368f518d2c426651c9e7e437fd6c915b1bbfc3a4cea71491490ea7afb7dd0290a678a4f441128db1792eab2776b21eb4238e0715add4127dff44e4b3e4cc4c4f9970083f3f74bd698873fdf648844f75c9bf7f9e0c4d9e5d89a7783997492966616707611cb901de31a19726b6e08c3a8001661f2d5c9dcc33b4aa072f90dd0b3f548d5eeba4211397e2fb062e526e1d68f46a4ce256185b4badc2685fbe78e1c7657b59f83ab9ab80cf9318d6add1f5933f12d6f36182c8e8115f68030a1244"),
    ]

    /// golang.org/x/crypto `ssh/internal/bcrypt_pbkdf/bcrypt_pbkdf_test.go` ("generated by the
    /// reference implementation from OpenBSD"), every entry.
    static let go: [Vector] = [
        Vector(password: "70617373776f7264", salt: "73616c74", rounds: 12, key: "1ae42c05d487bc02f64921a4ebe4ea93bcacfe135fda99974c06b7b01fae149a"),
        Vector(password: "70617373776f7264790050415353574f524400", salt: "73616c74790053414c5400", rounds: 3, key: "7f310bd3e78c3280c59ce4595211a2928e8d4ec744c1ed2efc9f764e3388e0ad"),
        Vector(password: "d181d0b5d0bad180d0b5d182d0bdd0bed0b520d181d0bbd0bed0b2d0be", salt: "d0bfd0bed181d0bed0bbd0b8d182d18c20d0bdd0b5d0bcd0bdd0bed0b6d0bad0be", rounds: 8, key: "8df43fc6fe131fc47f0c9e39224bd94c70b6fcc8ee8135faddf61156e6cb2733ea765f315a3e1e4afc35bf8687d189254c1e05a6fe80c0617f9183d67260d6a115c6c94e3603e2303fbb43a76a64523ffda686b1d4518543"),
    ]

    /// The same file's `TestBcryptHash`: pass = 0…63, salt = 64…127.
    static let goBcryptHash = "87904870eef9deddf8e7611a140106e6aaf1a363d9a2c504db356443721eb555"

    /// Computed with pyca/bcrypt 5.1.0's `bcrypt.kdf` (an implementation independent of the
    /// OpenBSD C code) for the key lengths OpenSSH derives (16 + 16, 24 + 16, 32 + 16, 16 + 12,
    /// 32 + 12) and for edge lengths, salts and passphrases. pyca caps keys at 512 bytes.
    static let pyca: [Vector] = [
        // aes256-ctr default
        Vector(password: "746573742d6f6e6c792d70617373706872617365", salt: "e8bc163c82eee18733288c7d4ac636db", rounds: 24, key: "281c09139838c7494397570c20b1018a1c06ca52e110b97ba4ca21b68c3f74ad31404ac00d5616844855d9488b13f43c"),
        // aes256-ctr old default
        Vector(password: "746573742d6f6e6c792d70617373706872617365", salt: "ad328846aa18b32a335816374511cac1", rounds: 16, key: "06d61cb32e6d5df5dcef14e5148a7720a1a1eea28567bdbffcd3dc102a4a932981e2c815ec2867c38915d3a814060615"),
        // aes128-ctr/cbc
        Vector(password: "78", salt: "41242b9fae56fad4e6e77dfe33cb18d1", rounds: 1, key: "fef46a0958463c7ad9127a8c81d22168be4666fb32ebfff4655646c43cb4ed85"),
        // aes192-ctr/cbc
        Vector(password: "20", salt: "5b840157e7e86aef3b3fd0fc24f3add3", rounds: 2, key: "81cb9a6f32423916711da3dec2df56cc62eef2078aaac784ce602e66c6e24004527a73cba92c8faf"),
        // aes128-gcm
        Vector(password: "70c3a4737377c3b672642dd182d0b5d181d1822df09f9491", salt: "3b96fc064fa874a80a132bda60bebf54", rounds: 3, key: "12e19a636701744a6257e85beca991b3725f941e4789dbb6bd6f1f8c"),
        // aes256-gcm
        Vector(password: "70c3a4737377c3b672642dd182d0b5d181d1822df09f9491", salt: "71e7690959239ca065841eba3ebb2810", rounds: 5, key: "1aff2306b76ebc7bd393947c5fdf20ee07d01b8a6af1022a1d4312332cde275ed12c8615f5cdfbbf80880409"),
        // one byte
        Vector(password: "70", salt: "13", rounds: 1, key: "65"),
        // 33 bytes
        Vector(password: "70617373706872617365", salt: "1cb7637b6957ac5d6f6cdec745554afd", rounds: 2, key: "27a1667f6f55c65ee638cf4d06a6e3db5b78ba1801d85143cd6ac29e9ea6f3e94a"),
        // 512 bytes (pyca maximum)
        Vector(password: "70617373706872617365", salt: "e72d310dbb213f4c2e34da28935b3890", rounds: 1, key: "70e164b7cc57f0a23fa5a4d23659852fc809c5d2db98b41e83a395ba60699e7e7e659c7698e3cdecd44853e768460338fe96fc40d153743f50313984dd67be41764cee342e0d89b2d3562788ed324bd0b92087bd39e815047a35a23cbf5835192df703eeccc28808bd07e9f11a005e7bb9ec1b8a4260df1b4168083b7a3adee23ea5839a6096cf318f3e2c205b7aa79579adcc70dfed8f3589bc86529480173f29e0ac112cfc927ea0a2c55e8ef16e21816521a54399699ecdf9779c48ae9a8f8923a4db2d5e788c0e4279281ca5068bb44ec6bdc6099337e795ee04e5e37737ead6dd1e95681aa57980939f5197d7b967a1d59bc88e98b87bc09dc05eb5dd5c1830e0a893e04bbc57c52461c899a8799e9bb3dc1df5f97e1c6d443f5bf2d5ad24e0899141864ed8b0339d3c2b09fb71d8056c9c83cd5281b17ed29cc183fae0a24c5006313c5964f81e342eab963db1fd994e795a32b6d32521029515e475983261a3b8aa0e554f99a05dd00934fcfb7858456bb18a0aba2d7a3e4c5f200b93f33545e8d610f5257d1d8b5da8bb119655e5050001fd7b96429bf30825cb4a5b6afc20957607b979ecdac64447671d9964fc8b05e317482a401d9768aa8036d0586860d4eb172e8095344f85e88b865471fd3c619ea619bd363b5a99da61fe1a9c194e0295d0bee33c2d361d529b0361fa84e058357428e20ac86bfc96c09985"),
        // long salt
        Vector(password: "70617373706872617365", salt: "d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0d34beeb70cddcc1f973ab468a4f7467557065a2fc1b9c118e728035b25d38af0", rounds: 1, key: "15cda397da789b444e4764e51ba527c2101f64343e25dfde5e0926f0b42464f055d0e6b4296c60027385cc84cdb8c8a9"),
        // 100 rounds
        Vector(password: "746573742d6f6e6c79", salt: "568db421693629b25e9eb5597365e4e8", rounds: 100, key: "277540b09168030afcc0769e642bfa0b946d63ec62cbff7c413ba63ec0f878bbdea74aaf1eab5cdf8c1ff77766e8ce40"),
    ]
}
