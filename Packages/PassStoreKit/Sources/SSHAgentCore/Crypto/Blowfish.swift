import Darwin

/// Blowfish (Schneier, 1993) with the "expensive key schedule" (Eksblowfish) operations that
/// bcrypt and `bcrypt_pbkdf` use, written after OpenBSD's `blf.c`.
///
/// This exists only for `BcryptPBKDF`: it is not a general-purpose cipher API (ECB on single
/// blocks, no modes). The state is 18 + 4 × 256 words in one allocation, zeroed with `memset_s`
/// on release because it is derived from the passphrase. Hot paths use raw pointers so debug
/// builds are not dominated by bounds checks.
final class Blowfish {
    static let pCount = 18
    static let sBoxWords = 256
    static let stateWords = pCount + 4 * sBoxWords

    /// `P[0..<18]` followed by `S0`, `S1`, `S2`, `S3`.
    private let state: UnsafeMutablePointer<UInt32>

    /// The initial state: the digits of pi (`Blowfish_initstate`).
    init() {
        state = .allocate(capacity: Self.stateWords)
        BlowfishTables.p.withUnsafeBufferPointer { state.initialize(from: $0.baseAddress!, count: Self.pCount) }
        for (box, table) in [BlowfishTables.s0, BlowfishTables.s1, BlowfishTables.s2, BlowfishTables.s3].enumerated() {
            table.withUnsafeBufferPointer {
                (state + Self.pCount + box * Self.sBoxWords).initialize(from: $0.baseAddress!, count: Self.sBoxWords)
            }
        }
    }

    /// Standard Blowfish keyed with `key` (1 to 72 bytes are meaningful; `blf_key`).
    convenience init(key: UnsafeRawBufferPointer) {
        self.init()
        expand0State(key: key)
    }

    deinit {
        _ = memset_s(state, Self.stateWords * 4, 0, Self.stateWords * 4)
        state.deallocate()
    }

    // MARK: - Block operation

    @inline(__always)
    private static func feistel(_ s: UnsafeMutablePointer<UInt32>, _ x: UInt32) -> UInt32 {
        let a = s[Int(truncatingIfNeeded: x >> 24)]
        let b = s[256 + Int(truncatingIfNeeded: (x >> 16) & 0xff)]
        let c = s[512 + Int(truncatingIfNeeded: (x >> 8) & 0xff)]
        let d = s[768 + Int(truncatingIfNeeded: x & 0xff)]
        return ((a &+ b) ^ c) &+ d
    }

    /// Encrypts one 64-bit block held as two big-endian words (`Blowfish_encipher`).
    @inline(__always)
    func encrypt(_ left: inout UInt32, _ right: inout UInt32) {
        let p = state
        let s = state + Self.pCount
        var l = left ^ p[0]
        var r = right
        var round = 1
        while round < 17 {
            r ^= Self.feistel(s, l) ^ p[round]
            l ^= Self.feistel(s, r) ^ p[round + 1]
            round += 2
        }
        left = r ^ p[17]
        right = l
    }

    /// Encrypts an 8-byte block (big-endian words), for the published ECB vectors.
    func encryptBlock(_ block: [UInt8]) -> [UInt8] {
        precondition(block.count == 8)
        var left = UInt32(block[0]) << 24 | UInt32(block[1]) << 16 | UInt32(block[2]) << 8 | UInt32(block[3])
        var right = UInt32(block[4]) << 24 | UInt32(block[5]) << 16 | UInt32(block[6]) << 8 | UInt32(block[7])
        encrypt(&left, &right)
        return [left, right].flatMap { [UInt8(truncatingIfNeeded: $0 >> 24), UInt8(truncatingIfNeeded: $0 >> 16),
                                        UInt8(truncatingIfNeeded: $0 >> 8), UInt8(truncatingIfNeeded: $0)] }
    }

    // MARK: - Key schedule

    /// The next big-endian word of `bytes` read cyclically from `index` (`Blowfish_stream2word`).
    @inline(__always)
    private static func streamWord(_ bytes: UnsafeRawBufferPointer, _ index: inout Int) -> UInt32 {
        var word: UInt32 = 0
        for _ in 0..<4 {
            if index >= bytes.count { index = 0 }
            word = word << 8 | UInt32(bytes[index])
            index += 1
        }
        return word
    }

    /// XORs the key stream into P, then replaces P and every S-box entry with the chained
    /// encryption of the data stream (`Blowfish_expandstate`, `data` = salt).
    func expandState(data: UnsafeRawBufferPointer, key: UnsafeRawBufferPointer) {
        precondition(!data.isEmpty && !key.isEmpty)
        xorKeyIntoP(key)
        var index = 0
        var left: UInt32 = 0
        var right: UInt32 = 0
        var position = 0
        while position < Self.stateWords {
            left ^= Self.streamWord(data, &index)
            right ^= Self.streamWord(data, &index)
            encrypt(&left, &right)
            state[position] = left
            state[position + 1] = right
            position += 2
        }
    }

    /// The same without a data stream: the chain starts from zero (`Blowfish_expand0state`).
    func expand0State(key: UnsafeRawBufferPointer) {
        precondition(!key.isEmpty)
        xorKeyIntoP(key)
        var left: UInt32 = 0
        var right: UInt32 = 0
        var position = 0
        while position < Self.stateWords {
            encrypt(&left, &right)
            state[position] = left
            state[position + 1] = right
            position += 2
        }
    }

    private func xorKeyIntoP(_ key: UnsafeRawBufferPointer) {
        var index = 0
        for i in 0..<Self.pCount {
            state[i] ^= Self.streamWord(key, &index)
        }
    }
}
