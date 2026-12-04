/// The minimum of unsigned big-integer arithmetic needed to check an imported RSA key and to
/// derive the CRT exponents Security wants: multiply, reduce, compare, subtract one.
///
/// It runs once per key import, on the user's own key. It is not constant-time, which is
/// acceptable there; it is never used while signing. Limbs are 32-bit, least significant first.
struct BigUInt: Equatable {
    private(set) var limbs: [UInt32]

    init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    /// From a big-endian magnitude.
    init(bigEndian bytes: some Collection<UInt8>) {
        var limbs = [UInt32](repeating: 0, count: (bytes.count + 3) / 4)
        for (offset, byte) in bytes.reversed().enumerated() {
            limbs[offset / 4] |= UInt32(byte) << (UInt32(offset % 4) * 8)
        }
        self.init(limbs: limbs)
    }

    static let one = BigUInt(limbs: [1])

    var isZero: Bool { limbs.isEmpty }

    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    var isOdd: Bool { (limbs.first ?? 0) & 1 == 1 }

    /// Minimal big-endian magnitude; zero is empty.
    var bigEndianBytes: [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(limbs.count * 4)
        for limb in limbs.reversed() {
            bytes.append(UInt8(truncatingIfNeeded: limb >> 24))
            bytes.append(UInt8(truncatingIfNeeded: limb >> 16))
            bytes.append(UInt8(truncatingIfNeeded: limb >> 8))
            bytes.append(UInt8(truncatingIfNeeded: limb))
        }
        if let first = bytes.firstIndex(where: { $0 != 0 }) {
            bytes.removeFirst(first)
        } else {
            bytes.removeAll()
        }
        return bytes
    }

    private mutating func normalize() {
        while limbs.last == 0 { limbs.removeLast() }
    }

    /// Overwrites the limbs before releasing them.
    mutating func wipe() {
        for index in limbs.indices { limbs[index] = 0 }
        limbs.removeAll()
    }

    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        compare(lhs.limbs, rhs.limbs) < 0
    }

    private static func compare(_ lhs: [UInt32], _ rhs: [UInt32]) -> Int {
        if lhs.count != rhs.count { return lhs.count < rhs.count ? -1 : 1 }
        for index in lhs.indices.reversed() where lhs[index] != rhs[index] {
            return lhs[index] < rhs[index] ? -1 : 1
        }
        return 0
    }

    static func * (lhs: BigUInt, rhs: BigUInt) -> BigUInt {
        guard !lhs.isZero, !rhs.isZero else { return BigUInt(limbs: []) }
        var result = [UInt32](repeating: 0, count: lhs.limbs.count + rhs.limbs.count)
        for (i, left) in lhs.limbs.enumerated() {
            var carry: UInt64 = 0
            for (j, right) in rhs.limbs.enumerated() {
                let product = UInt64(left) * UInt64(right) + UInt64(result[i + j]) + carry
                result[i + j] = UInt32(truncatingIfNeeded: product)
                carry = product >> 32
            }
            result[i + rhs.limbs.count] = UInt32(truncatingIfNeeded: carry)
        }
        return BigUInt(limbs: result)
    }

    /// `self - 1`; requires `self > 0`.
    func minusOne() -> BigUInt {
        precondition(!isZero)
        var limbs = self.limbs
        for index in limbs.indices {
            if limbs[index] != 0 {
                limbs[index] -= 1
                break
            }
            limbs[index] = UInt32.max
        }
        return BigUInt(limbs: limbs)
    }

    /// `self mod modulus`, by binary long division; requires `modulus > 0`.
    func modulo(_ modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero)
        if self < modulus { return self }
        var remainder = [UInt32](repeating: 0, count: modulus.limbs.count + 1)
        let divisor = modulus.limbs + [0]
        for bit in stride(from: bitWidth - 1, through: 0, by: -1) {
            // remainder = remainder << 1 | bit
            var carry = (limbs[bit / 32] >> UInt32(bit % 32)) & 1
            for index in remainder.indices {
                let next = remainder[index] >> 31
                remainder[index] = remainder[index] << 1 | carry
                carry = next
            }
            if Self.compare(trimmed(remainder), modulus.limbs) >= 0 {
                var borrow: UInt64 = 0
                for index in remainder.indices {
                    let difference = UInt64(remainder[index]) &- UInt64(divisor[index]) &- borrow
                    remainder[index] = UInt32(truncatingIfNeeded: difference)
                    borrow = (difference >> 63) & 1
                }
            }
        }
        return BigUInt(limbs: remainder)
    }

    private func trimmed(_ limbs: [UInt32]) -> [UInt32] {
        var end = limbs.count
        while end > 0, limbs[end - 1] == 0 { end -= 1 }
        return Array(limbs[..<end])
    }
}
