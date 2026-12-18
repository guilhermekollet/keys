import Foundation

/// The little arithmetic on large unsigned integers that reading an RSA key needs: an OpenSSH file
/// leaves out dP and dQ (d mod p−1 and d mod q−1), which the Security framework requires. Only
/// subtraction and remainder, on public-size numbers; not constant time, so it is used for those
/// two values at import and nowhere else.
struct BigUInt: Equatable, Comparable {
    /// Little-endian 32-bit limbs, without high zero limbs.
    private(set) var limbs: [UInt32]

    init(_ bigEndian: Data) {
        var limbs: [UInt32] = []
        var bytes = [UInt8](bigEndian)
        while !bytes.isEmpty {
            let chunk = bytes.suffix(4)
            bytes.removeLast(chunk.count)
            limbs.append(chunk.reduce(0) { $0 << 8 | UInt32($1) })
        }
        self.limbs = limbs
        normalize()
    }

    private init(limbs: [UInt32]) {
        self.limbs = limbs
        normalize()
    }

    var isZero: Bool { limbs.isEmpty }

    /// Big-endian bytes, without leading zeros.
    var data: Data {
        var out = Data()
        for limb in limbs.reversed() {
            out.append(contentsOf: [UInt8(limb >> 24 & 0xff), UInt8(limb >> 16 & 0xff), UInt8(limb >> 8 & 0xff), UInt8(limb & 0xff)])
        }
        return Data(out.drop { $0 == 0 })
    }

    var bitWidth: Int {
        guard let top = limbs.last else { return 0 }
        return (limbs.count - 1) * 32 + (32 - top.leadingZeroBitCount)
    }

    private mutating func normalize() {
        while limbs.last == 0 { limbs.removeLast() }
    }

    private func bit(_ index: Int) -> Bool {
        limbs[index / 32] >> UInt32(index % 32) & 1 == 1
    }

    static func < (lhs: BigUInt, rhs: BigUInt) -> Bool {
        if lhs.limbs.count != rhs.limbs.count { return lhs.limbs.count < rhs.limbs.count }
        for index in stride(from: lhs.limbs.count - 1, through: 0, by: -1) where lhs.limbs[index] != rhs.limbs[index] {
            return lhs.limbs[index] < rhs.limbs[index]
        }
        return false
    }

    /// `self − other`; `other` must not be larger.
    func subtracting(_ other: BigUInt) -> BigUInt {
        precondition(other <= self)
        var result = limbs
        var borrow: UInt64 = 0
        for index in result.indices {
            let subtrahend = UInt64(index < other.limbs.count ? other.limbs[index] : 0) + borrow
            if UInt64(result[index]) >= subtrahend {
                result[index] = UInt32(UInt64(result[index]) - subtrahend)
                borrow = 0
            } else {
                result[index] = UInt32(UInt64(result[index]) + (1 << 32) - subtrahend)
                borrow = 1
            }
        }
        return BigUInt(limbs: result)
    }

    func subtractingOne() -> BigUInt { subtracting(BigUInt(limbs: [1])) }

    /// `self mod modulus`, bit by bit; `modulus` must not be zero.
    func remainder(dividingBy modulus: BigUInt) -> BigUInt {
        precondition(!modulus.isZero)
        var remainder = BigUInt(limbs: [])
        for index in stride(from: bitWidth - 1, through: 0, by: -1) {
            remainder = remainder.shiftedLeftOne(adding: bit(index))
            if remainder >= modulus { remainder = remainder.subtracting(modulus) }
        }
        return remainder
    }

    private func shiftedLeftOne(adding low: Bool) -> BigUInt {
        var result: [UInt32] = []
        var carry: UInt32 = low ? 1 : 0
        for limb in limbs {
            result.append(limb << 1 | carry)
            carry = limb >> 31
        }
        if carry != 0 { result.append(carry) }
        return BigUInt(limbs: result)
    }
}
