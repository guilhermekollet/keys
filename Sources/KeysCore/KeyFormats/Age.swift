import CryptoKit
import Foundation

/// age identities and recipients, both Bech32 (BIP 173) without its length limit, as age uses it.
/// Two kinds: the post-quantum hybrid one `age-keygen` makes by default (ML-KEM-768 + X25519,
/// "AGE-SECRET-KEY-PQ-1…" / "age1pq1…"), and the classic X25519 one ("AGE-SECRET-KEY-1…" /
/// "age1…"). Both identities are 32 random bytes; the recipient is worked out from them.
public enum AgeKey {
    public enum Variant: String, Codable, Sendable {
        case postQuantum
        case x25519

        var secretPrefix: String { self == .postQuantum ? "age-secret-key-pq-" : "age-secret-key-" }
        var publicPrefix: String { self == .postQuantum ? "age1pq" : "age" }

        /// "ML-KEM-768 + X25519" or "X25519".
        public var algorithm: String { self == .postQuantum ? "ML-KEM-768 + X25519" : "X25519" }
    }

    public static func matchesSecret(_ text: String) -> Bool {
        text.uppercased().contains("AGE-SECRET-KEY-")
    }

    public static func matchesPublic(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("age1")
    }

    /// The first identity in `text` (an age-keygen file also has comment lines).
    public static func readSecret(_ text: String) throws -> (variant: Variant, seed: Data) {
        guard let line = text.split(whereSeparator: \.isNewline)
            .map({ $0.trimmingCharacters(in: .whitespaces) })
            .first(where: { $0.uppercased().hasPrefix("AGE-SECRET-KEY-") }) else { throw KeyFormatError.malformed }
        let (hrp, seed) = try Bech32.decode(line)
        guard seed.count == 32 else { throw KeyFormatError.malformed }
        switch hrp {
        case Variant.postQuantum.secretPrefix: return (.postQuantum, seed)
        case Variant.x25519.secretPrefix: return (.x25519, seed)
        default: throw KeyFormatError.unsupported("age \(hrp)")
        }
    }

    /// The recipient ("age1pq1…" or "age1…") of an identity.
    public static func recipient(_ variant: Variant, seed: Data) throws -> String {
        let publicKey: Data
        do {
            switch variant {
            case .postQuantum:
                publicKey = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
            case .x25519:
                publicKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation
            }
        } catch {
            throw KeyFormatError.malformed
        }
        return Bech32.encode(hrp: variant.publicPrefix, data: publicKey)
    }

    /// Checks a recipient and returns its variant.
    public static func readPublic(_ text: String) throws -> (variant: Variant, recipient: String) {
        let line = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let (hrp, key) = try Bech32.decode(line)
        switch (hrp, key.count) {
        case (Variant.postQuantum.publicPrefix, 1216): return (.postQuantum, line)
        case (Variant.x25519.publicPrefix, 32): return (.x25519, line)
        default: throw KeyFormatError.malformed
        }
    }

    /// The identity as age writes it.
    public static func writeSecret(_ variant: Variant, seed: Data) -> String {
        Bech32.encode(hrp: variant.secretPrefix, data: seed).uppercased()
    }

    /// A new identity's seed.
    public static func generateSeed() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }
}

/// Bech32 (BIP 173), lowercase or uppercase but not mixed.
enum Bech32 {
    private static let alphabet = Array("qpzry9x8gf2tvdw0s3jn54khce6mua7l")
    private static let generator: [UInt32] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3]

    private static func polymod(_ values: [UInt8]) -> UInt32 {
        var check: UInt32 = 1
        for value in values {
            let top = check >> 25
            check = (check & 0x1ff_ffff) << 5 ^ UInt32(value)
            for i in 0 ..< 5 where (top >> UInt32(i)) & 1 == 1 {
                check ^= generator[i]
            }
        }
        return check
    }

    private static func expand(_ hrp: String) -> [UInt8] {
        let bytes = Array(hrp.utf8)
        return bytes.map { $0 >> 5 } + [0] + bytes.map { $0 & 31 }
    }

    /// Regroups bits: 8 to 5 when encoding, 5 to 8 when decoding (where leftover bits must be 0).
    private static func convert(_ data: [UInt8], from: Int, to: Int, pad: Bool) throws -> [UInt8] {
        var accumulator = 0
        var bits = 0
        var out: [UInt8] = []
        out.reserveCapacity(data.count * from / to + 1)
        let maximum = (1 << to) - 1
        let mask = (1 << (from + to - 1)) - 1
        for value in data {
            accumulator = (accumulator << from | Int(value)) & mask
            bits += from
            while bits >= to {
                bits -= to
                out.append(UInt8(accumulator >> bits & maximum))
            }
        }
        if pad {
            if bits > 0 { out.append(UInt8(accumulator << (to - bits) & maximum)) }
        } else if bits >= from || (accumulator << (to - bits)) & maximum != 0 {
            throw KeyFormatError.malformed
        }
        return out
    }

    static func encode(hrp: String, data: Data) -> String {
        let values = (try? convert([UInt8](data), from: 8, to: 5, pad: true)) ?? []
        let check = polymod(expand(hrp) + values + [0, 0, 0, 0, 0, 0]) ^ 1
        let checksum = (0 ..< 6).map { UInt8(check >> UInt32(5 * (5 - $0)) & 31) }
        return hrp + "1" + String((values + checksum).map { alphabet[Int($0)] })
    }

    static func decode(_ text: String) throws -> (hrp: String, data: Data) {
        guard text == text.lowercased() || text == text.uppercased() else { throw KeyFormatError.malformed }
        let lower = text.lowercased()
        guard let separator = lower.lastIndex(of: "1"), separator != lower.startIndex else { throw KeyFormatError.malformed }
        let hrp = String(lower[..<separator])
        let part = lower[lower.index(after: separator)...]
        guard part.count >= 6, part.count < 4096 else { throw KeyFormatError.malformed }
        var values: [UInt8] = []
        values.reserveCapacity(part.count)
        for character in part {
            guard let index = alphabet.firstIndex(of: character) else { throw KeyFormatError.malformed }
            values.append(UInt8(index))
        }
        guard polymod(expand(hrp) + values) == 1 else { throw KeyFormatError.malformed }
        return (hrp, Data(try convert(Array(values.dropLast(6)), from: 5, to: 8, pad: false)))
    }
}
