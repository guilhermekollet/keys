import CryptoKit
import Foundation

/// Blowfish, only as far as `bcrypt_pbkdf` needs it: the key schedule (with bcrypt's salted
/// variant) and encryption of 64-bit blocks. Nothing else in Keys encrypts with Blowfish.
struct Blowfish {
    private var p: [UInt32]
    /// The four S-boxes, one after another.
    private var s: [UInt32]

    init() {
        p = BlowfishTables.p
        s = BlowfishTables.s0 + BlowfishTables.s1 + BlowfishTables.s2 + BlowfishTables.s3
    }

    /// The cipher keyed with `key` (1 to 72 bytes), as the standard key schedule does it.
    init(key: [UInt8]) {
        self.init()
        expand(key: key)
    }

    /// Four bytes of `data` from `index`, wrapping to its start, as one big-endian word.
    private static func word(_ data: [UInt8], _ index: inout Int) -> UInt32 {
        var word: UInt32 = 0
        for _ in 0 ..< 4 {
            if index >= data.count { index = 0 }
            word = word << 8 | UInt32(data[index])
            index += 1
        }
        return word
    }

    mutating func encrypt(_ left: inout UInt32, _ right: inout UInt32) {
        p.withUnsafeBufferPointer { p in
            s.withUnsafeBufferPointer { s in
                Self.encipher(p, s, &left, &right)
            }
        }
    }

    @inline(__always)
    private static func encipher(_ p: UnsafeBufferPointer<UInt32>, _ s: UnsafeBufferPointer<UInt32>, _ left: inout UInt32, _ right: inout UInt32) {
        var l = left ^ p[0]
        var r = right
        var round = 1
        while round <= 16 {
            r ^= f(s, l) ^ p[round]
            l ^= f(s, r) ^ p[round + 1]
            round += 2
        }
        left = r ^ p[17]
        right = l
    }

    @inline(__always)
    private static func f(_ s: UnsafeBufferPointer<UInt32>, _ x: UInt32) -> UInt32 {
        ((s[Int(x >> 24)] &+ s[0x100 + Int(x >> 16 & 0xff)]) ^ s[0x200 + Int(x >> 8 & 0xff)]) &+ s[0x300 + Int(x & 0xff)]
    }

    /// The key schedule. With `salt`, it is bcrypt's: the salt is mixed into each block encrypted
    /// while the tables are rewritten.
    mutating func expand(key: [UInt8], salt: [UInt8] = []) {
        var index = 0
        for i in 0 ..< 18 { p[i] ^= Self.word(key, &index) }
        var saltIndex = 0
        var left: UInt32 = 0
        var right: UInt32 = 0
        p.withUnsafeMutableBufferPointer { p in
            s.withUnsafeMutableBufferPointer { s in
                let sRead = UnsafeBufferPointer(s)
                for i in stride(from: 0, to: 18, by: 2) {
                    if !salt.isEmpty {
                        left ^= Self.word(salt, &saltIndex)
                        right ^= Self.word(salt, &saltIndex)
                    }
                    Self.encipher(UnsafeBufferPointer(p), sRead, &left, &right)
                    p[i] = left
                    p[i + 1] = right
                }
                for i in stride(from: 0, to: 1024, by: 2) {
                    if !salt.isEmpty {
                        left ^= Self.word(salt, &saltIndex)
                        right ^= Self.word(salt, &saltIndex)
                    }
                    Self.encipher(UnsafeBufferPointer(p), sRead, &left, &right)
                    s[i] = left
                    s[i + 1] = right
                }
            }
        }
    }
}

/// `bcrypt_pbkdf`, the key derivation OpenSSH uses for keys saved with a passphrase.
enum BCryptPBKDF {
    /// The most rounds a key file may ask for. `ssh-keygen` uses 16 and guides suggest up to
    /// 100; the ceiling keeps a crafted file from holding the app for minutes.
    static let maximumRounds = 512

    /// `count` bytes derived from `passphrase` and `salt`.
    static func derive(passphrase: Data, salt: Data, rounds: Int, count: Int) throws -> Data {
        guard (1 ... maximumRounds).contains(rounds) else { throw KeyFormatError.unsupported("bcrypt rounds") }
        guard !passphrase.isEmpty, !salt.isEmpty, (1 ... 1024).contains(count) else { throw KeyFormatError.malformed }
        let blockSize = 32
        let stride = (count + blockSize - 1) / blockSize
        let amount = (count + stride - 1) / stride
        let hashedPassphrase = [UInt8](SHA512.hash(data: passphrase))
        var key = [UInt8](repeating: 0, count: count)
        var remaining = count
        var block: UInt32 = 1
        while remaining > 0 {
            var countSalt = salt
            countSalt.append(contentsOf: [UInt8(block >> 24 & 0xff), UInt8(block >> 16 & 0xff), UInt8(block >> 8 & 0xff), UInt8(block & 0xff)])
            var hashedSalt = [UInt8](SHA512.hash(data: countSalt))
            var round = hash(hashedPassphrase, hashedSalt)
            var output = round
            for _ in 1 ..< rounds {
                hashedSalt = [UInt8](SHA512.hash(data: round))
                round = hash(hashedPassphrase, hashedSalt)
                for j in output.indices { output[j] ^= round[j] }
            }
            // Spread out across the key rather than one block after another, as OpenBSD does.
            var written = 0
            for i in 0 ..< min(amount, remaining) {
                let destination = i * stride + Int(block - 1)
                if destination >= count { break }
                key[destination] = output[i]
                written += 1
            }
            remaining -= written
            block += 1
        }
        return Data(key)
    }

    /// One bcrypt hash: Blowfish keyed by the two SHA-512 hashes, encrypting a fixed text.
    private static func hash(_ passphrase: [UInt8], _ salt: [UInt8]) -> [UInt8] {
        var cipher = Blowfish()
        cipher.expand(key: passphrase, salt: salt)
        for _ in 0 ..< 64 {
            cipher.expand(key: salt)
            cipher.expand(key: passphrase)
        }
        let text = [UInt8]("OxychromaticBlowfishSwatDynamite".utf8)
        var words = [UInt32](repeating: 0, count: 8)
        for i in 0 ..< 8 {
            for j in 0 ..< 4 {
                words[i] = words[i] << 8 | UInt32(text[4 * i + j])
            }
        }
        for _ in 0 ..< 64 {
            for i in stride(from: 0, to: 8, by: 2) {
                var left = words[i]
                var right = words[i + 1]
                cipher.encrypt(&left, &right)
                words[i] = left
                words[i + 1] = right
            }
        }
        // Each word goes out little-endian: bcrypt_pbkdf's own quirk, which OpenSSH keeps.
        var out: [UInt8] = []
        for word in words {
            for shift in stride(from: 0, to: 32, by: 8) {
                out.append(UInt8(truncatingIfNeeded: word >> UInt32(shift)))
            }
        }
        return out
    }
}
