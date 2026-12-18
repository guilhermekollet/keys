import Foundation

/// Why a key couldn't be read, generated or written. Each case is something the app can say in a
/// sentence; none of them carries key material.
public enum KeyFormatError: Error, Equatable, Sendable {
    /// Not a key in any format Keys knows, or a known format that is damaged or truncated.
    case malformed
    /// A known format Keys deliberately doesn't take, with what it is (for the message).
    case unsupported(String)
    /// The key is protected by a passphrase: ask for it and read again.
    case passphraseRequired
    /// The passphrase didn't open the key.
    case wrongPassphrase
    /// A key too weak to keep using (DSA, RSA under 2048 bits).
    case weakKey(String)
    /// The private and public halves given together don't belong to each other.
    case mismatchedPair
}

/// Reads the SSH wire encoding (RFC 4251): big-endian uint32 lengths, strings and mpints. Every
/// length is checked against what is left, so a damaged or crafted blob fails instead of reading
/// past its end.
struct WireReader {
    private let bytes: [UInt8]
    private(set) var offset = 0

    init(_ data: Data) { bytes = [UInt8](data) }

    var isAtEnd: Bool { offset == bytes.count }
    var remaining: Int { bytes.count - offset }

    mutating func byte() throws -> UInt8 {
        guard remaining >= 1 else { throw KeyFormatError.malformed }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func uint32() throws -> UInt32 {
        let raw = try take(4)
        return raw.reduce(0) { $0 << 8 | UInt32($1) }
    }

    mutating func take(_ count: Int) throws -> Data {
        guard count >= 0, remaining >= count else { throw KeyFormatError.malformed }
        defer { offset += count }
        return Data(bytes[offset ..< offset + count])
    }

    /// A length-prefixed string of bytes.
    mutating func string() throws -> Data {
        try take(Int(try uint32()))
    }

    /// A length-prefixed string that must be UTF-8.
    mutating func text() throws -> String {
        guard let text = String(data: try string(), encoding: .utf8) else { throw KeyFormatError.malformed }
        return text
    }

    /// A non-negative mpint, as its magnitude with no leading zeros. Negative numbers are never
    /// part of a key, so they are refused.
    mutating func mpint() throws -> Data {
        let raw = try string()
        if let first = raw.first, first & 0x80 != 0 { throw KeyFormatError.malformed }
        return Data(raw.drop { $0 == 0 })
    }
}

/// Writes the SSH wire encoding.
struct WireWriter {
    private(set) var data = Data()

    mutating func byte(_ value: UInt8) { data.append(value) }

    mutating func uint32(_ value: UInt32) {
        data.append(contentsOf: [UInt8(value >> 24 & 0xff), UInt8(value >> 16 & 0xff), UInt8(value >> 8 & 0xff), UInt8(value & 0xff)])
    }

    mutating func raw(_ bytes: Data) { data.append(bytes) }

    mutating func string(_ bytes: Data) {
        uint32(UInt32(bytes.count))
        data.append(bytes)
    }

    mutating func text(_ value: String) { string(Data(value.utf8)) }

    /// `magnitude` as a non-negative mpint: leading zeros dropped, and one put back when the
    /// high bit is set, so it doesn't read as negative.
    mutating func mpint(_ magnitude: Data) {
        var trimmed = Data(magnitude.drop { $0 == 0 })
        if let first = trimmed.first, first & 0x80 != 0 { trimmed.insert(0, at: 0) }
        string(trimmed)
    }
}

extension Data {
    /// `self` with leading zeros added (or extra ones removed) to exactly `length` bytes; nil when
    /// the number doesn't fit.
    func leftPadded(to length: Int) -> Data? {
        let trimmed = Data(drop { $0 == 0 })
        guard trimmed.count <= length else { return nil }
        return Data(repeating: 0, count: length - trimmed.count) + trimmed
    }

    /// Base64 without padding, as SSH fingerprints are written.
    var unpaddedBase64: String {
        base64EncodedString().replacingOccurrences(of: "=", with: "")
    }

    /// URL-safe base64 without padding (JWK, RFC 7515).
    var base64URL: String {
        unpaddedBase64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
    }

    /// From URL-safe base64, padded or not; nil when it isn't.
    init?(base64URL text: String) {
        var standard = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !standard.contains("=") || standard.hasSuffix("=") else { return nil }
        standard = standard.replacingOccurrences(of: "=", with: "")
        standard += String(repeating: "=", count: (4 - standard.count % 4) % 4)
        self.init(base64Encoded: standard)
    }
}
