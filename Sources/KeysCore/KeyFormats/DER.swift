import Foundation

/// The little DER (X.690) that PEM keys need: sequences, integers, octet and bit strings, object
/// identifiers, NULL and context-tagged wrappers. Every length is checked against what is left.
enum DER {
    static let sequence: UInt8 = 0x30
    static let integer: UInt8 = 0x02
    static let bitString: UInt8 = 0x03
    static let octetString: UInt8 = 0x04
    static let null: UInt8 = 0x05
    static let objectIdentifier: UInt8 = 0x06

    /// One element: its tag and its contents.
    struct Element {
        let tag: UInt8
        let contents: Data
    }

    struct Reader {
        private let bytes: [UInt8]
        private var offset = 0

        init(_ data: Data) { bytes = [UInt8](data) }

        var isAtEnd: Bool { offset == bytes.count }

        mutating func element() throws -> Element {
            guard offset + 2 <= bytes.count else { throw KeyFormatError.malformed }
            let tag = bytes[offset]
            var length = Int(bytes[offset + 1])
            offset += 2
            if length & 0x80 != 0 {
                let count = length & 0x7f
                guard (1 ... 4).contains(count), offset + count <= bytes.count else { throw KeyFormatError.malformed }
                length = 0
                for _ in 0 ..< count {
                    length = length << 8 | Int(bytes[offset])
                    offset += 1
                }
            }
            guard length >= 0, offset + length <= bytes.count else { throw KeyFormatError.malformed }
            defer { offset += length }
            return Element(tag: tag, contents: Data(bytes[offset ..< offset + length]))
        }

        mutating func expect(_ tag: UInt8) throws -> Data {
            let element = try element()
            guard element.tag == tag else { throw KeyFormatError.malformed }
            return element.contents
        }

        /// A sequence, to be read element by element.
        mutating func sequence() throws -> Reader {
            Reader(try expect(DER.sequence))
        }

        /// A non-negative integer's magnitude, without leading zeros.
        mutating func unsignedInteger() throws -> Data {
            let raw = try expect(DER.integer)
            guard let first = raw.first, first & 0x80 == 0 else { throw KeyFormatError.malformed }
            return Data(raw.drop { $0 == 0 })
        }

        mutating func smallInteger() throws -> Int {
            let magnitude = try unsignedInteger()
            guard magnitude.count <= 4 else { throw KeyFormatError.malformed }
            return magnitude.reduce(0) { $0 << 8 | Int($1) }
        }

        mutating func objectIdentifier() throws -> Data {
            try expect(DER.objectIdentifier)
        }

        /// A bit string's bytes; keys are always whole bytes.
        mutating func bitString() throws -> Data {
            let raw = try expect(DER.bitString)
            guard raw.first == 0 else { throw KeyFormatError.malformed }
            return raw.dropFirst()
        }
    }

    // MARK: Writing

    static func element(_ tag: UInt8, _ contents: Data) -> Data {
        var out = Data([tag])
        let count = contents.count
        if count < 0x80 {
            out.append(UInt8(count))
        } else {
            var length = withUnsafeBytes(of: UInt32(count).bigEndian) { Data($0) }
            length = Data(length.drop { $0 == 0 })
            out.append(0x80 | UInt8(length.count))
            out.append(length)
        }
        out.append(contents)
        return out
    }

    static func sequence(_ parts: [Data]) -> Data {
        element(sequence, parts.reduce(Data(), +))
    }

    /// A non-negative integer from its magnitude.
    static func integer(_ magnitude: Data) -> Data {
        var trimmed = Data(magnitude.drop { $0 == 0 })
        if trimmed.isEmpty || trimmed.first! & 0x80 != 0 { trimmed.insert(0, at: 0) }
        return element(integer, trimmed)
    }

    static func integer(_ value: Int) -> Data {
        integer(withUnsafeBytes(of: UInt32(value).bigEndian) { Data($0) })
    }

    static func octetString(_ contents: Data) -> Data { element(octetString, contents) }
    static func bitString(_ contents: Data) -> Data { element(bitString, Data([0]) + contents) }
    static func objectIdentifier(_ encoded: Data) -> Data { element(objectIdentifier, encoded) }
    static let nullValue = Data([null, 0])

    /// A context-specific constructed wrapper, [n].
    static func explicit(_ number: UInt8, _ contents: Data) -> Data {
        element(0xa0 | number, contents)
    }
}

/// The object identifiers key formats use, DER-encoded without tag and length.
enum OID {
    static let rsaEncryption = Data([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])
    static let ecPublicKey = Data([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])
    static let ed25519 = Data([0x2b, 0x65, 0x70])
    static let x25519 = Data([0x2b, 0x65, 0x6e])
    static let p256 = Data([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07])
    static let p384 = Data([0x2b, 0x81, 0x04, 0x00, 0x22])
    static let p521 = Data([0x2b, 0x81, 0x04, 0x00, 0x23])
    static let dsa = Data([0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01])
    static let primeField = Data([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01])

    /// The field primes of the NIST curves, for explicit EC parameters.
    static let p256Prime = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
    static let p384Prime = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff")
    static let p521Prime = hex("01" + String(repeating: "ff", count: 65))

    private static func hex(_ text: String) -> Data {
        Data(stride(from: 0, to: text.count, by: 2).map { UInt8(text.dropFirst($0).prefix(2), radix: 16)! })
    }
}

/// PEM armor (RFC 7468): a label and base64 between BEGIN and END lines.
struct PEMBlock: Equatable {
    let label: String
    /// Header lines such as "Proc-Type: 4,ENCRYPTED", from older OpenSSL files.
    let headers: [String]
    let body: Data

    /// Every block in `text`, in order; text outside the blocks is ignored.
    static func all(in text: String) throws -> [PEMBlock] {
        var blocks: [PEMBlock] = []
        var label: String?
        var headers: [String] = []
        var base64 = ""
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if let current = label {
                if line == "-----END \(current)-----" {
                    guard let body = Data(base64Encoded: base64) else { throw KeyFormatError.malformed }
                    blocks.append(PEMBlock(label: current, headers: headers, body: body))
                    label = nil
                } else if line.hasPrefix("-----") {
                    throw KeyFormatError.malformed
                } else if line.contains(":"), base64.isEmpty {
                    headers.append(line)
                } else {
                    base64 += line
                }
            } else if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") {
                label = String(line.dropFirst(11).dropLast(5))
                headers = []
                base64 = ""
            }
        }
        guard label == nil else { throw KeyFormatError.malformed }
        return blocks
    }

    /// The block as text, with lines of 64 characters (70 for OpenSSH's own format, as it writes).
    func armored(lineLength: Int = 64) -> String {
        let base64 = body.base64EncodedString()
        var lines = ["-----BEGIN \(label)-----"]
        var index = base64.startIndex
        while index < base64.endIndex {
            let end = base64.index(index, offsetBy: lineLength, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index ..< end]))
            index = end
        }
        lines.append("-----END \(label)-----")
        return lines.joined(separator: "\n") + "\n"
    }
}
