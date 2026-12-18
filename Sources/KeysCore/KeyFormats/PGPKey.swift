import CryptoKit
import Foundation

/// OpenPGP keys (RFC 4880 and 9580), kept as the armored text they came in. Keys reads only what
/// it shows: the primary key's fingerprint and algorithm, the first user ID, and whether the
/// block holds secret keys. From a secret block it also makes the public block, to share.
public struct PGPKeyInfo: Equatable, Sendable {
    public let fingerprint: String
    public let algorithm: String
    public let userID: String
    public let hasSecretKey: Bool
    /// The armored public block: the block itself when it was public, or one made from it.
    public let publicBlock: String

    static let secretLabel = "PGP PRIVATE KEY BLOCK"
    static let publicLabel = "PGP PUBLIC KEY BLOCK"

    public static func matches(_ text: String) -> Bool {
        text.contains("-----BEGIN \(secretLabel)-----") || text.contains("-----BEGIN \(publicLabel)-----")
    }

    public static func read(_ text: String) throws -> PGPKeyInfo {
        let packets = try parsePackets(try dearmor(text))
        guard let primary = packets.first, primary.tag == 5 || primary.tag == 6 else { throw KeyFormatError.malformed }
        let publicPart = try publicKeyBody(primary.body)
        let fingerprint: Data
        switch primary.body.first {
        case 4:
            fingerprint = Data(Insecure.SHA1.hash(data: Data([0x99, UInt8(publicPart.count >> 8), UInt8(publicPart.count & 0xff)]) + publicPart))
        case 6:
            let length = withUnsafeBytes(of: UInt32(publicPart.count).bigEndian) { Data($0) }
            fingerprint = Data(SHA256.hash(data: Data([0x9b]) + length + publicPart))
        default:
            throw KeyFormatError.unsupported("PGP key version")
        }
        let userID = packets.first { $0.tag == 13 }.map { String(decoding: $0.body, as: UTF8.self) } ?? ""
        let hasSecret = packets.contains { $0.tag == 5 || $0.tag == 7 }

        var publicPackets = Data()
        for packet in packets {
            switch packet.tag {
            case 5: publicPackets += encodePacket(tag: 6, body: try publicKeyBody(packet.body))
            case 7: publicPackets += encodePacket(tag: 14, body: try publicKeyBody(packet.body))
            case 6, 14, 13, 17, 2: publicPackets += encodePacket(tag: packet.tag, body: packet.body)
            default: continue
            }
        }
        let hex = fingerprint.map { String(format: "%02X", $0) }.joined()
        let grouped = stride(from: 0, to: hex.count, by: 4).map { start -> String in
            let from = hex.index(hex.startIndex, offsetBy: start)
            return String(hex[from ..< hex.index(from, offsetBy: 4, limitedBy: hex.endIndex)!])
        }.joined(separator: " ")
        return PGPKeyInfo(
            fingerprint: grouped,
            algorithm: try algorithmName(primary.body),
            userID: userID,
            hasSecretKey: hasSecret,
            publicBlock: armor(publicPackets, label: publicLabel)
        )
    }

    // MARK: Armor

    static func dearmor(_ text: String) throws -> Data {
        var inside = false
        var inHeaders = false
        var base64 = ""
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if !inside {
                if line == "-----BEGIN \(secretLabel)-----" || line == "-----BEGIN \(publicLabel)-----" {
                    inside = true
                    inHeaders = true
                }
                continue
            }
            if line.hasPrefix("-----END ") { break }
            if inHeaders {
                if line.isEmpty { inHeaders = false; continue }
                if line.contains(": ") { continue }
                inHeaders = false
            }
            if line.hasPrefix("=") { continue }
            base64 += line
        }
        guard inside, let data = Data(base64Encoded: base64), !data.isEmpty else { throw KeyFormatError.malformed }
        return data
    }

    static func armor(_ data: Data, label: String) -> String {
        var crc: UInt32 = 0xB704CE
        for byte in data {
            crc ^= UInt32(byte) << 16
            for _ in 0 ..< 8 {
                crc <<= 1
                if crc & 0x1000000 != 0 { crc ^= 0x1864CFB }
            }
        }
        crc &= 0xFFFFFF
        let checksum = Data([UInt8(crc >> 16), UInt8(crc >> 8 & 0xff), UInt8(crc & 0xff)]).base64EncodedString()
        let base64 = data.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\n\(base64)\n=\(checksum)\n-----END \(label)-----\n"
    }

    // MARK: Packets

    struct Packet {
        let tag: UInt8
        let body: Data
    }

    static func parsePackets(_ data: Data) throws -> [Packet] {
        var reader = WireReader(data)
        var packets: [Packet] = []
        while !reader.isAtEnd {
            let header = try reader.byte()
            guard header & 0x80 != 0 else { throw KeyFormatError.malformed }
            let tag: UInt8
            let length: Int
            if header & 0x40 != 0 {
                tag = header & 0x3f
                let first = Int(try reader.byte())
                switch first {
                case 0 ..< 192: length = first
                case 192 ..< 224: length = ((first - 192) << 8) + Int(try reader.byte()) + 192
                case 255: length = Int(try reader.uint32())
                default: throw KeyFormatError.unsupported("PGP partial length")
                }
            } else {
                tag = header >> 2 & 0x0f
                switch header & 3 {
                case 0: length = Int(try reader.byte())
                case 1: length = Int(try reader.byte()) << 8 | Int(try reader.byte())
                case 2: length = Int(try reader.uint32())
                default: length = reader.remaining
                }
            }
            packets.append(Packet(tag: tag, body: try reader.take(length)))
        }
        return packets
    }

    static func encodePacket(tag: UInt8, body: Data) -> Data {
        var out = Data([0xc0 | tag, 0xff])
        out += withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) }
        return out + body
    }

    /// The public part at the start of a key packet: what fingerprints are taken of.
    static func publicKeyBody(_ body: Data) throws -> Data {
        var reader = WireReader(body)
        let version = try reader.byte()
        _ = try reader.take(4)
        let algorithm = try reader.byte()
        switch version {
        case 4:
            func mpi() throws {
                let bits = Int(try reader.byte()) << 8 | Int(try reader.byte())
                _ = try reader.take((bits + 7) / 8)
            }
            func oid() throws {
                let count = Int(try reader.byte())
                guard count > 0, count < 255 else { throw KeyFormatError.malformed }
                _ = try reader.take(count)
            }
            switch algorithm {
            case 1, 2, 3: try mpi(); try mpi()
            case 16: try mpi(); try mpi(); try mpi()
            case 17: try mpi(); try mpi(); try mpi(); try mpi()
            case 18: try oid(); try mpi(); _ = try reader.take(Int(try reader.byte()))
            case 19, 22: try oid(); try mpi()
            case 25, 27: _ = try reader.take(32)
            case 26: _ = try reader.take(56)
            case 28: _ = try reader.take(57)
            default: throw KeyFormatError.unsupported("PGP algorithm \(algorithm)")
            }
        case 6:
            _ = try reader.take(Int(try reader.uint32()))
        default:
            throw KeyFormatError.unsupported("PGP key version \(version)")
        }
        return body.prefix(reader.offset)
    }

    static func algorithmName(_ body: Data) throws -> String {
        var reader = WireReader(body)
        let version = try reader.byte()
        _ = try reader.take(4)
        let algorithm = try reader.byte()
        if version == 6 { _ = try reader.uint32() }
        switch algorithm {
        case 1, 2, 3:
            let bits = Int(try reader.byte()) << 8 | Int(try reader.byte())
            return "RSA \(bits)"
        case 16: return "Elgamal"
        case 17: return "DSA"
        case 18, 19, 22:
            let count = Int(try reader.byte())
            let oid = try reader.take(count)
            let curve = [
                Data([0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01]): "Ed25519",
                Data([0x2b, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]): "Curve25519",
                OID.p256: "P-256", OID.p384: "P-384", OID.p521: "P-521",
            ][oid] ?? "ECC"
            return algorithm == 19 ? "ECDSA \(curve)" : curve
        case 25: return "X25519"
        case 26: return "X448"
        case 27: return "Ed25519"
        case 28: return "Ed448"
        default: return "PGP"
        }
    }
}
