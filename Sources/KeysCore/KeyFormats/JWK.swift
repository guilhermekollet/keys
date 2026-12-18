import CryptoKit
import Foundation

/// JSON Web Keys (RFC 7517, 7518, 8037) for the kinds of key SSH also uses: Ed25519, ECDSA on
/// P-256/384/521, and RSA. A key set is read by its first key.
public enum JWK {
    /// Whether `text` looks like a JWK or a key set.
    public static func matches(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.hasPrefix("{") && trimmed.contains("\"kty\"")
    }

    /// The key in `text`: the private key when it has its private members, otherwise the public.
    public static func read(_ text: String) throws -> (privateKey: SSHPrivateKey?, publicKey: SSHPublicKey) {
        guard let json = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { throw KeyFormatError.malformed }
        var object = json
        if let keys = json["keys"] as? [[String: Any]] {
            guard let first = keys.first else { throw KeyFormatError.malformed }
            object = first
        }
        func member(_ name: String) throws -> Data? {
            guard let value = object[name] else { return nil }
            guard let text = value as? String, let data = Data(base64URL: text) else { throw KeyFormatError.malformed }
            return data
        }
        func required(_ name: String) throws -> Data {
            guard let value = try member(name) else { throw KeyFormatError.malformed }
            return value
        }

        switch object["kty"] as? String {
        case "OKP":
            guard object["crv"] as? String == "Ed25519" else { throw KeyFormatError.unsupported("OKP \(object["crv"] as? String ?? "")") }
            let x = try required("x")
            guard x.count == 32 else { throw KeyFormatError.malformed }
            let publicKey = SSHPublicKey(algorithm: .ed25519, point: x, modulus: Data(), exponent: Data())
            guard let d = try member("d") else { return (nil, publicKey) }
            let key = try SSHPrivateKey.ed25519(seed: d)
            try key.checkPair(with: publicKey)
            return (key, publicKey)
        case "EC":
            guard let curve = SSHAlgorithm.allCases.first(where: { $0.jwkCurve == object["crv"] as? String }), let size = curve.scalarSize else {
                throw KeyFormatError.unsupported("EC curve")
            }
            guard let x = try required("x").leftPadded(to: size), let y = try required("y").leftPadded(to: size) else { throw KeyFormatError.malformed }
            let publicKey = SSHPublicKey(algorithm: curve, point: Data([4]) + x + y, modulus: Data(), exponent: Data())
            _ = try publicKey.ecdsaPublicKey()
            guard let d = try member("d") else { return (nil, publicKey) }
            let key = try SSHPrivateKey.ecdsa(curve, scalar: d)
            try key.checkPair(with: publicKey)
            return (key, publicKey)
        case "RSA":
            let publicKey = SSHPublicKey(algorithm: .rsa, point: Data(), modulus: try required("n"), exponent: try required("e"))
            try publicKey.checkRSASize()
            guard let d = try member("d") else { return (nil, publicKey) }
            guard object["oth"] == nil else { throw KeyFormatError.unsupported("RSA multi-prime") }
            let parts = try SSHPrivateKey.RSAPrivateParts(
                d: d, p: try required("p"), q: try required("q"), iqmp: try required("qi"), dP: try member("dp"), dQ: try member("dq")
            )
            let key = try SSHPrivateKey.rsa(modulus: publicKey.modulus, exponent: publicKey.exponent, parts: parts)
            try key.checkPair(with: publicKey)
            return (key, publicKey)
        default:
            throw KeyFormatError.unsupported("JWK")
        }
    }

    /// The members that make up the public key, as JWK writes them.
    static func publicMembers(_ key: SSHPublicKey) -> [String: String] {
        switch key.algorithm {
        case .ed25519:
            return ["kty": "OKP", "crv": "Ed25519", "x": key.point.base64URL]
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            let size = key.algorithm.scalarSize!
            return ["kty": "EC", "crv": key.algorithm.jwkCurve!, "x": key.point.dropFirst().prefix(size).base64URL, "y": key.point.suffix(size).base64URL]
        case .rsa:
            return ["kty": "RSA", "n": key.modulus.base64URL, "e": key.exponent.base64URL]
        }
    }

    /// The JWK thumbprint (RFC 7638), base64url: the usual way to name a JWK.
    public static func thumbprint(_ key: SSHPublicKey) -> String {
        let members = publicMembers(key)
        // Only the required members, in lexicographic order, without whitespace.
        let json = "{" + members.keys.sorted().map { "\"\($0)\":\"\(members[$0]!)\"" }.joined(separator: ",") + "}"
        return Data(SHA256.hash(data: Data(json.utf8))).base64URL
    }

    public static func writePublic(_ key: SSHPublicKey) -> String {
        var members = publicMembers(key)
        members["kid"] = thumbprint(key)
        return encode(members)
    }

    public static func writePrivate(_ key: SSHPrivateKey) -> String {
        var members = publicMembers(key.publicKey)
        members["kid"] = thumbprint(key.publicKey)
        switch key.algorithm {
        case .ed25519, .ecdsaP256, .ecdsaP384, .ecdsaP521:
            members["d"] = key.scalar.base64URL
        case .rsa:
            let rsa = key.rsa!
            members["d"] = rsa.d.base64URL
            members["p"] = rsa.p.base64URL
            members["q"] = rsa.q.base64URL
            members["dp"] = rsa.dP.base64URL
            members["dq"] = rsa.dQ.base64URL
            members["qi"] = rsa.iqmp.base64URL
        }
        return encode(members)
    }

    private static func encode(_ members: [String: String]) -> String {
        let data = (try? JSONSerialization.data(withJSONObject: members, options: [.prettyPrinted, .sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self) + "\n"
    }
}
