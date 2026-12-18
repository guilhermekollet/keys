import CryptoKit
import Foundation
import Security

/// The kinds of key SSH signs with that Keys keeps. DSA and the FIDO (`sk-`) keys are left out on
/// purpose: the first is broken, the second needs the security key itself.
public enum SSHAlgorithm: String, Codable, Sendable, CaseIterable {
    case ed25519
    case ecdsaP256
    case ecdsaP384
    case ecdsaP521
    case rsa

    /// The name in key blobs and `authorized_keys`.
    public var sshName: String {
        switch self {
        case .ed25519: "ssh-ed25519"
        case .ecdsaP256: "ecdsa-sha2-nistp256"
        case .ecdsaP384: "ecdsa-sha2-nistp384"
        case .ecdsaP521: "ecdsa-sha2-nistp521"
        case .rsa: "ssh-rsa"
        }
    }

    init?(sshName: String) {
        guard let algorithm = Self.allCases.first(where: { $0.sshName == sshName }) else { return nil }
        self = algorithm
    }

    /// The curve's name inside ECDSA blobs.
    var curveName: String? {
        switch self {
        case .ecdsaP256: "nistp256"
        case .ecdsaP384: "nistp384"
        case .ecdsaP521: "nistp521"
        default: nil
        }
    }

    /// The size of a coordinate or private scalar on the curve.
    var scalarSize: Int? {
        switch self {
        case .ecdsaP256: 32
        case .ecdsaP384: 48
        case .ecdsaP521: 66
        default: nil
        }
    }

    var curveOID: Data? {
        switch self {
        case .ecdsaP256: OID.p256
        case .ecdsaP384: OID.p384
        case .ecdsaP521: OID.p521
        default: nil
        }
    }

    init?(curveOID: Data) {
        switch curveOID {
        case OID.p256: self = .ecdsaP256
        case OID.p384: self = .ecdsaP384
        case OID.p521: self = .ecdsaP521
        default: return nil
        }
    }

    /// The JWK curve name (RFC 7518).
    var jwkCurve: String? {
        switch self {
        case .ecdsaP256: "P-256"
        case .ecdsaP384: "P-384"
        case .ecdsaP521: "P-521"
        default: nil
        }
    }
}

/// The public half of an SSH key, kept as its wire blob, the form fingerprints are taken of.
public struct SSHPublicKey: Hashable, Sendable {
    public let algorithm: SSHAlgorithm
    /// The key as SSH sends it: its name, then its fields (RFC 4253, 5656, 8709).
    public let blob: Data
    /// Ed25519: the 32-byte key. ECDSA: the uncompressed point. RSA: unused.
    let point: Data
    /// RSA only: the modulus and public exponent, without leading zeros.
    let modulus: Data
    let exponent: Data

    /// Reads a wire blob, refusing anything that isn't one of the kinds above, well formed.
    public init(blob: Data) throws {
        var reader = WireReader(blob)
        let name = try reader.text()
        guard let algorithm = SSHAlgorithm(sshName: name) else { throw SSHPublicKey.unsupported(name) }
        switch algorithm {
        case .ed25519:
            let key = try reader.string()
            guard key.count == 32 else { throw KeyFormatError.malformed }
            self.init(algorithm: algorithm, point: key, modulus: Data(), exponent: Data())
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard try reader.text() == algorithm.curveName else { throw KeyFormatError.malformed }
            let point = try reader.string()
            self.init(algorithm: algorithm, point: point, modulus: Data(), exponent: Data())
            _ = try ecdsaPublicKey()
        case .rsa:
            let exponent = try reader.mpint()
            let modulus = try reader.mpint()
            self.init(algorithm: algorithm, point: Data(), modulus: modulus, exponent: exponent)
            try checkRSASize()
        }
        guard reader.isAtEnd, self.blob == blob else { throw KeyFormatError.malformed }
    }

    init(algorithm: SSHAlgorithm, point: Data, modulus: Data, exponent: Data) {
        self.algorithm = algorithm
        self.point = point
        self.modulus = Data(modulus.drop { $0 == 0 })
        self.exponent = Data(exponent.drop { $0 == 0 })
        var writer = WireWriter()
        writer.text(algorithm.sshName)
        switch algorithm {
        case .ed25519:
            writer.string(point)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            writer.text(algorithm.curveName!)
            writer.string(point)
        case .rsa:
            writer.mpint(exponent)
            writer.mpint(modulus)
        }
        blob = writer.data
    }

    /// Why a key named `name` isn't taken.
    static func unsupported(_ name: String) -> KeyFormatError {
        if name == "ssh-dss" { return .weakKey("DSA") }
        if name.hasPrefix("sk-") { return .unsupported("FIDO") }
        if name.contains("-cert-v01@openssh.com") { return .unsupported("certificate") }
        return .unsupported(name)
    }

    func checkRSASize() throws {
        guard bits >= 2048 else { throw KeyFormatError.weakKey("RSA \(bits)") }
        // An odd public exponent of at least 3: 1 would sign nothing, and an even one has no inverse.
        let e = exponent.drop { $0 == 0 }
        guard bits <= 16384, let last = e.last, e.count <= 8, last & 1 == 1, e.count > 1 || last >= 3 else {
            throw KeyFormatError.malformed
        }
    }

    /// The key's size in bits.
    public var bits: Int {
        switch algorithm {
        case .ed25519: 256
        case .ecdsaP256: 256
        case .ecdsaP384: 384
        case .ecdsaP521: 521
        case .rsa: BigUInt(modulus).bitWidth
        }
    }

    /// "SHA256:…", as `ssh-keygen -l` and GitHub show it.
    public var fingerprint: String {
        "SHA256:" + Data(SHA256.hash(data: blob)).unpaddedBase64
    }

    /// The line for `authorized_keys` or GitHub: "ssh-ed25519 AAAA… comment".
    public func line(comment: String = "") -> String {
        let base = "\(algorithm.sshName) \(blob.base64EncodedString())"
        let comment = comment.components(separatedBy: .newlines).joined(separator: " ").trimmingCharacters(in: .whitespaces)
        return comment.isEmpty ? base : "\(base) \(comment)"
    }

    /// Reads one `authorized_keys`-style line: optional options are not accepted, only
    /// "type base64 [comment]".
    public static func parse(line: String) throws -> (key: SSHPublicKey, comment: String) {
        let parts = line.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2, let blob = Data(base64Encoded: String(parts[1])) else { throw KeyFormatError.malformed }
        let key = try SSHPublicKey(blob: blob)
        guard key.algorithm.sshName == parts[0] else { throw KeyFormatError.malformed }
        return (key, parts.count == 3 ? String(parts[2]) : "")
    }

    // MARK: Verifying

    func ecdsaPublicKey() throws -> (P256.Signing.PublicKey?, P384.Signing.PublicKey?, P521.Signing.PublicKey?) {
        do {
            switch algorithm {
            case .ecdsaP256: return (try P256.Signing.PublicKey(x963Representation: point), nil, nil)
            case .ecdsaP384: return (nil, try P384.Signing.PublicKey(x963Representation: point), nil)
            case .ecdsaP521: return (nil, nil, try P521.Signing.PublicKey(x963Representation: point))
            default: throw KeyFormatError.malformed
            }
        } catch {
            throw KeyFormatError.malformed
        }
    }

    /// The RSA public key as PKCS#1 (RSAPublicKey), the form the Security framework takes.
    var rsaPKCS1: Data {
        DER.sequence([DER.integer(modulus), DER.integer(exponent)])
    }

    /// Whether `signature`, an SSH signature blob, is this key's over `data`. RSA accepts only
    /// SHA-2 signatures: `ssh-rsa` (SHA-1) is refused.
    public func isValidSignature(_ signature: Data, for data: Data) -> Bool {
        do {
            var reader = WireReader(signature)
            let name = try reader.text()
            let raw = try reader.string()
            guard reader.isAtEnd else { return false }
            switch algorithm {
            case .ed25519:
                guard name == algorithm.sshName else { return false }
                return try Curve25519.Signing.PublicKey(rawRepresentation: point).isValidSignature(raw, for: data)
            case .ecdsaP256, .ecdsaP384, .ecdsaP521:
                guard name == algorithm.sshName, let size = algorithm.scalarSize else { return false }
                var inner = WireReader(raw)
                guard let r = try inner.mpint().leftPadded(to: size), let s = try inner.mpint().leftPadded(to: size), inner.isAtEnd else { return false }
                let keys = try ecdsaPublicKey()
                if let key = keys.0 { return key.isValidSignature(try P256.Signing.ECDSASignature(rawRepresentation: r + s), for: data) }
                if let key = keys.1 { return key.isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: r + s), for: data) }
                if let key = keys.2 { return key.isValidSignature(try P521.Signing.ECDSASignature(rawRepresentation: r + s), for: data) }
                return false
            case .rsa:
                let algorithm: SecKeyAlgorithm
                switch name {
                case "rsa-sha2-256": algorithm = .rsaSignatureMessagePKCS1v15SHA256
                case "rsa-sha2-512": algorithm = .rsaSignatureMessagePKCS1v15SHA512
                default: return false
                }
                let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPublic]
                guard let key = SecKeyCreateWithData(rsaPKCS1 as CFData, attributes as CFDictionary, nil) else { return false }
                return SecKeyVerifySignature(key, algorithm, data as CFData, raw as CFData, nil)
            }
        } catch {
            return false
        }
    }
}

/// The private half of an SSH key, with its public half. Its fields stay inside this value and
/// the Security framework; nothing here writes them anywhere but the formats asked for.
public struct SSHPrivateKey: Sendable {
    public let publicKey: SSHPublicKey
    /// Ed25519: the 32-byte seed. ECDSA: the scalar, padded to the curve's size. RSA: unused.
    let scalar: Data
    let rsa: RSAPrivateParts?

    /// The fields OpenSSH keeps for an RSA key, plus the two the Security framework also needs.
    struct RSAPrivateParts: Sendable {
        let d: Data
        let p: Data
        let q: Data
        /// q⁻¹ mod p.
        let iqmp: Data
        let dP: Data
        let dQ: Data

        /// The largest part read: the size of a 16384-bit modulus, the most `checkRSASize` allows.
        /// Bounded before any arithmetic, which is slow on huge numbers.
        static let largestPart = 16384 / 8

        init(d: Data, p: Data, q: Data, iqmp: Data, dP: Data? = nil, dQ: Data? = nil) throws {
            let parts = [d, p, q, iqmp] + [dP, dQ].compactMap { $0 }
            guard parts.allSatisfy({ !$0.isEmpty && $0.count <= Self.largestPart + 1 }) else { throw KeyFormatError.malformed }
            // Primes: odd and above 1, so p - 1 and q - 1 can be divided by.
            for prime in [p, q] {
                let digits = prime.drop { $0 == 0 }
                guard let last = digits.last, last & 1 == 1, digits.count > 1 || last > 1 else { throw KeyFormatError.malformed }
            }
            self.d = d
            self.p = p
            self.q = q
            self.iqmp = iqmp
            // OpenSSH files leave these out.
            let dValue = BigUInt(d)
            self.dP = dP ?? dValue.remainder(dividingBy: BigUInt(p).subtractingOne()).data
            self.dQ = dQ ?? dValue.remainder(dividingBy: BigUInt(q).subtractingOne()).data
        }
    }

    init(publicKey: SSHPublicKey, scalar: Data, rsa: RSAPrivateParts? = nil) {
        self.publicKey = publicKey
        self.scalar = scalar
        self.rsa = rsa
    }

    public var algorithm: SSHAlgorithm { publicKey.algorithm }

    // MARK: Making keys

    /// A new key. RSA takes `rsaBits` (3072 or 4096); the others have a fixed size.
    public static func generate(_ algorithm: SSHAlgorithm, rsaBits: Int = 4096) throws -> SSHPrivateKey {
        switch algorithm {
        case .ed25519:
            return try ed25519(seed: Curve25519.Signing.PrivateKey().rawRepresentation)
        case .ecdsaP256:
            return try ecdsa(algorithm, scalar: P256.Signing.PrivateKey().rawRepresentation)
        case .ecdsaP384:
            return try ecdsa(algorithm, scalar: P384.Signing.PrivateKey().rawRepresentation)
        case .ecdsaP521:
            return try ecdsa(algorithm, scalar: P521.Signing.PrivateKey().rawRepresentation)
        case .rsa:
            guard [3072, 4096].contains(rsaBits) else { throw KeyFormatError.unsupported("RSA \(rsaBits)") }
            let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: rsaBits]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
                  let der = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
                throw error.map { $0.takeRetainedValue() as Error } ?? KeyFormatError.malformed
            }
            return try rsa(pkcs1: der)
        }
    }

    static func ed25519(seed: Data) throws -> SSHPrivateKey {
        guard seed.count == 32, let key = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { throw KeyFormatError.malformed }
        let publicKey = SSHPublicKey(algorithm: .ed25519, point: key.publicKey.rawRepresentation, modulus: Data(), exponent: Data())
        return SSHPrivateKey(publicKey: publicKey, scalar: seed)
    }

    static func ecdsa(_ algorithm: SSHAlgorithm, scalar: Data) throws -> SSHPrivateKey {
        guard let size = algorithm.scalarSize, let padded = scalar.leftPadded(to: size) else { throw KeyFormatError.malformed }
        let point: Data
        do {
            switch algorithm {
            case .ecdsaP256: point = try P256.Signing.PrivateKey(rawRepresentation: padded).publicKey.x963Representation
            case .ecdsaP384: point = try P384.Signing.PrivateKey(rawRepresentation: padded).publicKey.x963Representation
            case .ecdsaP521: point = try P521.Signing.PrivateKey(rawRepresentation: padded).publicKey.x963Representation
            default: throw KeyFormatError.malformed
            }
        } catch {
            throw KeyFormatError.malformed
        }
        return SSHPrivateKey(publicKey: SSHPublicKey(algorithm: algorithm, point: point, modulus: Data(), exponent: Data()), scalar: padded)
    }

    static func rsa(modulus: Data, exponent: Data, parts: RSAPrivateParts) throws -> SSHPrivateKey {
        let publicKey = SSHPublicKey(algorithm: .rsa, point: Data(), modulus: modulus, exponent: exponent)
        try publicKey.checkRSASize()
        return SSHPrivateKey(publicKey: publicKey, scalar: Data(), rsa: parts)
    }

    /// From PKCS#1 RSAPrivateKey DER.
    static func rsa(pkcs1 der: Data) throws -> SSHPrivateKey {
        var outer = DER.Reader(der)
        var reader = try outer.sequence()
        guard try reader.smallInteger() == 0 else { throw KeyFormatError.unsupported("RSA multi-prime") }
        let n = try reader.unsignedInteger()
        let e = try reader.unsignedInteger()
        let d = try reader.unsignedInteger()
        let p = try reader.unsignedInteger()
        let q = try reader.unsignedInteger()
        let dP = try reader.unsignedInteger()
        let dQ = try reader.unsignedInteger()
        let qInv = try reader.unsignedInteger()
        return try rsa(modulus: n, exponent: e, parts: RSAPrivateParts(d: d, p: p, q: q, iqmp: qInv, dP: dP, dQ: dQ))
    }

    /// PKCS#1 RSAPrivateKey DER.
    var rsaPKCS1: Data? {
        guard let rsa else { return nil }
        return DER.sequence([
            DER.integer(0), DER.integer(publicKey.modulus), DER.integer(publicKey.exponent), DER.integer(rsa.d),
            DER.integer(rsa.p), DER.integer(rsa.q), DER.integer(rsa.dP), DER.integer(rsa.dQ), DER.integer(rsa.iqmp),
        ])
    }

    // MARK: Signing

    /// An SSH signature blob over `data`. RSA signs with SHA-512 unless `rsaSHA256` asks otherwise.
    public func sign(_ data: Data, rsaSHA256: Bool = false) throws -> Data {
        var writer = WireWriter()
        switch algorithm {
        case .ed25519:
            writer.text(algorithm.sshName)
            writer.string(try Curve25519.Signing.PrivateKey(rawRepresentation: scalar).signature(for: data))
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            let raw: Data
            switch algorithm {
            case .ecdsaP256: raw = try P256.Signing.PrivateKey(rawRepresentation: scalar).signature(for: data).rawRepresentation
            case .ecdsaP384: raw = try P384.Signing.PrivateKey(rawRepresentation: scalar).signature(for: data).rawRepresentation
            default: raw = try P521.Signing.PrivateKey(rawRepresentation: scalar).signature(for: data).rawRepresentation
            }
            writer.text(algorithm.sshName)
            writer.string(Self.ecdsaSignatureFields(raw))
        case .rsa:
            let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
            var error: Unmanaged<CFError>?
            guard let der = rsaPKCS1, let key = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, &error) else {
                throw error.map { $0.takeRetainedValue() as Error } ?? KeyFormatError.malformed
            }
            let secAlgorithm: SecKeyAlgorithm = rsaSHA256 ? .rsaSignatureMessagePKCS1v15SHA256 : .rsaSignatureMessagePKCS1v15SHA512
            guard let signature = SecKeyCreateSignature(key, secAlgorithm, data as CFData, &error) as Data? else {
                throw error.map { $0.takeRetainedValue() as Error } ?? KeyFormatError.malformed
            }
            writer.text(rsaSHA256 ? "rsa-sha2-256" : "rsa-sha2-512")
            writer.string(signature)
        }
        return writer.data
    }

    /// An ECDSA signature's r‖s (as CryptoKit and the Secure Enclave give it) as the two mpints
    /// SSH sends.
    public static func ecdsaSignatureFields(_ raw: Data) -> Data {
        let half = raw.count / 2
        var inner = WireWriter()
        inner.mpint(raw.prefix(half))
        inner.mpint(raw.suffix(half))
        return inner.data
    }

    /// Signs a random challenge and checks it with the public half: how an imported pair is
    /// confirmed to belong together.
    public func checkPair(with expected: SSHPublicKey? = nil) throws {
        if let expected, expected != publicKey { throw KeyFormatError.mismatchedPair }
        var challenge = Data(count: 32)
        _ = challenge.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard publicKey.isValidSignature(try sign(challenge), for: challenge) else { throw KeyFormatError.mismatchedPair }
    }

    // MARK: OpenSSH's private fields

    /// The key's fields as OpenSSH lists them inside its private section (without the comment).
    var openSSHFields: Data {
        var writer = WireWriter()
        writer.text(algorithm.sshName)
        switch algorithm {
        case .ed25519:
            writer.string(publicKey.point)
            writer.string(scalar + publicKey.point)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            writer.text(algorithm.curveName!)
            writer.string(publicKey.point)
            writer.mpint(scalar)
        case .rsa:
            let rsa = rsa!
            writer.mpint(publicKey.modulus)
            writer.mpint(publicKey.exponent)
            writer.mpint(rsa.d)
            writer.mpint(rsa.iqmp)
            writer.mpint(rsa.p)
            writer.mpint(rsa.q)
        }
        return writer.data
    }

    /// Reads the fields above.
    static func read(openSSHFields reader: inout WireReader) throws -> SSHPrivateKey {
        let name = try reader.text()
        guard let algorithm = SSHAlgorithm(sshName: name) else { throw SSHPublicKey.unsupported(name) }
        switch algorithm {
        case .ed25519:
            let point = try reader.string()
            let both = try reader.string()
            guard point.count == 32, both.count == 64, both.suffix(32) == point else { throw KeyFormatError.malformed }
            let key = try ed25519(seed: both.prefix(32))
            guard key.publicKey.point == point else { throw KeyFormatError.mismatchedPair }
            return key
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            guard try reader.text() == algorithm.curveName else { throw KeyFormatError.malformed }
            let point = try reader.string()
            let key = try ecdsa(algorithm, scalar: try reader.mpint())
            guard key.publicKey.point == point else { throw KeyFormatError.mismatchedPair }
            return key
        case .rsa:
            let n = try reader.mpint()
            let e = try reader.mpint()
            let d = try reader.mpint()
            let iqmp = try reader.mpint()
            let p = try reader.mpint()
            let q = try reader.mpint()
            return try rsa(modulus: n, exponent: e, parts: RSAPrivateParts(d: d, p: p, q: q, iqmp: iqmp))
        }
    }

    /// The canonical form Keys seals: OpenSSH's fields, which hold the whole key.
    public var sealedForm: Data { openSSHFields }

    /// The key from its sealed form.
    public init(sealedForm: Data) throws {
        var reader = WireReader(sealedForm)
        self = try Self.read(openSSHFields: &reader)
        guard reader.isAtEnd else { throw KeyFormatError.malformed }
    }
}
