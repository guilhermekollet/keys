import Foundation

/// Keys in the PEM forms OpenSSL and most tools use: PKCS#8 and SubjectPublicKeyInfo, and the
/// older PKCS#1 (RSA) and SEC1 (EC). Encrypted PEM is refused, with `ssh-keygen` or `openssl` to
/// convert it: supporting it means its old ciphers and key derivations, for files rarely seen.
public enum PEMKey {
    public static func matchesPrivate(_ text: String) -> Bool {
        ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY"]
            .contains { text.contains("-----BEGIN \($0)-----") }
    }

    public static func matchesPublic(_ text: String) -> Bool {
        text.contains("-----BEGIN PUBLIC KEY-----") || text.contains("-----BEGIN RSA PUBLIC KEY-----")
    }

    /// The first private key in `text`.
    public static func readPrivate(_ text: String) throws -> SSHPrivateKey {
        for block in try PEMBlock.all(in: text) {
            if block.headers.contains(where: { $0.hasPrefix("Proc-Type:") && $0.contains("ENCRYPTED") }) {
                throw KeyFormatError.unsupported("encrypted PEM")
            }
            switch block.label {
            case "PRIVATE KEY": return try readPKCS8(block.body)
            case "RSA PRIVATE KEY": return try SSHPrivateKey.rsa(pkcs1: block.body)
            case "EC PRIVATE KEY": return try readSEC1(block.body, algorithm: nil)
            case "ENCRYPTED PRIVATE KEY": throw KeyFormatError.unsupported("encrypted PEM")
            case "DSA PRIVATE KEY": throw KeyFormatError.weakKey("DSA")
            default: continue
            }
        }
        throw KeyFormatError.malformed
    }

    /// The first public key in `text`.
    public static func readPublic(_ text: String) throws -> SSHPublicKey {
        for block in try PEMBlock.all(in: text) {
            switch block.label {
            case "PUBLIC KEY": return try readSPKI(block.body)
            case "RSA PUBLIC KEY":
                var outer = DER.Reader(block.body)
                var reader = try outer.sequence()
                let key = SSHPublicKey(algorithm: .rsa, point: Data(), modulus: try reader.unsignedInteger(), exponent: try reader.unsignedInteger())
                try key.checkRSASize()
                return key
            default: continue
            }
        }
        throw KeyFormatError.malformed
    }

    static func readPKCS8(_ der: Data) throws -> SSHPrivateKey {
        var outer = DER.Reader(der)
        var info = try outer.sequence()
        guard try info.smallInteger() <= 1 else { throw KeyFormatError.malformed }
        var algorithm = try info.sequence()
        let oid = try algorithm.objectIdentifier()
        let privateKey = try info.expect(DER.octetString)
        switch oid {
        case OID.rsaEncryption:
            return try SSHPrivateKey.rsa(pkcs1: privateKey)
        case OID.ecPublicKey:
            return try readSEC1(privateKey, algorithm: try curve(algorithm.element()))
        case OID.ed25519:
            var inner = DER.Reader(privateKey)
            return try SSHPrivateKey.ed25519(seed: try inner.expect(DER.octetString))
        case OID.dsa:
            throw KeyFormatError.weakKey("DSA")
        default:
            throw KeyFormatError.unsupported("PKCS#8 algorithm")
        }
    }

    /// SEC1 ECPrivateKey. The curve comes from the PKCS#8 wrapper when there is one, or from the
    /// key's own parameters.
    static func readSEC1(_ der: Data, algorithm: SSHAlgorithm?) throws -> SSHPrivateKey {
        var outer = DER.Reader(der)
        var reader = try outer.sequence()
        guard try reader.smallInteger() == 1 else { throw KeyFormatError.malformed }
        let scalar = try reader.expect(DER.octetString)
        var curve = algorithm
        var point: Data?
        while !reader.isAtEnd {
            let element = try reader.element()
            var inner = DER.Reader(element.contents)
            if element.tag == 0xa0 {
                let named = try Self.curve(inner.element())
                guard curve == nil || curve == named else { throw KeyFormatError.malformed }
                curve = named
            } else if element.tag == 0xa1 {
                point = try inner.bitString()
            }
        }
        guard let curve else { throw KeyFormatError.malformed }
        let key = try SSHPrivateKey.ecdsa(curve, scalar: scalar)
        if let point, point != key.publicKey.point { throw KeyFormatError.mismatchedPair }
        return key
    }

    static func readSPKI(_ der: Data) throws -> SSHPublicKey {
        var outer = DER.Reader(der)
        var info = try outer.sequence()
        var algorithm = try info.sequence()
        let oid = try algorithm.objectIdentifier()
        let bits = try info.bitString()
        switch oid {
        case OID.rsaEncryption:
            var keyOuter = DER.Reader(bits)
            var key = try keyOuter.sequence()
            let publicKey = SSHPublicKey(algorithm: .rsa, point: Data(), modulus: try key.unsignedInteger(), exponent: try key.unsignedInteger())
            try publicKey.checkRSASize()
            return publicKey
        case OID.ecPublicKey:
            let key = SSHPublicKey(algorithm: try curve(algorithm.element()), point: bits, modulus: Data(), exponent: Data())
            _ = try key.ecdsaPublicKey()
            return key
        case OID.ed25519:
            guard bits.count == 32 else { throw KeyFormatError.malformed }
            return SSHPublicKey(algorithm: .ed25519, point: bits, modulus: Data(), exponent: Data())
        case OID.dsa:
            throw KeyFormatError.weakKey("DSA")
        default:
            throw KeyFormatError.unsupported("public key algorithm")
        }
    }

    /// The curve named by EC parameters: a named curve's OID or, as the `ssh-keygen` that comes
    /// with macOS writes them, explicit parameters, recognized by their field's prime. The key's
    /// public point is checked on the named curve afterwards, so a look-alike can't slip through.
    static func curve(_ parameters: DER.Element) throws -> SSHAlgorithm {
        switch parameters.tag {
        case DER.objectIdentifier:
            guard let curve = SSHAlgorithm(curveOID: parameters.contents) else { throw KeyFormatError.unsupported("EC curve") }
            return curve
        case DER.sequence:
            var reader = DER.Reader(parameters.contents)
            guard try reader.smallInteger() == 1 else { throw KeyFormatError.malformed }
            var field = try reader.sequence()
            guard try field.objectIdentifier() == OID.primeField else { throw KeyFormatError.unsupported("EC curve") }
            let prime = try field.unsignedInteger()
            guard let curve = [OID.p256Prime: SSHAlgorithm.ecdsaP256, OID.p384Prime: .ecdsaP384, OID.p521Prime: .ecdsaP521][prime] else {
                throw KeyFormatError.unsupported("EC curve")
            }
            return curve
        default:
            throw KeyFormatError.malformed
        }
    }

    // MARK: Writing

    /// The private key as unencrypted PKCS#8 PEM ("PRIVATE KEY").
    public static func writePrivate(_ key: SSHPrivateKey) -> String {
        let algorithm: Data
        let privateKey: Data
        switch key.algorithm {
        case .ed25519:
            algorithm = DER.sequence([DER.objectIdentifier(OID.ed25519)])
            privateKey = DER.octetString(key.scalar)
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            algorithm = DER.sequence([DER.objectIdentifier(OID.ecPublicKey), DER.objectIdentifier(key.algorithm.curveOID!)])
            privateKey = DER.sequence([DER.integer(1), DER.octetString(key.scalar), DER.explicit(1, DER.bitString(key.publicKey.point))])
        case .rsa:
            algorithm = DER.sequence([DER.objectIdentifier(OID.rsaEncryption), DER.nullValue])
            privateKey = key.rsaPKCS1!
        }
        let der = DER.sequence([DER.integer(0), algorithm, DER.octetString(privateKey)])
        return PEMBlock(label: "PRIVATE KEY", headers: [], body: der).armored()
    }

    /// The public key as SubjectPublicKeyInfo PEM ("PUBLIC KEY").
    public static func writePublic(_ key: SSHPublicKey) -> String {
        let algorithm: Data
        let bits: Data
        switch key.algorithm {
        case .ed25519:
            algorithm = DER.sequence([DER.objectIdentifier(OID.ed25519)])
            bits = key.point
        case .ecdsaP256, .ecdsaP384, .ecdsaP521:
            algorithm = DER.sequence([DER.objectIdentifier(OID.ecPublicKey), DER.objectIdentifier(key.algorithm.curveOID!)])
            bits = key.point
        case .rsa:
            algorithm = DER.sequence([DER.objectIdentifier(OID.rsaEncryption), DER.nullValue])
            bits = key.rsaPKCS1
        }
        let der = DER.sequence([algorithm, DER.bitString(bits)])
        return PEMBlock(label: "PUBLIC KEY", headers: [], body: der).armored()
    }
}
