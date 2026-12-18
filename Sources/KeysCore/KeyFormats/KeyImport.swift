import CryptoKit
import Foundation
import Security

/// A key read from a file or pasted text, in the one shape Keys stores every kind in: what it
/// shows about the key, its public text, and the secret to seal, if it has one.
public struct ImportedKey: Sendable {
    public enum Kind: String, Codable, Sendable, CaseIterable {
        /// A key SSH signs with; it can go in the agent.
        case ssh
        /// An age X25519 identity, for encrypting files.
        case age
        /// An OpenPGP key block.
        case pgp
        /// An X.509 certificate, public only.
        case certificate
    }

    /// Where it came from, to offer the same format back on export.
    public enum Format: String, Codable, Sendable {
        case openSSH, pem, jwk, age, pgp, sshPublicLine, x509
    }

    public let kind: Kind
    public let format: Format
    /// "Ed25519", "ECDSA P-256", "RSA 4096", "X25519", "PGP RSA 4096", "X.509".
    public let algorithm: String
    /// "SHA256:…" for SSH, the PGP fingerprint, the certificate's SHA-256.
    public let fingerprint: String
    /// What can be shared: an `authorized_keys` line, an age recipient, a public PGP block, a
    /// certificate.
    public let publicText: String
    /// The SSH comment, the PGP user ID or the certificate's subject.
    public let comment: String
    /// What gets sealed (see `KeySecret`); nil for public keys and certificates.
    public let secret: Data?
    /// The SSH public key, for SSH keys.
    public let sshPublicKey: SSHPublicKey?

    public var hasPrivateKey: Bool { secret != nil }

    // MARK: Reading

    /// Reads `text` in whichever format it is in. `passphrase` is used only by files that have
    /// one; without it they throw `passphraseRequired`, and the same text can be read again.
    public static func read(_ text: String, passphrase: String? = nil) throws -> ImportedKey {
        if OpenSSHKeyFile.matches(text) {
            let (key, comment) = try OpenSSHKeyFile.read(text, passphrase: passphrase)
            try key.checkPair()
            return ssh(key, comment: comment, format: .openSSH)
        }
        if PGPKeyInfo.matches(text) {
            let info = try PGPKeyInfo.read(text)
            return ImportedKey(
                kind: .pgp, format: .pgp, algorithm: "PGP \(info.algorithm)", fingerprint: info.fingerprint,
                publicText: info.publicBlock, comment: info.userID,
                secret: info.hasSecretKey ? Data(text.trimmingCharacters(in: .whitespacesAndNewlines).utf8) + Data("\n".utf8) : nil,
                sshPublicKey: nil
            )
        }
        if text.contains("PuTTY-User-Key-File") {
            throw KeyFormatError.unsupported("PuTTY")
        }
        if PEMKey.matchesPrivate(text) {
            let key = try PEMKey.readPrivate(text)
            try key.checkPair()
            return ssh(key, comment: "", format: .pem)
        }
        if PEMKey.matchesPublic(text) {
            return sshPublic(try PEMKey.readPublic(text), comment: "", format: .pem)
        }
        if text.contains("-----BEGIN CERTIFICATE-----") {
            return try certificate(text)
        }
        if AgeKey.matchesSecret(text) {
            let (variant, seed) = try AgeKey.readSecret(text)
            return try age(variant, seed: seed)
        }
        if AgeKey.matchesPublic(text) {
            let (variant, recipient) = try AgeKey.readPublic(text)
            return ageRecipient(variant, recipient: recipient, secret: nil)
        }
        if JWK.matches(text) {
            let (privateKey, publicKey) = try JWK.read(text)
            if let privateKey { return ssh(privateKey, comment: "", format: .jwk) }
            return sshPublic(publicKey, comment: "", format: .jwk)
        }
        let line = text.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        if let name = line.split(separator: " ").first.map(String.init), name.hasPrefix("ssh-") || name.hasPrefix("ecdsa-") || name.hasPrefix("sk-") {
            let (key, comment) = try SSHPublicKey.parse(line: line)
            return sshPublic(key, comment: comment, format: .sshPublicLine)
        }
        throw KeyFormatError.malformed
    }

    /// Whether `text` is an OpenSSH key file that needs a passphrase, to ask before reading it.
    public static func needsPassphrase(_ text: String) -> Bool {
        OpenSSHKeyFile.matches(text) && ((try? OpenSSHKeyFile.isEncrypted(text)) ?? false)
    }

    // MARK: Making keys

    public static func generateSSH(_ algorithm: SSHAlgorithm, comment: String, rsaBits: Int = 4096) throws -> ImportedKey {
        ssh(try SSHPrivateKey.generate(algorithm, rsaBits: rsaBits), comment: comment, format: .openSSH)
    }

    /// A new age identity: post-quantum hybrid unless `variant` says otherwise, as age-keygen does.
    public static func generateAge(_ variant: AgeKey.Variant = .postQuantum) throws -> ImportedKey {
        try age(variant, seed: AgeKey.generateSeed())
    }

    /// A key whose private half lives in the Secure Enclave: only its public half is known here.
    public static func secureEnclave(publicKey x963: Data, comment: String) throws -> ImportedKey {
        let key = SSHPublicKey(algorithm: .ecdsaP256, point: x963, modulus: Data(), exponent: Data())
        _ = try key.ecdsaPublicKey()
        return sshPublic(key, comment: comment, format: .openSSH)
    }

    // MARK: Shapes

    static func ssh(_ key: SSHPrivateKey, comment: String, format: Format) -> ImportedKey {
        ImportedKey(
            kind: .ssh, format: format, algorithm: label(key.publicKey), fingerprint: key.publicKey.fingerprint,
            publicText: key.publicKey.line(comment: comment), comment: comment, secret: key.sealedForm, sshPublicKey: key.publicKey
        )
    }

    static func sshPublic(_ key: SSHPublicKey, comment: String, format: Format) -> ImportedKey {
        ImportedKey(
            kind: .ssh, format: format, algorithm: label(key), fingerprint: key.fingerprint,
            publicText: key.line(comment: comment), comment: comment, secret: nil, sshPublicKey: key
        )
    }

    static func age(_ variant: AgeKey.Variant, seed: Data) throws -> ImportedKey {
        let recipient = try AgeKey.recipient(variant, seed: seed)
        return ageRecipient(variant, recipient: recipient, secret: Data(AgeKey.writeSecret(variant, seed: seed).utf8))
    }

    /// A post-quantum recipient is nearly two thousand characters: its ends stand for it.
    static func ageRecipient(_ variant: AgeKey.Variant, recipient: String, secret: Data?) -> ImportedKey {
        let fingerprint = recipient.count > 40 ? "\(recipient.prefix(16))…\(recipient.suffix(10))" : recipient
        return ImportedKey(
            kind: .age, format: .age, algorithm: variant.algorithm, fingerprint: fingerprint,
            publicText: recipient, comment: "", secret: secret, sshPublicKey: nil
        )
    }

    static func certificate(_ text: String) throws -> ImportedKey {
        guard let block = try PEMBlock.all(in: text).first(where: { $0.label == "CERTIFICATE" }),
              let certificate = SecCertificateCreateWithData(nil, block.body as CFData) else { throw KeyFormatError.malformed }
        let subject = SecCertificateCopySubjectSummary(certificate) as String? ?? ""
        let digest = block.body.sha256Hex(separator: ":")
        return ImportedKey(kind: .certificate, format: .x509, algorithm: "X.509", fingerprint: digest, publicText: block.armored(), comment: subject, secret: nil, sshPublicKey: nil)
    }

    /// "Ed25519", "ECDSA P-256", "RSA 4096".
    public static func label(_ key: SSHPublicKey) -> String {
        switch key.algorithm {
        case .ed25519: "Ed25519"
        case .ecdsaP256: "ECDSA P-256"
        case .ecdsaP384: "ECDSA P-384"
        case .ecdsaP521: "ECDSA P-521"
        case .rsa: "RSA \(key.bits)"
        }
    }
}

/// A sealed secret opened again, for showing, copying, exporting and, later, signing.
public enum KeySecret {
    case ssh(SSHPrivateKey)
    case age(AgeKey.Variant, seed: Data)
    case pgp(armored: String)

    public init(kind: ImportedKey.Kind, sealedForm: Data) throws {
        switch kind {
        case .ssh: self = .ssh(try SSHPrivateKey(sealedForm: sealedForm))
        case .age:
            let (variant, seed) = try AgeKey.readSecret(String(decoding: sealedForm, as: UTF8.self))
            self = .age(variant, seed: seed)
        case .pgp: self = .pgp(armored: String(decoding: sealedForm, as: UTF8.self))
        case .certificate: throw KeyFormatError.malformed
        }
    }

    /// The formats the private key can be written in.
    public enum ExportFormat: String, CaseIterable, Sendable {
        case openSSH, pkcs8, jwk, age, pgp
    }

    public var exportFormats: [ExportFormat] {
        switch self {
        case .ssh: [.openSSH, .pkcs8, .jwk]
        case .age: [.age]
        case .pgp: [.pgp]
        }
    }

    /// The private key as text, in `format`. Only OpenSSH's own format takes a passphrase.
    public func export(_ format: ExportFormat, comment: String, passphrase: String? = nil) throws -> String {
        switch (self, format) {
        case let (.ssh(key), .openSSH): return try OpenSSHKeyFile.write(key, comment: comment, passphrase: passphrase)
        case let (.ssh(key), .pkcs8): return PEMKey.writePrivate(key)
        case let (.ssh(key), .jwk): return JWK.writePrivate(key)
        case let (.age(variant, seed), .age):
            return "# public key: \(try AgeKey.recipient(variant, seed: seed))\n\(AgeKey.writeSecret(variant, seed: seed))\n"
        case let (.pgp(armored), .pgp): return armored
        default: throw KeyFormatError.unsupported(format.rawValue)
        }
    }

    /// The text shown when the private key is revealed: the format it is usually kept in.
    public func revealed(comment: String) throws -> String {
        try export(exportFormats[0], comment: comment)
    }
}

extension Data {
    func sha256Hex(separator: String = "") -> String {
        SHA256.hash(data: self).map { String(format: "%02X", $0) }.joined(separator: separator)
    }
}
