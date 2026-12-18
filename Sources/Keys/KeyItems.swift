import Foundation
import KeysCore

/// A key kept in a project: an SSH key, an age identity, a PGP key or a certificate. The vault
/// holds what can be shown and shared; the private half, when there is one, never enters the
/// vault: it is sealed in the keyring (see Keyring), or lives in the Secure Enclave.
struct KeyItem: Codable, Identifiable, Hashable {
    /// Also the id of its entry in the keyring.
    var id = UUID()
    var name = ""
    var notes = ""
    var kind = ImportedKey.Kind.ssh
    /// "Ed25519", "ECDSA P-256", "RSA 4096", "ML-KEM-768 + X25519", "PGP Ed25519", "X.509".
    var algorithm = ""
    var fingerprint = ""
    /// The text to share: an `authorized_keys` line, an age recipient, a public PGP block, a
    /// certificate.
    var publicText = ""
    /// The SSH comment, the PGP user ID or the certificate's subject.
    var comment = ""
    var storage = Storage.publicOnly
    /// The format it was imported in, offered first on export.
    var format = ImportedKey.Format.openSSH
    var createdAt = Date()
    var updatedAt = Date()

    enum Storage: String, Codable {
        /// The private key is sealed in the keyring.
        case keyring
        /// The private key was born in this Mac's Secure Enclave and never leaves it.
        case secureEnclave
        /// Only the public key or certificate was kept.
        case publicOnly
    }

    var hasPrivateKey: Bool { storage != .publicOnly }

    var displayName: String {
        if !name.isEmpty { return name }
        if !comment.isEmpty { return comment }
        return algorithm
    }

    /// "SSH · Ed25519", "age · ML-KEM-768 + X25519".
    var subtitle: String {
        "\(kind.title) · \(algorithm)"
    }

    var symbol: String {
        switch kind {
        case .ssh: "terminal"
        case .age: "lock.doc"
        case .pgp: "signature"
        case .certificate: "checkmark.seal"
        }
    }

    /// Searches look at the name, comment, kind, algorithm and fingerprint, never at key material.
    func matches(_ query: String) -> Bool {
        Search.contains(query, in: [name, comment, kind.title, algorithm, fingerprint])
    }

    /// The fingerprint's last characters, enough to tell keys apart in a list.
    var shortFingerprint: String {
        String(fingerprint.suffix(8))
    }

    /// A new item for a key just read or made; its private half goes to the keyring separately.
    init(_ key: ImportedKey, name: String, storage: Storage? = nil, now: Date = Date()) {
        self.name = name
        kind = key.kind
        algorithm = key.algorithm
        fingerprint = key.fingerprint
        publicText = key.publicText
        comment = key.comment
        format = key.format
        self.storage = storage ?? (key.hasPrivateKey ? .keyring : .publicOnly)
        createdAt = now
        updatedAt = now
    }

    init() {}
}

extension ImportedKey.Kind {
    var title: String {
        switch self {
        case .ssh: "SSH"
        case .age: "age"
        case .pgp: "PGP"
        case .certificate: localized("Certificado")
        }
    }
}

extension KeyFormatError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .malformed:
            localized("Não é uma chave que o Chaves reconheça, ou o arquivo está danificado.")
        case let .unsupported(what):
            switch what {
            case "encrypted PEM":
                localized("Esta chave PEM está protegida por senha num formato que o Chaves não abre. Converta-a com: ssh-keygen -p -f arquivo")
            case "chacha20-poly1305@openssh.com":
                localized("Esta chave usa a cifra chacha20-poly1305, que o Chaves não abre. Troque a frase-senha com: ssh-keygen -p -Z aes256-ctr -f arquivo")
            case "PuTTY":
                localized("Chaves do PuTTY não entram diretamente. Converta com: puttygen arquivo.ppk -O private-openssh -o chave")
            case "FIDO":
                localized("Chaves de segurança FIDO (sk-) dependem da própria chave física e ficam fora do Chaves.")
            case "certificate":
                localized("Certificados SSH ainda não entram no Chaves; guarde a chave que ele certifica.")
            case "bcrypt rounds":
                localized("Esta chave pede rodadas demais para abrir a frase-senha; o Chaves recusa para não travar.")
            default:
                localized("O Chaves ainda não aceita este tipo de chave (\(what)).")
            }
        case .passphraseRequired:
            localized("Esta chave está protegida por uma frase-senha.")
        case .wrongPassphrase:
            localized("A frase-senha não abre esta chave.")
        case let .weakKey(what):
            localized("\(what) não é mais segura para usar. Gere uma chave nova, Ed25519 por exemplo.")
        case .mismatchedPair:
            localized("A parte privada e a parte pública não formam um par.")
        }
    }
}

extension KeyItem {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try container.decodeIfPresent(String.self, forKey: .name) ?? ""
        notes = try container.decodeIfPresent(String.self, forKey: .notes) ?? ""
        kind = try container.decode(ImportedKey.Kind.self, forKey: .kind)
        algorithm = try container.decodeIfPresent(String.self, forKey: .algorithm) ?? ""
        fingerprint = try container.decodeIfPresent(String.self, forKey: .fingerprint) ?? ""
        publicText = try container.decodeIfPresent(String.self, forKey: .publicText) ?? ""
        comment = try container.decodeIfPresent(String.self, forKey: .comment) ?? ""
        storage = try container.decodeIfPresent(Storage.self, forKey: .storage) ?? .publicOnly
        format = (try? container.decodeIfPresent(ImportedKey.Format.self, forKey: .format)) ?? .openSSH
        createdAt = try container.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date()
        updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? createdAt
    }
}
