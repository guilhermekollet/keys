import CryptoKit
import Foundation
import KeysCore

/// Where private keys live: `keyring.keys`, next to the vault, never inside it.
///
/// Each private key is sealed with ChaCha20-Poly1305 under a key derived from the keyring's
/// secrets key, a random 256-bit key of its own. The secrets key is sealed the way the vault key
/// is (see VaultFile), but for a second Secure Enclave key: so the private keys stay out of the
/// vault's JSON, its search, its undo and its automatic copies, and a later SSH agent can use them
/// without opening the vault. Each seal authenticates the key's id, its public half, the keyring
/// and the secrets key's epoch, so seals can't be swapped between keys, keyrings or epochs; a MAC
/// over the whole list catches a renamed or reordered key.
struct KeyringFile: Codable, Equatable {
    static let formatName = "keys-keyring"
    static let currentVersion = 1
    static let fileName = "keyring.keys"

    var format = KeyringFile.formatName
    var version = KeyringFile.currentVersion
    /// The keyring's id, which the vault it belongs to keeps (see `KeyringBinding`).
    var id: UUID
    /// Goes up each time the secrets key is replaced.
    var epoch = 1
    /// The secrets key's Secure Enclave key, public half (X9.63).
    var recipient: Data
    var ephemeral: Data
    /// The secrets key, sealed for `recipient`.
    var wrappedKey: Data
    var entries: [Entry] = []
    /// Goes up with every write, under the MAC: with the newest one the Keychain records (see
    /// `DeviceKey.keyringGeneration`), it tells an older copy from the current file.
    var generation: Int?
    /// HMAC-SHA256 over everything above, with a key derived from the secrets key.
    var mac = Data()

    struct Entry: Codable, Equatable, Identifiable {
        /// The id of the key's item in the vault.
        var id: UUID
        var name: String
        var kind: ImportedKey.Kind
        var publicText: String
        var fingerprint: String
        var storage: KeyItem.Storage
        /// The private key's sealed form, or the Secure Enclave key's handle, sealed.
        var sealed: Data
        var createdAt: Date
        /// How the SSH agent may use the key; nil for the defaults. Covered by the MAC, so the
        /// agent can trust it once the keyring is open.
        var agent: AgentKeyRules?

        var agentRules: AgentKeyRules { agent ?? AgentKeyRules() }

        /// The SSH public key, for an SSH key whose private half is here.
        var sshPublicKey: SSHPublicKey? {
            guard kind == .ssh, storage != .publicOnly else { return nil }
            return try? SSHPublicKey.parse(line: publicText).key
        }
    }

    /// What wraps the secrets key authenticates.
    var header: Data {
        var data = Data("\(format)/\(version)/\(id.uuidString)/\(epoch)".utf8)
        data.append(recipient)
        data.append(ephemeral)
        return data
    }

    /// What the vault keeps to know this keyring from any other (see `KeyringBinding`).
    var binding: KeyringBinding {
        KeyringBinding(id: id, commitment: Data(SHA256.hash(data: header + wrappedKey)))
    }

    static func read(from url: URL) throws -> KeyringFile {
        do {
            return try JSONDecoder().decode(KeyringFile.self, from: Data(contentsOf: url))
        } catch {
            throw KeyringError.damaged
        }
    }

    /// Writes atomically, readable only by the user.
    func write(to url: URL) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(self).write(to: url, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

/// The keyring, opened: its file and the secrets key, kept only while the vault is open.
struct Keyring {
    private(set) var file: KeyringFile
    private let secretsKey: SymmetricKey

    var id: UUID { file.id }
    var entries: [KeyringFile.Entry] { file.entries }

    /// A new, empty keyring whose secrets key is sealed for `deviceKey` (its public half is
    /// enough: creating one never asks for Touch ID).
    static func create(id: UUID = UUID(), for deviceKey: P256.KeyAgreement.PublicKey) throws -> Keyring {
        let secretsKey = SymmetricKey(size: .bits256)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        var file = KeyringFile(id: id, recipient: deviceKey.x963Representation, ephemeral: ephemeral.publicKey.x963Representation, wrappedKey: Data())
        let wrapping = wrappingKey(try ephemeral.sharedSecretFromKeyAgreement(with: deviceKey), file: file)
        file.wrappedKey = try ChaChaPoly.seal(secretsKey.withUnsafeBytes { Data($0) }, using: wrapping, authenticating: file.header).combined
        var keyring = Keyring(file: file, secretsKey: secretsKey)
        keyring.file.mac = keyring.computeMAC()
        return keyring
    }

    /// Opens `file` with its Secure Enclave key, and checks that nothing in it was changed.
    static func open(_ file: KeyringFile, with deviceKey: AgreementKey) throws -> Keyring {
        guard file.format == KeyringFile.formatName else { throw KeyringError.damaged }
        guard file.version <= KeyringFile.currentVersion else { throw KeyringError.newerVersion }
        guard deviceKey.publicKey.x963Representation == file.recipient else { throw KeyringError.otherKey }
        let secretsKey: SymmetricKey
        do {
            let ephemeral = try P256.KeyAgreement.PublicKey(x963Representation: file.ephemeral)
            let wrapping = wrappingKey(try deviceKey.sharedSecretFromKeyAgreement(with: ephemeral), file: file)
            secretsKey = SymmetricKey(data: try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: file.wrappedKey), using: wrapping, authenticating: file.header))
        } catch {
            throw KeyringError.damaged
        }
        let keyring = Keyring(file: file, secretsKey: secretsKey)
        guard HMAC<SHA256>.isValidAuthenticationCode(file.mac, authenticating: keyring.macInput(), using: keyring.derived("mac")) else {
            throw KeyringError.damaged
        }
        return keyring
    }

    private static func wrappingKey(_ secret: SharedSecret, file: KeyringFile) -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: file.ephemeral + file.recipient, sharedInfo: Data("keys keyring secrets key v1".utf8), outputByteCount: 32
        )
    }

    private func derived(_ purpose: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: secretsKey, info: Data("keys keyring \(purpose) v1".utf8), outputByteCount: 32)
    }

    /// The MAC covers the header and every entry, in order.
    private func computeMAC() -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: macInput(), using: derived("mac")))
    }

    private func macInput() -> Data {
        var copy = file
        copy.mac = Data()
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        encoder.dateEncodingStrategy = .secondsSince1970
        return (try? encoder.encode(copy)) ?? Data()
    }

    private func entryAAD(_ entry: KeyringFile.Entry) -> Data {
        Data("keys-keyring-entry/\(file.id.uuidString)/\(file.epoch)/\(entry.id.uuidString)/\(entry.kind.rawValue)/\(entry.storage.rawValue)/\(entry.publicText)".utf8)
    }

    // MARK: Keys

    func contains(_ id: UUID) -> Bool { file.entries.contains { $0.id == id } }

    /// Whether the keyring has the private half of `item` itself, not only one under its id.
    func holds(_ item: KeyItem) -> Bool {
        file.entries.contains { $0.id == item.id && $0.kind == item.kind && $0.storage == item.storage && $0.publicText == item.publicText }
    }

    /// The secret of `item`: its sealed form (see `KeySecret`), or its Secure Enclave handle. The
    /// entry must be for the same key as the item, public half and all: a vault item that changed
    /// under the same id (a merged backup, say) never gets another key's private half.
    func secret(of item: KeyItem) throws -> Data {
        guard let entry = file.entries.first(where: { $0.id == item.id }) else { throw KeyringError.missingKey }
        guard entry.kind == item.kind, entry.storage == item.storage, entry.publicText == item.publicText else {
            throw KeyringError.mismatchedKey
        }
        return try secret(of: entry)
    }

    /// The secret of one of this keyring's entries, as the SSH agent uses it.
    func secret(of entry: KeyringFile.Entry) throws -> Data {
        guard file.entries.contains(entry) else { throw KeyringError.missingKey }
        do {
            return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: entry.sealed), using: derived("seal"), authenticating: entryAAD(entry))
        } catch {
            throw KeyringError.damaged
        }
    }

    /// Adds the secret of `item`, replacing one with the same id.
    mutating func add(_ item: KeyItem, secret: Data, now: Date = Date()) throws {
        var entry = KeyringFile.Entry(
            id: item.id, name: item.displayName, kind: item.kind, publicText: item.publicText,
            fingerprint: item.fingerprint, storage: item.storage, sealed: Data(), createdAt: now
        )
        entry.sealed = try ChaChaPoly.seal(secret, using: derived("seal"), authenticating: entryAAD(entry)).combined
        file.entries.removeAll { $0.id == item.id }
        file.entries.append(entry)
        file.mac = computeMAC()
    }

    /// Keeps the name the agent will show in step with the vault's.
    mutating func rename(_ id: UUID, to name: String) {
        guard let index = file.entries.firstIndex(where: { $0.id == id }), file.entries[index].name != name else { return }
        file.entries[index].name = name
        file.mac = computeMAC()
    }

    /// Sets how the SSH agent may use a key.
    mutating func setAgentRules(_ rules: AgentKeyRules, for id: UUID) {
        guard let index = file.entries.firstIndex(where: { $0.id == id }) else { return }
        let stored: AgentKeyRules? = rules == AgentKeyRules() ? nil : rules
        guard file.entries[index].agent != stored else { return }
        file.entries[index].agent = stored
        file.mac = computeMAC()
    }

    mutating func remove(_ ids: Set<UUID>) {
        let before = file.entries.count
        file.entries.removeAll { ids.contains($0.id) }
        if file.entries.count != before { file.mac = computeMAC() }
    }

    /// Takes in the entries of `other`, this same keyring as another copy of the app wrote it,
    /// that this one doesn't have and didn't remove (`removed`). `other` is checked with this
    /// keyring's secrets key first; a different keyring throws `otherVault`, a changed one `damaged`.
    /// Marks the keyring as newer than `floor`, before it is written.
    mutating func advanceGeneration(past floor: Int) {
        file.generation = max(file.generation ?? 0, floor) + 1
        file.mac = computeMAC()
    }

    mutating func takeIn(_ other: KeyringFile, except removed: Set<UUID>) throws {
        guard other != file else { return }
        guard other.id == file.id, other.epoch == file.epoch, other.recipient == file.recipient,
              other.ephemeral == file.ephemeral, other.wrappedKey == file.wrappedKey else { throw KeyringError.otherVault }
        let theirs = Keyring(file: other, secretsKey: secretsKey)
        guard HMAC<SHA256>.isValidAuthenticationCode(other.mac, authenticating: theirs.macInput(), using: derived("mac")) else {
            throw KeyringError.damaged
        }
        // An older copy put back in place has nothing to add: what is missing from it was removed.
        guard (other.generation ?? 0) >= (file.generation ?? 0) else { return }
        let missing = other.entries.filter { entry in !removed.contains(entry.id) && !file.entries.contains { $0.id == entry.id } }
        guard !missing.isEmpty else { return }
        file.entries += missing
        file.mac = computeMAC()
    }
}

enum KeyringError: LocalizedError, Equatable {
    case damaged
    case newerVersion
    case otherKey
    case missingKey
    case otherVault
    case missingDeviceKey
    case missingFile
    case unavailable
    case mismatchedKey
    case olderCopy

    var errorDescription: String? {
        switch self {
        case .damaged:
            localized("O chaveiro das chaves privadas está danificado ou foi alterado; as chaves privadas não podem ser usadas.")
        case .newerVersion:
            localized("O chaveiro foi salvo por uma versão mais nova do Chaves. Atualize o app para usar as chaves privadas.")
        case .otherKey, .missingDeviceKey:
            localized("A chave que abre o chaveiro não está neste Mac, então as chaves privadas não podem ser usadas aqui. Elas voltam por um backup com senha.")
        case .missingKey:
            localized("A chave privada não está no chaveiro deste Mac. Ela volta por um backup com senha que a tenha.")
        case .otherVault:
            localized("O chaveiro desta pasta é de outro cofre; as chaves privadas dele não foram usadas.")
        case .missingFile:
            localized("O chaveiro com as chaves privadas deste cofre não está na pasta do cofre. Elas voltam por um backup com senha.")
        case .unavailable:
            localized("O chaveiro não pôde ser aberto, então nenhuma chave privada foi guardada.")
        case .mismatchedKey:
            localized("A chave privada guardada não é a desta chave pública. Ela não foi usada.")
        case .olderCopy:
            localized("O chaveiro no disco era uma cópia mais antiga do que a última que o Chaves gravou. As chaves que você tinha removido saíram de novo; confira as regras do agente SSH de cada chave.")
        }
    }
}
