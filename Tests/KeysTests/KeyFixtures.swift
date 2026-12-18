// Helpers for the keyring's tests (see KeyringTests), kept out of the files that import Testing
// for the reason Fixtures.swift gives.
import CryptoKit
import Foundation
@testable import Keys
import KeysCore

@MainActor
extension FakeMac {
    /// An open vault on this Mac with one project, ready for keys.
    func vaultWithProject() -> (vault: Vault, project: Project.ID) {
        let vault = launch()
        vault.create()
        return (vault, vault.addProject())
    }

    var keyringPath: URL { url(.standard).appendingPathComponent(KeyringFile.fileName) }

    func keyringFile() throws -> KeyringFile { try KeyringFile.read(from: keyringPath) }

    func writeKeyring(_ file: KeyringFile) throws { try file.write(to: keyringPath) }

    func removeKeyring() throws { try FileManager.default.removeItem(at: keyringPath) }

    /// The vault file's version and its decrypted JSON, opened with this Mac's key the way the
    /// app opens it.
    func vaultOnDisk() async throws -> (version: Int, json: String) {
        let file = try VaultFile.read(from: url(.standard).appendingPathComponent("vault.keys"))
        let deviceKey = DeviceKey(directory: url(.standard), defaultDirectory: url(.standard), items: keychain, enclave: enclave)
        let key = try file.unwrapKey(with: try await deviceKey.unlock(try deviceKey.handle(for: file.recipient), reason: "test"))
        // JSONEncoder writes "/" as "\/": undone, so a fingerprint or key text can be looked for.
        let json = String(decoding: try file.open(with: key), as: UTF8.self).replacingOccurrences(of: "\\/", with: "/")
        return (file.version, json)
    }

    /// The Keychain items holding keyring keys, which no test may delete.
    var secretsKeyItems: [String] {
        keychain.items.keys.filter { $0.contains("secrets-key.") }.sorted()
    }

    /// Forgets the keyring's Secure Enclave key, as a Mac whose Keychain was reset would.
    func loseSecretsKey() {
        for name in secretsKeyItems { _ = keychain.take(name) }
    }

    /// A backup of `vault` in this Mac's folder, made the way the app makes one, and its version.
    func backUp(_ vault: Vault, password: String = "correct horse battery") async throws -> (url: URL, version: Int) {
        let payload = try await vault.backupPayload()
        let file = url(.standard).deletingLastPathComponent().appendingPathComponent("\(UUID().uuidString).keys-backup")
        let backup = try VaultBackup.seal(try payload.encoded(), password: password, iterations: 2_000, version: payload.version)
        try backup.write(to: file)
        return (file, backup.version)
    }
}

/// An SSH key made here, as text in OpenSSH's format, and its fingerprint.
func sshKeyFile() throws -> (text: String, fingerprint: String) {
    let key = try SSHPrivateKey.generate(.ed25519)
    return (try OpenSSHKeyFile.write(key, comment: "test key"), key.publicKey.fingerprint)
}

@MainActor
func importKey(_ text: String, into vault: Vault, project: Project.ID, name: String = "Deploy") throws -> KeyItem {
    try vault.addKey(try ImportedKey.read(text), name: name, to: project)
}

/// The private key the vault reveals for `key`, as OpenSSH text, or the error, as text.
@MainActor
func revealed(_ key: KeyItem, in vault: Vault) async -> String {
    do {
        let secret = try await vault.revealSecret(of: key, reason: "test")
        return try secret.revealed(comment: key.comment)
    } catch {
        return "\(error)"
    }
}

/// The fingerprint of what the vault reveals for `key`.
@MainActor
func revealedFingerprint(_ key: KeyItem, in vault: Vault) async -> String {
    let text = await revealed(key, in: vault)
    return (try? ImportedKey.read(text).fingerprint) ?? text
}

/// Swaps the sealed private halves of the keyring's first two entries.
func swappingSeals(_ file: KeyringFile) -> KeyringFile {
    var file = file
    let first = file.entries[0].sealed
    file.entries[0].sealed = file.entries[1].sealed
    file.entries[1].sealed = first
    return file
}

/// A keyring made for another Mac's key, for the same id: it must not open here.
func keyringOfAnotherMac(like file: KeyringFile) throws -> KeyringFile {
    try Keyring.create(id: file.id, for: P256.KeyAgreement.PrivateKey().publicKey).file
}

/// Seals and opens a key in a keyring made for a software key, then opens the keyring again
/// after `change`: "opened" or the error.
func keyringAfter(_ change: (inout KeyringFile) -> Void) -> String {
    do {
        let device = P256.KeyAgreement.PrivateKey()
        var keyring = try Keyring.create(for: device.publicKey)
        let one = KeyItem(try ImportedKey.generateSSH(.ed25519, comment: ""), name: "one")
        let two = KeyItem(try ImportedKey.generateSSH(.ed25519, comment: ""), name: "two")
        try keyring.add(one, secret: Data("one".utf8))
        try keyring.add(two, secret: Data("two".utf8))
        var file = keyring.file
        change(&file)
        let opened = try Keyring.open(file, with: device)
        _ = try opened.secret(of: one)
        _ = try opened.secret(of: two)
        return "opened"
    } catch {
        return "\(error)"
    }
}

/// A keyring that opens on this Mac and has the vault's keyring id, but whose secrets key someone
/// else chose: what a person who can write to the folder could put there.
@MainActor
func forgedKeyring(like file: KeyringFile) throws -> KeyringFile {
    try Keyring.create(id: file.id, for: try P256.KeyAgreement.PublicKey(x963Representation: file.recipient)).file
}

/// The keyrings set aside in the vault's Backups folder because no vault named them.
@MainActor
extension FakeMac {
    var unclaimedKeyrings: [String] {
        let backups = url(.standard).appendingPathComponent("Backups")
        return ((try? FileManager.default.contentsOfDirectory(atPath: backups.path)) ?? []).filter { $0.hasPrefix("keyring-unclaimed-") }
    }

    /// Puts a keyring sealed for this Mac's secrets key in the folder of a vault that names none.
    func plantKeyring(for vault: Vault) throws {
        let key = try vault.secretsDeviceKey.create()
        try Keyring.create(for: key.publicKey).file.write(to: keyringPath)
    }
}

/// Which of a backup's private keys a vault takes in, by item name, when the backup pairs each
/// item with `secrets` (item name → the name of the key whose private half it carries).
func keysTakenIn(pairing secrets: [String: String]) throws -> [String] {
    var made: [String: (item: KeyItem, secret: Data)] = [:]
    for name in Set(secrets.keys).union(secrets.values) {
        let imported = try ImportedKey.generateSSH(.ed25519, comment: name)
        made[name] = (KeyItem(imported, name: name), imported.secret!)
    }
    var project = Project(name: "p")
    project.keys = secrets.keys.sorted().map { made[$0]!.item }
    let keys = secrets.map { BackupPayload.Key(id: made[$0.key]!.item.id, secret: made[$0.value]!.secret) }
    return Vault.verifiedKeys(keys, for: [project]).map(\.0.name).sorted()
}

/// Another key under the id of `key`, as a merged backup could bring.
func anotherKey(withTheIDOf key: KeyItem) throws -> KeyItem {
    var other = KeyItem(try ImportedKey.generateSSH(.ed25519, comment: "other"), name: "other")
    other.id = key.id
    return other
}

@MainActor
extension FakeMac {
    /// Makes the Secure Enclave stop opening the keyring's key, its Keychain item still there.
    func loseSecretsKeyInEnclave() {
        for name in secretsKeyItems {
            if let handle = keychain.take(name) {
                keychain.putBack(handle, as: name)
                enclave.lostHandles.insert(handle)
            }
        }
    }

    /// Writes garbage over the vault file, as a damaged disk would.
    func damageVault() throws {
        try Data("not a vault".utf8).write(to: url(.standard).appendingPathComponent("vault.keys"))
    }
}
