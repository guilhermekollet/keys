import CryptoKit
import Foundation
import KeysCore

/// The keys of the open vault: adding, making and removing them, and their private halves in the
/// keyring (see Keyring).
extension Vault {
    var keyringURL: URL { directory.appendingPathComponent(KeyringFile.fileName) }

    /// What is saved: the projects and the keyring they use.
    var currentContents: VaultContents {
        VaultContents(projects: projects, keyring: keyringBinding)
    }

    /// Every key in the vault, with its project, archived projects left out.
    var allKeys: [(project: Project, key: KeyItem)] {
        projects.filter { !$0.isArchived }.flatMap { project in project.keys.map { (project, $0) } }
    }

    /// The key already in the vault with this fingerprint, to warn before adding it twice.
    func existingKey(fingerprint: String) -> (project: Project, key: KeyItem)? {
        projects.lazy.flatMap { project in project.keys.map { (project, $0) } }.first { $0.1.fingerprint == fingerprint }
    }

    /// Whether the private half of `key` can be used here.
    func privateKeyAvailable(_ key: KeyItem) -> Bool {
        key.hasPrivateKey && keyring?.holds(key) == true
    }

    func noteRemovedKeys(from old: [Project]) {
        let now = Set(projects.flatMap(\.keys).map(\.id))
        removedKeyIDs.formUnion(old.flatMap(\.keys).map(\.id).filter { !now.contains($0) })
    }

    // MARK: Opening

    struct FoundKeyring {
        var file: KeyringFile?
        var handle: Data?
        var issue: Error?
    }

    /// The keyring on disk and its Secure Enclave key's handle, before Touch ID is asked for.
    func findKeyring() -> FoundKeyring {
        guard FileManager.default.fileExists(atPath: keyringURL.path) else { return FoundKeyring() }
        do {
            let file = try KeyringFile.read(from: keyringURL)
            do {
                return FoundKeyring(file: file, handle: try secretsDeviceKey.handle(for: file.recipient))
            } catch VaultError.missingDeviceKey {
                return FoundKeyring(file: file, issue: KeyringError.missingDeviceKey)
            } catch VaultError.otherDeviceKey, VaultError.unusableDeviceKey {
                return FoundKeyring(file: file, issue: KeyringError.otherKey)
            }
        } catch {
            return FoundKeyring(issue: error)
        }
    }

    /// Opens what `findKeyring` found with its unlocked key, if it is the keyring the vault names
    /// (`expected`). Problems are shown with the keys and never stop the vault from opening.
    func openKeyring(_ found: FoundKeyring, with key: AgreementKey?, for expected: KeyringBinding?) {
        keyring = nil
        keyringBinding = expected
        keyringProblem = nil
        keyringBackedUp = false
        removedKeyIDs = []
        // A vault that names no keyring uses none, whatever is in the folder: a keyring there is
        // nobody's, and anyone who can write to the folder could have put it there. It is set
        // aside, never used, when this vault gets its first private key (see `usableKeyring`).
        guard let expected else { return }
        guard let file = found.file else {
            keyringProblem = (found.issue ?? KeyringError.missingFile).localizedDescription
            return
        }
        do {
            if let issue = found.issue { throw issue }
            guard file.version <= KeyringFile.currentVersion else { throw KeyringError.newerVersion }
            guard file.binding == expected else { throw KeyringError.otherVault }
            guard let key else { throw KeyringError.missingDeviceKey }
            keyring = try Keyring.open(file, with: key)
        } catch {
            keyringProblem = error.localizedDescription
        }
    }

    /// A new keyring for this vault, with a new Secure Enclave key for its secrets key. Nothing
    /// is written yet.
    func makeKeyring() throws -> Keyring {
        let key = try secretsDeviceKey.create()
        return try Keyring.create(for: key.publicKey)
    }

    /// The open keyring, made now if this vault has none yet. A keyring the vault names but that
    /// couldn't be opened is never replaced.
    private func usableKeyring() throws -> Keyring {
        if let keyring { return keyring }
        if keyringProblem != nil || keyringBinding != nil { throw KeyringError.unavailable }
        try setAsideUnclaimedKeyring()
        return try makeKeyring()
    }

    /// Moves a keyring no vault names to Backups, so a new one can take its place. Kept, not
    /// deleted: it may be one a crash kept this vault from naming.
    func setAsideUnclaimedKeyring() throws {
        let manager = FileManager.default
        guard manager.fileExists(atPath: keyringURL.path) else { return }
        do {
            try manager.createDirectory(at: backupsURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            try manager.moveItem(at: keyringURL, to: backupsURL.appendingPathComponent("keyring-unclaimed-\(Self.stamp(Date()))-\(UUID().uuidString.prefix(8)).keys"))
        } catch {
            throw KeyringError.unavailable
        }
    }

    /// Writes `updated` as the keyring, taking in what another copy of the app added meanwhile.
    func storeKeyring(_ updated: Keyring) throws {
        var updated = updated
        try VaultFile.withFolderLocked(directory) {
            let manager = FileManager.default
            var floor = secretsDeviceKey.keyringGeneration(of: updated.id) ?? 0
            if manager.fileExists(atPath: keyringURL.path) {
                let onDisk = try KeyringFile.read(from: keyringURL)
                try updated.takeIn(onDisk, except: removedKeyIDs)
                if onDisk.id == updated.id { floor = max(floor, onDisk.generation ?? 0) }
                backUpKeyringOnce()
            }
            updated.advanceGeneration(past: floor)
            try updated.file.write(to: keyringURL)
            secretsDeviceKey.recordKeyringGeneration(updated.file.generation ?? 0, of: updated.id)
        }
        keyring = updated
        if keyringBinding != updated.file.binding {
            keyringBinding = updated.file.binding
            saveSoon()
        }
    }

    /// Before the keyring is first written in a session, it is copied to Backups, as the vault is.
    private func backUpKeyringOnce() {
        guard !keyringBackedUp else { return }
        let manager = FileManager.default
        do {
            try manager.createDirectory(at: backupsURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let copy = backupsURL.appendingPathComponent("keyring-\(Self.stamp(Date())).keys")
            if !manager.fileExists(atPath: copy.path) { try manager.copyItem(at: keyringURL, to: copy) }
            keyringBackedUp = true
            let copies = try manager.contentsOfDirectory(at: backupsURL, includingPropertiesForKeys: nil)
                .filter { $0.lastPathComponent.hasPrefix("keyring-") }
                .sorted { $0.lastPathComponent > $1.lastPathComponent }
            for old in copies.dropFirst(Self.backupCount) { try? manager.removeItem(at: old) }
        } catch {
            // A missing copy must not stop the keyring from being written.
        }
    }

    /// An older copy of the keyring put back in place (from Backups, say) still opens: its MAC
    /// checks out. Keys removed since are dropped at once, and the person is told, since the SSH
    /// agent's rules in it are the older ones too.
    func dropWhatAnOlderKeyringBroughtBack() {
        guard var updated = keyring, let newest = secretsDeviceKey.keyringGeneration(of: updated.id),
              (updated.file.generation ?? 0) < newest else { return }
        keyringProblem = KeyringError.olderCopy.localizedDescription
        let inUse = Set(projects.flatMap(\.keys).map(\.id))
        let stale = Set(updated.entries.map(\.id)).subtracting(inUse)
        removedKeyIDs.formUnion(stale)
        updated.remove(stale)
        try? storeKeyring(updated)
    }

    /// Removes from the keyring the private halves of keys removed in this session and still gone.
    func pruneKeyring() {
        guard var updated = keyring, !removedKeyIDs.isEmpty else { return }
        let inUse = Set(projects.flatMap(\.keys).map(\.id))
        let gone = removedKeyIDs.subtracting(inUse).filter { updated.contains($0) }
        guard !gone.isEmpty else { return }
        updated.remove(gone)
        try? storeKeyring(updated)
    }

    /// Keeps the names in the keyring, which a locked vault's SSH agent will show, as in the vault.
    func syncKeyringNames() {
        guard var updated = keyring else { return }
        let before = updated.file
        for key in projects.flatMap(\.keys) where key.hasPrivateKey {
            updated.rename(key.id, to: key.displayName)
        }
        guard updated.file != before else { return }
        try? storeKeyring(updated)
    }

    // MARK: The SSH agent

    /// How the SSH agent may use `key`, as the keyring has it.
    func agentRules(for key: KeyItem) -> AgentKeyRules {
        keyring?.entries.first { $0.id == key.id }?.agentRules ?? AgentKeyRules()
    }

    func setAgentRules(_ rules: AgentKeyRules, for key: KeyItem) throws {
        guard state == .unlocked, !isSample, var updated = keyring, updated.holds(key) else { throw KeyringError.unavailable }
        updated.setAgentRules(rules, for: key.id)
        guard updated.file != keyring?.file else { return }
        try storeKeyring(updated)
    }

    // MARK: Adding

    /// Adds `imported` to the project `projectID`, its private half sealed in the keyring first.
    @discardableResult
    func addKey(_ imported: ImportedKey, name: String, notes: String = "", storage: KeyItem.Storage? = nil, secret: Data? = nil, to projectID: Project.ID) throws -> KeyItem {
        guard state == .unlocked, !isSample, let index = projects.firstIndex(where: { $0.id == projectID }) else { throw KeyringError.unavailable }
        let now = Date()
        var item = KeyItem(imported, name: name.trimmingCharacters(in: .whitespacesAndNewlines), storage: storage, now: now)
        item.notes = notes
        if let secret = secret ?? imported.secret {
            var updated = try usableKeyring()
            try updated.add(item, secret: secret, now: now)
            try storeKeyring(updated)
        }
        projects[index].keys.append(item)
        projects[index].updatedAt = now
        return item
    }

    /// What a new key can be.
    enum NewKey: String, CaseIterable, Identifiable {
        case ed25519, secureEnclave, rsa, ecdsa, age

        var id: Self { self }

        var title: String {
            switch self {
            case .ed25519: localized("SSH Ed25519")
            case .secureEnclave: localized("SSH no Secure Enclave (P-256)")
            case .rsa: localized("SSH RSA 4096")
            case .ecdsa: localized("SSH ECDSA P-256")
            case .age: localized("age (pós-quântica)")
            }
        }

        var detail: String {
            switch self {
            case .ed25519: localized("A escolha padrão para SSH e para assinar commits.")
            case .secureEnclave: localized("A mais segura: nasce no chip deste Mac e nunca sai dele, nem em backup. Cadastre também uma chave de reserva nos mesmos servidores.")
            case .rsa: localized("Para servidores antigos e serviços que não aceitam ECDSA, como o EC2 da AWS.")
            case .ecdsa: localized("Para serviços que pedem uma chave NIST.")
            case .age: localized("Para cifrar arquivos com age; híbrida ML-KEM-768 + X25519, como o age-keygen faz.")
            }
        }
    }

    /// Makes a new key and adds it to the project `projectID`.
    @discardableResult
    func generateKey(_ kind: NewKey, name: String, comment: String, to projectID: Project.ID) async throws -> KeyItem {
        switch kind {
        case .secureEnclave:
            let made = try secretsDeviceKey.enclave.makeSigningKey()
            let imported = try ImportedKey.secureEnclave(publicKey: made.publicKey, comment: comment)
            return try addKey(imported, name: name, storage: .secureEnclave, secret: made.handle, to: projectID)
        case .age:
            return try addKey(try ImportedKey.generateAge(), name: name, to: projectID)
        case .ed25519, .rsa, .ecdsa:
            let algorithm: SSHAlgorithm = kind == .ed25519 ? .ed25519 : kind == .rsa ? .rsa : .ecdsaP256
            // A 4096-bit RSA key can take a second or two: off the main thread.
            let imported = try await Task.detached { try ImportedKey.generateSSH(algorithm, comment: comment) }.value
            return try addKey(imported, name: name, to: projectID)
        }
    }

    // MARK: Private halves

    /// The private half of `key`, after the person confirms with Touch ID or the Mac's password.
    func revealSecret(of key: KeyItem, reason: String) async throws -> KeySecret {
        guard key.storage == .keyring else { throw KeyringError.missingKey }
        guard let keyring else { throw KeyringError.unavailable }
        guard keyring.holds(key) else { throw keyring.contains(key.id) ? KeyringError.mismatchedKey : KeyringError.missingKey }
        try await secretsDeviceKey.enclave.confirm(reason: reason)
        // Opened from the keyring as it is now: the vault may have locked during the prompt.
        guard state == .unlocked, let current = self.keyring else { throw KeyringError.unavailable }
        return try KeySecret(kind: key.kind, sealedForm: current.secret(of: key))
    }

    // MARK: Backups

    /// The contents and, when there are any, the private keys of the keyring, for a backup. Taking
    /// the private keys out asks for Touch ID. Secure Enclave keys stay out: they work only in
    /// this Mac's chip.
    func backupPayload() async throws -> BackupPayload {
        var payload = BackupPayload(contents: currentContents)
        payload.contents.keyring = nil
        guard let keyring else { return payload }
        let items = projects.flatMap(\.keys).filter { $0.storage == .keyring && keyring.holds($0) }
        guard !items.isEmpty else { return payload }
        try await secretsDeviceKey.enclave.confirm(reason: localized("incluir as chaves privadas no backup"))
        guard state == .unlocked, let current = self.keyring else { throw KeyringError.unavailable }
        payload.keys = items.compactMap { item in (try? current.secret(of: item)).map { BackupPayload.Key(id: item.id, secret: $0) } }
        return payload
    }

    /// The private keys of a backup that belong to its items: each must open as a key of the
    /// item's kind whose public half is the item's. Any other is left out, so a changed backup
    /// can't pair a public key with someone else's private one.
    nonisolated static func verifiedKeys(_ keys: [BackupPayload.Key], for projects: [Project]) -> [(KeyItem, Data)] {
        let items = Dictionary(projects.flatMap(\.keys).map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return keys.compactMap { entry in
            guard let item = items[entry.id], item.storage == .keyring,
                  let secret = try? KeySecret(kind: item.kind, sealedForm: entry.secret),
                  let text = try? secret.revealed(comment: item.comment),
                  let opened = try? ImportedKey.read(text),
                  opened.kind == item.kind, opened.fingerprint == item.fingerprint,
                  opened.publicText == item.publicText else { return nil }
            return (item, entry.secret)
        }
    }

    /// Seals the private keys a backup brought, for the items of `incoming` that have none here.
    func takeInKeys(_ keys: [BackupPayload.Key], for incoming: [Project]) throws {
        let needed = Self.verifiedKeys(keys, for: incoming).filter { item, _ in keyring?.holds(item) != true }
        guard !needed.isEmpty else { return }
        var updated = try usableKeyring()
        for (item, secret) in needed {
            try updated.add(item, secret: secret)
        }
        try storeKeyring(updated)
    }
}
