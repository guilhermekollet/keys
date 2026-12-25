import AppKit
import CryptoKit
import LocalAuthentication
import SwiftUI

/// The vault while the app runs: locked, or open with its projects in memory. Every change is
/// sealed and written back to disk shortly after it is made.
@MainActor
final class Vault: ObservableObject {
    static let shared = Vault(
        sample: CommandLine.arguments.contains("--sample") || CommandLine.arguments.contains("--snapshot"),
        directory: directory,
        deviceKey: systemDeviceKey(for: directory)
    )

    enum State: Equatable {
        /// There is no vault on this Mac yet.
        case new
        case locked
        case unlocked
        /// There is a vault, but it can't be opened here; the text says why.
        case unreadable(String)
    }

    @Published private(set) var state: State
    @Published var projects: [Project] = [] {
        didSet {
            // Only edits: opening sets the projects before the state, so it never writes by itself.
            if state == .unlocked, projects != oldValue {
                noteRemovedKeys(from: oldValue)
                edited = true
                scheduleSave()
                scheduleBreachCheck(after: 3)
            }
        }
    }
    /// The project open in the main window, and the part of it on screen; the menu bar panel
    /// sets them too, to open an access or a variable where it is.
    @Published var selection: Project.ID? {
        didSet { if selection != nil { showingKeys = false } }
    }
    @Published var section = ProjectSection.all
    /// Whether the window shows every key (see AllKeysView) instead of the start page.
    @Published var showingKeys = false
    @Published private(set) var isUnlocking = false
    /// When Touch ID last opened the vault; it locks again `Preferences.unlockMinutes` later.
    @Published private(set) var unlockedAt: Date?
    /// Whether the last attempt to unlock failed at the Keychain: the key may well be fine, so
    /// the lock screen offers to try again, never a new vault.
    @Published private(set) var keyAccessFailed = false
    /// The edits a lock couldn't save. They wait in memory sealed like the file, so the vault
    /// still locks, with no key and nothing readable kept, and saving them needs no Touch ID.
    @Published private var unsaved: UnsavedEdits?
    var hasUnsavedEdits: Bool { unsaved != nil }
    /// The last thing that went wrong, shown until the next attempt.
    @Published var problem: String?
    /// How the last edits fared, for the title bar (see SaveStatusView).
    @Published private(set) var saveStatus = SaveStatus.idle

    enum SaveStatus: Equatable {
        case idle, saving, saved, failed
    }
    /// Without a sensor to wait at (see LockedScreen), the lock screen opens the system's window
    /// by itself once per launch; after a lock that waits for a click.
    var askedOnLaunch = false
    /// `--sample` (and `--snapshot`) open a made-up vault in memory, for screenshots and UI work.
    /// Nothing is saved and it never locks.
    let isSample: Bool

    let directory: URL
    private let deviceKey: DeviceKey
    /// The Secure Enclave key of the keyring's secrets key (see Keyring).
    let secretsDeviceKey: DeviceKey
    /// The keyring, open while the vault is, when there is one and it could be opened.
    var keyring: Keyring?
    /// The keyring of these contents (see `KeyringBinding`).
    var keyringBinding: KeyringBinding?
    /// Why the private keys can't be used, when the keyring couldn't be opened.
    @Published var keyringProblem: String?
    /// Keys removed while the vault was open: their private halves leave the keyring when it
    /// locks, unless undo brought them back by then.
    var removedKeyIDs: Set<UUID> = []
    /// Whether the keyring as it was before this session was copied to Backups.
    var keyringBackedUp = false
    private struct UnsavedEdits {
        let sealed: VaultFile
        /// The file as last saved. They only replace the vault while it is still this.
        let lastSaved: VaultFile
    }

    private var key: SymmetricKey?
    /// The vault as last read from or written to disk.
    private var file: VaultFile?
    private var pendingSave: Task<Void, Never>?
    private var savingAgain: Task<Void, Never>?
    /// Says where edits went when the vault changed before they could be saved. It outlives
    /// `problem`, so unlocking doesn't hide it.
    @Published private(set) var keptAside: String?
    private var filesKeptAside: [String] = []
    /// Whether anything open here still has to be written. Without it nothing is: the file may
    /// hold another copy's newer work.
    private var edited = false
    /// Whether `problem` is a failed save, which the next one that works takes back.
    private var saveFailed = false
    private var backedUp = false
    private let autoLock = AutoLock()

    /// `KEYS_VAULT_DIR` points the app at another folder, to try things without touching your
    /// vault. Its keys are kept apart too (see DeviceKey).
    nonisolated static var directory: URL {
        if let custom = ProcessInfo.processInfo.environment["KEYS_VAULT_DIR"], !custom.isEmpty {
            return URL(fileURLWithPath: (custom as NSString).expandingTildeInPath)
        }
        return defaultDirectory
    }

    nonisolated static var defaultDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Keys")
    }

    private static func systemDeviceKey(for directory: URL) -> DeviceKey {
        DeviceKey(directory: directory, defaultDirectory: defaultDirectory, items: SystemKeychainItems(), enclave: SystemEnclave())
    }

    var fileURL: URL { directory.appendingPathComponent("vault.keys") }
    var backupsURL: URL { directory.appendingPathComponent("Backups") }
    /// How many earlier copies of the vault are kept.
    static let backupCount = 20

    init(sample: Bool, directory: URL, deviceKey: DeviceKey) {
        isSample = sample
        self.directory = directory
        self.deviceKey = deviceKey
        secretsDeviceKey = deviceKey.sibling(.secrets)
        if sample {
            state = .unlocked
            unlockedAt = Date()
            projects = SampleVault.projects
            selection = projects.first { !$0.credentials.isEmpty && $0.parentID != nil }?.id
        } else {
            state = FileManager.default.fileExists(atPath: directory.appendingPathComponent("vault.keys").path) ? .locked : .new
        }
    }

    /// A vault in memory that only shows `state`, for drawing the lock screen (see Snapshot).
    init(previewing state: State, accessError: KeychainAccessError? = nil) {
        isSample = true
        directory = Self.directory
        deviceKey = Self.systemDeviceKey(for: Self.directory)
        secretsDeviceKey = deviceKey.sibling(.secrets)
        keyAccessFailed = accessError != nil
        problem = accessError?.localizedDescription
        askedOnLaunch = true
        self.state = state
    }

    // MARK: Locking

    /// Creates the device key and an empty vault for it.
    func create() {
        guard !isSample else { return }
        problem = nil
        do {
            try createVault(with: VaultContents())
        } catch {
            problem = error.localizedDescription
        }
    }

    /// A new device key and a vault for it holding `contents`.
    private func createVault(with contents: VaultContents, keys: [BackupPayload.Key] = []) throws {
        var contents = contents
        // Private keys brought by a backup go into a new keyring of this Mac's.
        var newKeyring: Keyring?
        if !keys.isEmpty {
            var made = try makeKeyring()
            for (item, secret) in Self.verifiedKeys(keys, for: contents.projects) {
                try made.add(item, secret: secret)
            }
            newKeyring = made
            contents.keyring = made.file.binding
        } else {
            contents.keyring = nil
        }
        let file: VaultFile, key: SymmetricKey
        do {
            // Looked at first so no key is made for nothing; `writeNew` is what guarantees it.
            (file, key) = try VaultFile.withFolderLocked(directory) {
                guard !FileManager.default.fileExists(atPath: fileURL.path) else { throw VaultError.vaultExists }
                let newKey = try deviceKey.create()
                let created = try VaultFile.create(Self.encode(contents), for: newKey, version: contents.needsVersion2 ? 2 : 1)
                if let newKeyring {
                    // A keyring left by the vault this one replaces may hold keys the backup
                    // doesn't: kept in Backups, not written over.
                    try setAsideUnclaimedKeyring()
                    try newKeyring.file.write(to: keyringURL)
                }
                try created.file.writeNew(to: fileURL)
                return created
            }
        } catch VaultError.vaultExists {
            // It appeared after launch (another copy of the app, a restore): that one is the vault.
            state = .locked
            throw VaultError.vaultExists
        }
        self.file = file
        self.key = key
        backedUp = true
        keyring = newKeyring
        keyringBinding = contents.keyring
        keyringProblem = nil
        keyringBackedUp = true
        unlockedAt = Date()
        projects = contents.projects
        edited = false
        state = .unlocked
        startAutoLock()
    }

    // MARK: Backups

    /// Writes a copy of the open vault to `url`, sealed with `password` (see VaultBackup).
    func exportBackup(password: String, to url: URL) async throws {
        guard state == .unlocked else { return }
        let payload = try await backupPayload()
        let plaintext = try payload.encoded()
        let version = payload.version
        // Deriving the key takes about half a second: off the main thread, so the window keeps drawing.
        let backup = try await Task.detached { try VaultBackup.seal(plaintext, password: password, version: version) }.value
        try backup.write(to: url)
        Preferences.recordBackup()
    }

    /// Brings in the backup at `url`. Into an open vault it merges (see `VaultContents.merging`).
    /// With no vault here, as on a new Mac, or one this Mac can't open, the backup becomes the
    /// vault, sealed for this Mac's own key; the unreadable vault is kept aside, renamed.
    func importBackup(from url: URL, password: String) async throws -> (added: Int, updated: Int) {
        let backup = try VaultBackup.read(from: url)
        let plaintext = try await Task.detached { try backup.open(password: password) }.value
        let payload = try BackupPayload.decode(plaintext, version: backup.version)
        let contents = payload.contents
        switch state {
        case .unlocked:
            let result = VaultContents(projects: projects).merging(contents)
            // The private keys first: an item is only brought in with its key sealed here.
            try takeInKeys(payload.keys, for: result.contents.projects)
            projects = result.contents.projects
            return (result.added, result.updated)
        case .new, .unreadable:
            guard !isSample else { return (0, 0) }
            if case .unreadable = state {
                setAsideUnreadable()
                guard state == .new else { throw VaultError.damaged }
            }
            problem = nil
            try createVault(with: contents, keys: payload.keys)
            return (contents.projects.count, 0)
        case .locked:
            // The interface asks to unlock first; this is a vault that appeared, or locked, meanwhile.
            throw VaultError.vaultExists
        }
    }

    /// `touch` is a context a finger on the sensor already approved (see TouchWait); without it
    /// the system's window asks.
    func unlock(touch: LAContext? = nil) async {
        guard state == .locked, !isUnlocking, !isSample else { return }
        isUnlocking = true
        defer { isUnlocking = false }
        problem = keptAside
        keyAccessFailed = false
        saveUnsaved()
        let waiting = unsaved
        // Opening edits over a vault that changed would end up replacing it: they wait instead.
        if let waiting, (try? changedOnDisk(since: waiting.lastSaved)) != false { return }
        do {
            let file = try waiting?.sealed ?? VaultFile.read(from: fileURL)
            // Checked before asking for Touch ID: a vault for another key can't open whatever the person does.
            let handle = try deviceKey.handle(for: file.recipient)
            // The keyring opens with the same Touch ID, when there is one and its key is here.
            let found = findKeyring()
            let unlocked = try await deviceKey.unlock(handle, also: found.handle, reason: localized("destrancar o cofre"), touch: touch)
            let key = try file.unwrapKey(with: unlocked.key)
            let contents = try Self.decode(file.open(with: key))
            self.file = waiting?.lastSaved ?? file
            self.key = key
            backedUp = false
            openKeyring(found, with: unlocked.extra, for: contents.keyring)
            forgetUnsaved()
            unlockedAt = Date()
            projects = contents.projects
            edited = waiting != nil
            state = .unlocked
            if !edited { dropWhatAnOlderKeyringBroughtBack() }
            // Edits opened from memory aren't on disk yet.
            if edited { scheduleSave() }
            if let selection, !projects.contains(where: { $0.id == selection }) { self.selection = nil }
            startAutoLock()
            scheduleBreachCheck(after: 2)
        } catch {
            unlockFailed(error)
        }
    }

    /// Whether a finger could open the vault, looked at before the sensor waits for one: no touch
    /// opens a vault made for another key. Says why when it can't, as `unlock` would.
    func checkBeforeTouch() -> Bool {
        guard state == .locked, !isUnlocking, !isSample else { return false }
        do {
            let file = try unsaved?.sealed ?? VaultFile.read(from: fileURL)
            _ = try deviceKey.handle(for: file.recipient)
            return true
        } catch {
            unlockFailed(error)
            return false
        }
    }

    private func unlockFailed(_ error: Error) {
        switch error {
        case let error as KeychainAccessError:
            keyAccessFailed = true
            problem = error.localizedDescription
        case let error as VaultError where error != .newerVersion:
            state = .unreadable(error.localizedDescription)
        case _ where DeviceKey.isCancellation(error):
            // Dismissing the prompt is not a problem worth reporting.
            break
        default:
            problem = error.localizedDescription
        }
    }

    /// Saves, forgets the key and the contents, and locks. What couldn't be saved is kept sealed
    /// (see `unsaved`).
    func lock() {
        guard state == .unlocked, !isSample else { return }
        if saveNow() {
            // Only once the vault without them is saved: if the edits were kept aside instead
            // (which closes the vault), the vault on disk still has those keys.
            if state == .unlocked { pruneKeyring() }
        } else {
            // Without even a sealed copy, locking would be deleting: it stays open.
            guard let key, let file,
                  let plaintext = try? Self.encode(currentContents),
                  let sealed = try? file.resealing(plaintext, with: key, version: currentContents.needsVersion2 ? 2 : nil)
            else { return }
            unsaved = UnsavedEdits(sealed: sealed, lastSaved: file)
            keepSavingAgain()
        }
        close()
    }

    /// Forgets the key and the contents, whatever became of them.
    private func close() {
        // The SSH agent forgets the approvals it was remembering (see AgentMain).
        DistributedNotificationCenter.default().postNotificationName(
            Notification.Name(AgentNotifications.vaultLocked), object: nil, userInfo: nil, deliverImmediately: true
        )
        pendingSave?.cancel()
        pendingSave = nil
        autoLock.stop()
        forgetIcons()
        edited = false
        key = nil
        file = nil
        keyring = nil
        keyringBinding = nil
        keyringProblem = nil
        removedKeyIDs = []
        unlockedAt = nil
        // Locked first, so clearing the projects isn't saved.
        state = .locked
        projects = []
    }

    /// Moves an unreadable vault aside (it is kept, renamed, next to where it was) so a new one
    /// can be created. Its key stays in the Keychain, so renamed back it opens again.
    func setAsideUnreadable() {
        guard saveUnsaved() else { return }
        let stamp = Self.stamp(Date())
        let destination = directory.appendingPathComponent("vault-unreadable-\(stamp).keys")
        do {
            try VaultFile.withFolderLocked(directory) {
                try FileManager.default.moveItem(at: fileURL, to: destination)
            }
            state = .new
            problem = nil
        } catch {
            problem = error.localizedDescription
        }
    }

    /// When the vault will lock by itself, read with the current setting so a change applies at once.
    var locksAt: Date? {
        unlockedAt.map { $0.addingTimeInterval(TimeInterval(Preferences.unlockMinutes * 60)) }
    }

    private func startAutoLock() {
        guard !isSample else { return }
        autoLock.start(locksAt: { [weak self] in self?.locksAt }) { [weak self] in self?.lock() }
    }

    // MARK: Breaches

    /// Where breach checks ask; tests put a fake here.
    var breachFetcher: BreachCheck.Fetcher = BreachCheck.Service()
    private var breachCheck: Task<Void, Never>?

    /// Checks, after `seconds` of quiet, the passwords due for it, if breach checks are on: after
    /// unlocking, after edits (a new password), and when the setting is turned on. A password
    /// typed key by key is checked once, when typing stops.
    func scheduleBreachCheck(after seconds: Double) {
        guard state == .unlocked, !isSample, Preferences.checkBreaches else { return }
        breachCheck?.cancel()
        breachCheck = Task { [weak self] in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            await self?.checkBreaches()
        }
    }

    private func checkBreaches() async {
        let due = Set(projects.filter { !$0.isArchived }.flatMap(\.credentials).filter { BreachCheck.isDue($0) }.map(\.password))
        guard !due.isEmpty else { return }
        // Without the network nothing changes: the other suggestions stand, and it tries again later.
        guard let counts = try? await BreachCheck.counts(for: due, using: breachFetcher),
              !Task.isCancelled, state == .unlocked else { return }
        projects = BreachCheck.applying(counts, at: Date(), to: projects)
    }

    // MARK: Icons

    /// Where sites' icons are asked for; tests put a fake here.
    var iconFetcher: SiteIcon.Fetcher = SiteIcon.Service()
    /// The icons on their way (see VaultIcons), given up on when the vault locks.
    @Published var iconDownloads: [UUID: Task<Void, Never>] = [:]
    /// How the download of every missing icon is going, for Settings.
    @Published var missingIcons = MissingIcons.idle
    /// The same for asking again for the icons already there, and what the last time replaced.
    @Published var iconRefresh = IconRefresh.idle
    @Published var replacedIcons: ReplacedIcons?

    // MARK: Saving

    /// Saves soon, for a change outside the projects (the keyring's id).
    func saveSoon() {
        guard state == .unlocked else { return }
        edited = true
        scheduleSave()
    }

    private func scheduleSave() {
        if !isSample { saveStatus = .saving }
        pendingSave?.cancel()
        pendingSave = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(500))
            guard !Task.isCancelled else { return }
            self?.saveNow()
        }
    }

    /// Saves the edits, if there are any; false when they couldn't be. If the vault changed since
    /// this copy read it, they are kept in a file of their own and this copy locks: what it shows
    /// is no longer the vault, and each further save would make another file.
    @discardableResult
    func saveNow() -> Bool {
        pendingSave?.cancel()
        pendingSave = nil
        guard state == .unlocked, !isSample, let key, let file else { return true }
        // With no edits there is only one thing to write: a vault that is no longer there.
        guard edited || !FileManager.default.fileExists(atPath: fileURL.path) else { return true }
        do {
            let contents = currentContents
            let updated = try file.resealing(Self.encode(contents), with: key, version: contents.needsVersion2 ? 2 : nil)
            switch try store(updated, replacing: file) {
            case .saved:
                self.file = updated
                edited = false
                if saveFailed { problem = keptAside }
                syncKeyringNames()
            case .keptAside:
                problem = keptAside
                close()
            }
            saveFailed = false
            saveStatus = .saved
            return true
        } catch {
            reportFailedSave(error)
            return false
        }
    }

    private func reportFailedSave(_ error: Error) {
        saveFailed = true
        saveStatus = .failed
        problem = localized("Não foi possível salvar o cofre: \(error.localizedDescription)")
    }

    /// Writes the edits a lock left waiting; true when none are left.
    @discardableResult
    func saveUnsaved() -> Bool {
        guard let unsaved else { return true }
        do {
            _ = try store(unsaved.sealed, replacing: unsaved.lastSaved)
            forgetUnsaved()
            saveFailed = false
            if !keyAccessFailed { problem = keptAside }
            return true
        } catch {
            reportFailedSave(error)
            return false
        }
    }

    /// Locks and saves, for quitting; false when quitting now would lose edits.
    func prepareToQuit() -> Bool {
        guard !isSample else { return true }
        lock()
        return state != .unlocked && saveUnsaved()
    }

    private enum Stored {
        case saved, keptAside
    }

    /// The only way edits reach the disk: in place of `last` while the vault is still that, and
    /// otherwise in a file of their own beside it.
    private func store(_ sealed: VaultFile, replacing last: VaultFile) throws -> Stored {
        try VaultFile.withFolderLocked(directory) {
            if try !changedOnDisk(since: last) {
                do {
                    if FileManager.default.fileExists(atPath: fileURL.path) {
                        backUpOnce(recipient: last.recipient)
                        try sealed.write(to: fileURL)
                    } else {
                        try sealed.writeNew(to: fileURL)
                    }
                    backedUp = true
                    return .saved
                } catch VaultError.vaultExists {
                    // It appeared just now, from something that doesn't take the lock.
                } catch {
                    // Written, and only then failing (setting permissions, say), is still written:
                    // taken for a failure, the next save would see its own file as someone else's.
                    guard (try? VaultFile.read(from: fileURL)) == sealed else { throw error }
                    backedUp = true
                    return .saved
                }
            }
            // The code keeps two copies that get here in the same second apart.
            let name = "vault-unsaved-\(Self.stamp(Date()))-\(UUID().uuidString.prefix(4)).keys"
            try sealed.writeNew(to: directory.appendingPathComponent(name))
            filesKeptAside.append(name)
            let names = filesKeptAside.joined(separator: ", ")
            keptAside = localized("O cofre mudou no disco, então as alterações que não tinham sido salvas ficaram em \(names), na mesma pasta.")
            return .keptAside
        }
    }

    /// Whether the vault is no longer `saved`. A file that can't be read is an error, not a
    /// change: the save is then tried again.
    private func changedOnDisk(since saved: VaultFile) throws -> Bool {
        guard FileManager.default.fileExists(atPath: fileURL.path) else { return false }
        do {
            return try VaultFile.read(from: fileURL) != saved
        } catch VaultError.notAVault {
            return true
        }
    }

    private func keepSavingAgain() {
        savingAgain?.cancel()
        savingAgain = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                guard !Task.isCancelled, let self else { return }
                // Not under the Touch ID prompt: unlocking is about to open these same edits.
                if !isUnlocking { saveUnsaved() }
            }
        }
    }

    private func forgetUnsaved() {
        unsaved = nil
        savingAgain?.cancel()
        savingAgain = nil
    }

    /// Before the first save after unlocking, the vault as it was is copied to Backups, so a
    /// project deleted by mistake can still be recovered. The copies are encrypted like the vault.
    /// It is tried again until a copy is made or a save replaces what there was to copy. Only
    /// copies of the vault with this `recipient` make room for it: another vault's are all it has.
    private func backUpOnce(recipient: Data) {
        guard !backedUp else { return }
        let manager = FileManager.default
        do {
            try manager.createDirectory(at: backupsURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let copy = backupsURL.appendingPathComponent("vault-\(Self.stamp(Date())).keys")
            if !manager.fileExists(atPath: copy.path) {
                try manager.copyItem(at: fileURL, to: copy)
            }
            backedUp = true
            let copies = try manager.contentsOfDirectory(at: backupsURL, includingPropertiesForKeys: nil)
                .filter { $0.pathExtension == "keys" && (try? VaultFile.read(from: $0))?.recipient == recipient }
                .sorted { $0.lastPathComponent > $1.lastPathComponent }
            for old in copies.dropFirst(Self.backupCount) {
                try? manager.removeItem(at: old)
            }
        } catch {
            // A missing backup must not stop the save itself.
        }
    }

    static func stamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return formatter.string(from: date)
    }

    nonisolated static func encode(_ contents: VaultContents) throws -> Data {
        // Dates stay in the default numeric form: exact to the fraction of a second, and nobody
        // reads this JSON without decrypting it first.
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(contents)
    }

    nonisolated static func decode(_ data: Data) throws -> VaultContents {
        do {
            return try JSONDecoder().decode(VaultContents.self, from: data)
        } catch {
            throw VaultError.damaged
        }
    }

    // MARK: Projects

    /// A new project, at the top level or inside `parent`, opened on its context.
    @discardableResult
    func addProject(inside parent: Project.ID? = nil) -> Project.ID {
        var project = Project(name: parent == nil ? localized("Novo projeto") : localized("Novo subprojeto"))
        project.parentID = parent
        projects.append(project)
        selection = project.id
        section = .all
        return project.id
    }

    /// Archives the project with its subprojects, or brings them all back.
    func setArchived(_ id: Project.ID, _ archived: Bool) {
        let now = Date()
        let affected = ProjectTree.descendantIDs(of: id, in: projects).union([id])
        projects = ProjectTree.settingArchived(id, at: archived ? now : nil, in: projects).map { project in
            guard affected.contains(project.id) else { return project }
            var project = project
            project.updatedAt = now
            return project
        }
    }

    /// Deletes an archived project for good, with its subprojects (archived along with it).
    func deleteWithSubprojects(_ id: Project.ID) {
        let gone = ProjectTree.descendantIDs(of: id, in: projects).union([id])
        projects = ProjectTree.removingWithSubprojects(id, from: projects)
        if let selection, gone.contains(selection) { self.selection = nil }
    }

    /// Deletes the project; its subprojects move up one level instead of going with it.
    func deleteProject(_ id: Project.ID) {
        projects = ProjectTree.removing(id, from: projects)
        if selection == id { selection = nil }
    }

    /// Moves an access to another project in a single change, so no save catches it in both or in neither.
    func moveCredential(_ id: Credential.ID, from source: Project.ID, to destination: Project.ID) {
        projects = projects.movingCredential(id, from: source, to: destination, at: Date())
    }

    /// Puts a copy of an access in another project and offers to open it there.
    func duplicateCredential(_ id: Credential.ID, from source: Project.ID, to destination: Project.ID) {
        let result = projects.duplicatingCredential(id, from: source, to: destination, at: Date())
        guard let copy = result.copy else { return }
        projects = result.projects
        let name = project(destination)?.name ?? ""
        Toaster.shared.show(Toast(
            text: localized("Duplicado em \(name)"), symbol: "plus.square.on.square", seconds: 6,
            actionTitle: localized("Abrir"),
            action: { [weak self] in self?.open(copy, in: destination) }
        ))
    }

    /// The folders closed in the projects' lists, until the app quits.
    @Published var foldedFolders: Set<CredentialFolder.ID> = []

    /// An access the project page should open in its panel as soon as it shows (see ProjectView).
    @Published var credentialToOpen: Credential.ID?

    /// Whether `credentialToOpen` opens on its fields, to change its password.
    @Published var openForEditing = false

    /// Shows the project `projectID` with the access `id` open in its panel, on its fields when
    /// `editing`.
    func open(_ id: Credential.ID, in projectID: Project.ID, editing: Bool = false) {
        section = .all
        selection = projectID
        openForEditing = editing
        credentialToOpen = id
    }

    // MARK: Putting back

    /// Puts back an access deleted from the project with `projectID`, where it was.
    func restoreCredential(_ credential: Credential, at index: Int, in projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }),
              !projects[p].credentials.contains(where: { $0.id == credential.id }) else { return }
        projects[p].credentials.insert(credential, at: min(index, projects[p].credentials.count))
        projects[p].updatedAt = Date()
    }

    /// Puts back a variable deleted from an environment, where it was.
    func restoreVariable(_ variable: Variable, at index: Int, in environmentID: EnvironmentSet.ID, of projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }),
              let e = projects[p].environments.firstIndex(where: { $0.id == environmentID }),
              !projects[p].environments[e].variables.contains(where: { $0.id == variable.id }) else { return }
        projects[p].environments[e].variables.insert(variable, at: min(index, projects[p].environments[e].variables.count))
        projects[p].updatedAt = Date()
    }

    /// Puts back a link deleted from a project, where it was.
    /// Takes a key out of its project, with a way to put it back for a few seconds. Its private
    /// half leaves the keyring when the vault locks, if it is still gone then.
    func deleteKey(_ id: KeyItem.ID, from projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }),
              let index = projects[p].keys.firstIndex(where: { $0.id == id }) else { return }
        var project = projects[p]
        let gone = project.keys.remove(at: index)
        project.updatedAt = Date()
        projects[p] = project
        Toaster.shared.deleted(localized("Chave apagada")) { [weak self] in
            self?.restoreKey(gone, at: index, in: projectID)
        }
    }

    func restoreKey(_ key: KeyItem, at index: Int, in projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }),
              !projects[p].keys.contains(where: { $0.id == key.id }) else { return }
        projects[p].keys.insert(key, at: min(index, projects[p].keys.count))
        projects[p].updatedAt = Date()
    }

    func restoreLink(_ link: ProjectLink, at index: Int, in projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }),
              !projects[p].links.contains(where: { $0.id == link.id }) else { return }
        projects[p].links.insert(link, at: min(index, projects[p].links.count))
        projects[p].updatedAt = Date()
    }

    func project(_ id: Project.ID?) -> Project? {
        projects.first { $0.id == id }
    }

    /// A binding to the project with `id` that also stamps when it was last changed.
    func binding(for id: Project.ID) -> Binding<Project>? {
        guard let current = project(id) else { return nil }
        return Binding(
            get: { [weak self] in self?.project(id) ?? current },
            set: { [weak self] new in
                guard let self, let index = projects.firstIndex(where: { $0.id == id }), projects[index] != new else { return }
                var new = new
                new.updatedAt = Date()
                projects[index] = new
            }
        )
    }
}

/// Locks the vault when its unlock runs out, after a while without using the Mac (if the person
/// asked for that), and when the Mac sleeps or its screen locks.
@MainActor
final class AutoLock {
    private var timer: Timer?
    private var observers: [(center: NotificationCenter, token: NSObjectProtocol)] = []

    /// Whether to lock `now`: the unlock ran out at `locksAt`, or the Mac has been idle for
    /// `idleSeconds`, longer than `idleMinutes` (0 never locks for being idle).
    nonisolated static func shouldLock(now: Date, locksAt: Date?, idleSeconds: Double, idleMinutes: Int) -> Bool {
        if let locksAt, now >= locksAt { return true }
        return idleMinutes > 0 && idleSeconds >= Double(idleMinutes * 60)
    }

    func start(locksAt: @escaping @MainActor @Sendable () -> Date?, lock: @escaping @MainActor @Sendable () -> Void) {
        stop()
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { _ in
            Task { @MainActor in
                // Seconds since the last keyboard, mouse or trackpad event anywhere on the Mac.
                let idle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
                if Self.shouldLock(now: Date(), locksAt: locksAt(), idleSeconds: idle, idleMinutes: Preferences.lockMinutes) { lock() }
            }
        }
        let onSleep: @Sendable (Notification) -> Void = { _ in
            Task { @MainActor in
                if Preferences.lockOnSleep { lock() }
            }
        }
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append((workspace, workspace.addObserver(forName: name, object: nil, queue: .main, using: onSleep)))
        }
        let distributed = DistributedNotificationCenter.default()
        observers.append((distributed, distributed.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main, using: onSleep)))
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        for observer in observers {
            observer.center.removeObserver(observer.token)
        }
        observers = []
    }
}
