import CryptoKit
import Foundation
import KeysCore
import LocalAuthentication
import UserNotifications

/// `Keys --agent`: the SSH agent, started by launchd as a login item (see AgentSetup). It is the
/// app's own executable, so the Keychain lets it read the keyring's key as it lets the app; it
/// never opens the vault and runs no interface of its own besides the system's Touch ID window.
enum AgentMain {
    static func run() -> Never {
        signal(SIGPIPE, SIG_IGN)
        let service = AgentService(source: SystemKeyringSource(), authority: SystemAuthority(), log: AgentLog(url: AgentLog.defaultURL))
        let server = AgentServer(socketURL: socketURL, service: service)
        // A socket that stops accepting: exit, and launchd starts the agent again.
        server.onAcceptFailure = { exit(1) }
        do {
            try server.start()
        } catch AgentServer.SetupError.alreadyRunning {
            // Another copy serves the socket: a clean exit, which launchd doesn't restart.
            exit(0)
        } catch {
            FileHandle.standardError.write(Data("keys agent: \(error.localizedDescription)\n".utf8))
            exit(1)
        }
        AgentEnvironment.applyPreference()

        // Approvals are forgotten when the vault locks and when the screen locks. Anyone can
        // post these notifications; all they can do is make the agent ask again.
        let center = DistributedNotificationCenter.default()
        for name in [AgentNotifications.vaultLocked, "com.apple.screenIsLocked"] {
            center.addObserver(forName: Notification.Name(name), object: nil, queue: nil) { _ in
                Task { await service.forget() }
            }
        }
        withExtendedLifetime(server) {
            RunLoop.main.run()
        }
        exit(0)
    }
}

extension AgentMain {
    /// In a debug build, `KEYS_AGENT_SOCKET` and `KEYS_VAULT_DIR` point the agent elsewhere, to
    /// try it without touching yours. The installed app ignores them: anything can set them for
    /// launchd with `launchctl setenv`.
    static var socketURL: URL {
        #if DEBUG
        if let custom = ProcessInfo.processInfo.environment["KEYS_AGENT_SOCKET"], !custom.isEmpty { return URL(fileURLWithPath: custom) }
        #endif
        return AgentServer.defaultSocketURL
    }

    static var vaultDirectory: URL {
        #if DEBUG
        return Vault.directory
        #else
        return Vault.defaultDirectory
        #endif
    }
}

enum AgentNotifications {
    static let vaultLocked = "com.guilhermekollet.keys.vault-locked"
}

/// The keyring next to the vault in its usual folder, and the Secure Enclave key handle the
/// Keychain keeps for it.
struct SystemKeyringSource: AgentKeyringSource {
    func keyring() throws -> (file: KeyringFile, handle: Data)? {
        let directory = AgentMain.vaultDirectory
        let url = directory.appendingPathComponent(KeyringFile.fileName)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let file = try KeyringFile.read(from: url)
        let secrets = DeviceKey(directory: directory, defaultDirectory: Vault.defaultDirectory, items: SystemKeychainItems(), enclave: SystemEnclave(), role: .secrets)
        return (file, try secrets.handle(for: file.recipient))
    }

    func newestGeneration(of id: UUID) -> Int? {
        DeviceKey(directory: AgentMain.vaultDirectory, defaultDirectory: Vault.defaultDirectory, items: SystemKeychainItems(), enclave: SystemEnclave(), role: .secrets)
            .keyringGeneration(of: id)
    }

    func knownHosts() -> String {
        let home = FileManager.default.homeDirectoryForCurrentUser
        return [home.appendingPathComponent(".ssh/known_hosts"), URL(fileURLWithPath: "/etc/ssh/ssh_known_hosts")].compactMap { url in
            guard let size = (try? FileManager.default.attributesOfItem(atPath: url.path))?[.size] as? Int, size < 4 << 20 else { return nil }
            return try? String(contentsOf: url, encoding: .utf8)
        }.joined(separator: "\n")
    }
}

/// Touch ID or the Mac's password, in the system's own window, and the Secure Enclave.
struct SystemAuthority: AgentAuthority {
    func approve(reason: String) async throws -> AgentApproval {
        let context = LAContext()
        context.localizedCancelTitle = localized("Recusar")
        try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        // From now on the context only uses what was approved: if the Secure Enclave wanted to
        // ask again, it fails instead of showing a window with this reason out of its moment.
        context.interactionNotAllowed = true
        return AgentApproval(context: context)
    }

    func secretsKey(handle: Data, approval: AgentApproval) throws -> AgreementKey {
        try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: handle, authenticationContext: approval.context as? LAContext)
    }

    func enclaveSignature(handle: Data, data: Data, approval: AgentApproval) throws -> Data {
        let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: handle, authenticationContext: approval.context as? LAContext)
        return try key.signature(for: data).rawRepresentation
    }

    func canNotify() async -> Bool {
        await UNUserNotificationCenter.current().notificationSettings().authorizationStatus == .authorized
    }

    func notifySilentSignature(_ text: String) async {
        let content = UNMutableNotificationContent()
        content.title = localized("Assinatura sem pergunta")
        content.body = text
        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }
}

/// `SSH_AUTH_SOCK` for the whole login session, so apps and `ssh-keygen` (which Git signs with)
/// find the agent: they read the variable, not `~/.ssh/config`. Optional, off by default. The
/// value it replaces is kept and put back when it is turned off.
enum AgentEnvironment {
    static let preferenceKey = "agentSetsAuthSock"
    static let previousKey = "agentPreviousAuthSock"

    static var isOn: Bool { UserDefaults.standard.bool(forKey: preferenceKey) }

    static func applyPreference() {
        if isOn { setOn() }
    }

    static func setOn() {
        let ours = AgentServer.defaultSocketURL.path
        let current = launchctl(["getenv", "SSH_AUTH_SOCK"])?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if current != ours {
            UserDefaults.standard.set(current, forKey: previousKey)
            _ = launchctl(["setenv", "SSH_AUTH_SOCK", ours])
        }
    }

    static func setOff() {
        let ours = AgentServer.defaultSocketURL.path
        let current = launchctl(["getenv", "SSH_AUTH_SOCK"])?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard current == ours else { return }
        if let previous = UserDefaults.standard.string(forKey: previousKey), !previous.isEmpty {
            _ = launchctl(["setenv", "SSH_AUTH_SOCK", previous])
        } else {
            _ = launchctl(["unsetenv", "SSH_AUTH_SOCK"])
        }
    }

    private static func launchctl(_ arguments: [String]) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        let output = Pipe()
        process.standardOutput = output
        process.standardError = Pipe()
        guard (try? process.run()) != nil else { return nil }
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return process.terminationStatus == 0 ? String(decoding: data, as: UTF8.self) : nil
    }
}
