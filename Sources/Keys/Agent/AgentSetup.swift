import Darwin
import Foundation
import ServiceManagement

/// Turning the agent on: the login item that keeps it running, and pointing `ssh` at it.
enum AgentSetup {
    static let plistName = "com.guilhermekollet.keys.agent.plist"

    enum Status: Equatable {
        case off
        case on
        /// Registered, waiting for the person to allow it in System Settings › Login Items.
        case needsApproval
        /// Run from a build folder, not from Keys.app: there is no login item to register.
        case unavailable
    }

    private static var isApp: Bool { Bundle.main.bundleURL.pathExtension == "app" }

    @MainActor static var status: Status {
        guard isApp else { return .unavailable }
        switch SMAppService.agent(plistName: plistName).status {
        case .enabled: return .on
        case .requiresApproval: return .needsApproval
        default: return .off
        }
    }

    @MainActor static func turnOn() throws {
        guard isApp else { return }
        try SMAppService.agent(plistName: plistName).register()
    }

    /// Stops the agent and points `ssh` back where it was: `IdentityAgent` wins over
    /// `SSH_AUTH_SOCK`, so a setup left in place would keep `ssh` asking an agent that is gone
    /// instead of the one it used before.
    @MainActor static func turnOff(config: SSHConfigSetup = SSHConfigSetup()) throws {
        guard isApp else { return }
        try SMAppService.agent(plistName: plistName).unregister()
        AgentEnvironment.setOff()
        try config.remove()
    }

    static func openLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// Whether something answers on the agent's socket.
    static func isRunning(at url: URL = AgentServer.defaultSocketURL) -> Bool {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = url.path
        guard path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else { return false }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        return withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        } == 0
    }
}

/// `~/.ssh/keys.conf`, which points `ssh` at the agent, and the `Include` line at the top of
/// `~/.ssh/config` that reads it (in `ssh_config` the first value wins, so it goes first). A
/// config that is a link (dotfiles kept elsewhere) is never edited: the line is shown to copy.
struct SSHConfigSetup {
    let folder: URL
    let socketPath: String

    static let includeLine = "Include keys.conf"

    init(folder: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh"), socketPath: String = "~/.keys/agent.sock") {
        self.folder = folder
        self.socketPath = socketPath
    }

    var confURL: URL { folder.appendingPathComponent("keys.conf") }
    var configURL: URL { folder.appendingPathComponent("config") }

    var confText: String {
        """
        # Written by Keys: ssh uses Keys' SSH agent. To stop, remove "\(Self.includeLine)" from
        # ~/.ssh/config, or turn it off in Keys' settings.
        Host *
            IdentityAgent \(socketPath)

        """
    }

    enum State: Equatable {
        case notSet
        case set
        /// `config` is a link: the person adds the line where the file really lives.
        case linkedConfig
    }

    var state: State {
        let included = (try? Data(contentsOf: configURL)).map { Self.includes(String(decoding: $0, as: UTF8.self)) } ?? false
        if included, hasConf { return .set }
        return isLink(configURL) ? .linkedConfig : .notSet
    }

    /// Whether `keys.conf` is written, which a linked config's `Include` line needs.
    var hasConf: Bool { FileManager.default.fileExists(atPath: confURL.path) }

    static let header = "# Added by Keys (see keys.conf).\n\(includeLine)\n\n"

    static func includes(_ config: String) -> Bool {
        config.split(whereSeparator: \.isNewline).contains { line in
            let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "=" })
            guard words.count == 2, words[0].lowercased() == "include" else { return false }
            return ["keys.conf", "~/.ssh/keys.conf"].contains(String(words[1]))
        }
    }

    private func isLink(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0 && info.st_mode & S_IFMT == S_IFLNK
    }

    /// Writes `keys.conf` and, unless `config` is a link, puts the `Include` line at its top.
    func apply() throws {
        let manager = FileManager.default
        if !manager.fileExists(atPath: folder.path) {
            try manager.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        try Data(confText.utf8).write(to: confURL, options: .atomic)
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: confURL.path)
        guard !isLink(configURL) else { return }
        // The bytes as they are: a config in another encoding is kept whole, never read as empty.
        let existing: Data
        if manager.fileExists(atPath: configURL.path) {
            existing = try Data(contentsOf: configURL)
        } else {
            existing = Data()
        }
        guard !Self.includes(String(decoding: existing, as: UTF8.self)) else { return }
        let permissions = (try? manager.attributesOfItem(atPath: configURL.path))?[.posixPermissions] as? Int ?? 0o600
        try (Data(Self.header.utf8) + existing).write(to: configURL, options: .atomic)
        try manager.setAttributes([.posixPermissions: permissions & 0o644], ofItemAtPath: configURL.path)
    }

    /// Takes out what `apply` added.
    func remove() throws {
        let manager = FileManager.default
        if !isLink(configURL), let existing = try? Data(contentsOf: configURL), Self.includes(String(decoding: existing, as: UTF8.self)) {
            let permissions = (try? manager.attributesOfItem(atPath: configURL.path))?[.posixPermissions] as? Int ?? 0o600
            // Bytes again, so the rest of a config in another encoding comes back as it was.
            var data = existing
            if let range = data.range(of: Data(Self.header.utf8)) { data.removeSubrange(range) }
            if Self.includes(String(decoding: data, as: UTF8.self)) {
                let line = Data(Self.includeLine.utf8)
                data = Data(data.split(separator: 0x0A, omittingEmptySubsequences: false)
                    .filter { Data($0).trimmingSpaces != line }
                    .joined(separator: [0x0A]))
            }
            try data.write(to: configURL, options: .atomic)
            try manager.setAttributes([.posixPermissions: permissions], ofItemAtPath: configURL.path)
        }
        if manager.fileExists(atPath: confURL.path) { try manager.removeItem(at: confURL) }
    }
}

private extension Data {
    /// Without the spaces and tabs at either end.
    var trimmingSpaces: Data {
        let isSpace: (UInt8) -> Bool = { $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }
        return Data(drop(while: isSpace).reversed().drop(while: isSpace).reversed())
    }
}
