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

    @MainActor static func turnOff() throws {
        guard isApp else { return }
        try SMAppService.agent(plistName: plistName).unregister()
        AgentEnvironment.setOff()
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
        let included = (try? String(contentsOf: configURL, encoding: .utf8)).map(Self.includes) ?? false
        if included, FileManager.default.fileExists(atPath: confURL.path) { return .set }
        return isLink(configURL) ? .linkedConfig : .notSet
    }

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
        let existing = (try? String(contentsOf: configURL, encoding: .utf8)) ?? ""
        guard !Self.includes(existing) else { return }
        let header = "# Added by Keys (see keys.conf).\n\(Self.includeLine)\n\n"
        let permissions = (try? manager.attributesOfItem(atPath: configURL.path))?[.posixPermissions] as? Int ?? 0o600
        try Data((header + existing).utf8).write(to: configURL, options: .atomic)
        try manager.setAttributes([.posixPermissions: permissions & 0o644], ofItemAtPath: configURL.path)
    }

    /// Takes out what `apply` added.
    func remove() throws {
        let manager = FileManager.default
        if !isLink(configURL), let existing = try? String(contentsOf: configURL, encoding: .utf8), Self.includes(existing) {
            let permissions = (try? manager.attributesOfItem(atPath: configURL.path))?[.posixPermissions] as? Int ?? 0o600
            var text = existing.replacingOccurrences(of: "# Added by Keys (see keys.conf).\n\(Self.includeLine)\n\n", with: "")
            if Self.includes(text) {
                text = text.split(separator: "\n", omittingEmptySubsequences: false)
                    .filter { $0.trimmingCharacters(in: .whitespaces) != Self.includeLine }.joined(separator: "\n")
            }
            try Data(text.utf8).write(to: configURL, options: .atomic)
            try manager.setAttributes([.posixPermissions: permissions], ofItemAtPath: configURL.path)
        }
        if manager.fileExists(atPath: confURL.path) { try manager.removeItem(at: confURL) }
    }
}
