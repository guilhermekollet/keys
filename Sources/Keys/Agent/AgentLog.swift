import Foundation

/// The agent's record of every sign request: when, which program, which key, where to and what
/// was decided. Kept outside the vault, one JSON line each, only ever appended to (a full file is
/// moved to `agent.log.1` and a new one started). It holds no key material and no data signed.
final class AgentLog: @unchecked Sendable {
    struct Record: Codable, Equatable {
        var time = Date()
        var decision = ""
        var refusal: String?
        var key: String?
        var fingerprint: String?
        var purpose: String?
        /// Host key fingerprints, in the order the connection went through them.
        var hosts: [String] = []
        var client: String
        var clientPath: String
        var pid: Int32

        init(client: AgentClient) {
            self.client = client.displayName
            clientPath = client.path
            pid = client.pid
        }
    }

    static let maxSize = 2 * 1024 * 1024

    let url: URL
    private let lock = NSLock()

    init(url: URL) {
        self.url = url
    }

    static var defaultURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Logs/Keys/agent.log")
    }

    func append(_ record: Record) {
        lock.lock()
        defer { lock.unlock() }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = .sortedKeys
        guard var line = try? encoder.encode(record) else { return }
        line.append(0x0A)
        let manager = FileManager.default
        try? manager.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        if let size = (try? manager.attributesOfItem(atPath: url.path))?[.size] as? Int, size + line.count > Self.maxSize {
            let old = url.appendingPathExtension("1")
            try? manager.removeItem(at: old)
            try? manager.moveItem(at: url, to: old)
        }
        let fd = open(url.path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return }
        defer { close(fd) }
        _ = line.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
    }

    /// The latest records, newest first, for Settings.
    func recent(_ count: Int = 50) -> [Record] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return data.split(separator: 0x0A).suffix(count).reversed().compactMap { try? decoder.decode(Record.self, from: Data($0)) }
    }
}
