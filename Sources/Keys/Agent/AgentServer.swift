import Darwin
import Foundation
import KeysCore

/// The agent's Unix socket, `~/.keys/agent.sock`: a folder only the user can open (0700), a
/// socket only the user can connect to (0600), and a path with no spaces that fits the 104
/// bytes a socket path may take. One connection is one thread; there are at most
/// `maxConnections`, and a message must arrive whole within `messageTimeout`.
final class AgentServer: @unchecked Sendable {
    let socketURL: URL
    private let service: AgentService
    static let maxConnections = 64
    static let messageTimeout: Int32 = 10_000
    /// How long a connection may sit idle: `ssh` keeps one open for its whole session.
    static let idleTimeout: Int32 = 12 * 60 * 60 * 1000

    private var listener: Int32 = -1
    private var lockFile: Int32 = -1
    private let counter = NSLock()
    private var connections = 0

    enum SetupError: LocalizedError {
        case unsafeFolder(String)
        case pathTooLong
        case alreadyRunning
        case socket(String)

        var errorDescription: String? {
            switch self {
            case .unsafeFolder(let path): localized("A pasta \(path) não é só sua; o agente não a usa.")
            case .pathTooLong: localized("O caminho do socket do agente é longo demais.")
            case .alreadyRunning: localized("Outro agente do Chaves já está rodando.")
            case .socket(let reason): localized("O socket do agente não pôde ser aberto: \(reason)")
            }
        }
    }

    static var defaultSocketURL: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".keys/agent.sock")
    }

    init(socketURL: URL = AgentServer.defaultSocketURL, service: AgentService) {
        self.socketURL = socketURL
        self.service = service
    }

    deinit { stop() }

    // MARK: Starting

    func start() throws {
        let folder = socketURL.deletingLastPathComponent().path
        try Self.prepareFolder(folder)
        let path = socketURL.path
        guard path.utf8.count < MemoryLayout.size(ofValue: sockaddr_un().sun_path), !path.contains(" ") else { throw SetupError.pathTooLong }

        lockFile = open(folder + "/agent.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lockFile >= 0, flock(lockFile, LOCK_EX | LOCK_NB) == 0 else { throw SetupError.alreadyRunning }

        // A socket left by an agent that ended is ours to remove; anything else there is not.
        var info = stat()
        if lstat(path, &info) == 0 {
            guard info.st_mode & S_IFMT == S_IFSOCK, info.st_uid == getuid() else { throw SetupError.unsafeFolder(path) }
            unlink(path)
        }

        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw SetupError.socket(String(cString: strerror(errno))) }
        _ = fcntl(listener, F_SETFD, FD_CLOEXEC)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.copyBytes(from: path.utf8)
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        // No umask around bind: it is per process, and changing it races with anything else
        // creating files. The folder is 0700, so nobody else reaches the socket before the chmod.
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(listener, 16) == 0 else {
            let reason = String(cString: strerror(errno))
            close(listener)
            listener = -1
            throw SetupError.socket(reason)
        }
        let thread = Thread { [weak self] in self?.acceptLoop() }
        thread.name = "Keys agent"
        thread.start()
    }

    /// The socket's folder: made 0700 if missing; refused if it is a link, someone else's, or
    /// open to others and can't be closed.
    static func prepareFolder(_ path: String) throws {
        var info = stat()
        if lstat(path, &info) != 0 {
            guard mkdir(path, 0o700) == 0 || errno == EEXIST else { throw SetupError.unsafeFolder(path) }
            guard lstat(path, &info) == 0 else { throw SetupError.unsafeFolder(path) }
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == getuid() else { throw SetupError.unsafeFolder(path) }
        if info.st_mode & 0o077 != 0, chmod(path, 0o700) != 0 { throw SetupError.unsafeFolder(path) }
    }

    func stop() {
        if listener >= 0 {
            close(listener)
            listener = -1
            unlink(socketURL.path)
        }
        if lockFile >= 0 {
            close(lockFile)
            lockFile = -1
        }
    }

    // MARK: Connections

    private func acceptLoop() {
        while true {
            let fd = accept(listener, nil, nil)
            if fd < 0 {
                if errno == EINTR || errno == ECONNABORTED { continue }
                return
            }
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            counter.lock()
            let full = connections >= Self.maxConnections
            if !full { connections += 1 }
            counter.unlock()
            if full {
                close(fd)
                continue
            }
            let thread = Thread { [weak self] in
                self?.serve(fd)
                close(fd)
                self?.counter.lock()
                self?.connections -= 1
                self?.counter.unlock()
            }
            thread.stackSize = 1 << 20
            thread.start()
        }
    }

    private func serve(_ fd: Int32) {
        guard let peer = AgentPeer(socket: fd), let client = peer.client() else { return }
        var connection = AgentConnection()
        while let body = Self.readMessage(fd) {
            guard let request = try? AgentRequest.parse(body) else { return }
            let reply: Data
            switch request {
            case .listIdentities:
                let snapshot = connection
                let keys = wait { [service] in await service.identities(on: snapshot, for: client) }
                reply = AgentMessage.identitiesReply(peer.isStillSame() ? keys : [])
            case .sign(let key, let data, let flags):
                let snapshot = connection
                let signature = wait { [service] in
                    await service.sign(key: key, data: data, flags: flags, on: snapshot, for: client, stillValid: { peer.isStillSame() })
                }
                reply = signature.map(AgentMessage.signatureReply) ?? AgentMessage.failureReply
            case .sessionBind(let bind):
                reply = connection.bind(bind) ? AgentMessage.successReply : AgentMessage.failureReply
            case .badSessionBind:
                _ = connection.bind(nil)
                reply = AgentMessage.failureReply
            case .otherExtension, .other:
                reply = AgentMessage.failureReply
            }
            guard Self.write(reply, to: fd) else { return }
        }
    }

    /// Runs async work from a connection's own thread, which waits for it.
    private func wait<T: Sendable>(_ work: @escaping @Sendable () async -> T) -> T {
        let done = DispatchSemaphore(value: 0)
        let box = Box<T>()
        Task {
            box.value = await work()
            done.signal()
        }
        done.wait()
        return box.value!
    }

    private final class Box<T>: @unchecked Sendable {
        var value: T?
    }

    // MARK: Reading and writing

    /// One message's body, or nil when the connection ended, stalled or sent something too big.
    static func readMessage(_ fd: Int32) -> Data? {
        guard let header = read(fd, count: 4, firstTimeout: idleTimeout) else { return nil }
        let length = header.reduce(0) { $0 << 8 | Int($1) }
        guard length > 0, length <= AgentMessage.maxLength else { return nil }
        return read(fd, count: length, firstTimeout: messageTimeout)
    }

    private static func read(_ fd: Int32, count: Int, firstTimeout: Int32) -> Data? {
        var data = Data(count: count)
        var offset = 0
        var timeout = firstTimeout
        while offset < count {
            var poller = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&poller, 1, timeout)
            if ready < 0, errno == EINTR { continue }
            guard ready > 0 else { return nil }
            let got = data.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress! + offset, count - offset) }
            if got < 0, errno == EINTR { continue }
            guard got > 0 else { return nil }
            offset += got
            timeout = messageTimeout
        }
        return data
    }

    static func write(_ data: Data, to fd: Int32) -> Bool {
        var offset = 0
        while offset < data.count {
            let sent = data.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + offset, data.count - offset) }
            if sent < 0, errno == EINTR { continue }
            guard sent > 0 else { return false }
            offset += sent
        }
        return true
    }
}
