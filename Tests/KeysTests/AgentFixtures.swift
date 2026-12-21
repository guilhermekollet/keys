import CryptoKit
import Foundation
import KeysCore
import LocalAuthentication
@testable import Keys

/// Touch ID in the agent tests: approves unless told not to, and records every reason shown.
final class FakeAuthority: AgentAuthority, @unchecked Sendable {
    let secretsKey = P256.KeyAgreement.PrivateKey()
    private let lock = NSLock()
    private var _reasons: [String] = []
    private var _notifications: [String] = []
    var declines = false
    var notificationsAllowed = true
    /// How long the person takes to answer.
    var delay: Duration = .zero

    var reasons: [String] { lock.withLock { _reasons } }
    var notifications: [String] { lock.withLock { _notifications } }

    func approve(reason: String) async throws -> AgentApproval {
        lock.withLock { _reasons.append(reason) }
        if delay > .zero { await waitOffThePool(delay) }
        if declines { throw LAError(.userCancel) }
        return AgentApproval()
    }

    func secretsKey(handle: Data, approval: AgentApproval) throws -> AgreementKey {
        guard handle == secretsKey.rawRepresentation else { throw KeyringError.otherKey }
        return secretsKey
    }

    func enclaveSignature(handle: Data, data: Data, approval: AgentApproval) throws -> Data {
        try P256.Signing.PrivateKey(rawRepresentation: handle).signature(for: data).rawRepresentation
    }

    func canNotify() async -> Bool { notificationsAllowed }

    func notifySilentSignature(_ text: String) async {
        lock.withLock { _notifications.append(text) }
    }
}

/// The keyring the agent reads, which a test can change between requests.
final class FakeKeyringSource: AgentKeyringSource, @unchecked Sendable {
    private let lock = NSLock()
    var file: KeyringFile?
    let handle: Data
    var knownHostsText = ""

    init(handle: Data) { self.handle = handle }

    func keyring() throws -> (file: KeyringFile, handle: Data)? {
        lock.withLock { file.map { ($0, handle) } }
    }

    func knownHosts() -> String { knownHostsText }

    var newest: Int?
    func newestGeneration(of id: UUID) -> Int? { lock.withLock { newest } }
}

/// A clock the tests move: the wall clock, and the uptime, which stands still while a Mac sleeps.
final class FakeClock: @unchecked Sendable {
    private let lock = NSLock()
    private var date = Date(timeIntervalSince1970: 2_000_000_000)
    private var uptime: TimeInterval = 1000

    var now: (date: Date, uptime: TimeInterval) { lock.withLock { (date, uptime) } }

    func advance(_ seconds: TimeInterval) { lock.withLock { date += seconds; uptime += seconds } }
    func sleep(_ seconds: TimeInterval) { lock.withLock { date += seconds } }
}

/// A server's host key, which signs session ids.
struct BenchHost {
    let key = Curve25519.Signing.PrivateKey()
    let name: String

    var publicKey: SSHPublicKey { try! SSHPublicKey.parse(line: line).key }
    var line: String {
        var writer = Data()
        func put(_ bytes: Data) {
            var length = UInt32(bytes.count).bigEndian
            writer.append(Data(bytes: &length, count: 4))
            writer.append(bytes)
        }
        put(Data("ssh-ed25519".utf8))
        put(key.publicKey.rawRepresentation)
        return "ssh-ed25519 \(writer.base64EncodedString())"
    }
    var knownHostsLine: String { "\(name) \(line)" }

    func bind(_ session: Data, forwarding: Bool = false) -> SessionBind {
        var signature = Data()
        for part in [Data("ssh-ed25519".utf8), try! key.signature(for: session)] {
            var length = UInt32(part.count).bigEndian
            signature.append(Data(bytes: &length, count: 4))
            signature.append(part)
        }
        return SessionBind(hostKey: publicKey, sessionID: session, signature: signature, isForwarding: forwarding)
    }
}

/// A key the bench put in its keyring.
struct BenchKey {
    let id: UUID
    let name: String
    let publicKey: SSHPublicKey
    var line: String { publicKey.line(comment: name) }
}

/// An agent serving a temporary socket, with a keyring of throwaway keys, a fake Touch ID and a
/// clock the test moves.
final class AgentBench: @unchecked Sendable {
    let folder: URL
    let authority = FakeAuthority()
    let source: FakeKeyringSource
    let clock = FakeClock()
    let log: AgentLog
    let service: AgentService
    let server: AgentServer
    private var keyring: Keyring

    init() throws {
        folder = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("keys-agent-\(UUID().uuidString.prefix(8))")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        source = FakeKeyringSource(handle: authority.secretsKey.rawRepresentation)
        keyring = try Keyring.create(for: authority.secretsKey.publicKey)
        source.file = keyring.file
        log = AgentLog(url: folder.appendingPathComponent("agent.log"))
        let clock = clock
        service = AgentService(source: source, authority: authority, log: log, clock: { clock.now })
        server = AgentServer(socketURL: folder.appendingPathComponent("s/agent.sock"), service: service)
        // Wherever the tests run, they run in "Bench": a remembered approval needs an app.
        server.describe = { peer in
            guard var client = peer.client() else { return nil }
            client.responsible = "Bench"
            client.responsibleIdentity = "TEST/bench"
            return client
        }
        try server.start()
    }

    func dispose() {
        server.stop()
        try? FileManager.default.removeItem(at: folder)
    }

    var socketPath: String { server.socketURL.path }

    enum Algorithm { case ed25519, rsa, enclave }

    /// Adds a key with these rules (`hosts`: the only hosts it may log in to, nil for any).
    @discardableResult
    func addKey(_ name: String, _ algorithm: Algorithm = .ed25519, usage: AgentKeyRules.Usage = .login, rememberMinutes: Int = 0,
                hosts: [BenchHost]? = nil, forwarding: Bool = false, enabled: Bool = true) throws -> BenchKey {
        let imported: ImportedKey
        let secret: Data
        var storage: KeyItem.Storage? = nil
        switch algorithm {
        case .ed25519, .rsa:
            imported = try ImportedKey.generateSSH(algorithm == .rsa ? .rsa : .ed25519, comment: name, rsaBits: 3072)
            secret = imported.secret!
        case .enclave:
            let key = P256.Signing.PrivateKey()
            imported = try ImportedKey.secureEnclave(publicKey: key.publicKey.x963Representation, comment: name)
            secret = key.rawRepresentation
            storage = .secureEnclave
        }
        let item = KeyItem(imported, name: name, storage: storage)
        try keyring.add(item, secret: secret)
        let allowed = hosts.map { $0.map { AllowedHost(name: $0.name, hostKeys: [$0.publicKey.blob]) } }
        keyring.setAgentRules(AgentKeyRules(enabled: enabled, usage: usage, rememberMinutes: rememberMinutes, hosts: allowed, allowForwarding: forwarding), for: item.id)
        source.file = keyring.file
        return BenchKey(id: item.id, name: name, publicKey: imported.sshPublicKey!)
    }

    /// Renames a key in the file without its MAC, as a program that can write the file would.
    func renameBehindTheMAC(_ key: BenchKey, to name: String) {
        var file = keyring.file
        file.entries[file.entries.firstIndex { $0.id == key.id }!].name = name
        source.file = file
    }

    func knows(_ hosts: [BenchHost]) {
        source.knownHostsText = hosts.map(\.knownHostsLine).joined(separator: "\n")
    }

    /// Runs one of macOS's SSH tools against the agent.
    func run(_ tool: String, _ arguments: [String], input: String? = nil) throws -> (status: Int32, output: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.environment = ["SSH_AUTH_SOCK": socketPath, "PATH": "/usr/bin:/bin", "HOME": folder.path]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        let stdin = Pipe()
        process.standardInput = stdin
        try process.run()
        if let input { stdin.fileHandleForWriting.write(Data(input.utf8)) }
        try stdin.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: data, as: UTF8.self))
    }

    func write(_ text: String, to name: String) throws -> URL {
        let url = folder.appendingPathComponent(name)
        try Data(text.utf8).write(to: url)
        return url
    }

    func connect() throws -> BenchConnection { try BenchConnection(path: socketPath) }

    func remove(_ path: String) throws {
        try FileManager.default.removeItem(atPath: path)
    }

    func forget() async { await service.forget() }

    var records: [AgentLog.Record] { log.recent(1000).reversed() }
}

/// A raw connection to the agent, speaking the protocol as `ssh` does.
final class BenchConnection {
    private let fd: Int32

    init(path: String) throws {
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: path.utf8) }
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard result == 0 else { throw POSIXError(.ECONNREFUSED) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }

    deinit { close(fd) }

    /// Sends a raw message body and returns the reply's body, or nil when the agent hung up.
    func send(_ body: Data) -> Data? {
        guard AgentServer.write(AgentMessage.framed(body), to: fd) else { return nil }
        return AgentServer.readMessage(fd)
    }

    func send(_ body: [UInt8]) -> [UInt8]? {
        send(Data(body)).map { [UInt8]($0) }
    }

    /// Sends bytes as they are, for malformed messages.
    func sendRaw(_ bytes: [UInt8]) -> [UInt8]? {
        guard AgentServer.write(Data(bytes), to: fd) else { return nil }
        return AgentServer.readMessage(fd).map { [UInt8]($0) }
    }

    func sign(_ key: BenchKey, text: String) -> Data? { sign(key, Data(text.utf8)) }

    func sign(_ key: BenchKey, zeros count: Int) -> Data? { sign(key, Data(repeating: 0, count: count)) }

    /// The comments of the keys listed.
    func list() -> [String]? {
        guard let reply = send(Data([11])), reply.first == 12 else { return nil }
        var offset = 1
        func uint32() -> Int {
            defer { offset += 4 }
            return reply[reply.startIndex + offset ..< reply.startIndex + offset + 4].reduce(0) { $0 << 8 | Int($1) }
        }
        func string() -> Data {
            let length = uint32()
            defer { offset += length }
            return reply[reply.startIndex + offset ..< reply.startIndex + offset + length]
        }
        return (0 ..< uint32()).map { _ in
            _ = string()
            return String(decoding: string(), as: UTF8.self)
        }
    }

    func bind(_ host: BenchHost, session: Data, forwarding: Bool = false) -> Bool {
        send(host.bind(session, forwarding: forwarding).message) == Data([6])
    }

    /// Asks for a signature over `data`; the signature blob, or nil for a failure.
    func sign(_ key: BenchKey, _ data: Data, flags: UInt32 = 0) -> Data? {
        var body = Data([13])
        for part in [key.publicKey.blob, data] {
            var length = UInt32(part.count).bigEndian
            body.append(Data(bytes: &length, count: 4))
            body.append(part)
        }
        var flagsBE = flags.bigEndian
        body.append(Data(bytes: &flagsBE, count: 4))
        guard let reply = send(body), reply.first == 14 else { return nil }
        return reply.dropFirst(5)
    }

    /// Logs in as `user` with `key` in session `session`, as `ssh` asks.
    func login(_ key: BenchKey, session: Data, user: String = "git") -> Data? {
        let data = loginData(key, session: session, user: user)
        guard let signature = sign(key, data, flags: key.publicKey.algorithm == .rsa ? 4 : 0) else { return nil }
        return key.publicKey.isValidSignature(signature, for: data) ? signature : nil
    }
}

func loginData(_ key: BenchKey, session: Data, user: String = "git") -> Data {
    var data = Data()
    func put(_ bytes: Data) {
        var length = UInt32(bytes.count).bigEndian
        data.append(Data(bytes: &length, count: 4))
        data.append(bytes)
    }
    put(session)
    data.append(50)
    put(Data(user.utf8))
    put(Data("ssh-connection".utf8))
    put(Data("publickey".utf8))
    data.append(1)
    put(Data((key.publicKey.algorithm == .rsa ? "rsa-sha2-512" : key.publicKey.algorithm.sshName).utf8))
    put(key.publicKey.blob)
    return data
}

func newSession() -> Data {
    Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
}

/// What `ssh-keygen -Y sign -n git` asks the agent to sign.
func gitSignatureData() -> Data {
    var data = Data("SSHSIG".utf8)
    for part in [Data("git".utf8), Data(), Data("sha512".utf8), Data(repeating: 9, count: 64)] {
        var length = UInt32(part.count).bigEndian
        data.append(Data(bytes: &length, count: 4))
        data.append(part)
    }
    return data
}

enum SessionBindForgery {
    /// A session-bind naming `host`'s key, signed by another host's.
    static func signedByAnotherHost(as host: BenchHost, session: Data) -> [UInt8] {
        let real = BenchHost(name: "other").bind(session)
        return [UInt8](SessionBind(hostKey: host.publicKey, sessionID: session, signature: real.signature, isForwarding: false).message)
    }
}

/// Whether the agent's log holds nothing that could be a key: no base64 run as long as a key's.
func logHasNoKeyMaterial(_ bench: AgentBench) throws -> Bool {
    let text = try String(contentsOf: bench.log.url, encoding: .utf8)
    return text.range(of: "[A-Za-z0-9+/]{60,}", options: .regularExpression) == nil
}

func temporarySSHFolder() throws -> URL {
    let url = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("keys-ssh-\(UUID().uuidString.prefix(8))")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

func removeFolder(_ url: URL) { try? FileManager.default.removeItem(at: url) }

func write(_ text: String, to url: URL) throws { try Data(text.utf8).write(to: url) }

func text(of url: URL) throws -> String { try String(contentsOf: url, encoding: .utf8) }

func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

func link(_ url: URL, to destination: URL) throws {
    try FileManager.default.createSymbolicLink(at: url, withDestinationURL: destination)
}

func permissions(of url: URL) -> Int {
    (try? FileManager.default.attributesOfItem(atPath: url.path))?[.posixPermissions] as? Int ?? -1
}

func folderOpenToEveryone(in folder: URL) throws -> URL {
    let url = folder.appendingPathComponent("open")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: false)
    try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: url.path)
    return url
}

/// An ssh config in Latin-1, which isn't UTF-8: "# m\u{E1}quina" and a Host block.
func latin1Config() -> [UInt8] {
    Array("# m".utf8) + [0xE1] + Array("quina\nHost work\n    User me\n".utf8)
}

func writeBytes(_ bytes: [UInt8], to url: URL) throws { try Data(bytes).write(to: url) }

func bytes(of url: URL) -> [UInt8] { (try? [UInt8](Data(contentsOf: url))) ?? [] }

/// Waits without Swift's shared pool, as the person answering Touch ID does: the agent's work
/// thread doesn't stop, and a pool that tests blocked on the agent fill can't hold the answer up.
func waitOffThePool(_ delay: Duration) async {
    let seconds = Double(delay.components.seconds) + Double(delay.components.attoseconds) / 1e18
    await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
        Thread {
            Thread.sleep(forTimeInterval: seconds)
            done.resume()
        }.start()
    }
}

/// The agent's prompts as the interface words them, in the Mac's language (CI runs in English),
/// built from the same translations as AgentService's.
enum Prompt {
    static func signing(_ namespace: String) -> String { localized("assinar para \(namespace)") }

    static func login(_ host: String, as user: String = "git") -> String { localized("entrar em \(host) como \(user)") }

    static func forwarded(through names: String, to host: String, as user: String = "git") -> String {
        localized("agente encaminhado através de \(names): entrar em \(host) como \(user)")
    }

    static func unconfirmed(as user: String = "git") -> String { localized("host não confirmado: entrar como \(user)") }

    /// A whole question up to the client's name, which ends it.
    static func question(_ place: String, key: String) -> String {
        let marker = "\u{1}"
        let text = localized("\(place) com a chave \(key), a pedido de \(marker)")
        return String(text[..<text.range(of: marker)!.lowerBound])
    }
}
