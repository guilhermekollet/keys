import CryptoKit
import Foundation
import Testing
@testable import KeysCore

/// A host key that signs session ids, as an SSH server does.
private struct Host {
    let key = Curve25519.Signing.PrivateKey()
    var publicKey: SSHPublicKey { SSHPublicKey(algorithm: .ed25519, point: key.publicKey.rawRepresentation, modulus: Data(), exponent: Data()) }

    func bind(_ sessionID: Data, forwarding: Bool = false) throws -> SessionBind {
        var signature = WireWriter()
        signature.text("ssh-ed25519")
        signature.string(try key.signature(for: sessionID))
        return SessionBind(hostKey: publicKey, sessionID: sessionID, signature: signature.data, isForwarding: forwarding)
    }
}

private func sessionID() -> Data {
    Data(SHA256.hash(data: Data(UUID().uuidString.utf8)))
}

/// What `ssh` asks the agent to sign to log in as `user`.
private func loginData(session: Data, key: SSHPublicKey, user: String = "git", algorithm: String? = nil, hostKey: SSHPublicKey? = nil, service: String = "ssh-connection") -> Data {
    var writer = WireWriter()
    writer.string(session)
    writer.byte(50)
    writer.text(user)
    writer.text(service)
    writer.text(hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
    writer.byte(1)
    writer.text(algorithm ?? key.algorithm.sshName)
    writer.string(key.blob)
    if let hostKey { writer.string(hostKey.blob) }
    return writer.data
}

/// What `ssh-keygen -Y sign` asks the agent to sign.
private func fileSignatureData(namespace: String = "git", hash: String = "sha512", digestLength: Int = 64) -> Data {
    var writer = WireWriter()
    writer.raw(Data("SSHSIG".utf8))
    writer.text(namespace)
    writer.string(Data())
    writer.text(hash)
    writer.string(Data(repeating: 7, count: digestLength))
    return writer.data
}

private func signRequest(key: Data, data: Data, flags: UInt32 = 0) -> Data {
    var writer = WireWriter()
    writer.byte(13)
    writer.string(key)
    writer.string(data)
    writer.uint32(flags)
    return writer.data
}

@Suite struct AgentProtocolTests {
    let user = try! SSHPrivateKey.generate(.ed25519)

    @Test func readsTheRequestsItAnswers() throws {
        #expect(try AgentRequest.parse(Data([11])) == .listIdentities)
        #expect(try AgentRequest.parse(signRequest(key: user.publicKey.blob, data: Data([1, 2]), flags: 4)) == .sign(key: user.publicKey.blob, data: Data([1, 2]), flags: 4))
        // Adding keys (17), removing them (18, 19) and locking (22) are just other messages.
        #expect(try AgentRequest.parse(Data([17, 0, 0])) == .other(17))
        #expect(try AgentRequest.parse(Data([22])) == .other(22))
    }

    @Test func refusesMessagesThatAreNotMessages() {
        #expect(throws: KeyFormatError.self) { try AgentRequest.parse(Data()) }
        #expect(throws: KeyFormatError.self) { try AgentRequest.parse(Data([11, 0])) }
        #expect(throws: KeyFormatError.self) { try AgentRequest.parse(Data([13, 0, 0, 0, 9, 1])) }
        #expect(throws: KeyFormatError.self) { try AgentRequest.parse(Data(repeating: 11, count: AgentMessage.maxLength + 1)) }
    }

    @Test func checksTheHostsSignatureOnASessionBind() throws {
        let host = Host()
        let bind = try host.bind(sessionID())
        #expect(try AgentRequest.parse(bind.message) == .sessionBind(bind))
        let forged = SessionBind(hostKey: Host().publicKey, sessionID: bind.sessionID, signature: bind.signature, isForwarding: false)
        #expect(try AgentRequest.parse(forged.message) == .badSessionBind)
        var other = WireWriter()
        other.byte(27)
        other.text("query")
        #expect(try AgentRequest.parse(other.data) == .otherExtension("query"))
    }

    @Test func tellsALoginFromAFileSignature() throws {
        let session = sessionID()
        let login = try SignPurpose.classify(loginData(session: session, key: user.publicKey), for: user.publicKey)
        guard case .login(let request) = login else { Issue.record("not a login"); return }
        #expect(request.sessionID == session)
        #expect(request.user == "git")
        #expect(request.hostKey == nil)
        #expect(try SignPurpose.classify(fileSignatureData(), for: user.publicKey) == .fileSignature(namespace: "git"))
    }

    @Test func refusesAnythingElse() throws {
        let other = try SSHPrivateKey.generate(.ed25519).publicKey
        let session = sessionID()
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(Data("loose bytes to sign".utf8), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(Data(repeating: 0, count: 64), for: user.publicKey) }
        #expect(throws: AgentRefusal.otherKey) { try SignPurpose.classify(loginData(session: session, key: other), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(loginData(session: session, key: user.publicKey, service: "other"), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(loginData(session: session, key: user.publicKey) + Data([0]), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(fileSignatureData(namespace: ""), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(fileSignatureData(digestLength: 20), for: user.publicKey) }
        #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(fileSignatureData(hash: "sha1", digestLength: 20), for: user.publicKey) }
    }

    @Test func aLoginMustBeForTheBoundSession() throws {
        let host = Host()
        let session = sessionID()
        var connection = AgentConnection()
        let bound1 = connection.bind(try host.bind(session))
        #expect(bound1)
        let ask = try AgentPolicy.check(loginData(session: session, key: user.publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: connection)
        #expect(ask.destination == .host(host.publicKey))
        #expect(throws: AgentRefusal.otherSession) {
            try AgentPolicy.check(loginData(session: sessionID(), key: user.publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: connection)
        }
        #expect(throws: AgentRefusal.otherSession) {
            try AgentPolicy.check(loginData(session: session, key: user.publicKey, hostKey: Host().publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: connection)
        }
        // A connection bound for a login isn't bound again.
        let bound2 = connection.bind(try Host().bind(sessionID()))
        #expect(!bound2)
    }

    @Test func aFailedBindingStopsTheConnection() throws {
        var connection = AgentConnection()
        let bound3 = connection.bind(nil)
        #expect(!bound3)
        #expect(!AgentPolicy.lists(AgentKeyRules(), on: connection))
        #expect(throws: AgentRefusal.bindFailed) {
            try AgentPolicy.check(loginData(session: sessionID(), key: user.publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: connection)
        }
        #expect(throws: AgentRefusal.bindFailed) {
            try AgentPolicy.check(fileSignatureData(), flags: 0, key: user.publicKey, rules: AgentKeyRules(usage: .both), on: connection)
        }
    }

    @Test func forwardingIsRefusedUnlessTheKeyAllowsItForItsHosts() throws {
        let jump = Host()
        let target = Host()
        let session = sessionID()
        var connection = AgentConnection()
        let bound4 = connection.bind(try jump.bind(sessionID(), forwarding: true))
        #expect(bound4)
        let bound5 = connection.bind(try target.bind(session))
        #expect(bound5)
        let data = loginData(session: session, key: user.publicKey)
        #expect(!AgentPolicy.lists(AgentKeyRules(), on: connection))
        #expect(throws: AgentRefusal.forwardingNotAllowed) {
            try AgentPolicy.check(data, flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: connection)
        }
        let onlyJump = [AllowedHost(name: "jump", hostKeys: [jump.publicKey.blob])]
        #expect(throws: AgentRefusal.hostNotAllowed) {
            try AgentPolicy.check(data, flags: 0, key: user.publicKey, rules: AgentKeyRules(hosts: onlyJump, allowForwarding: true), on: connection)
        }
        let both = onlyJump + [AllowedHost(name: "target", hostKeys: [target.publicKey.blob])]
        let rules = AgentKeyRules(rememberMinutes: 15, hosts: both, allowForwarding: true)
        let ask = try AgentPolicy.check(data, flags: 0, key: user.publicKey, rules: rules, on: connection)
        #expect(ask.destination == .forwarded(through: [jump.publicKey], to: target.publicKey))
        #expect(!ask.rememberable)
        #expect(AgentPolicy.lists(rules, on: connection))
        #expect(throws: AgentRefusal.forwardingNotAllowed) {
            try AgentPolicy.check(fileSignatureData(), flags: 0, key: user.publicKey, rules: AgentKeyRules(usage: .both, hosts: both, allowForwarding: true), on: connection)
        }
    }

    @Test func hostListsAndUsageDecideBeforeAnyPrompt() throws {
        let github = Host()
        let other = Host()
        let rules = AgentKeyRules(rememberMinutes: 5, hosts: [AllowedHost(name: "github.com", hostKeys: [github.publicKey.blob])])
        var toGitHub = AgentConnection()
        let session = sessionID()
        _ = toGitHub.bind(try github.bind(session))
        var toOther = AgentConnection()
        let otherSession = sessionID()
        _ = toOther.bind(try other.bind(otherSession))

        #expect(AgentPolicy.lists(rules, on: toGitHub))
        #expect(!AgentPolicy.lists(rules, on: toOther))
        #expect(try AgentPolicy.check(loginData(session: session, key: user.publicKey), flags: 0, key: user.publicKey, rules: rules, on: toGitHub).rememberable)
        #expect(throws: AgentRefusal.hostNotAllowed) {
            try AgentPolicy.check(loginData(session: otherSession, key: user.publicKey), flags: 0, key: user.publicKey, rules: rules, on: toOther)
        }
        // Without a session-bind the host can't be confirmed: a key limited to some hosts says no.
        #expect(throws: AgentRefusal.hostNotAllowed) {
            try AgentPolicy.check(loginData(session: sessionID(), key: user.publicKey), flags: 0, key: user.publicKey, rules: rules, on: AgentConnection())
        }
        let unconfirmed = try AgentPolicy.check(loginData(session: sessionID(), key: user.publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(rememberMinutes: 15), on: AgentConnection())
        #expect(unconfirmed.destination == .unconfirmed)
        #expect(!unconfirmed.rememberable)

        #expect(throws: AgentRefusal.notOffered) {
            try AgentPolicy.check(fileSignatureData(), flags: 0, key: user.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        }
        #expect(throws: AgentRefusal.notOffered) {
            try AgentPolicy.check(loginData(session: session, key: user.publicKey), flags: 0, key: user.publicKey, rules: AgentKeyRules(usage: .files), on: toGitHub)
        }
        #expect(throws: AgentRefusal.notOffered) {
            try AgentPolicy.check(fileSignatureData(), flags: 0, key: user.publicKey, rules: AgentKeyRules(enabled: false, usage: .both), on: AgentConnection())
        }
        let file = try AgentPolicy.check(fileSignatureData(), flags: 0, key: user.publicKey, rules: AgentKeyRules(usage: .files, rememberMinutes: 15), on: AgentConnection())
        #expect(file.purpose == .fileSignature(namespace: "git"))
        #expect(!file.rememberable)
        #expect(AgentPolicy.lists(AgentKeyRules(usage: .files), on: AgentConnection()))
        #expect(!AgentPolicy.lists(rules, on: AgentConnection()))
    }

    @Test func rsaSignsOnlyWithSHA2() throws {
        let rsa = try SSHPrivateKey.generate(.rsa, rsaBits: 3072)
        let session = sessionID()
        #expect(throws: AgentRefusal.sha1) {
            try AgentPolicy.check(loginData(session: session, key: rsa.publicKey, algorithm: "rsa-sha2-512"), flags: 0, key: rsa.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        }
        #expect(throws: AgentRefusal.unrecognizedData) {
            try AgentPolicy.check(loginData(session: session, key: rsa.publicKey, algorithm: "ssh-rsa"), flags: 4, key: rsa.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        }
        let data = loginData(session: session, key: rsa.publicKey, algorithm: "rsa-sha2-256")
        _ = try AgentPolicy.check(data, flags: 2, key: rsa.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        let signature = try rsa.agentSignature(for: data, flags: 2)
        #expect(rsa.publicKey.isValidSignature(signature, for: data))
        #expect(throws: AgentRefusal.sha1) { try rsa.agentSignature(for: data, flags: 0) }
        // The flags must ask for the hash the client named; with both, SHA-256, as OpenSSH does.
        #expect(throws: AgentRefusal.unrecognizedData) {
            try AgentPolicy.check(data, flags: 4, key: rsa.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        }
        _ = try AgentPolicy.check(data, flags: 6, key: rsa.publicKey, rules: AgentKeyRules(), on: AgentConnection())
        var reader = WireReader(try rsa.agentSignature(for: data, flags: 6))
        let algorithm = try reader.text()
        #expect(algorithm == "rsa-sha2-256")
    }

    @Test func theUserNameIsPlain() throws {
        let key = try SSHPrivateKey.generate(.ed25519).publicKey
        let session = sessionID()
        _ = try SignPurpose.classify(loginData(session: session, key: key, user: "first.last+ci@corp-1_x"), for: key)
        for user in ["", "git\n\n\n\nroot", "admin\u{202E}tset", String(repeating: "a", count: 65), "café"] {
            #expect(throws: AgentRefusal.unrecognizedData) { try SignPurpose.classify(loginData(session: session, key: key, user: user), for: key) }
        }
    }

    @Test func theSameBindAgainChangesNothing() throws {
        let host = Host()
        var connection = AgentConnection()
        let bind = try host.bind(sessionID())
        let first = connection.bind(bind)
        let again = connection.bind(bind)
        #expect(first && again && connection.binds.count == 1 && !connection.bindFailed)
        // Another host's bind for the same session still fails.
        let other = try Host().bind(bind.sessionID)
        let otherHost = connection.bind(other)
        #expect(!otherHost && connection.bindFailed)
    }

    @Test func aHostCertificateBindsByTheHostsKeyAndNamesItsAuthority() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("keys-cert-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let host = Host()
        try (host.publicKey.line() + "\n").write(to: folder.appendingPathComponent("host.pub"), atomically: true, encoding: .utf8)
        try keygen(["-q", "-t", "ed25519", "-N", "", "-f", "ca"], in: folder)
        try keygen(["-q", "-s", "ca", "-I", "host", "-h", "-n", "git.example.com", "host.pub"], in: folder)
        let caLine = try String(contentsOf: folder.appendingPathComponent("ca.pub"), encoding: .utf8)
        let authority = try SSHPublicKey(blob: Data(base64Encoded: String(caLine.split(separator: " ")[1]))!)
        let certLine = try String(contentsOf: folder.appendingPathComponent("host-cert.pub"), encoding: .utf8)
        let certificate = Data(base64Encoded: String(certLine.split(separator: " ")[1]))!

        let session = sessionID()
        let plain = try host.bind(session)
        let bind = try SessionBind(hostKeyBlob: certificate, sessionID: session, signature: plain.signature, isForwarding: false)
        #expect(bind.isValid && bind.hostKey == host.publicKey && bind.authority == authority)
        guard case .sessionBind(let read) = try AgentRequest.parse(Data(bind.message)) else { Issue.record("not read"); return }
        #expect(read == bind)

        // A rule naming the authority lets the key log in to the hosts it certified.
        var connection = AgentConnection()
        let bound = connection.bind(bind)
        #expect(bound)
        let key = try SSHPrivateKey.generate(.ed25519).publicKey
        let byAuthority = AgentKeyRules(hosts: [AllowedHost(name: "*.example.com", hostKeys: [authority.blob])])
        #expect(AgentPolicy.lists(byAuthority, on: connection))
        _ = try AgentPolicy.check(loginData(session: session, key: key, hostKey: host.publicKey), flags: 0, key: key, rules: byAuthority, on: connection)
        let elsewhere = AgentKeyRules(hosts: [AllowedHost(name: "github.com", hostKeys: [Host().publicKey.blob])])
        #expect(throws: AgentRefusal.hostNotAllowed) {
            try AgentPolicy.check(loginData(session: session, key: key), flags: 0, key: key, rules: elsewhere, on: connection)
        }

        // A certificate whose authority's signature doesn't check out is no bind at all.
        var forged = certificate
        forged[forged.count - 5] ^= 1
        #expect(throws: (any Error).self) { try SessionBind(hostKeyBlob: forged, sessionID: session, signature: plain.signature, isForwarding: false) }
    }

    private func keygen(_ arguments: [String], in folder: URL) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/ssh-keygen")
        process.arguments = arguments
        process.currentDirectoryURL = folder
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        process.waitUntilExit()
        #expect(process.terminationStatus == 0)
    }

    @Test func enclaveSignaturesVerifyAsSSHSignatures() throws {
        let key = P256.Signing.PrivateKey()
        let ssh = SSHPublicKey(algorithm: .ecdsaP256, point: key.publicKey.x963Representation, modulus: Data(), exponent: Data())
        let data = Data("challenge".utf8)
        #expect(ssh.isValidSignature(EnclaveSignature.ssh(try key.signature(for: data).rawRepresentation), for: data))
    }

    @Test func oldRulesAndOddValuesDecodeSafely() throws {
        let rules = try JSONDecoder().decode(AgentKeyRules.self, from: Data(#"{"rememberMinutes": 600}"#.utf8))
        #expect(rules == AgentKeyRules())
    }
}

@Suite struct KnownHostsTests {
    let github = try! SSHPrivateKey.generate(.ed25519).publicKey
    let other = try! SSHPrivateKey.generate(.ecdsaP256).publicKey

    private func hashed(_ name: String) -> String {
        let salt = Data((0 ..< 20).map { UInt8($0) })
        let code = HMAC<Insecure.SHA1>.authenticationCode(for: Data(name.utf8), using: SymmetricKey(data: salt))
        return "|1|\(salt.base64EncodedString())|\(Data(code).base64EncodedString())"
    }

    @Test func namesAHostKey() {
        let text = """
        # comment
        github.com,140.82.121.4 \(github.line())
        [git.example.com]:2222 \(other.line())
        @cert-authority *.example.com \(github.line())
        *.wild \(github.line())
        """
        #expect(KnownHosts.names(for: github, in: text) == ["github.com", "140.82.121.4"])
        #expect(KnownHosts.names(for: other, in: text) == ["git.example.com:2222"])
        #expect(KnownHosts.keys(for: "github.com", in: text) == [github])
        #expect(KnownHosts.keys(for: "GitHub.com:22", in: text) == [github])
        #expect(KnownHosts.keys(for: "git.example.com:2222", in: text) == [other])
        // Port 22 has no plain entry; the authority for *.example.com certifies it.
        #expect(KnownHosts.keys(for: "git.example.com", in: text) == [github])
        #expect(KnownHosts.keys(for: "elsewhere.org", in: text).isEmpty)
    }

    @Test func hashedNamesNeedAHintThatHashesToThem() {
        let text = "\(hashed("github.com")) \(github.line())\n"
        #expect(KnownHosts.names(for: github, in: text).isEmpty)
        #expect(KnownHosts.names(for: github, in: text, hints: ["evil.com", "github.com"]) == ["github.com"])
        #expect(KnownHosts.names(for: other, in: text, hints: ["github.com"]).isEmpty)
        #expect(KnownHosts.keys(for: "github.com", in: text) == [github])
    }

    @Test func wildcardsAndAuthoritiesFindAHostsKeys() {
        let text = """
        *.corp.example \(github.line())
        @cert-authority *.corp.example \(other.line())
        @revoked git.corp.example \(github.line())
        """
        #expect(KnownHosts.keys(for: "git.corp.example", in: text) == [github, other])
        #expect(KnownHosts.keys(for: "corp.example", in: text).isEmpty)
        // An authority's key never names a host.
        #expect(KnownHosts.names(for: other, in: text).isEmpty)
    }

    @Test func damagedLinesAreSkipped() {
        let text = "github.com ssh-ed25519 notbase64\nbroken\ngithub.com ssh-rsa \(github.blob.base64EncodedString())\n"
        #expect(KnownHosts.keys(for: "github.com", in: text).isEmpty)
    }
}
