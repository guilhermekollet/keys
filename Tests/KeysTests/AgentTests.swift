import Testing
@testable import Keys

/// The SSH agent end to end, on a temporary socket: macOS's own `ssh-add` and `ssh-keygen`
/// against it, and raw requests as `ssh` sends them. Keys are made fresh and thrown away; the
/// Touch ID window is a `FakeAuthority` that records what it was asked.
@Suite("SSH agent", .serialized)
struct AgentTests {
    @Test func sshAddListsTheKeysAndGitSignaturesVerify() async throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let ed25519 = try bench.addKey("Assinatura", usage: .both)
        let rsa = try bench.addKey("RSA", .rsa, usage: .files)
        let enclave = try bench.addKey("Secure Enclave", .enclave, usage: .both)
        try bench.addKey("Desligada", usage: .both, enabled: false)

        let listed = try bench.run("/usr/bin/ssh-add", ["-L"])
        #expect(listed.status == 0)
        #expect(listed.output.split(separator: "\n").map(String.init) == [ed25519.line, rsa.line, enclave.line])

        for key in [ed25519, rsa, enclave] {
            let publicFile = try bench.write(key.publicKey.line(), to: "key.pub")
            let message = try bench.write("commit \(key.name)\n", to: "message")
            let signed = try bench.run("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", publicFile.path, "-n", "git", message.path])
            #expect(signed.status == 0, "\(key.name): \(signed.output)")
            let signers = try bench.write("me@example.com \(key.publicKey.line())\n", to: "allowed_signers")
            let verified = try bench.run(
                "/usr/bin/ssh-keygen", ["-Y", "verify", "-f", signers.path, "-I", "me@example.com", "-n", "git", "-s", message.path + ".sig"],
                input: "commit \(key.name)\n"
            )
            #expect(verified.status == 0, "\(key.name): \(verified.output)")
            try bench.remove(message.path + ".sig")
        }
        #expect(bench.authority.reasons.count == 3)
        #expect(bench.authority.reasons.allSatisfy { $0.contains("assinar para git") && $0.contains("ssh-keygen") })
    }

    @Test func keysCanNotBeAddedRemovedOrLocked() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Deploy", usage: .both)
        #expect(try bench.run("/usr/bin/ssh-add", ["-D"]).status != 0)
        #expect(try bench.run("/usr/bin/ssh-add", ["-x"], input: "senha\nsenha\n").status != 0)
        let listed = try bench.run("/usr/bin/ssh-add", ["-L"])
        #expect(listed.output.contains(key.publicKey.line()))
    }

    @Test func looseBytesAreNeverSigned() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Deploy", usage: .both)
        let connection = try bench.connect()
        #expect(connection.sign(key, text: "transfer 100 to mallory") == nil)
        #expect(connection.sign(key, zeros: 96) == nil)
        #expect(bench.authority.reasons.isEmpty)
        #expect(bench.records.last?.refusal == "unrecognizedData")
    }

    @Test func aLoginIsSignedForTheBoundHostOnly() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let github = BenchHost(name: "github.com")
        bench.knows([github])
        let key = try bench.addKey("GitHub pessoal")
        let session = newSession()
        let connection = try bench.connect()
        #expect(connection.bind(github, session: session))
        #expect(connection.list() == ["GitHub pessoal"])
        #expect(connection.login(key, session: session) != nil)
        #expect(bench.authority.reasons.last?.contains("entrar em github.com como git com a chave GitHub pessoal") == true)
        // Another session over the same connection, or another bind on it, is refused.
        #expect(connection.login(key, session: newSession()) == nil)
        #expect(!connection.bind(BenchHost(name: "other"), session: newSession()))
        #expect(bench.authority.reasons.count == 1)
    }

    @Test func aBadSessionBindStopsTheConnection() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Deploy")
        let host = BenchHost(name: "example.com")
        let forged = SessionBindForgery.signedByAnotherHost(as: host, session: newSession())
        let connection = try bench.connect()
        #expect(connection.send(forged) == [5])
        #expect(connection.list() == [])
        #expect(connection.login(key, session: newSession()) == nil)
        #expect(bench.authority.reasons.isEmpty)
    }

    @Test func hostRulesRefuseWithoutAsking() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let production = BenchHost(name: "prod.example.com")
        let elsewhere = BenchHost(name: "elsewhere.example.com")
        let key = try bench.addKey("Produção", hosts: [production])
        let session = newSession()
        let connection = try bench.connect()
        #expect(connection.bind(elsewhere, session: session))
        #expect(connection.list() == [])
        #expect(connection.login(key, session: session) == nil)
        // Without a session-bind the host can't be confirmed, so this key isn't used at all.
        #expect(try bench.connect().login(key, session: newSession()) == nil)
        #expect(bench.authority.reasons.isEmpty)
        let allowed = try bench.connect()
        let allowedSession = newSession()
        #expect(allowed.bind(production, session: allowedSession))
        #expect(allowed.login(key, session: allowedSession) != nil)
        #expect(bench.authority.reasons.first?.contains("prod.example.com") == true)
    }

    @Test func aForwardedAgentIsRefusedByDefault() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let jump = BenchHost(name: "jump.example.com")
        let target = BenchHost(name: "target.example.com")
        let key = try bench.addKey("Deploy")
        let session = newSession()
        let connection = try bench.connect()
        #expect(connection.bind(jump, session: newSession(), forwarding: true))
        #expect(connection.bind(target, session: session))
        #expect(connection.list() == [])
        #expect(connection.login(key, session: session) == nil)
        #expect(bench.authority.reasons.isEmpty)
        #expect(bench.records.last?.refusal == "forwardingNotAllowed")
    }

    @Test func forwardingAllowedForListedHostsAsksEachTime() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let jump = BenchHost(name: "jump.example.com")
        let target = BenchHost(name: "target.example.com")
        let key = try bench.addKey("Deploy", rememberMinutes: 15, hosts: [jump, target], forwarding: true)
        for _ in 0 ..< 2 {
            let session = newSession()
            let connection = try bench.connect()
            #expect(connection.bind(jump, session: newSession(), forwarding: true))
            #expect(connection.bind(target, session: session))
            #expect(connection.list() == ["Deploy"])
            #expect(connection.login(key, session: session) != nil)
            // Seconds apart, from the same `ssh`: a forwarded request comes from another
            // machine, so it never shares an approval.
            bench.clock.advance(2)
        }
        #expect(bench.authority.reasons.count == 2)
        // The warning comes first, where a small window shows it.
        #expect(bench.authority.reasons.allSatisfy { $0.hasPrefix("agente encaminhado através de jump.example.com: entrar em target.example.com") })
    }

    @Test func aKeyRenamedInTheFileIsRefusedAfterApproval() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Produção", usage: .both)
        bench.renameBehindTheMAC(key, to: "GitHub pessoal")
        #expect(try bench.connect().login(key, session: newSession()) == nil)
        // The window showed the false name, but the MAC is checked before anything is signed.
        #expect(bench.authority.reasons.count == 1)
        #expect(bench.records.last?.refusal == "keyringUnavailable")
    }

    @Test func identicalRequestsShareOneApproval() async throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Assinatura", usage: .files)
        let data = gitSignatureData()
        bench.authority.delay = .milliseconds(300)
        // Asked at the same time…
        let signatures = await withTaskGroup(of: Bool.self) { group in
            for _ in 0 ..< 4 {
                group.addTask { (try? bench.connect().sign(key, data)) != nil }
            }
            return await group.reduce(into: [Bool]()) { $0.append($1) }
        }
        #expect(signatures == [true, true, true, true])
        // …and one after another, as a rebase signs commits, while they keep coming.
        for _ in 0 ..< 3 {
            bench.clock.advance(5)
            #expect(try bench.connect().sign(key, data) != nil)
        }
        #expect(bench.authority.reasons.count == 1)
        #expect(bench.records.filter { $0.decision == "signed-burst" }.count >= 3)
        bench.clock.advance(11)
        #expect(try bench.connect().sign(key, data) != nil)
        #expect(bench.authority.reasons.count == 2)
        // A clock set back doesn't stretch the window.
        bench.clock.advance(-30)
        #expect(try bench.connect().sign(key, data) != nil)
        #expect(bench.authority.reasons.count == 3)
    }

    @Test func anOlderCopyOfTheKeyringIsRefused() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Assinatura", usage: .files)
        #expect(try bench.connect().sign(key, gitSignatureData()) != nil)
        // The app recorded a newer keyring than the one on disk: a copy from Backups put back.
        bench.source.newest = 1
        #expect(try bench.connect().sign(key, gitSignatureData()) == nil)
        #expect(bench.authority.reasons.count == 1)
        #expect(bench.records.last?.refusal == "olderKeyring")
    }

    @Test func namesInThePromptCantHideTheRest() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("GitHub\n\n\n\n\u{202E}lacol", usage: .files)
        #expect(try bench.connect().sign(key, gitSignatureData()) != nil)
        let reason = bench.authority.reasons.first ?? ""
        #expect(!reason.contains("\n") && !reason.unicodeScalars.contains("\u{202E}"))
        #expect(reason.hasPrefix("assinar para git com a chave GitHub lacol, a pedido de"))
    }

    @Test func aLockDuringTheQuestionKeepsNothing() async throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let github = BenchHost(name: "github.com")
        let key = try bench.addKey("GitHub pessoal", rememberMinutes: 15)
        bench.authority.delay = .milliseconds(400)
        func login() throws -> Bool {
            let session = newSession()
            let connection = try bench.connect()
            _ = connection.bind(github, session: session)
            return connection.login(key, session: session) != nil
        }
        async let first = Task.detached { try login() }.value
        try await Task.sleep(for: .milliseconds(150))
        await bench.forget()
        #expect(try await first)
        bench.authority.delay = .zero
        #expect(try login())
        #expect(bench.authority.reasons.count == 2)
    }

    @Test func aRememberedLoginNeedsAnAppMacOSVouchesFor() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        // A program with no app behind it whose signature checks out: launched by launchd, or
        // from a folder merely named like an app.
        bench.server.describe = { peer in peer.client().map { var client = $0; client.responsible = nil; client.responsibleIdentity = nil; return client } }
        let github = BenchHost(name: "github.com")
        let key = try bench.addKey("GitHub pessoal", rememberMinutes: 15)
        for _ in 0 ..< 2 {
            let session = newSession()
            let connection = try bench.connect()
            _ = connection.bind(github, session: session)
            #expect(connection.login(key, session: session) != nil)
            bench.clock.advance(30)
        }
        #expect(bench.authority.reasons.count == 2)
        #expect(bench.authority.notifications.isEmpty)
    }

    @Test func aDeclinedRequestIsNotAskedAgainAtOnce() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Assinatura", usage: .files)
        bench.authority.declines = true
        #expect(try bench.connect().sign(key, gitSignatureData()) == nil)
        #expect(try bench.connect().sign(key, gitSignatureData()) == nil)
        #expect(bench.authority.reasons.count == 1)
        #expect(bench.records.last?.refusal == "recentlyDeclined")
        bench.clock.advance(11)
        bench.authority.declines = false
        #expect(try bench.connect().sign(key, gitSignatureData()) != nil)
        #expect(bench.authority.reasons.count == 2)
    }

    @Test func rememberedLoginsAreShownAndForgotten() async throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let github = BenchHost(name: "github.com")
        bench.knows([github])
        let key = try bench.addKey("GitHub pessoal", rememberMinutes: 5)
        func login() throws -> Bool {
            let session = newSession()
            let connection = try bench.connect()
            _ = connection.bind(github, session: session)
            return connection.login(key, session: session) != nil
        }
        #expect(try login())
        bench.clock.advance(60)
        #expect(try login())
        #expect(bench.authority.reasons.count == 1)
        #expect(bench.authority.notifications.count == 1)
        #expect(bench.records.last?.decision == "signed-remembered")

        // Locking the vault or the screen forgets it…
        await bench.forget()
        #expect(try login())
        #expect(bench.authority.reasons.count == 2)
        // …and so does sleeping: the wall clock moves, the uptime doesn't.
        bench.clock.sleep(30)
        bench.clock.advance(15)
        #expect(try login())
        #expect(bench.authority.reasons.count == 3)
        // After the minutes chosen, it asks again.
        bench.clock.advance(6 * 60)
        #expect(try login())
        #expect(bench.authority.reasons.count == 4)
    }

    @Test func nothingIsRememberedWithoutNotificationsOrAConfirmedHost() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let github = BenchHost(name: "github.com")
        let key = try bench.addKey("GitHub pessoal", rememberMinutes: 15)
        bench.authority.notificationsAllowed = false
        for _ in 0 ..< 2 {
            let session = newSession()
            let connection = try bench.connect()
            _ = connection.bind(github, session: session)
            #expect(connection.login(key, session: session) != nil)
            bench.clock.advance(30)
        }
        bench.authority.notificationsAllowed = true
        // No session-bind: the host is unconfirmed, never remembered nor shared, even seconds apart.
        for _ in 0 ..< 2 {
            #expect(try bench.connect().login(key, session: newSession()) != nil)
            bench.clock.advance(2)
        }
        #expect(bench.authority.reasons.count == 4)
        #expect(bench.authority.reasons.last?.hasPrefix("host não confirmado: entrar como git") == true)
    }

    @Test func malformedAndHugeMessagesCloseTheConnection() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        try bench.addKey("Deploy")
        #expect(try bench.connect().sendRaw([0xff, 0xff, 0xff, 0xff]) == nil)
        #expect(try bench.connect().sendRaw([0, 0, 0, 0]) == nil)
        #expect(try bench.connect().send([13, 0, 0, 0, 200]) == nil)
        // Other messages get a failure and the connection goes on.
        let connection = try bench.connect()
        #expect(connection.send([17]) == [5])
        #expect(connection.list() == ["Deploy"])
    }

    @Test func theLogKeepsDecisionsNotKeys() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let key = try bench.addKey("Assinatura", usage: .files)
        _ = try bench.connect().sign(key, gitSignatureData())
        _ = try bench.connect().sign(key, text: "loose")
        let records = bench.records
        #expect(records.map(\.decision) == ["signed", "refused"])
        #expect(records.first?.purpose == "file:git")
        #expect(records.first?.key == "Assinatura")
        #expect(records.allSatisfy { $0.pid > 0 && !$0.clientPath.isEmpty })
        #expect(try logHasNoKeyMaterial(bench))
    }
}

@Suite("SSH agent setup")
struct AgentSetupTests {
    @Test func pointsSSHAtTheAgentAndTakesItBack() throws {
        let folder = try temporarySSHFolder()
        defer { removeFolder(folder) }
        let setup = SSHConfigSetup(folder: folder)
        let original = "Host work\n    User me\n"
        try write(original, to: setup.configURL)
        #expect(setup.state == .notSet)
        try setup.apply()
        try setup.apply()
        #expect(setup.state == .set)
        let config = try text(of: setup.configURL)
        #expect(config.hasPrefix("# Added by Keys (see keys.conf).\nInclude keys.conf\n"))
        #expect(config.components(separatedBy: "Include keys.conf").count == 2)
        #expect(config.hasSuffix(original))
        #expect(try text(of: setup.confURL).contains("IdentityAgent ~/.keys/agent.sock"))
        #expect(permissions(of: setup.confURL) == 0o600)
        try setup.remove()
        #expect(try text(of: setup.configURL) == original)
        #expect(!exists(setup.confURL))
    }

    @Test func aLinkedConfigIsNeverEditedButGetsItsKeysConf() throws {
        let folder = try temporarySSHFolder()
        defer { removeFolder(folder) }
        let real = folder.appendingPathComponent("dotfiles-config")
        try write("Host *\n", to: real)
        let setup = SSHConfigSetup(folder: folder)
        try link(setup.configURL, to: real)
        #expect(!setup.hasConf)
        try setup.apply()
        #expect(setup.state == .linkedConfig)
        #expect(try text(of: real) == "Host *\n")
        // The line the person adds to the real file reads keys.conf, which is there now.
        #expect(setup.hasConf)
        try write("Include keys.conf\nHost *\n", to: real)
        #expect(setup.state == .set)
    }

    @Test func aConfigInAnotherEncodingIsKeptWhole() throws {
        let folder = try temporarySSHFolder()
        defer { removeFolder(folder) }
        let setup = SSHConfigSetup(folder: folder)
        // "# máquina" in Latin-1: not UTF-8.
        let original = latin1Config()
        try writeBytes(original, to: setup.configURL)
        try setup.apply()
        #expect(setup.state == .set)
        #expect(bytes(of: setup.configURL).count == original.count + SSHConfigSetup.header.utf8.count)
        try setup.remove()
        #expect(bytes(of: setup.configURL) == original)
    }

    @Test func theSocketFolderMustBeTheUsersOwn() throws {
        let folder = try temporarySSHFolder()
        defer { removeFolder(folder) }
        let open = try folderOpenToEveryone(in: folder)
        try AgentServer.prepareFolder(open.path)
        #expect(permissions(of: open) == 0o700)
        let linked = folder.appendingPathComponent("link")
        try link(linked, to: open)
        #expect(throws: AgentServer.SetupError.self) { try AgentServer.prepareFolder(linked.path) }
    }

    @Test func onlyOneAgentServesASocket() throws {
        let bench = try AgentBench()
        defer { bench.dispose() }
        let second = AgentServer(socketURL: bench.server.socketURL, service: bench.service)
        #expect(throws: AgentServer.SetupError.self) { try second.start() }
        #expect(AgentSetup.isRunning(at: bench.server.socketURL))
    }
}
