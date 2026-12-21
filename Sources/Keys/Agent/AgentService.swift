import CryptoKit
import Foundation
import KeysCore

/// The program on the other end of a connection to the agent, as the kernel identifies it.
struct AgentClient: Sendable, Equatable {
    var pid: Int32
    /// The executable's path, and its name for the prompt ("ssh").
    var path: String
    var name: String
    /// Who signed it and its code directory hash: with the path, what "the same program" means.
    var signingID: String?
    var cdhash: Data?
    /// Whether the running code matched its signed file. Approvals are only ever reused for a
    /// program that does.
    var validated = true
    /// Signed by Apple (`/usr/bin/ssh`): the prompt names it; any other is shown by its path,
    /// since any program can be called `ssh`.
    var isApple = false
    /// The app macOS holds responsible for it ("Terminal"), when that app's signature checks
    /// out: its name for the prompt, and its signer and identifier, which a remembered approval
    /// is tied to.
    var responsible: String?
    var responsibleIdentity: String?
    /// The process that started it (a `git`, say), as pid and start time, so a reused pid is
    /// never the same parent.
    var parent: String
    /// Words from its command line, used only to name hashed `known_hosts` entries.
    var hints: [String] = []
    /// Whether it runs in this login session. Another one (someone who logged in to this Mac
    /// over SSH, a cron job) is refused.
    var sameSession = true

    /// What has to stay the same for an approval to apply again.
    var identity: String {
        "\(path)|\(signingID ?? "-")|\(cdhash?.base64EncodedString() ?? "-")"
    }

    /// Whether its parent is known: orphans and launchd's children all share pid 1.
    var hasKnownParent: Bool {
        parent != "-" && !parent.hasPrefix("1@") && !parent.hasPrefix("0@")
    }

    /// "ssh (Terminal)", or "/opt/homebrew/bin/ssh (Terminal)" for a program Apple didn't sign.
    var displayName: String {
        let program = isApple ? name : PromptText.clean((path as NSString).abbreviatingWithTildeInPath, limit: 96)
        guard let responsible = responsible.map({ PromptText.clean($0) }), responsible != program else { return program }
        return "\(program) (\(responsible))"
    }
}

/// Text from outside (key and host names, the program's path) made safe for the prompt: no
/// line breaks, control or direction characters that could push the rest out of view or turn
/// it around, and a length limit.
enum PromptText {
    static func clean(_ text: String, limit: Int = 64) -> String {
        let kept = text.unicodeScalars.map { scalar -> Character in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator, .unassigned, .privateUse, .surrogate: " "
            default: Character(scalar)
            }
        }
        let single = String(kept).split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return single.count > limit ? String(single.prefix(limit - 1)) + "…" : single
    }
}

/// The Secure Enclave and Touch ID, as the agent uses them; software keys in the tests.
protocol AgentAuthority: Sendable {
    /// Asks the person, with the system's own Touch ID or password window, which shows `reason`.
    func approve(reason: String) async throws -> AgentApproval
    /// The keyring's secrets key, opened with an approval.
    func secretsKey(handle: Data, approval: AgentApproval) throws -> AgreementKey
    /// A Secure Enclave key's P-256 signature (r‖s) over `data`.
    func enclaveSignature(handle: Data, data: Data, approval: AgentApproval) throws -> Data
    /// Whether a signature given without asking can be shown in a notification. Approvals are
    /// remembered only when it can.
    func canNotify() async -> Bool
    func notifySilentSignature(_ text: String) async
}

/// One approval: the authentication context the person confirmed, reused for the keys it opens.
final class AgentApproval: @unchecked Sendable {
    let context: AnyObject?
    init(context: AnyObject? = nil) { self.context = context }
}

/// Where the agent finds the keyring and its secrets key's handle. Read for every request, so a
/// key added or a rule changed in the app applies at once.
protocol AgentKeyringSource: Sendable {
    func keyring() throws -> (file: KeyringFile, handle: Data)?
    /// The newest generation of keyring `id` the app recorded, so an older copy put in its
    /// place (from Backups, say) is refused although its MAC checks out.
    func newestGeneration(of id: UUID) -> Int?
    /// The text of the `known_hosts` files, to name hosts.
    func knownHosts() -> String
}

/// Answers the agent's requests: what to list, and whether and how to sign. It holds no secret
/// between requests except, when a key's rules allow it, a remembered approval.
actor AgentService {
    private let source: AgentKeyringSource
    private let authority: AgentAuthority
    private let log: AgentLog?
    private let clock: @Sendable () -> (date: Date, uptime: TimeInterval)
    /// The actor runs on the agent's own thread, not Swift's shared pool (see AgentWorkThread).
    nonisolated var unownedExecutor: UnownedSerialExecutor { AgentWorkThread.shared.asUnownedSerialExecutor() }

    init(source: AgentKeyringSource, authority: AgentAuthority, log: AgentLog?,
         clock: @escaping @Sendable () -> (date: Date, uptime: TimeInterval) = { (Date(), ProcessInfo.processInfo.systemUptime) }) {
        self.source = source
        self.authority = authority
        self.log = log
        self.clock = clock
    }

    /// How long identical requests from the same parent (a `git` fetching submodules, a rebase
    /// signing commits) keep using one approval: each must come within `burstGap` of the last,
    /// all within `burstLimit` of the first.
    static let burstGap: TimeInterval = 10
    static let burstLimit: TimeInterval = 120
    /// How long a declined request is refused without asking again.
    static let declinedPause: TimeInterval = 10

    /// A moment, by both clocks: the wall clock can be set back, and the uptime stands still
    /// while the Mac sleeps.
    private struct Moment {
        let date: Date
        let uptime: TimeInterval
    }

    private struct Remembered {
        let approval: AgentApproval
        let until: Date
        let at: Moment
    }

    private struct Burst {
        let approval: AgentApproval
        let started: Moment
        var last: Moment
        var uses = 1
    }

    /// What identical requests share. Typed, so no field can run into the next.
    private struct RequestKey: Hashable {
        let entry: UUID
        let purpose: String
        let user: String?
        let hosts: [String]
        let client: String
        let parent: String
    }

    /// What a remembered login is tied to: the key, the account, the host, the program and the
    /// app it runs in.
    private struct RememberKey: Hashable {
        let entry: UUID
        let user: String
        let hosts: [String]
        let client: String
        let app: String
    }

    /// How many signatures one burst may give.
    static let burstUses = 32

    private var remembered: [RememberKey: Remembered] = [:]
    private var bursts: [RequestKey: Burst] = [:]
    private var pending: [RequestKey: Task<AgentApproval, Error>] = [:]
    private var declined: [RequestKey: Moment] = [:]
    /// Goes up with every `forget`, so an approval given while the screen was being locked is
    /// not kept afterwards.
    private var era = 0

    // MARK: Listing

    func identities(on connection: AgentConnection, for client: AgentClient) -> [(blob: Data, comment: String)] {
        guard client.sameSession, let keyring = try? source.keyring() else { return [] }
        return keyring.file.entries.compactMap { entry in
            guard let key = entry.sshPublicKey, AgentPolicy.lists(entry.agentRules, on: connection) else { return nil }
            return (key.blob, entry.name)
        }
    }

    // MARK: Signing

    /// The signature the agent answers with, or nil for SSH_AGENT_FAILURE. `stillValid` says
    /// whether the client is still the program that connected (see AgentPeer).
    func sign(key blob: Data, data: Data, flags: UInt32, on connection: AgentConnection, for client: AgentClient,
              stillValid: @Sendable () -> Bool = { true }) async -> Data? {
        var record = AgentLog.Record(client: client)
        prune()
        do {
            guard client.sameSession else { throw AgentRefusal.otherSessionClient }
            guard stillValid() else { throw AgentRefusal.unknownClient }
            guard let (file, handle) = try? source.keyring() else { throw AgentRefusal.keyringUnavailable }
            if let newest = source.newestGeneration(of: file.id), (file.generation ?? 0) < newest { throw AgentRefusal.olderKeyring }
            guard let entry = file.entries.first(where: { $0.sshPublicKey?.blob == blob }), let key = entry.sshPublicKey else {
                throw AgentRefusal.notOffered
            }
            record.key = entry.name
            record.fingerprint = key.fingerprint
            let rules = entry.agentRules
            let ask = try AgentPolicy.check(data, flags: flags, key: key, rules: rules, on: connection)
            let place = describe(ask, rules: rules, client: client)
            record.purpose = place.purpose
            record.hosts = place.hosts
            let reason = localized("\(place.text) com a chave \(PromptText.clean(entry.name)), a pedido de \(client.displayName)")

            // Only a login to a host `ssh` confirmed, or a file signature, from a program whose
            // code checked out and whose parent is known, ever shares an approval: a forwarded
            // request comes from another machine, and an unconfirmed one names no host.
            let confirmed: Bool
            switch ask.destination {
            case .host?, nil: confirmed = true
            case .forwarded?, .unconfirmed?: confirmed = false
            }
            let shares = confirmed && client.validated && client.hasKnownParent
            let requestKey = RequestKey(entry: entry.id, purpose: place.purpose, user: place.user, hosts: place.hosts,
                                        client: client.identity, parent: client.parent)
            let rememberKey = client.responsibleIdentity.map { app in
                RememberKey(entry: entry.id, user: place.user ?? "", hosts: place.hosts, client: client.identity, app: app)
            }
            let remembers = ask.rememberable && client.validated && rememberKey != nil

            var decision = "signed"
            var approval: AgentApproval?
            if remembers, let rememberKey, let kept = takeRemembered(rememberKey) {
                approval = kept
                decision = "signed-remembered"
            } else if shares, let burst = takeBurst(requestKey) {
                approval = burst
                decision = "signed-burst"
            }

            let signature: Data
            if let approval, let signed = try? open(file, handle: handle, entry: entry, data: data, flags: flags, approval: approval) {
                signature = signed
            } else {
                decision = "signed"
                if let at = declined[requestKey], elapsed(since: at) < Self.declinedPause { throw AgentRefusal.recentlyDeclined }
                let eraAsked = era
                let fresh: AgentApproval
                do {
                    fresh = try await approve(reason, key: shares ? requestKey : nil)
                } catch {
                    declined[requestKey] = now()
                    throw AgentRefusal.declined
                }
                // Checked again: the program may have changed while the person was asked.
                guard stillValid() else { throw AgentRefusal.unknownClient }
                signature = try open(file, handle: handle, entry: entry, data: data, flags: flags, approval: fresh)
                if shares, era == eraAsked {
                    bursts[requestKey] = Burst(approval: fresh, started: now(), last: now())
                }
                if remembers, let rememberKey, await authority.canNotify(), era == eraAsked {
                    let at = now()
                    remembered[rememberKey] = Remembered(
                        approval: fresh, until: at.date.addingTimeInterval(TimeInterval(rules.rememberMinutes * 60)), at: at
                    )
                }
            }
            if decision == "signed-remembered" {
                await authority.notifySilentSignature(localized("\(client.displayName) usou \(PromptText.clean(entry.name)) para \(place.text), sem perguntar (aprovação lembrada)."))
            }
            record.decision = decision
            log?.append(record)
            return signature
        } catch {
            record.decision = "refused"
            record.refusal = (error as? AgentRefusal).map { "\($0)" } ?? "\(error)"
            log?.append(record)
            return nil
        }
    }

    /// Asks the person. Identical requests made while the first is being asked about share its
    /// answer, when `key` is given.
    private func approve(_ reason: String, key: RequestKey?) async throws -> AgentApproval {
        guard let key else { return try await authority.approve(reason: reason) }
        if let waiting = pending[key] { return try await waiting.value }
        let authority = authority
        // On the agent's thread too: an unstructured task doesn't inherit where its caller runs.
        let task = Task(executorPreference: AgentWorkThread.shared) { try await authority.approve(reason: reason) }
        pending[key] = task
        defer { pending[key] = nil }
        return try await task.value
    }

    /// Opens the keyring with the approval, which checks its MAC (so the name, rules and public
    /// half the decision was made on are the keyring's own), and signs.
    private func open(_ file: KeyringFile, handle: Data, entry: KeyringFile.Entry, data: Data, flags: UInt32, approval: AgentApproval) throws -> Data {
        let keyring: Keyring
        do {
            keyring = try Keyring.open(file, with: try authority.secretsKey(handle: handle, approval: approval))
        } catch {
            throw AgentRefusal.keyringUnavailable
        }
        let secret = try keyring.secret(of: entry)
        switch entry.storage {
        case .keyring:
            guard case .ssh(let privateKey) = try KeySecret(kind: .ssh, sealedForm: secret),
                  privateKey.publicKey.blob == entry.sshPublicKey?.blob else { throw AgentRefusal.keyringUnavailable }
            return try privateKey.agentSignature(for: data, flags: flags)
        case .secureEnclave:
            guard entry.sshPublicKey?.algorithm == .ecdsaP256 else { throw AgentRefusal.keyringUnavailable }
            return EnclaveSignature.ssh(try authority.enclaveSignature(handle: secret, data: data, approval: approval))
        case .publicOnly:
            throw AgentRefusal.notOffered
        }
    }

    private func now() -> Moment {
        let now = clock()
        return Moment(date: now.date, uptime: now.uptime)
    }

    /// Time since `moment`, by whichever clock moved more; endless when the wall clock went
    /// back, so a clock set back never stretches a window.
    private func elapsed(since moment: Moment) -> TimeInterval {
        let now = now()
        let wall = now.date.timeIntervalSince(moment.date)
        let up = now.uptime - moment.uptime
        guard wall >= 0, up >= 0 else { return .infinity }
        return max(wall, up)
    }

    private func takeRemembered(_ key: RememberKey) -> AgentApproval? {
        guard let kept = remembered[key] else { return nil }
        let now = now()
        // A Mac that slept since forgets: the wall clock moved further than the uptime did.
        let slept = abs(now.date.timeIntervalSince(kept.at.date) - (now.uptime - kept.at.uptime)) > 5
        guard now.date < kept.until, now.date >= kept.at.date, !slept else {
            remembered[key] = nil
            return nil
        }
        return kept.approval
    }

    private func takeBurst(_ key: RequestKey) -> AgentApproval? {
        guard var burst = bursts[key] else { return nil }
        guard elapsed(since: burst.last) < Self.burstGap, elapsed(since: burst.started) < Self.burstLimit, burst.uses < Self.burstUses else {
            bursts[key] = nil
            return nil
        }
        burst.last = now()
        burst.uses += 1
        bursts[key] = burst
        return burst.approval
    }

    /// Drops what can no longer apply.
    private func prune() {
        bursts = bursts.filter { elapsed(since: $0.value.last) < Self.burstGap && elapsed(since: $0.value.started) < Self.burstLimit }
        declined = declined.filter { elapsed(since: $0.value) < Self.declinedPause }
        let date = now().date
        remembered = remembered.filter { date < $0.value.until }
    }

    /// Forgets every approval: on locking the vault, locking the screen and sleeping.
    func forget() {
        era += 1
        remembered = [:]
        bursts = [:]
    }

    // MARK: Words

    private struct Place {
        /// "entrar em github.com como git", "assinar para git". Warnings come first, so a small
        /// window shows them.
        let text: String
        let purpose: String
        let user: String?
        let hosts: [String]
    }

    private func describe(_ ask: AgentPolicy.Ask, rules: AgentKeyRules, client: AgentClient) -> Place {
        switch ask.purpose {
        case .fileSignature(let namespace):
            return Place(text: localized("assinar para \(namespace)"), purpose: "file:\(namespace)", user: nil, hosts: [])
        case .login(let login):
            switch ask.destination {
            case .host(let host)?:
                let name = hostName(host, rules: rules, client: client)
                return Place(text: localized("entrar em \(name) como \(login.user)"), purpose: "login", user: login.user, hosts: [host.fingerprint])
            case .forwarded(let through, let host)?:
                let names = through.map { hostName($0, rules: rules, client: client) }.joined(separator: ", ")
                let name = hostName(host, rules: rules, client: client)
                return Place(
                    text: localized("agente encaminhado através de \(names): entrar em \(name) como \(login.user)"),
                    purpose: "forwarded", user: login.user, hosts: (through + [host]).map(\.fingerprint)
                )
            case .unconfirmed?, nil:
                return Place(text: localized("host não confirmado: entrar como \(login.user)"), purpose: "login-unconfirmed", user: login.user, hosts: [])
            }
        }
    }

    private func hostName(_ host: SSHPublicKey, rules: AgentKeyRules, client: AgentClient) -> String {
        // The rules' own name first: known_hosts can be written by any program of the user's.
        if let listed = rules.host(with: host) { return PromptText.clean(listed.name) }
        if let known = KnownHosts.names(for: host, in: source.knownHosts(), hints: client.hints).first { return PromptText.clean(known) }
        return localized("host desconhecido (\(host.fingerprint))")
    }
}
