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
    /// The app the program runs under, when there is one ("Terminal"), for the prompt.
    var responsible: String?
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

    /// "ssh (Terminal)", "ssh-keygen".
    var displayName: String {
        guard let responsible, responsible != name else { return name }
        return "\(name) (\(responsible))"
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

    private struct Remembered {
        let approval: AgentApproval
        let until: Date
        let date: Date
        let uptime: TimeInterval
    }

    private struct Burst {
        let approval: AgentApproval
        let started: Date
        var last: Date
    }

    private var remembered: [String: Remembered] = [:]
    private var bursts: [String: Burst] = [:]
    private var pending: [String: Task<AgentApproval, Error>] = [:]
    private var declined: [String: Date] = [:]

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
        do {
            guard client.sameSession else { throw AgentRefusal.otherSessionClient }
            guard stillValid() else { throw AgentRefusal.unknownClient }
            guard let (file, handle) = try? source.keyring() else { throw AgentRefusal.keyringUnavailable }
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
            let reason = prompt(for: ask, keyName: entry.name, place: place.text, client: client)

            let group = "\(entry.id)|\(place.purpose)|\(place.hosts.joined(separator: ","))|\(client.identity)|\(client.parent)"
            let rememberKey = "\(entry.id)|\(place.hosts.joined(separator: ","))|\(client.identity)|\(client.responsible ?? "-")"

            var silent = false
            var approval: AgentApproval?
            if ask.rememberable, let kept = takeRemembered(rememberKey) {
                approval = kept
                silent = true
            } else if let burst = takeBurst(group) {
                approval = burst
            }

            let signature: Data
            if let approval, let signed = try? open(file, handle: handle, entry: entry, data: data, flags: flags, approval: approval) {
                signature = signed
            } else {
                silent = false
                if let at = declined[group], clock().date.timeIntervalSince(at) < Self.declinedPause { throw AgentRefusal.recentlyDeclined }
                let fresh: AgentApproval
                do {
                    fresh = try await approve(reason, group: group)
                } catch {
                    declined[group] = clock().date
                    throw AgentRefusal.declined
                }
                // Checked again: the program may have changed while the person was asked.
                guard stillValid() else { throw AgentRefusal.unknownClient }
                signature = try open(file, handle: handle, entry: entry, data: data, flags: flags, approval: fresh)
                let now = clock()
                bursts[group] = Burst(approval: fresh, started: now.date, last: now.date)
                if ask.rememberable, await authority.canNotify() {
                    remembered[rememberKey] = Remembered(
                        approval: fresh, until: now.date.addingTimeInterval(TimeInterval(rules.rememberMinutes * 60)),
                        date: now.date, uptime: now.uptime
                    )
                }
            }
            if silent {
                await authority.notifySilentSignature(localized("\(client.displayName) usou \(entry.name) para \(place.text), sem perguntar (aprovação lembrada)."))
            }
            record.decision = silent ? "signed-remembered" : "signed"
            log?.append(record)
            return signature
        } catch {
            record.decision = "refused"
            record.refusal = (error as? AgentRefusal).map { "\($0)" } ?? "\(error)"
            log?.append(record)
            return nil
        }
    }

    /// Asks once for identical requests made while the first is being asked about.
    private func approve(_ reason: String, group: String) async throws -> AgentApproval {
        if let waiting = pending[group] { return try await waiting.value }
        let authority = authority
        let task = Task { try await authority.approve(reason: reason) }
        pending[group] = task
        defer { pending[group] = nil }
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

    private func takeRemembered(_ key: String) -> AgentApproval? {
        guard let kept = remembered[key] else { return nil }
        let now = clock()
        // A Mac that slept since forgets: the wall clock moved further than the uptime did.
        let slept = abs(now.date.timeIntervalSince(kept.date) - (now.uptime - kept.uptime)) > 5
        guard now.date < kept.until, !slept else {
            remembered[key] = nil
            return nil
        }
        return kept.approval
    }

    private func takeBurst(_ group: String) -> AgentApproval? {
        guard var burst = bursts[group] else { return nil }
        let now = clock().date
        guard now.timeIntervalSince(burst.last) < Self.burstGap, now.timeIntervalSince(burst.started) < Self.burstLimit else {
            bursts[group] = nil
            return nil
        }
        burst.last = now
        bursts[group] = burst
        return burst.approval
    }

    /// Forgets every approval: on locking the vault, locking the screen and sleeping.
    func forget() {
        remembered = [:]
        bursts = [:]
    }

    // MARK: Words

    private struct Place {
        /// "entrar em github.com", "assinar para git".
        let text: String
        let purpose: String
        let hosts: [String]
    }

    private func describe(_ ask: AgentPolicy.Ask, rules: AgentKeyRules, client: AgentClient) -> Place {
        switch ask.purpose {
        case .fileSignature(let namespace):
            return Place(text: localized("assinar para \(namespace)"), purpose: "file:\(namespace)", hosts: [])
        case .login(let login):
            switch ask.destination {
            case .host(let host)?:
                let name = hostName(host, rules: rules, client: client)
                return Place(text: localized("entrar em \(name) como \(login.user)"), purpose: "login", hosts: [host.fingerprint])
            case .forwarded(let through, let host)?:
                let names = through.map { hostName($0, rules: rules, client: client) }.joined(separator: ", ")
                let name = hostName(host, rules: rules, client: client)
                return Place(
                    text: localized("entrar em \(name) como \(login.user) através de \(names) (agente encaminhado)"),
                    purpose: "forwarded", hosts: (through + [host]).map(\.fingerprint)
                )
            case .unconfirmed?, nil:
                return Place(text: localized("entrar como \(login.user) num host não confirmado"), purpose: "login-unconfirmed", hosts: [])
            }
        }
    }

    private func hostName(_ host: SSHPublicKey, rules: AgentKeyRules, client: AgentClient) -> String {
        if let listed = rules.host(with: host) { return listed.name }
        if let known = KnownHosts.names(for: host, in: source.knownHosts(), hints: client.hints).first { return known }
        return localized("host desconhecido (\(host.fingerprint))")
    }

    /// The text macOS shows after "Chaves is trying to…".
    private func prompt(for ask: AgentPolicy.Ask, keyName: String, place: String, client: AgentClient) -> String {
        localized("\(place) com a chave \(keyName), a pedido de \(client.displayName)")
    }
}
