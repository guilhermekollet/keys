import Foundation

/// How the agent may use one key. Kept in the keyring with the key, under its MAC.
public struct AgentKeyRules: Codable, Equatable, Sendable {
    /// Whether the agent offers the key at all.
    public var enabled = true
    public var usage = Usage.login
    /// For how long an approved login may be repeated without asking: 0 (ask every time), 1, 5
    /// or 15 minutes. Only logins to a confirmed host are ever remembered.
    public var rememberMinutes = 0
    /// The hosts the key may log in to, by their host keys; nil for any host.
    public var hosts: [AllowedHost]?
    /// Whether a connection forwarded with `ssh -A` may use the key, through and to the hosts
    /// above only. Each use asks.
    public var allowForwarding = false

    public enum Usage: String, Codable, Sendable, CaseIterable {
        case login, files, both

        var logins: Bool { self != .files }
        var files: Bool { self != .login }
    }

    public static let rememberChoices = [0, 1, 5, 15]

    public init(enabled: Bool = true, usage: Usage = .login, rememberMinutes: Int = 0, hosts: [AllowedHost]? = nil, allowForwarding: Bool = false) {
        self.enabled = enabled
        self.usage = usage
        self.rememberMinutes = rememberMinutes
        self.hosts = hosts
        self.allowForwarding = allowForwarding
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        usage = try container.decodeIfPresent(Usage.self, forKey: .usage) ?? .login
        let minutes = try container.decodeIfPresent(Int.self, forKey: .rememberMinutes) ?? 0
        // Anything but the choices offered asks every time.
        rememberMinutes = Self.rememberChoices.contains(minutes) ? minutes : 0
        hosts = try container.decodeIfPresent([AllowedHost].self, forKey: .hosts)
        allowForwarding = try container.decodeIfPresent(Bool.self, forKey: .allowForwarding) ?? false
    }

    /// Whether `hostKey` is one of the allowed hosts', or was certified by an authority listed as
    /// one; any host when there is no list.
    public func allows(_ hostKey: SSHPublicKey, authority: SSHPublicKey? = nil) -> Bool {
        hosts == nil || host(with: hostKey, authority: authority) != nil
    }

    /// The listed host with this host key (or its certificate's authority), for its name.
    public func host(with hostKey: SSHPublicKey, authority: SSHPublicKey? = nil) -> AllowedHost? {
        hosts?.first { $0.hostKeys.contains(hostKey.blob) } ?? authority.flatMap { authority in
            hosts?.first { $0.hostKeys.contains(authority.blob) }
        }
    }
}

/// A host a key may log in to: the name it was added by and its host keys (GitHub has three).
public struct AllowedHost: Codable, Equatable, Hashable, Sendable {
    public var name: String
    /// Wire blobs of its host keys.
    public var hostKeys: [Data]

    public init(name: String, hostKeys: [Data]) {
        self.name = name
        self.hostKeys = hostKeys
    }
}

/// What one connection to the agent has told it: the session-binds `ssh` sent, in order.
public struct AgentConnection: Sendable {
    public private(set) var binds: [SessionBind] = []
    /// A session-bind that was refused: nothing more is offered or signed on this connection, as
    /// OpenSSH's own agent does, so a connection whose binding failed can't pass for one that
    /// never sent any.
    public private(set) var bindFailed = false

    public init() {}

    /// Takes a session-bind; false when it is refused. A connection used to log in is bound
    /// once; forwarding adds one per hop, up to 16, never the same session twice.
    public mutating func bind(_ bind: SessionBind?) -> Bool {
        // The same bind again changes nothing; OpenSSH's agent answers it with success too.
        if let bind, !bindFailed, binds.contains(bind) { return true }
        guard let bind, !bindFailed, binds.count < 16,
              !binds.contains(where: { $0.sessionID == bind.sessionID }),
              binds.last?.isForwarding != false else {
            bindFailed = true
            return false
        }
        binds.append(bind)
        return true
    }

    /// The authority that certified `hostKey` on this connection, when it came as a certificate.
    public func authority(of hostKey: SSHPublicKey) -> SSHPublicKey? {
        binds.last { $0.hostKey == hostKey }?.authority
    }

    /// Whether `rules` let a login reach `hostKey`, as bound on this connection.
    func allows(_ hostKey: SSHPublicKey, by rules: AgentKeyRules) -> Bool {
        rules.allows(hostKey, authority: authority(of: hostKey))
    }

    /// Whether `ssh -A` forwarded this connection: its first bind says so.
    public var isForwarded: Bool { binds.first?.isForwarding == true }

    /// Where a login over this connection goes.
    public func destination(of login: LoginRequest) throws -> Destination {
        if bindFailed { throw AgentRefusal.bindFailed }
        guard let last = binds.last else { return .unconfirmed }
        guard login.sessionID == last.sessionID else { throw AgentRefusal.otherSession }
        if let hostKey = login.hostKey, hostKey != last.hostKey { throw AgentRefusal.otherSession }
        if isForwarded {
            // The last hop is a login of its own; the ones before it are where it came through.
            guard !last.isForwarding, binds.count >= 2 else { throw AgentRefusal.otherSession }
            return .forwarded(through: binds.dropLast().map(\.hostKey), to: last.hostKey)
        }
        return .host(last.hostKey)
    }
}

/// Where a login goes, as far as the agent can tell.
public enum Destination: Equatable, Sendable {
    /// The client sent no session-bind: libssh2, Go, JSch (Tower, JetBrains, Docker) or an old
    /// OpenSSH. Always asked about, never remembered.
    case unconfirmed
    case host(SSHPublicKey)
    /// Through the hosts `ssh -A` forwarded the agent to, to the last one.
    case forwarded(through: [SSHPublicKey], to: SSHPublicKey)
}

/// Decides each request before anything is asked: what the rules refuse is refused without a
/// prompt.
public enum AgentPolicy {
    /// What to do with a sign request that passed the rules.
    public struct Ask: Equatable, Sendable {
        public let purpose: SignPurpose
        public let destination: Destination?
        /// Whether the approval may be remembered (see `AgentKeyRules.rememberMinutes`).
        public let rememberable: Bool
    }

    /// Whether the agent lists the key on this connection: only keys it could sign with there.
    public static func lists(_ rules: AgentKeyRules, on connection: AgentConnection) -> Bool {
        guard rules.enabled, !connection.bindFailed else { return false }
        if connection.isForwarded {
            return rules.allowForwarding && rules.hosts != nil && connection.binds.allSatisfy { rules.allows($0.hostKey, authority: $0.authority) }
        }
        if let last = connection.binds.last {
            return rules.usage.logins && rules.allows(last.hostKey, authority: last.authority)
        }
        // `ssh-keygen -Y sign` looks for the key in the list before it asks for a signature.
        return rules.usage.files || (rules.usage.logins && rules.hosts == nil)
    }

    /// Checks a sign request against the key's rules and the connection.
    public static func check(_ data: Data, flags: UInt32, key: SSHPublicKey, rules: AgentKeyRules, on connection: AgentConnection) throws -> Ask {
        guard rules.enabled else { throw AgentRefusal.notOffered }
        if key.algorithm == .rsa, flags & (AgentMessage.rsaSHA256 | AgentMessage.rsaSHA512) == 0 { throw AgentRefusal.sha1 }
        if connection.bindFailed { throw AgentRefusal.bindFailed }
        let purpose = try SignPurpose.classify(data, for: key)
        switch purpose {
        case .fileSignature:
            guard rules.usage.files else { throw AgentRefusal.notOffered }
            // Signing files has no host to check; over a forwarded connection it is refused.
            guard !connection.isForwarded else { throw AgentRefusal.forwardingNotAllowed }
            return Ask(purpose: purpose, destination: nil, rememberable: false)
        case .login(let login):
            guard rules.usage.logins else { throw AgentRefusal.notOffered }
            // RSA: the hash the flags ask for must be the one the client named.
            if key.algorithm == .rsa {
                let expected = flags & AgentMessage.rsaSHA256 != 0 ? "rsa-sha2-256" : "rsa-sha2-512"
                guard login.algorithm == expected else { throw AgentRefusal.unrecognizedData }
            }
            let destination = try connection.destination(of: login)
            switch destination {
            case .unconfirmed:
                guard rules.hosts == nil else { throw AgentRefusal.hostNotAllowed }
                return Ask(purpose: purpose, destination: destination, rememberable: false)
            case .host(let host):
                guard connection.allows(host, by: rules) else { throw AgentRefusal.hostNotAllowed }
                return Ask(purpose: purpose, destination: destination, rememberable: rules.rememberMinutes > 0)
            case .forwarded(let through, let host):
                guard rules.allowForwarding, rules.hosts != nil else { throw AgentRefusal.forwardingNotAllowed }
                guard (through + [host]).allSatisfy({ connection.allows($0, by: rules) }) else { throw AgentRefusal.hostNotAllowed }
                return Ask(purpose: purpose, destination: destination, rememberable: false)
            }
        }
    }
}
