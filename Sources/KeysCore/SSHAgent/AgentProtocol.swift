import Foundation

/// The messages of the SSH agent protocol (draft-miller-ssh-agent) that Keys' agent reads and
/// writes. It only ever reads keys and signs: adding, removing and locking keys are refused.
public enum AgentMessage {
    /// The longest message taken, its length field left out. OpenSSH's own agent takes 256 KiB.
    public static let maxLength = 256 * 1024

    static let failure: UInt8 = 5
    static let success: UInt8 = 6
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14
    static let extensionRequest: UInt8 = 27

    /// The SSH_AGENT_RSA_SHA2_256 and _512 flags of a sign request.
    public static let rsaSHA256: UInt32 = 2
    public static let rsaSHA512: UInt32 = 4

    /// `body` with its length in front, as it goes on the socket.
    public static func framed(_ body: Data) -> Data {
        var writer = WireWriter()
        writer.string(body)
        return writer.data
    }

    /// SSH_AGENT_FAILURE, the answer to anything refused or not understood.
    public static var failureReply: Data { framed(Data([failure])) }

    public static var successReply: Data { framed(Data([success])) }

    /// The keys offered: each key's wire blob and its comment (here, its name in Keys).
    public static func identitiesReply(_ keys: [(blob: Data, comment: String)]) -> Data {
        var writer = WireWriter()
        writer.byte(identitiesAnswer)
        writer.uint32(UInt32(keys.count))
        for key in keys {
            writer.string(key.blob)
            writer.text(key.comment)
        }
        return framed(writer.data)
    }

    /// A signature, already in SSH's signature encoding (see `SSHPrivateKey.sign`).
    public static func signatureReply(_ signature: Data) -> Data {
        var writer = WireWriter()
        writer.byte(signResponse)
        writer.string(signature)
        return framed(writer.data)
    }
}

/// One request read off the socket, its length already taken off.
public enum AgentRequest: Equatable, Sendable {
    /// SSH_AGENTC_REQUEST_IDENTITIES.
    case listIdentities
    /// SSH_AGENTC_SIGN_REQUEST: the key's wire blob, the data to sign and the flags.
    case sign(key: Data, data: Data, flags: UInt32)
    /// The session-bind@openssh.com extension (OpenSSH 8.9 and later).
    case sessionBind(SessionBind)
    /// A session-bind that couldn't be read or whose host signature is wrong.
    case badSessionBind
    /// Any other extension, answered with a failure.
    case otherExtension(String)
    /// Any other message (adding, removing, locking keys…), answered with a failure.
    case other(UInt8)

    /// Reads a message body. Throws only for one that can't be a message at all.
    public static func parse(_ body: Data) throws -> AgentRequest {
        guard !body.isEmpty, body.count <= AgentMessage.maxLength else { throw KeyFormatError.malformed }
        var reader = WireReader(body)
        let type = try reader.byte()
        switch type {
        case AgentMessage.requestIdentities:
            guard reader.isAtEnd else { throw KeyFormatError.malformed }
            return .listIdentities
        case AgentMessage.signRequest:
            let key = try reader.string()
            let data = try reader.string()
            let flags = try reader.uint32()
            guard reader.isAtEnd else { throw KeyFormatError.malformed }
            return .sign(key: key, data: data, flags: flags)
        case AgentMessage.extensionRequest:
            let name = try reader.text()
            guard name == SessionBind.extensionName else { return .otherExtension(name) }
            guard let bind = try? SessionBind(reading: &reader), reader.isAtEnd, bind.isValid else { return .badSessionBind }
            return .sessionBind(bind)
        default:
            return .other(type)
        }
    }
}

/// What `ssh` tells the agent about the connection it is authenticating: the server's host key,
/// the session's id and the server's signature over that id, so the agent can check which host
/// a login is for. `isForwarding` marks the connection that `ssh -A` forwards to that host.
public struct SessionBind: Equatable, Sendable {
    static let extensionName = "session-bind@openssh.com"

    /// The host's own key, which signs the session id.
    public let hostKey: SSHPublicKey
    /// The certificate authority that signed `hostKey`, when the host presented a certificate.
    public let authority: SSHPublicKey?
    /// The host key as sent: the plain key, or the certificate.
    let hostKeyBlob: Data
    public let sessionID: Data
    public let signature: Data
    public let isForwarding: Bool

    public init(hostKey: SSHPublicKey, sessionID: Data, signature: Data, isForwarding: Bool) {
        self.hostKey = hostKey
        authority = nil
        hostKeyBlob = hostKey.blob
        self.sessionID = sessionID
        self.signature = signature
        self.isForwarding = isForwarding
    }

    /// A bind whose host key is sent as `hostKeyBlob`: a plain key or a host certificate.
    public init(hostKeyBlob: Data, sessionID: Data, signature: Data, isForwarding: Bool) throws {
        (hostKey, authority) = try HostCertificate.hostKey(blob: hostKeyBlob)
        self.hostKeyBlob = hostKeyBlob
        self.sessionID = sessionID
        self.signature = signature
        self.isForwarding = isForwarding
    }

    init(reading reader: inout WireReader) throws {
        let blob = try reader.string()
        let sessionID = try reader.string()
        let signature = try reader.string()
        let flag = try reader.byte()
        guard flag <= 1 else { throw KeyFormatError.malformed }
        try self.init(hostKeyBlob: blob, sessionID: sessionID, signature: signature, isForwarding: flag == 1)
    }

    /// Whether the host key signed this session id. A session id is a hash: 20 to 64 bytes.
    public var isValid: Bool {
        (20 ... 64).contains(sessionID.count) && hostKey.isValidSignature(signature, for: sessionID)
    }

    /// The extension's body, as `ssh` sends it (for tests and tools).
    public var message: Data {
        var writer = WireWriter()
        writer.byte(AgentMessage.extensionRequest)
        writer.text(Self.extensionName)
        writer.string(hostKeyBlob)
        writer.string(sessionID)
        writer.string(signature)
        writer.byte(isForwarding ? 1 : 0)
        return writer.data
    }
}
