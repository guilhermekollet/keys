import Foundation

/// What a sign request is for. The agent signs only data it understands: an SSH login or a
/// file signature (`ssh-keygen -Y sign`, as Git uses). Anything else is refused, so no program
/// can get a signature over loose bytes that would later pass for a login.
public enum SignPurpose: Equatable, Sendable {
    case login(LoginRequest)
    /// SSHSIG, with its namespace: "git", "file"…
    case fileSignature(namespace: String)

    /// Reads `data`, which `key` is asked to sign.
    public static func classify(_ data: Data, for key: SSHPublicKey) throws -> SignPurpose {
        do {
            if data.starts(with: SSHSignature.magic) {
                return .fileSignature(namespace: try SSHSignature.namespace(of: data))
            }
            return .login(try LoginRequest(data, for: key))
        } catch let refusal as AgentRefusal {
            throw refusal
        } catch {
            // Data that doesn't even read as one of them.
            throw AgentRefusal.unrecognizedData
        }
    }
}

/// An SSH_MSG_USERAUTH_REQUEST for public-key authentication, as RFC 4252 section 7 lays out
/// what the client signs (and OpenSSH's hostbound variant, which adds the server's host key).
public struct LoginRequest: Equatable, Sendable {
    public let sessionID: Data
    public let user: String
    /// The signature algorithm the client named: for RSA, which hash it expects.
    public let algorithm: String
    /// The server's host key, when the client put it in the request (OpenSSH 8.9 and later).
    public let hostKey: SSHPublicKey?

    static let userAuthRequest: UInt8 = 50
    static let hostbound = "publickey-hostbound-v00@openssh.com"

    init(_ data: Data, for key: SSHPublicKey) throws {
        var reader = WireReader(data)
        sessionID = try reader.string()
        guard (20 ... 64).contains(sessionID.count), try reader.byte() == Self.userAuthRequest else { throw AgentRefusal.unrecognizedData }
        user = try reader.text()
        // The user is shown in the prompt, and a forwarded request comes from another machine:
        // only the characters user names are made of, so it can't push the rest out of view.
        guard Self.isPlainUser(user), try reader.text() == "ssh-connection" else { throw AgentRefusal.unrecognizedData }
        let method = try reader.text()
        guard method == "publickey" || method == Self.hostbound, try reader.byte() == 1 else { throw AgentRefusal.unrecognizedData }
        algorithm = try reader.text()
        guard try reader.string() == key.blob else { throw AgentRefusal.otherKey }
        guard Self.algorithm(algorithm, fits: key.algorithm) else { throw AgentRefusal.unrecognizedData }
        hostKey = method == Self.hostbound ? try HostCertificate.hostKey(blob: try reader.string()).key : nil
        guard reader.isAtEnd else { throw AgentRefusal.unrecognizedData }
    }

    /// Letters, digits and `._-@+`, up to 64: what user names on servers are.
    static func isPlainUser(_ user: String) -> Bool {
        !user.isEmpty && user.utf8.count <= 64 && user.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || "._-@+".unicodeScalars.contains(scalar))
        }
    }

    /// Whether the signature algorithm named in the request is one for this key.
    private static func algorithm(_ name: String, fits algorithm: SSHAlgorithm) -> Bool {
        switch algorithm {
        case .rsa: ["rsa-sha2-256", "rsa-sha2-512"].contains(name)
        default: name == algorithm.sshName
        }
    }
}

/// The blob `ssh-keygen -Y sign` asks the agent to sign (OpenSSH's PROTOCOL.sshsig).
enum SSHSignature {
    static let magic = Data("SSHSIG".utf8)

    static func namespace(of data: Data) throws -> String {
        var reader = WireReader(data.dropFirst(magic.count))
        let namespace = try reader.text()
        let reserved = try reader.string()
        let hash = try reader.text()
        let digest = try reader.string()
        guard reader.isAtEnd, reserved.isEmpty, !namespace.isEmpty, namespace.utf8.count <= 64,
              namespace.unicodeScalars.allSatisfy({ $0.isASCII && $0.value > 0x20 && $0.value < 0x7f }),
              (hash == "sha256" && digest.count == 32) || (hash == "sha512" && digest.count == 64)
        else { throw AgentRefusal.unrecognizedData }
        return namespace
    }
}

/// Why the agent said no. Logged, never sent: the client only ever gets SSH_AGENT_FAILURE.
public enum AgentRefusal: Error, Equatable, Sendable {
    /// The data to sign is neither a login nor a file signature.
    case unrecognizedData
    /// The login names another key than the one asked to sign.
    case otherKey
    /// The key isn't in the agent, or not for this use.
    case notOffered
    /// The login's session isn't the one `ssh` bound this connection to.
    case otherSession
    /// The host isn't one the key may log in to, or can't be confirmed for a key limited to some.
    case hostNotAllowed
    /// The connection is forwarded (`ssh -A`) and the key doesn't allow that.
    case forwardingNotAllowed
    /// `ssh` couldn't bind this connection to a host: nothing is signed on it.
    case bindFailed
    /// SHA-1 RSA signatures (`ssh-rsa`) are refused.
    case sha1
    /// The person said no, or the confirmation failed.
    case declined
    /// A request just declined, asked again too soon.
    case recentlyDeclined
    /// The program that asked can't be identified, changed since it connected, or runs in
    /// another login session.
    case unknownClient
    case otherSessionClient
    /// The keyring couldn't be opened or was changed.
    case keyringUnavailable
    /// The keyring on disk is older than the newest one the app wrote: a copy put back.
    case olderKeyring
}
