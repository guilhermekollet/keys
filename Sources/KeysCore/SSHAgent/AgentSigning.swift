import Foundation

extension SSHPrivateKey {
    /// The signature the agent answers with: RSA by the hash the flags ask for (SHA-1 is never
    /// used), the other kinds by their own.
    public func agentSignature(for data: Data, flags: UInt32) throws -> Data {
        guard algorithm == .rsa else { return try sign(data) }
        // With both flags, SHA-256, as OpenSSH's own agent picks.
        if flags & AgentMessage.rsaSHA256 != 0 { return try sign(data, rsaSHA256: true) }
        if flags & AgentMessage.rsaSHA512 != 0 { return try sign(data) }
        throw AgentRefusal.sha1
    }
}

public enum EnclaveSignature {
    /// A Secure Enclave key's P-256 signature (r‖s, as CryptoKit gives it) in SSH's encoding.
    public static func ssh(_ raw: Data) -> Data {
        var writer = WireWriter()
        writer.text(SSHAlgorithm.ecdsaP256.sshName)
        writer.string(SSHPrivateKey.ecdsaSignatureFields(raw))
        return writer.data
    }
}
