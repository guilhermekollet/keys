import CommonCrypto
import CryptoKit
import Foundation

/// The vault key sealed for one way in: the master password, the recovery key, or a passkey's PRF
/// secret. The server keeps an envelope per way in and can open none: what opens it is derived on
/// the person's devices and never sent. The envelope's header (account, method, parameters) is
/// authenticated with the seal, so an envelope can't be moved to another account or have its
/// parameters weakened without failing to open.
public struct KeyEnvelope: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-envelope/1"

    public enum Method: Codable, Equatable, Sendable {
        /// PBKDF2-HMAC-SHA256 over the master password (NFC), with this salt and round count.
        case password(salt: Data, iterations: Int)
        /// The printed recovery key, through HKDF (it is random and long: no stretching needed).
        case recoveryKey(salt: Data)
        /// A passkey's WebAuthn PRF output for this credential and PRF input, through HKDF.
        case passkey(credentialID: Data, prfSalt: Data)
    }

    public var format = KeyEnvelope.format
    public var accountID: UUID
    public var method: Method
    public var sealed: Data

    /// Rounds for a new password envelope: OWASP's floor for PBKDF2-SHA256 is 600,000. The
    /// parameters are stored in each envelope, so this can rise (or the method change) later.
    public static let passwordIterations = 650_000
    /// The fewest rounds an envelope may claim when opened, so a tampered one can't lower them.
    public static let minimumIterations = 600_000

    var header: Data {
        var text = "\(format)|\(accountID.uuidString.lowercased())|"
        switch method {
        case .password(let salt, let iterations): text += "password|pbkdf2-sha256|\(iterations)|\(salt.base64EncodedString())"
        case .recoveryKey(let salt): text += "recovery|hkdf-sha256|\(salt.base64EncodedString())"
        case .passkey(let credentialID, let prfSalt): text += "passkey|prf-hkdf-sha256|\(credentialID.base64EncodedString())|\(prfSalt.base64EncodedString())"
        }
        return Data(text.utf8)
    }

    // MARK: Sealing

    /// The vault key sealed with the master password, with a fresh salt.
    public static func password(_ password: String, sealing vaultKey: VaultKey, accountID: UUID, iterations: Int = passwordIterations) throws -> KeyEnvelope {
        let salt = randomBytes(16)
        let keys = try MasterPassword.derive(password, salt: salt, iterations: iterations)
        return try seal(vaultKey, with: keys.wrappingKey, accountID: accountID, method: .password(salt: salt, iterations: iterations))
    }

    public static func recoveryKey(_ recovery: RecoveryKey, sealing vaultKey: VaultKey, accountID: UUID) throws -> KeyEnvelope {
        let salt = randomBytes(16)
        return try seal(vaultKey, with: recovery.wrappingKey(salt: salt), accountID: accountID, method: .recoveryKey(salt: salt))
    }

    /// The vault key sealed with a passkey's PRF output (`prfOutput`, from the authenticator, for
    /// `prfSalt` as its input), so signing in with the passkey also opens the vault.
    public static func passkey(prfOutput: Data, credentialID: Data, prfSalt: Data, sealing vaultKey: VaultKey, accountID: UUID) throws -> KeyEnvelope {
        try seal(vaultKey, with: passkeyWrappingKey(prfOutput: prfOutput), accountID: accountID, method: .passkey(credentialID: credentialID, prfSalt: prfSalt))
    }

    private static func seal(_ vaultKey: VaultKey, with wrappingKey: SymmetricKey, accountID: UUID, method: Method) throws -> KeyEnvelope {
        var envelope = KeyEnvelope(accountID: accountID, method: method, sealed: Data())
        envelope.sealed = try ChaChaPoly.seal(vaultKey.rawRepresentation, using: wrappingKey, authenticating: envelope.header).combined
        return envelope
    }

    // MARK: Opening

    public func open(password: String, accountID expected: UUID) throws -> VaultKey {
        guard case .password(let salt, let iterations) = method else { throw KeysCore.Failure.cannotOpen }
        guard iterations >= Self.minimumIterations, iterations <= 10_000_000, salt.count >= 16 else { throw KeysCore.Failure.unknownFormat }
        return try open(with: MasterPassword.derive(password, salt: salt, iterations: iterations).wrappingKey, accountID: expected)
    }

    public func open(recoveryKey: RecoveryKey, accountID expected: UUID) throws -> VaultKey {
        guard case .recoveryKey(let salt) = method else { throw KeysCore.Failure.cannotOpen }
        return try open(with: recoveryKey.wrappingKey(salt: salt), accountID: expected)
    }

    public func open(prfOutput: Data, accountID expected: UUID) throws -> VaultKey {
        guard case .passkey = method else { throw KeysCore.Failure.cannotOpen }
        return try open(with: Self.passkeyWrappingKey(prfOutput: prfOutput), accountID: expected)
    }

    private func open(with wrappingKey: SymmetricKey, accountID expected: UUID) throws -> VaultKey {
        guard format == Self.format else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        do {
            let raw = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: wrappingKey, authenticating: header)
            return try VaultKey(rawRepresentation: raw)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }

    static func passkeyWrappingKey(prfOutput: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: prfOutput), info: Data("keys-cloud/passkey-wrap/1".utf8), outputByteCount: 32)
    }

    /// `count` bytes from the system's secure random generator. A failure stops here rather than
    /// handing back zeros that would pass for a salt or a key.
    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "The secure random generator failed")
        return Data(bytes)
    }
}

/// What the master password turns into: one key that wraps the vault key, never sent, and a
/// separate login secret for the server, from which the wrapping key can't be worked out.
public enum MasterPassword {
    public struct Keys: Sendable {
        public let wrappingKey: SymmetricKey
        /// Proves the password to the server (until a PAKE such as OPAQUE replaces it); the server
        /// stores only a slow hash of it. Knowing it doesn't open any envelope.
        public let loginSecret: Data
    }

    /// PBKDF2-HMAC-SHA256 over the password in Unicode NFC (so "ç" typed either way is the same),
    /// then HKDF splitting the result into the two keys.
    public static func derive(_ password: String, salt: Data, iterations: Int) throws -> Keys {
        let stretched = try pbkdf2(password.precomposedStringWithCanonicalMapping, salt: salt, iterations: iterations)
        let master = SymmetricKey(data: stretched)
        let wrapping = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data("keys-cloud/password-wrap/1".utf8), outputByteCount: 32)
        let login = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, info: Data("keys-cloud/password-login/1".utf8), outputByteCount: 32)
        return Keys(wrappingKey: wrapping, loginSecret: login.withUnsafeBytes { Data($0) })
    }

    /// 32 bytes of PBKDF2-HMAC-SHA256.
    public static func pbkdf2(_ password: String, salt: Data, iterations: Int) throws -> Data {
        let passwordBytes = Array(password.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes { saltBytes in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                passwordBytes.map { CChar(bitPattern: $0) }, passwordBytes.count,
                saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iterations),
                &derived, derived.count
            )
        }
        guard status == kCCSuccess else { throw KeysCore.Failure.cannotOpen }
        return Data(derived)
    }
}

/// The printed key that opens the vault when the master password and every passkey are lost: 32
/// random bytes, written as 52 characters of Crockford base32 in groups of four ("4QZ7-…"). It is
/// read back forgivingly: any case, with or without dashes or spaces, and with O/I/L taken as 0/1/1.
public struct RecoveryKey: Equatable, Sendable {
    public let bytes: Data

    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    public init() { bytes = KeyEnvelope.randomBytes(32) }

    public init?(_ text: String) {
        var values: [UInt8] = []
        for character in text.uppercased() {
            if character == "-" || character == " " || character.isNewline { continue }
            let normalized: Character = character == "O" ? "0" : (character == "I" || character == "L") ? "1" : character
            guard let index = Self.alphabet.firstIndex(of: normalized) else { return nil }
            values.append(UInt8(index))
        }
        guard values.count == 52 else { return nil }
        var result: [UInt8] = []
        var buffer = 0, bits = 0
        for value in values {
            buffer = (buffer << 5) | Int(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                result.append(UInt8((buffer >> bits) & 0xFF))
            }
        }
        // 52 × 5 = 260 bits: 32 bytes and 4 bits of padding, which must be zero.
        guard result.count == 32, buffer & ((1 << bits) - 1) == 0 else { return nil }
        bytes = Data(result)
    }

    /// The key as it's printed: 13 groups of four characters.
    public var text: String {
        var characters: [Character] = []
        var buffer = 0, bits = 0
        for byte in bytes {
            buffer = (buffer << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                characters.append(Self.alphabet[(buffer >> bits) & 31])
            }
        }
        if bits > 0 { characters.append(Self.alphabet[(buffer << (5 - bits)) & 31]) }
        return stride(from: 0, to: characters.count, by: 4)
            .map { String(characters[$0..<min($0 + 4, characters.count)]) }
            .joined(separator: "-")
    }

    func wrappingKey(salt: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: salt, info: Data("keys-cloud/recovery-wrap/1".utf8), outputByteCount: 32)
    }
}
