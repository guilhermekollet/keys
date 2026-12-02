import CommonCrypto
import CryptoKit
import Foundation

/// The vault key sealed for one way in: the master password (with the account secret key), the
/// recovery kit, or a passkey's PRF secret. The server keeps an envelope per way in and can open
/// none: what opens it is derived on the person's devices and never sent. The envelope's header
/// (account, key epoch, method, parameters) is authenticated with the seal, so an envelope can't
/// be moved to another account, passed off as another epoch, or have its parameters weakened
/// without failing to open.
public struct KeyEnvelope: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-envelope/1"

    public enum Method: Codable, Equatable, Sendable {
        /// PBKDF2-HMAC-SHA256 over the master password, with the account secret key mixed in
        /// (see `MasterPassword`), using this salt (from the server) and round count.
        case password(serverSalt: Data, iterations: Int)
        /// The recovery kit's recovery key, through HKDF (it is random and long: no stretching).
        case recoveryKey(salt: Data)
        /// A passkey's WebAuthn PRF output for this credential and PRF input, through HKDF.
        case passkey(credentialID: Data, prfSalt: Data)
    }

    public var format = KeyEnvelope.format
    public var accountID: UUID
    public var keyEpoch: UInt32
    public var method: Method
    public var sealed: Data

    var header: Data {
        var text = "\(format)|\(accountID.uuidString.lowercased())|\(keyEpoch)|"
        switch method {
        case .password(let salt, let iterations): text += "password|pbkdf2-sha256+secret-key|\(iterations)|\(salt.base64EncodedString())"
        case .recoveryKey(let salt): text += "recovery|hkdf-sha256|\(salt.base64EncodedString())"
        case .passkey(let credentialID, let prfSalt): text += "passkey|prf-hkdf-sha256|\(credentialID.base64EncodedString())|\(prfSalt.base64EncodedString())"
        }
        return Data(text.utf8)
    }

    // MARK: Sealing

    /// The vault key sealed with the master password and the account secret key, with a fresh
    /// server salt. `identity` is the account's sign-in name (its email), which the salt is bound to.
    public static func password(_ password: String, secretKey: AccountSecretKey, identity: String, sealing vaultKey: VaultKey, accountID: UUID, iterations: Int = MasterPassword.iterations) throws -> KeyEnvelope {
        let serverSalt = randomBytes(16)
        let keys = try MasterPassword.derive(password, secretKey: secretKey, identity: identity, accountID: accountID, serverSalt: serverSalt, iterations: iterations)
        return try seal(vaultKey, with: keys.wrappingKey, accountID: accountID, method: .password(serverSalt: serverSalt, iterations: iterations))
    }

    public static func recoveryKey(_ recovery: RecoveryKey, sealing vaultKey: VaultKey, accountID: UUID) throws -> KeyEnvelope {
        let salt = randomBytes(16)
        return try seal(vaultKey, with: recovery.wrappingKey(salt: salt), accountID: accountID, method: .recoveryKey(salt: salt))
    }

    /// The vault key sealed with a passkey's PRF output (`prfOutput`, 32 bytes from the
    /// authenticator, for `prfSalt` as its input), so signing in with the passkey also opens the vault.
    public static func passkey(prfOutput: Data, credentialID: Data, prfSalt: Data, sealing vaultKey: VaultKey, accountID: UUID) throws -> KeyEnvelope {
        let key = try passkeyWrappingKey(prfOutput: prfOutput, accountID: accountID, credentialID: credentialID)
        return try seal(vaultKey, with: key, accountID: accountID, method: .passkey(credentialID: credentialID, prfSalt: prfSalt))
    }

    private static func seal(_ vaultKey: VaultKey, with wrappingKey: SymmetricKey, accountID: UUID, method: Method) throws -> KeyEnvelope {
        var envelope = KeyEnvelope(accountID: accountID, keyEpoch: vaultKey.epoch, method: method, sealed: Data())
        envelope.sealed = try ChaChaPoly.seal(vaultKey.rawRepresentation, using: wrappingKey, authenticating: envelope.header).combined
        return envelope
    }

    // MARK: Opening

    /// The vault key, if this envelope is this account's, of an epoch no older than
    /// `currentEpoch` (so an old envelope the server replays doesn't hand back a retired key), and
    /// the password and secret key open it. `currentEpoch` comes from this device's chain head
    /// (and later the authenticated device list), never from the server.
    public func open(password: String, secretKey: AccountSecretKey, identity: String, accountID expected: UUID, currentEpoch: UInt32) throws -> VaultKey {
        guard case .password(let serverSalt, let iterations) = method else { throw KeysCore.Failure.cannotOpen }
        try check(expected, currentEpoch)
        let keys = try MasterPassword.derive(password, secretKey: secretKey, identity: identity, accountID: expected, serverSalt: serverSalt, iterations: iterations)
        return try open(with: keys.wrappingKey)
    }

    public func open(recoveryKey: RecoveryKey, accountID expected: UUID, currentEpoch: UInt32) throws -> VaultKey {
        guard case .recoveryKey(let salt) = method else { throw KeysCore.Failure.cannotOpen }
        try check(expected, currentEpoch)
        return try open(with: recoveryKey.wrappingKey(salt: salt))
    }

    public func open(prfOutput: Data, accountID expected: UUID, currentEpoch: UInt32) throws -> VaultKey {
        guard case .passkey(let credentialID, _) = method else { throw KeysCore.Failure.cannotOpen }
        try check(expected, currentEpoch)
        return try open(with: Self.passkeyWrappingKey(prfOutput: prfOutput, accountID: expected, credentialID: credentialID))
    }

    private func check(_ expected: UUID, _ currentEpoch: UInt32) throws {
        guard format == Self.format else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        guard keyEpoch >= currentEpoch else { throw KeysCore.Failure.rolledBack }
    }

    private func open(with wrappingKey: SymmetricKey) throws -> VaultKey {
        do {
            let raw = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: wrappingKey, authenticating: header)
            return try VaultKey(rawRepresentation: raw, epoch: keyEpoch)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }

    /// From a passkey's PRF output: exactly 32 bytes (an authenticator without PRF must never
    /// reach here with an empty value, which would make a key anyone can compute), bound to the
    /// account and the credential.
    static func passkeyWrappingKey(prfOutput: Data, accountID: UUID, credentialID: Data) throws -> SymmetricKey {
        guard prfOutput.count == 32, !credentialID.isEmpty else { throw KeysCore.Failure.unknownFormat }
        let info = Data("keys-cloud/passkey-wrap/1|\(accountID.uuidString.lowercased())|".utf8) + credentialID
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: prfOutput), info: info, outputByteCount: 32)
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

/// What the master password turns into, together with the account secret key: one key that wraps
/// the vault key, never sent, and a separate login secret for the server.
///
/// The account secret key is what makes the server's copy useless for guessing: it is random (128
/// bits), made on the first device, kept in each device's keychain and printed in the recovery
/// kit, and never sent. Whoever holds an envelope or a login secret, the server or a thief of its
/// database, would have to guess it along with the password. The password is still stretched
/// (PBKDF2, 650,000 rounds) for a device that is itself stolen.
public enum MasterPassword {
    /// Rounds for a new password: above OWASP's floor of 600,000 for PBKDF2-SHA256.
    public static let iterations = 650_000
    /// The bounds any derivation accepts, whoever asks: a server offering 1 round (to get back a
    /// cheap secret) or 2³² (to crash the app) is refused before any work is done.
    public static let iterationRange = 600_000...10_000_000

    public struct Keys: Sendable {
        public let wrappingKey: SymmetricKey
        /// Proves the password to the server (until a PAKE such as OPAQUE replaces it). It needs the
        /// secret key too, so a captured one can't be used to test passwords, and it opens nothing.
        public let loginSecret: Data
    }

    /// Derives both keys. The salt the server gives is bound here to the account and to the
    /// sign-in name the person typed, so a server can't hand many accounts one salt (and one
    /// precomputed pass). The password is read in Unicode NFC, so "ç" typed either way is the same.
    public static func derive(_ password: String, secretKey: AccountSecretKey, identity: String, accountID: UUID, serverSalt: Data, iterations: Int) throws -> Keys {
        guard iterationRange.contains(iterations), serverSalt.count >= 16, serverSalt.count <= 64 else { throw KeysCore.Failure.unknownFormat }
        // The identity hashed on its own first, so nothing in it (an email may contain "|") can
        // shift the boundary with the salt that follows.
        let identityHash = Data(SHA256.hash(data: Data(normalizedIdentity(identity).utf8)))
        let salt = Data(SHA256.hash(data: Data("keys-cloud/password-salt/1|\(accountID.uuidString.lowercased())|".utf8) + identityHash + serverSalt))
        let stretched = try pbkdf2(password.precomposedStringWithCanonicalMapping, salt: salt, iterations: iterations)
        let master = SymmetricKey(data: stretched + secretKey.bytes)
        let wrapping = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, salt: salt, info: Data("keys-cloud/password-wrap/1".utf8), outputByteCount: 32)
        let login = HKDF<SHA256>.deriveKey(inputKeyMaterial: master, salt: salt, info: Data("keys-cloud/password-login/1".utf8), outputByteCount: 32)
        return Keys(wrappingKey: wrapping, loginSecret: login.withUnsafeBytes { Data($0) })
    }

    /// The sign-in name as the derivation reads it, the same on every platform: ASCII spaces,
    /// tabs and line breaks trimmed from both ends, Unicode NFC, then lower case. (The web app
    /// follows these steps exactly; test vectors keep the two in line.)
    public static func normalizedIdentity(_ identity: String) -> String {
        // "\r\n" is one Character in Swift: listed too, so it is trimmed as JavaScript trims it.
        let trimmable: Set<Character> = [" ", "\t", "\n", "\r", "\r\n"]
        var text = Substring(identity)
        while let first = text.first, trimmable.contains(first) { text = text.dropFirst() }
        while let last = text.last, trimmable.contains(last) { text = text.dropLast() }
        return String(text).precomposedStringWithCanonicalMapping.lowercased()
    }

    /// Whether a master password is long enough to set: 12 characters at the least. (The
    /// sign-up screen adds a fuller strength check.)
    public static func isLongEnough(_ password: String) -> Bool { password.count >= 12 }

    /// 32 bytes of PBKDF2-HMAC-SHA256. Internal: callers go through `derive`, which checks the
    /// parameters first.
    static func pbkdf2(_ password: String, salt: Data, iterations: Int) throws -> Data {
        guard iterations > 0, iterations <= Int(UInt32.max) else { throw KeysCore.Failure.unknownFormat }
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

/// Random bytes written as Crockford base32 in groups of four ("4QZ7-…"), read back forgivingly:
/// any case, with or without dashes or spaces, with O/I/L taken as 0/1/1.
enum Base32Key {
    static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")

    static func text(_ bytes: Data) -> String {
        var characters: [Character] = []
        var buffer = 0, bits = 0
        for byte in bytes {
            buffer = (buffer << 8) | Int(byte)
            bits += 8
            while bits >= 5 {
                bits -= 5
                characters.append(alphabet[(buffer >> bits) & 31])
            }
            buffer &= (1 << bits) - 1
        }
        if bits > 0 { characters.append(alphabet[(buffer << (5 - bits)) & 31]) }
        return stride(from: 0, to: characters.count, by: 4)
            .map { String(characters[$0..<min($0 + 4, characters.count)]) }
            .joined(separator: "-")
    }

    static func bytes(_ text: String, count: Int) -> Data? {
        var values: [UInt8] = []
        for character in text.uppercased() {
            if character == "-" || character == " " || character.isNewline { continue }
            let normalized: Character = character == "O" ? "0" : (character == "I" || character == "L") ? "1" : character
            guard let index = alphabet.firstIndex(of: normalized) else { return nil }
            values.append(UInt8(index))
        }
        guard values.count == (count * 8 + 4) / 5 else { return nil }
        var result: [UInt8] = []
        var buffer = 0, bits = 0
        for value in values {
            buffer = (buffer << 5) | Int(value)
            bits += 5
            if bits >= 8 {
                bits -= 8
                result.append(UInt8((buffer >> bits) & 0xFF))
            }
            buffer &= (1 << bits) - 1
        }
        // Leftover padding bits must be zero, so each key has exactly one spelling.
        guard result.count == count, buffer == 0 else { return nil }
        return Data(result)
    }
}

/// The printed key that opens the vault when the master password and every passkey are lost: 32
/// random bytes, 52 characters in 13 groups of four.
public struct RecoveryKey: Equatable, Sendable {
    public let bytes: Data

    public init() { bytes = KeyEnvelope.randomBytes(32) }

    public init?(_ text: String) {
        guard let bytes = Base32Key.bytes(text, count: 32) else { return nil }
        self.bytes = bytes
    }

    public var text: String { Base32Key.text(bytes) }

    func wrappingKey(salt: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: salt, info: Data("keys-cloud/recovery-wrap/1".utf8), outputByteCount: 32)
    }
}

/// The account secret key mixed into the master password (see `MasterPassword`): 16 random bytes,
/// 26 characters in groups of four. Kept in each device's keychain and in the recovery kit; a new
/// device gets it from the kit, or from a device already signed in.
public struct AccountSecretKey: Equatable, Sendable {
    public let bytes: Data

    public init() { bytes = KeyEnvelope.randomBytes(16) }

    public init?(_ text: String) {
        guard let bytes = Base32Key.bytes(text, count: 16) else { return nil }
        self.bytes = bytes
    }

    public var text: String { Base32Key.text(bytes) }
}
