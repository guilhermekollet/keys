import CryptoKit
import Foundation

/// The cryptography of Keys Cloud: what goes to the server, and how the devices that may read it
/// open it. The server only ever holds what this module seals; it holds no key that opens it, and
/// what it holds can't be used to test guesses at the master password (see `AccountSecretKey`).
///
/// ```
/// master password ─PBKDF2─┐
/// account secret key ─────┴─HKDF─┐
/// recovery key ───────────HKDF───┼─► wrapping key ─► opens ─► vault key (epoch n) ─► seals ─► each version
/// passkey (PRF) ──────────HKDF───┘
/// ```
///
/// Each version names the hash of the one before it, so a server can neither replay, fork nor
/// skip versions unnoticed, and each is signed by the device that wrote it. Everything is
/// CryptoKit, on macOS and iOS alike; each format names its own version so it can change later.
public enum KeysCore {
    /// Errors that say nothing about a secret: a wrong password and a tampered file read alike.
    public enum Failure: Error, Equatable {
        /// The key doesn't open it, or it was changed since it was sealed.
        case cannotOpen
        /// Written by a later version, not something this module wrote, or with parameters out of
        /// bounds (too few rounds, a short salt, a key of the wrong size).
        case unknownFormat
        /// Not signed by a device the account trusts, or the signature doesn't match.
        case untrustedSignature
        /// Older than what this device already saw: the server may be replaying it.
        case rolledBack
        /// Same version number as one already seen but different content, or not following on
        /// from it: the server may be showing different histories to different devices.
        case forked
        /// Later than the next version: the versions in between have to be read first.
        case missingVersions
        /// A device list that drops a device without moving to a newer key epoch: the device
        /// dropped would still hold the key.
        case rotationRequired
        /// A pairing step taken twice, or after the pairing failed: start again with a new request.
        case pairingEnded
    }
}

/// The key that seals the vault's contents, and its epoch: it is replaced (with the next epoch)
/// when a device is removed or a way in may have leaked, so what someone held before stops
/// opening what comes after. Never sent anywhere unwrapped: devices keep it in their keychain, the
/// server holds only envelopes.
public struct VaultKey: Sendable {
    public let key: SymmetricKey
    public let epoch: UInt32

    /// A new random key, for a new account (epoch 1) or a rotation (the next epoch).
    public init(epoch: UInt32 = 1) {
        key = SymmetricKey(size: .bits256)
        self.epoch = epoch
    }

    public init(rawRepresentation data: Data, epoch: UInt32) throws {
        guard data.count == 32 else { throw KeysCore.Failure.unknownFormat }
        key = SymmetricKey(data: data)
        self.epoch = epoch
    }

    public var rawRepresentation: Data { key.withUnsafeBytes { Data($0) } }
}

/// The last version of the vault this device accepted: where the chain stands, and the key epoch
/// it reached, which never goes back down the chain.
public struct ChainHead: Codable, Equatable, Sendable {
    public let version: UInt64
    /// SHA-256 of that version's signed bytes (never of its signature, which a server could rewrite).
    public let hash: Data
    public let epoch: UInt32

    public init(version: UInt64, hash: Data, epoch: UInt32) {
        self.version = version
        self.hash = hash
        self.epoch = epoch
    }

    /// Before any version: the first one names this as its parent.
    public static let start = ChainHead(version: 0, hash: Data(repeating: 0, count: 32), epoch: 0)
}

/// One version of the vault as the server stores it: a plain header and the contents sealed with
/// the vault key, the header authenticated with them. The device that wrote it signs header and
/// seal together. The header says which account, which version, the hash of the version before
/// (so versions form a chain), the vault key's epoch, which device wrote it and when.
public struct CloudBlob: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-blob/1"
    /// Contents are padded to a multiple of this, so the size seen says little about the vault.
    static let paddingBlock = 4096

    public var format = CloudBlob.format
    public var accountID: UUID
    /// Counts up by one with each version the server accepts.
    public var version: UInt64
    /// `ChainHead.hash` of the version before.
    public var previousHash: Data
    public var keyEpoch: UInt32
    public var deviceID: UUID
    /// Milliseconds since 1970, as written by the device (its clock: shown, never trusted).
    public var createdAtMillis: Int64
    /// ChaCha20-Poly1305: nonce, ciphertext and tag, over the padded contents.
    public var sealed: Data
    /// P256 ECDSA by the writing device, over `signedBytes` (see `DeviceSigner.Purpose`).
    public var signature: Data

    public var createdAt: Date { Date(timeIntervalSince1970: Double(createdAtMillis) / 1000) }

    /// The header as bound into the seal and the signature. A fixed text layout rather than JSON,
    /// so every platform (Swift now, the web app later) produces the same bytes; no field can
    /// contain the separator (UUIDs, decimal numbers, base64).
    var header: Data {
        Data("\(format)|\(accountID.uuidString.lowercased())|\(version)|\(previousHash.base64EncodedString())|\(keyEpoch)|\(deviceID.uuidString.lowercased())|\(createdAtMillis)".utf8)
    }

    var signedBytes: Data { header + Data("|".utf8) + sealed }

    /// Where the chain stands once this version is accepted.
    public var head: ChainHead { ChainHead(version: version, hash: Data(SHA256.hash(data: signedBytes)), epoch: keyEpoch) }

    /// Seals `contents` (the vault, encoded) as the version after `parent`, written by `device`.
    public static func seal(_ contents: Data, with vaultKey: VaultKey, accountID: UUID, after parent: ChainHead, device: DeviceSigner, at date: Date = Date()) throws -> CloudBlob {
        guard parent.version < UInt64.max else { throw KeysCore.Failure.unknownFormat }
        // Never under a key older than the chain already reached: a retired key stays retired.
        guard vaultKey.epoch >= parent.epoch else { throw KeysCore.Failure.rolledBack }
        var blob = CloudBlob(
            accountID: accountID, version: parent.version + 1, previousHash: parent.hash, keyEpoch: vaultKey.epoch,
            deviceID: device.deviceID, createdAtMillis: Int64((date.timeIntervalSince1970 * 1000).rounded(.down)),
            sealed: Data(), signature: Data()
        )
        blob.sealed = try ChaChaPoly.seal(pad(contents), using: vaultKey.key, authenticating: blob.header).combined
        blob.signature = try device.sign(blob.signedBytes, for: .blob)
        return blob
    }

    /// Checks that this version is this account's, signed by a trusted device, and the next link
    /// of the chain this device holds (`known`): the same version again only if it is the very
    /// same, otherwise exactly the one after, at a key epoch no lower than the chain reached. It
    /// decrypts nothing, so a device catching up (or new) can walk versions sealed under keys it
    /// no longer holds. Returns where the chain stands after it.
    @discardableResult
    public func verifyLink(accountID expected: UUID, trustedDevices: [UUID: P256.Signing.PublicKey], after known: ChainHead) throws -> ChainHead {
        try verifySignature(accountID: expected, trustedDevices: trustedDevices)
        if version < known.version { throw KeysCore.Failure.rolledBack }
        if version == known.version {
            guard head.hash == known.hash else { throw KeysCore.Failure.forked }
            return known
        }
        guard version == known.version + 1 else { throw KeysCore.Failure.missingVersions }
        guard previousHash == known.hash else { throw KeysCore.Failure.forked }
        guard keyEpoch >= known.epoch else { throw KeysCore.Failure.rolledBack }
        return head
    }

    /// The contents of the version to read: `verifyLink`, then sealed under exactly the key held
    /// (an older epoch is a retired key: refused).
    public func open(with vaultKey: VaultKey, accountID expected: UUID, trustedDevices: [UUID: P256.Signing.PublicKey], after known: ChainHead) throws -> Data {
        try verifyLink(accountID: expected, trustedDevices: trustedDevices, after: known)
        return try decrypt(with: vaultKey)
    }

    /// The first version a device ever reads, when it has no chain to check it against: trusted
    /// on first use, as long as it is this account's, signed by a trusted device and sealed
    /// under the key held. Only until the authenticated device list gives new devices a
    /// checkpoint; every version after it is checked with `open`.
    public func openFirstSeen(with vaultKey: VaultKey, accountID expected: UUID, trustedDevices: [UUID: P256.Signing.PublicKey]) throws -> Data {
        try verifySignature(accountID: expected, trustedDevices: trustedDevices)
        return try decrypt(with: vaultKey)
    }

    private func verifySignature(accountID expected: UUID, trustedDevices: [UUID: P256.Signing.PublicKey]) throws {
        guard format == Self.format, previousHash.count == 32 else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        guard let publicKey = trustedDevices[deviceID],
              DeviceSigner.verify(signature, of: signedBytes, for: .blob, by: publicKey) else { throw KeysCore.Failure.untrustedSignature }
    }

    private func decrypt(with vaultKey: VaultKey) throws -> Data {
        if keyEpoch < vaultKey.epoch { throw KeysCore.Failure.rolledBack }
        guard keyEpoch == vaultKey.epoch else { throw KeysCore.Failure.cannotOpen }
        do {
            return try Self.unpad(ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: vaultKey.key, authenticating: header))
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }

    /// The length (8 bytes, big-endian), the contents, then zeros up to a whole block.
    static func pad(_ contents: Data) -> Data {
        var length = UInt64(contents.count).bigEndian
        var padded = Data(bytes: &length, count: 8) + contents
        let remainder = padded.count % paddingBlock
        if remainder != 0 { padded.append(Data(repeating: 0, count: paddingBlock - remainder)) }
        return padded
    }

    static func unpad(_ padded: Data) throws -> Data {
        guard padded.count >= 8 else { throw KeysCore.Failure.cannotOpen }
        let length = padded.prefix(8).reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard length <= UInt64(padded.count - 8) else { throw KeysCore.Failure.cannotOpen }
        // A copy, so its indices start at 0 like any other Data.
        return Data(padded.dropFirst(8).prefix(Int(length)))
    }
}

/// A device's signing key, which marks what it writes. On a Mac or iPhone it lives in the Secure
/// Enclave (P256 is the curve it supports); tests use one in memory. Every signature is over a
/// purpose label first, so a signature made for one use can never pass for another (say, a server
/// asking the device to sign a login challenge shaped like a vault version).
public struct DeviceSigner: Sendable {
    public enum Purpose: String, Sendable {
        case blob = "keys-cloud/sign/blob/1"
        case deviceList = "keys-cloud/sign/device-list/1"
        case keyDelivery = "keys-cloud/sign/key-delivery/1"
        /// Signing in: proves to the server that the device holds its key (`LoginProof`).
        case login = "keys-cloud/sign/login/1"
    }

    public let deviceID: UUID
    public let publicKey: P256.Signing.PublicKey
    private let signer: @Sendable (Data) throws -> Data

    /// A key in the Secure Enclave, which never leaves it.
    public init(deviceID: UUID, secureEnclaveKey: SecureEnclave.P256.Signing.PrivateKey) {
        self.deviceID = deviceID
        publicKey = secureEnclaveKey.publicKey
        signer = { try secureEnclaveKey.signature(for: $0).rawRepresentation }
    }

    /// A key in memory: for tests, and for platforms without a Secure Enclave.
    public init(deviceID: UUID, softwareKey: P256.Signing.PrivateKey) {
        self.deviceID = deviceID
        publicKey = softwareKey.publicKey
        signer = { try softwareKey.signature(for: $0).rawRepresentation }
    }

    public func sign(_ data: Data, for purpose: Purpose) throws -> Data {
        try signer(Self.labelled(data, purpose))
    }

    public static func verify(_ signature: Data, of data: Data, for purpose: Purpose, by publicKey: P256.Signing.PublicKey) -> Bool {
        guard let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
        return publicKey.isValidSignature(ecdsa, for: labelled(data, purpose))
    }

    private static func labelled(_ data: Data, _ purpose: Purpose) -> Data {
        Data(purpose.rawValue.utf8) + Data([0]) + data
    }
}

/// What a device sends when it signs in or signs up, so the server ties the session to the
/// device's signing key: the server keeps the key, and takes versions, device lists and deliveries
/// only when signed by a key it holds for the account. A stolen session token alone, without the
/// key in the device's Secure Enclave, can't write anything. The statement is bound to the account,
/// the device and the time (the server accepts a few minutes of clock drift, and each sign-in also
/// spends a one-time authenticator code).
public struct LoginProof: Codable, Equatable, Sendable {
    public var deviceID: UUID
    /// P256, X9.63.
    public var signingKey: Data
    /// Seconds since 1970.
    public var timestamp: Int64
    public var signature: Data

    public init(signer: DeviceSigner, accountID: UUID, at date: Date = Date()) throws {
        deviceID = signer.deviceID
        signingKey = signer.publicKey.x963Representation
        timestamp = Int64(date.timeIntervalSince1970.rounded(.down))
        signature = try signer.sign(Self.statement(accountID: accountID, deviceID: deviceID, timestamp: timestamp), for: .login)
    }

    static func statement(accountID: UUID, deviceID: UUID, timestamp: Int64) -> Data {
        Data("keys-cloud/login/1|\(accountID.uuidString.lowercased())|\(deviceID.uuidString.lowercased())|\(timestamp)".utf8)
    }

    /// Whether the proof is good for `accountID` (the server's check, here for the shared vectors).
    func isValid(accountID: UUID) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: signingKey) else { return false }
        return DeviceSigner.verify(signature, of: Self.statement(accountID: accountID, deviceID: deviceID, timestamp: timestamp), for: .login, by: key)
    }
}
