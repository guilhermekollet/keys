import CryptoKit
import Foundation

/// The cryptography of Keys Cloud: what goes to the server, and how the devices that may read it
/// open it. The server only ever holds what this module seals; it holds no key that opens it.
///
/// ```
/// master password ─PBKDF2─┐
/// recovery key ───HKDF────┼─► wrapping key ─► opens ─► vault key ─► seals ─► the vault (CloudBlob)
/// passkey (PRF) ──HKDF────┘
/// ```
///
/// Everything is CryptoKit, on macOS and iOS alike, and each format names its own version so it
/// can change without stranding what was written before.
public enum KeysCore {
    /// Errors that say nothing about a secret: a wrong password and a tampered file read alike.
    public enum Failure: Error, Equatable {
        /// The key doesn't open it, or it was changed since it was sealed.
        case cannotOpen
        /// Written by a later version, or not something this module wrote.
        case unknownFormat
        /// Not signed by a device the account trusts, or the signature doesn't match.
        case untrustedSignature
        /// Older than a version this device already saw: the server may be replaying it.
        case rolledBack
    }
}

/// The key that seals the vault's contents. Random, made once per account, and never sent anywhere
/// unwrapped: devices hold it (in the Secure Enclave's keychain), the server holds only envelopes.
public struct VaultKey: Sendable {
    public let key: SymmetricKey

    public init() { key = SymmetricKey(size: .bits256) }

    public init(rawRepresentation data: Data) throws {
        guard data.count == 32 else { throw KeysCore.Failure.cannotOpen }
        key = SymmetricKey(data: data)
    }

    public var rawRepresentation: Data { key.withUnsafeBytes { Data($0) } }
}

/// One version of the vault as the server stores it: a plain header (which account, which
/// version, which device wrote it, when) and the contents sealed with the vault key, the header
/// authenticated with them. The device that wrote it signs header and seal together, so the server
/// can neither change a byte nor pass off a version as another device's.
public struct CloudBlob: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-blob/1"

    public var format = CloudBlob.format
    public var accountID: UUID
    /// Counts up by one with each version the server accepts.
    public var version: UInt64
    public var deviceID: UUID
    public var createdAt: Date
    /// ChaCha20-Poly1305: nonce, ciphertext and tag.
    public var sealed: Data
    /// P256 ECDSA over `signedBytes`, by the writing device's signing key.
    public var signature: Data

    /// The header as bound into the seal and the signature. A fixed text layout rather than JSON,
    /// so every platform (Swift now, the web app later) produces the same bytes.
    var header: Data {
        Data("\(format)|\(accountID.uuidString.lowercased())|\(version)|\(deviceID.uuidString.lowercased())|\(Int64(createdAt.timeIntervalSince1970 * 1000))".utf8)
    }

    var signedBytes: Data { header + Data("|".utf8) + sealed }

    /// Seals `contents` (the vault, encoded) as version `version` written by `device`.
    public static func seal(_ contents: Data, with vaultKey: VaultKey, accountID: UUID, version: UInt64, device: DeviceSigner, at date: Date = Date()) throws -> CloudBlob {
        // Milliseconds are what the header keeps, so the date read back is the one signed.
        let date = Date(timeIntervalSince1970: (date.timeIntervalSince1970 * 1000).rounded(.down) / 1000)
        var blob = CloudBlob(accountID: accountID, version: version, deviceID: device.deviceID, createdAt: date, sealed: Data(), signature: Data())
        blob.sealed = try ChaChaPoly.seal(contents, using: vaultKey.key, authenticating: blob.header).combined
        blob.signature = try device.sign(blob.signedBytes)
        return blob
    }

    /// The contents, once the blob is known to be this account's, signed by a trusted device, not
    /// older than `lastSeenVersion`, and unchanged since it was sealed.
    public func open(with vaultKey: VaultKey, accountID expected: UUID, trustedDevices: [UUID: P256.Signing.PublicKey], lastSeenVersion: UInt64?) throws -> Data {
        guard format == Self.format else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        guard let publicKey = trustedDevices[deviceID],
              let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: signature),
              publicKey.isValidSignature(ecdsa, for: signedBytes) else { throw KeysCore.Failure.untrustedSignature }
        if let lastSeenVersion, version < lastSeenVersion { throw KeysCore.Failure.rolledBack }
        do {
            return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: vaultKey.key, authenticating: header)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }
}

/// A device's signing key, which marks the versions it writes. On a Mac or iPhone it lives in the
/// Secure Enclave (P256 is the curve it supports); tests use one in memory.
public struct DeviceSigner: Sendable {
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

    public func sign(_ data: Data) throws -> Data { try signer(data) }
}
