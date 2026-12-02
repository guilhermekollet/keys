// Helpers that need Foundation and CryptoKit. Test files import only Testing (with Foundation next
// to it, the `_Testing_Foundation` overlay is missing under the Command Line Tools), so they call
// these and compare plain values.
import CryptoKit
import Foundation
@testable import KeysCore

let account = UUID()
let otherAccount = UUID()

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// PBKDF2-HMAC-SHA256 of `password` with `salt`, as hex.
func pbkdf2Hex(_ password: String, salt: String, iterations: Int) -> String {
    (try? hex(MasterPassword.pbkdf2(password, salt: Data(salt.utf8), iterations: iterations))) ?? "failed"
}

struct Device {
    let signer: DeviceSigner
    init() { signer = DeviceSigner(deviceID: UUID(), softwareKey: P256.Signing.PrivateKey()) }
    var trusted: [UUID: P256.Signing.PublicKey] { [signer.deviceID: signer.publicKey] }
}

enum BlobChange { case none, sealedByte, version, otherAccount, untrustedDevice, rolledBack, otherKey }

/// Seals "the vault" as version 5, changes it as asked, and opens it; the text read, or the failure.
func blobRoundTrip(_ change: BlobChange) -> String {
    let key = VaultKey()
    let device = Device()
    do {
        var blob = try CloudBlob.seal(Data("the vault".utf8), with: key, accountID: account, version: 5, device: device.signer)
        var trusted = device.trusted
        var lastSeen: UInt64? = 4
        var openKey = key
        var openAccount = account
        switch change {
        case .none: break
        case .sealedByte: blob.sealed[blob.sealed.count - 1] ^= 1
        case .version: blob.version = 6
        case .otherAccount: openAccount = otherAccount
        case .untrustedDevice: trusted = Device().trusted
        case .rolledBack: lastSeen = 6
        case .otherKey: openKey = VaultKey()
        }
        let data = try blob.open(with: openKey, accountID: openAccount, trustedDevices: trusted, lastSeenVersion: lastSeen)
        return String(decoding: data, as: UTF8.self)
    } catch {
        return "\(error)"
    }
}

/// Whether a blob read back from JSON (as the server returns it) still opens.
func blobSurvivesJSON() -> Bool {
    let key = VaultKey(), device = Device()
    guard let blob = try? CloudBlob.seal(Data("x".utf8), with: key, accountID: account, version: 1, device: device.signer),
          let json = try? JSONEncoder().encode(blob),
          let read = try? JSONDecoder().decode(CloudBlob.self, from: json) else { return false }
    return (try? read.open(with: key, accountID: account, trustedDevices: device.trusted, lastSeenVersion: nil)) == Data("x".utf8)
}

/// Seals a vault key with `password` (at the minimum rounds, to keep tests quick) and opens it
/// with `attempt` for `accountID`: "same key" when it gives back the key sealed, else the failure.
func passwordEnvelope(password: String, attempt: String, openAs accountID: UUID = account) -> String {
    let key = VaultKey()
    do {
        let envelope = try KeyEnvelope.password(password, sealing: key, accountID: account, iterations: KeyEnvelope.minimumIterations)
        let opened = try envelope.open(password: attempt, accountID: accountID)
        return opened.rawRepresentation == key.rawRepresentation ? "same key" : "other key"
    } catch {
        return "\(error)"
    }
}

/// An envelope whose stored round count was lowered (or raised) after sealing.
func passwordEnvelopeWithIterations(changedTo iterations: Int) -> String {
    do {
        var envelope = try KeyEnvelope.password("pw", sealing: VaultKey(), accountID: account, iterations: KeyEnvelope.minimumIterations)
        guard case .password(let salt, _) = envelope.method else { return "not a password envelope" }
        envelope.method = .password(salt: salt, iterations: iterations)
        _ = try envelope.open(password: "pw", accountID: account)
        return "opened"
    } catch {
        return "\(error)"
    }
}

func recoveryText() -> String { RecoveryKey().text }

/// A recovery key read back from `transform(text)`: whether it's the same key.
func recoveryReadsBack(_ transform: (String) -> String) -> Bool {
    let key = RecoveryKey()
    return RecoveryKey(transform(key.text)) == key
}

func recoveryParses(_ text: String) -> Bool { RecoveryKey(text) != nil }

func recoveryEnvelope(correctKey: Bool) -> String {
    let vault = VaultKey(), recovery = RecoveryKey()
    do {
        let envelope = try KeyEnvelope.recoveryKey(recovery, sealing: vault, accountID: account)
        let opened = try envelope.open(recoveryKey: correctKey ? recovery : RecoveryKey(), accountID: account)
        return opened.rawRepresentation == vault.rawRepresentation ? "same key" : "other key"
    } catch {
        return "\(error)"
    }
}

func passkeyEnvelope(samePRF: Bool) -> String {
    let vault = VaultKey()
    let prf = KeyEnvelope.randomBytes(32)
    do {
        let envelope = try KeyEnvelope.passkey(prfOutput: prf, credentialID: Data("credential".utf8), prfSalt: KeyEnvelope.randomBytes(32), sealing: vault, accountID: account)
        let opened = try envelope.open(prfOutput: samePRF ? prf : KeyEnvelope.randomBytes(32), accountID: account)
        return opened.rawRepresentation == vault.rawRepresentation ? "same key" : "other key"
    } catch {
        return "\(error)"
    }
}

/// An envelope opened by the wrong way in (a password envelope given a recovery key).
func envelopeOpenedTheWrongWay() -> String {
    do {
        let envelope = try KeyEnvelope.password("pw", sealing: VaultKey(), accountID: account, iterations: KeyEnvelope.minimumIterations)
        _ = try envelope.open(recoveryKey: RecoveryKey(), accountID: account)
        return "opened"
    } catch {
        return "\(error)"
    }
}

/// The login secret and the wrapping key derived from one password: whether they differ, and
/// whether deriving twice gives the same login secret.
func loginSecretIsApart() -> (differs: Bool, stable: Bool) {
    let salt = Data(repeating: 7, count: 16)
    guard let a = try? MasterPassword.derive("pw", salt: salt, iterations: 1000),
          let b = try? MasterPassword.derive("pw", salt: salt, iterations: 1000) else { return (false, false) }
    let wrapping = a.wrappingKey.withUnsafeBytes { Data($0) }
    return (wrapping != a.loginSecret, a.loginSecret == b.loginSecret)
}

/// "ç" typed as one character and as c + combining cedilla.
let composedPassword = "açaí"
let decomposedPassword = "a\u{0063}\u{0327}a\u{0069}\u{0301}"
