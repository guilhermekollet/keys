// Helpers that need Foundation and CryptoKit. Test files import only Testing (with Foundation next
// to it, the `_Testing_Foundation` overlay is missing under the Command Line Tools), so they call
// these and compare plain values.
import CryptoKit
import Foundation
@testable import KeysCore

let account = UUID()
let otherAccount = UUID()
let email = "pessoa@example.com"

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

func describe(_ body: () throws -> String) -> String {
    do { return try body() } catch { return "\(error)" }
}

enum BlobChange {
    case none, sealedByte, version, otherAccount, untrustedDevice, otherKey
    case olderThanKnown, sameVersionOtherContent, sameVersionSameContent, skipsAhead, wrongParent
    case oldEpoch, hugeDate, signedForAnotherPurpose
}

/// A chain of versions 1 and 2; version 2 (or a variant of it) is opened by a device that holds
/// version 1 (or 2), as `change` sets up. The text read, or the failure.
func blobChain(_ change: BlobChange) -> String {
    describe {
        let key = VaultKey(), device = Device()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: key, accountID: account, after: .start, device: device.signer)
        var v2 = try CloudBlob.seal(Data("v2".utf8), with: key, accountID: account, after: v1.head, device: device.signer)
        var known = v1.head
        var trusted = device.trusted, openKey = key, openAccount = account
        switch change {
        case .none: break
        case .sealedByte: v2.sealed[v2.sealed.count - 1] ^= 1
        case .version: v2.version = 3
        case .otherAccount: openAccount = otherAccount
        case .untrustedDevice: trusted = Device().trusted
        case .otherKey: openKey = VaultKey()
        case .olderThanKnown: known = v2.head; v2 = v1
        case .sameVersionOtherContent:
            known = v2.head
            v2 = try CloudBlob.seal(Data("fork".utf8), with: key, accountID: account, after: v1.head, device: device.signer)
        case .sameVersionSameContent: known = v2.head
        case .skipsAhead: known = .start
        case .wrongParent:
            v2 = try CloudBlob.seal(Data("fork".utf8), with: key, accountID: account, after: ChainHead(version: 1, hash: Data(repeating: 9, count: 32), epoch: 1), device: device.signer)
        case .oldEpoch: openKey = try VaultKey(rawRepresentation: key.rawRepresentation, epoch: 2)
        case .hugeDate:
            var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(v2)) as! [String: Any]
            json["createdAtMillis"] = 1e300
            guard let data = try? JSONSerialization.data(withJSONObject: json),
                  let read = try? JSONDecoder().decode(CloudBlob.self, from: data) else { return "refused when read" }
            v2 = read
        case .signedForAnotherPurpose:
            v2.signature = try device.signer.sign(v2.signedBytes, for: .deviceList)
        }
        let data = try v2.open(with: openKey, accountID: openAccount, trustedDevices: trusted, after: known)
        return String(decoding: data, as: UTF8.self)
    }
}

/// A new device, holding only the key of epoch 2, catching up on a chain whose first version was
/// sealed under epoch 1 (before a rotation): it walks v1's link without decrypting, then opens v2.
func newDeviceAfterRotation() -> String {
    describe {
        let old = VaultKey(epoch: 1), new = VaultKey(epoch: 2), device = Device()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: old, accountID: account, after: .start, device: device.signer)
        let v2 = try CloudBlob.seal(Data("v2".utf8), with: new, accountID: account, after: v1.head, device: device.signer)
        let head = try v1.verifyLink(accountID: account, trustedDevices: device.trusted, after: .start)
        // v1 itself can't be read with the new key: it is a retired epoch.
        let readingOld = describe { _ = try v1.open(with: new, accountID: account, trustedDevices: device.trusted, after: .start); return "opened" }
        let data = try v2.open(with: new, accountID: account, trustedDevices: device.trusted, after: head)
        return "\(String(decoding: data, as: UTF8.self)), v1: \(readingOld)"
    }
}

/// After the chain reached epoch 2, a next version sealed under epoch 1 (say, by a removed device
/// that still has the old key, with the server's help).
func epochGoesBack() -> String {
    describe {
        let old = VaultKey(epoch: 1), new = VaultKey(epoch: 2), device = Device()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: new, accountID: account, after: .start, device: device.signer)
        // Built by hand: `seal` itself refuses an epoch below its parent's.
        var v2 = try CloudBlob.seal(Data("v2".utf8), with: old, accountID: account, after: ChainHead(version: 1, hash: v1.head.hash, epoch: 0), device: device.signer)
        v2.signature = try device.signer.sign(v2.signedBytes, for: .blob)
        _ = try v2.verifyLink(accountID: account, trustedDevices: device.trusted, after: v1.head)
        return "accepted"
    }
}

/// Sealing under a key older than the chain's.
func sealingUnderARetiredKey() -> String {
    describe {
        let device = Device()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: VaultKey(epoch: 2), accountID: account, after: .start, device: device.signer)
        _ = try CloudBlob.seal(Data("v2".utf8), with: VaultKey(epoch: 1), accountID: account, after: v1.head, device: device.signer)
        return "sealed"
    }
}

/// A first version read by a device with no chain yet.
func firstSeen() -> String {
    describe {
        let key = VaultKey(), device = Device()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: key, accountID: account, after: .start, device: device.signer)
        let v2 = try CloudBlob.seal(Data("v2".utf8), with: key, accountID: account, after: v1.head, device: device.signer)
        return String(decoding: try v2.openFirstSeen(with: key, accountID: account, trustedDevices: device.trusted), as: UTF8.self)
    }
}

/// The opened contents' first byte, read by index 0.
func firstByteOfOpened() -> UInt8? {
    let key = VaultKey(), device = Device()
    guard let blob = try? CloudBlob.seal(Data([0x5A, 1, 2]), with: key, accountID: account, after: .start, device: device.signer),
          let data = try? blob.open(with: key, accountID: account, trustedDevices: device.trusted, after: .start) else { return nil }
    return data[0]
}

/// The login secrets for the identity "x" with a server salt starting with "|", and for "x|":
/// whether they differ.
func pipeInIdentityIsUnambiguous() -> Bool {
    let iterations = MasterPassword.iterationRange.lowerBound
    let rest = Data(repeating: 4, count: 16)
    guard let a = try? MasterPassword.derive("pw", secretKey: secretKey, identity: "x", accountID: account, serverSalt: Data("|".utf8) + rest, iterations: iterations),
          let b = try? MasterPassword.derive("pw", secretKey: secretKey, identity: "x|", accountID: account, serverSalt: rest + Data([4]), iterations: iterations) else { return false }
    return a.loginSecret != b.loginSecret
}

func normalized(_ identity: String) -> String { MasterPassword.normalizedIdentity(identity) }

/// Whether a blob read back from JSON (as the server returns it) still opens.
func blobSurvivesJSON() -> Bool {
    let key = VaultKey(), device = Device()
    guard let blob = try? CloudBlob.seal(Data("x".utf8), with: key, accountID: account, after: .start, device: device.signer),
          let json = try? JSONEncoder().encode(blob),
          let read = try? JSONDecoder().decode(CloudBlob.self, from: json) else { return false }
    return (try? read.open(with: key, accountID: account, trustedDevices: device.trusted, after: .start)) == Data("x".utf8)
}

/// The sealed sizes of contents of `lengths` bytes, and whether each reads back whole.
func paddedSizes(_ lengths: [Int]) -> (sizes: [Int], intact: Bool) {
    let key = VaultKey(), device = Device()
    var sizes: [Int] = [], intact = true
    for length in lengths {
        let contents = Data(repeating: 0x41, count: length)
        guard let blob = try? CloudBlob.seal(contents, with: key, accountID: account, after: .start, device: device.signer) else { return ([], false) }
        sizes.append(blob.sealed.count)
        intact = intact && (try? blob.open(with: key, accountID: account, trustedDevices: device.trusted, after: .start)) == contents
    }
    return (sizes, intact)
}

// MARK: Envelopes

let secretKey = AccountSecretKey()

/// Seals a vault key with `password` and opens it as asked: "same key" when it gives back the key
/// sealed, else the failure.
func passwordEnvelope(password: String = "correct horse battery", attempt: String = "correct horse battery", secret: AccountSecretKey = secretKey, identity: String = email, openIdentity: String = email, openAs accountID: UUID = account) -> String {
    describe {
        let key = VaultKey()
        let envelope = try KeyEnvelope.password(password, secretKey: secretKey, identity: identity, sealing: key, accountID: account, iterations: MasterPassword.iterationRange.lowerBound)
        let opened = try envelope.open(password: attempt, secretKey: secret, identity: openIdentity, accountID: accountID, currentEpoch: 1)
        return opened.rawRepresentation == key.rawRepresentation ? "same key" : "other key"
    }
}

/// An envelope whose stored round count or salt was changed after sealing.
func passwordEnvelopeChanged(iterations: Int? = nil, saltLength: Int? = nil) -> String {
    describe {
        var envelope = try KeyEnvelope.password("pw-long-enough", secretKey: secretKey, identity: email, sealing: VaultKey(), accountID: account, iterations: MasterPassword.iterationRange.lowerBound)
        guard case .password(let salt, let rounds) = envelope.method else { return "not a password envelope" }
        envelope.method = .password(serverSalt: saltLength.map { Data(repeating: 1, count: $0) } ?? salt, iterations: iterations ?? rounds)
        _ = try envelope.open(password: "pw-long-enough", secretKey: secretKey, identity: email, accountID: account, currentEpoch: 1)
        return "opened"
    }
}

/// Deriving with parameters a server might send, before any work: "derived" or the failure.
func deriveWith(iterations: Int, saltLength: Int) -> String {
    describe {
        _ = try MasterPassword.derive("pw", secretKey: secretKey, identity: email, accountID: account, serverSalt: Data(repeating: 3, count: saltLength), iterations: iterations)
        return "derived"
    }
}

/// The login secrets two accounts get from the same password and the same server salt: whether
/// they differ (the salt is bound to each account and email).
func sameServerSaltGivesDifferentSecrets() -> Bool {
    let salt = Data(repeating: 5, count: 16)
    let iterations = MasterPassword.iterationRange.lowerBound
    guard let a = try? MasterPassword.derive("pw", secretKey: secretKey, identity: "a@example.com", accountID: UUID(), serverSalt: salt, iterations: iterations),
          let b = try? MasterPassword.derive("pw", secretKey: secretKey, identity: "b@example.com", accountID: UUID(), serverSalt: salt, iterations: iterations) else { return false }
    return a.loginSecret != b.loginSecret
}

/// The login secret and wrapping key from one password: whether they differ, whether deriving
/// twice gives the same, and whether another secret key gives another login secret.
func loginSecretIsApart() -> (differs: Bool, stable: Bool, needsSecretKey: Bool) {
    let salt = Data(repeating: 7, count: 16)
    let iterations = MasterPassword.iterationRange.lowerBound
    guard let a = try? MasterPassword.derive("pw", secretKey: secretKey, identity: email, accountID: account, serverSalt: salt, iterations: iterations),
          let b = try? MasterPassword.derive("pw", secretKey: secretKey, identity: email, accountID: account, serverSalt: salt, iterations: iterations),
          let c = try? MasterPassword.derive("pw", secretKey: AccountSecretKey(), identity: email, accountID: account, serverSalt: salt, iterations: iterations) else { return (false, false, false) }
    let wrapping = a.wrappingKey.withUnsafeBytes { Data($0) }
    return (wrapping != a.loginSecret, a.loginSecret == b.loginSecret, a.loginSecret != c.loginSecret)
}

/// An envelope of epoch `sealedEpoch` opened when the account is at `currentEpoch`.
func envelopeEpoch(sealed sealedEpoch: UInt32, current currentEpoch: UInt32) -> String {
    describe {
        let recovery = RecoveryKey()
        let envelope = try KeyEnvelope.recoveryKey(recovery, sealing: VaultKey(epoch: sealedEpoch), accountID: account)
        let opened = try envelope.open(recoveryKey: recovery, accountID: account, currentEpoch: currentEpoch)
        return "epoch \(opened.epoch)"
    }
}

/// An envelope's epoch changed after sealing.
func envelopeEpochChanged() -> String {
    describe {
        let recovery = RecoveryKey()
        var envelope = try KeyEnvelope.recoveryKey(recovery, sealing: VaultKey(epoch: 1), accountID: account)
        envelope.keyEpoch = 2
        _ = try envelope.open(recoveryKey: recovery, accountID: account, currentEpoch: 1)
        return "opened"
    }
}

func recoveryEnvelope(correctKey: Bool) -> String {
    describe {
        let vault = VaultKey(), recovery = RecoveryKey()
        let envelope = try KeyEnvelope.recoveryKey(recovery, sealing: vault, accountID: account)
        let opened = try envelope.open(recoveryKey: correctKey ? recovery : RecoveryKey(), accountID: account, currentEpoch: 1)
        return opened.rawRepresentation == vault.rawRepresentation ? "same key" : "other key"
    }
}

func passkeyEnvelope(prfLength: Int = 32, samePRF: Bool = true, otherCredential: Bool = false) -> String {
    describe {
        let vault = VaultKey()
        let prf = Data(repeating: 0, count: prfLength).isEmpty ? Data() : KeyEnvelope.randomBytes(prfLength)
        var envelope = try KeyEnvelope.passkey(prfOutput: prf, credentialID: Data("credential".utf8), prfSalt: KeyEnvelope.randomBytes(32), sealing: vault, accountID: account)
        if otherCredential, case .passkey(_, let salt) = envelope.method { envelope.method = .passkey(credentialID: Data("other".utf8), prfSalt: salt) }
        let opened = try envelope.open(prfOutput: samePRF ? prf : KeyEnvelope.randomBytes(32), accountID: account, currentEpoch: 1)
        return opened.rawRepresentation == vault.rawRepresentation ? "same key" : "other key"
    }
}

/// A password envelope given a recovery key.
func envelopeOpenedTheWrongWay() -> String {
    describe {
        let envelope = try KeyEnvelope.password("pw-long-enough", secretKey: secretKey, identity: email, sealing: VaultKey(), accountID: account, iterations: MasterPassword.iterationRange.lowerBound)
        _ = try envelope.open(recoveryKey: RecoveryKey(), accountID: account, currentEpoch: 1)
        return "opened"
    }
}

// MARK: Printed keys

func recoveryGroups() -> Int { RecoveryKey().text.split(separator: "-").count }
func secretKeyGroups() -> Int { AccountSecretKey().text.split(separator: "-").count }

func recoveryReadsBack(_ transform: (String) -> String) -> Bool {
    let key = RecoveryKey()
    return RecoveryKey(transform(key.text)) == key
}

func secretKeyReadsBack(_ transform: (String) -> String) -> Bool {
    let key = AccountSecretKey()
    return AccountSecretKey(transform(key.text)) == key
}

func recoveryParses(_ text: String) -> Bool { RecoveryKey(text) != nil }

/// "ç" and "í" typed as one character and as a letter with a combining mark.
let composedPassword = "açaí com granola"
let decomposedPassword = "ac\u{0327}ai\u{0301} com granola"
