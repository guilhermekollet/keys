import CryptoKit
import Foundation

/// A device the account trusts: its signing key (whose signatures mark the versions it writes),
/// its key-agreement key (to receive keys when paired), and who added it.
public struct DeviceRecord: Codable, Equatable, Sendable {
    public var deviceID: UUID
    public var name: String
    /// P256 signing public key, X9.63.
    public var signingKey: Data
    /// P256 key-agreement public key, X9.63.
    public var agreementKey: Data
    public var addedAtMillis: Int64
    public var addedBy: UUID

    public init(deviceID: UUID, name: String, signingKey: P256.Signing.PublicKey, agreementKey: P256.KeyAgreement.PublicKey, addedAt: Date = Date(), addedBy: UUID) {
        self.deviceID = deviceID
        self.name = name
        self.signingKey = signingKey.x963Representation
        self.agreementKey = agreementKey.x963Representation
        addedAtMillis = Int64((addedAt.timeIntervalSince1970 * 1000).rounded(.down))
        self.addedBy = addedBy
    }
}

/// What a device list says, once opened: the devices trusted, and the vault version a device
/// newly added starts from (so it never has to trust whatever version the server hands it first).
public struct DeviceListContents: Codable, Equatable, Sendable {
    public var devices: [DeviceRecord]
    /// A version of the vault the writer had accepted when writing the list; nil before any.
    public var checkpoint: ChainHead?

    public init(devices: [DeviceRecord], checkpoint: ChainHead?) {
        self.devices = devices
        self.checkpoint = checkpoint
    }

    /// The signing keys by device, as `CloudBlob` checks them. A record whose key doesn't parse
    /// is left out (never trusted).
    public var trustedDevices: [UUID: P256.Signing.PublicKey] {
        var keys: [UUID: P256.Signing.PublicKey] = [:]
        for device in devices {
            if let key = try? P256.Signing.PublicKey(x963Representation: device.signingKey) { keys[device.deviceID] = key }
        }
        return keys
    }
}

/// A device list as the server stores it: sealed under the vault key (which the server lacks, so
/// it can neither read nor forge one), signed by a device already trusted, and chained like the
/// vault's versions. Removing a device requires the next key epoch, so what's written after it
/// left is sealed under a key it never had.
public struct DeviceList: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-devices/1"

    public var format = DeviceList.format
    public var accountID: UUID
    public var version: UInt64
    public var previousHash: Data
    public var keyEpoch: UInt32
    public var signerID: UUID
    public var sealed: Data
    public var signature: Data

    var header: Data {
        Data("\(format)|\(accountID.uuidString.lowercased())|\(version)|\(previousHash.base64EncodedString())|\(keyEpoch)|\(signerID.uuidString.lowercased())".utf8)
    }

    var signedBytes: Data { header + Data("|".utf8) + sealed }

    public var head: ChainHead { ChainHead(version: version, hash: Data(SHA256.hash(data: signedBytes)), epoch: keyEpoch) }

    /// What a device keeps of the list it last accepted: where its chain stands, and what it said.
    public struct State: Equatable, Sendable {
        public let head: ChainHead
        public let contents: DeviceListContents
    }

    /// Writes `contents` as the list after `previous` (nil for the account's first list), signed
    /// by `signer`, who must be in `previous` (or, for the first, in `contents`).
    public static func write(_ contents: DeviceListContents, with vaultKey: VaultKey, accountID: UUID, after previous: State?, signer: DeviceSigner) throws -> DeviceList {
        let parent = previous?.head ?? .start
        guard parent.version < UInt64.max else { throw KeysCore.Failure.unknownFormat }
        guard vaultKey.epoch >= parent.epoch else { throw KeysCore.Failure.rolledBack }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        var list = DeviceList(
            accountID: accountID, version: parent.version + 1, previousHash: parent.hash, keyEpoch: vaultKey.epoch,
            signerID: signer.deviceID, sealed: Data(), signature: Data()
        )
        list.sealed = try ChaChaPoly.seal(encoder.encode(contents), using: vaultKey.key, authenticating: list.header).combined
        list.signature = try signer.sign(list.signedBytes, for: .deviceList)
        // What a reader would refuse, the writer refuses first.
        _ = try list.open(with: vaultKey, accountID: accountID, after: previous)
        return list
    }

    /// The list, once it is this account's, the next link of the chain (`previous`, nil for a
    /// device that has none yet, which then reads only the first list or one it was given by a
    /// device that paired it), sealed under the key held, and signed by a device the previous list
    /// trusted (the first list, by a device it lists itself). A list that drops a device must
    /// also move to a newer key epoch.
    public func open(with vaultKey: VaultKey, accountID expected: UUID, after previous: State?) throws -> State {
        guard format == Self.format, previousHash.count == 32 else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        let known = previous?.head ?? .start
        if version < known.version { throw KeysCore.Failure.rolledBack }
        if version == known.version {
            guard let previous, head.hash == known.hash else { throw KeysCore.Failure.forked }
            return previous
        }
        guard version == known.version + 1 else { throw KeysCore.Failure.missingVersions }
        guard previousHash == known.hash else { throw KeysCore.Failure.forked }
        guard keyEpoch >= known.epoch else { throw KeysCore.Failure.rolledBack }
        if keyEpoch < vaultKey.epoch { throw KeysCore.Failure.rolledBack }
        guard keyEpoch == vaultKey.epoch else { throw KeysCore.Failure.cannotOpen }

        let contents: DeviceListContents
        do {
            let data = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: vaultKey.key, authenticating: header)
            contents = try JSONDecoder().decode(DeviceListContents.self, from: data)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
        guard Set(contents.devices.map(\.deviceID)).count == contents.devices.count, !contents.devices.isEmpty else { throw KeysCore.Failure.unknownFormat }

        // Who may sign: a device the list before trusted, or, for the very first, one it lists.
        let signers = previous?.contents.trustedDevices ?? (version == 1 ? contents.trustedDevices : [:])
        guard let signerKey = signers[signerID],
              DeviceSigner.verify(signature, of: signedBytes, for: .deviceList, by: signerKey) else { throw KeysCore.Failure.untrustedSignature }

        // A device dropped keeps the key it had: what comes after must be under a newer one.
        if let previous {
            let before = Set(previous.contents.devices.map(\.deviceID))
            let after = Set(contents.devices.map(\.deviceID))
            if !before.subtracting(after).isEmpty, keyEpoch <= previous.head.epoch { throw KeysCore.Failure.rotationRequired }
        }
        return State(head: head, contents: contents)
    }
}

// MARK: Pairing

/// What a new device offers to be added: its id and name, its two public keys, and a nonce. Shown
/// as a QR code; both devices then show `confirmationCode`, and the person checks they match, so a
/// server (or anyone between them) that swapped the keys is caught.
public struct PairingRequest: Codable, Equatable, Sendable {
    public var deviceID: UUID
    public var name: String
    public var signingKey: Data
    public var agreementKey: Data
    public var nonce: Data

    public init(deviceID: UUID, name: String, signingKey: P256.Signing.PublicKey, agreementKey: P256.KeyAgreement.PublicKey) {
        self.deviceID = deviceID
        self.name = name
        self.signingKey = signingKey.x963Representation
        self.agreementKey = agreementKey.x963Representation
        nonce = KeyEnvelope.randomBytes(16)
    }

    /// The request's identity: every field, length-prefixed so none can bleed into the next.
    public var digest: Data {
        var data = Data("keys-cloud/pairing-request/1".utf8)
        for field in [Data(deviceID.uuidString.lowercased().utf8), Data(name.utf8), signingKey, agreementKey, nonce] {
            var length = UInt32(field.count).bigEndian
            data += Data(bytes: &length, count: 4) + field
        }
        return Data(SHA256.hash(data: data))
    }

    /// Six digits both devices show, from the digest: a swapped key changes them, except by a
    /// one-in-a-million chance an attacker can't steer (the nonce is the new device's).
    public var confirmationCode: String {
        let value = digest.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let code = String(value % 1_000_000)
        return String(repeating: "0", count: 6 - code.count) + code
    }

    /// The record the paired device goes into the list as.
    public func record(addedBy: UUID, at date: Date = Date()) throws -> DeviceRecord {
        guard let signing = try? P256.Signing.PublicKey(x963Representation: signingKey),
              let agreement = try? P256.KeyAgreement.PublicKey(x963Representation: agreementKey) else { throw KeysCore.Failure.unknownFormat }
        return DeviceRecord(deviceID: deviceID, name: name, signingKey: signing, agreementKey: agreement, addedAt: date, addedBy: addedBy)
    }
}

/// What a trusted device sends the one it pairs, once the codes matched: the account secret key and
/// the vault key, sealed to the new device's key-agreement key (ephemeral ECDH, HKDF, ChaCha20-Poly1305)
/// and bound to its request, so only that device opens it, and the server carrying it learns nothing.
public struct PairingGrant: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-pairing/1"

    public var format = PairingGrant.format
    public var accountID: UUID
    public var ephemeralKey: Data
    public var sealed: Data

    struct Payload: Codable {
        var secretKey: Data
        var vaultKey: Data
        var keyEpoch: UInt32
    }

    public static func seal(secretKey: AccountSecretKey, vaultKey: VaultKey, accountID: UUID, for request: PairingRequest) throws -> PairingGrant {
        guard let recipient = try? P256.KeyAgreement.PublicKey(x963Representation: request.agreementKey) else { throw KeysCore.Failure.unknownFormat }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let key = try Self.key(ephemeral.sharedSecretFromKeyAgreement(with: recipient), ephemeral: ephemeral.publicKey.x963Representation, request: request, accountID: accountID)
        let payload = try JSONEncoder().encode(Payload(secretKey: secretKey.bytes, vaultKey: vaultKey.rawRepresentation, keyEpoch: vaultKey.epoch))
        var grant = PairingGrant(accountID: accountID, ephemeralKey: ephemeral.publicKey.x963Representation, sealed: Data())
        grant.sealed = try ChaChaPoly.seal(payload, using: key, authenticating: grant.aad(request)).combined
        return grant
    }

    /// The keys, on the device that made `request`, with the private half of its agreement key.
    public func open(with agreementKey: P256.KeyAgreement.PrivateKey, request: PairingRequest, accountID expected: UUID) throws -> (secretKey: AccountSecretKey, vaultKey: VaultKey) {
        guard format == Self.format else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected, agreementKey.publicKey.x963Representation == request.agreementKey,
              let ephemeral = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralKey) else { throw KeysCore.Failure.cannotOpen }
        do {
            let key = try Self.key(agreementKey.sharedSecretFromKeyAgreement(with: ephemeral), ephemeral: ephemeralKey, request: request, accountID: accountID)
            let data = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key, authenticating: aad(request))
            let payload = try JSONDecoder().decode(Payload.self, from: data)
            guard payload.secretKey.count == 16 else { throw KeysCore.Failure.unknownFormat }
            return (AccountSecretKey(bytes: payload.secretKey), try VaultKey(rawRepresentation: payload.vaultKey, epoch: payload.keyEpoch))
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }

    private func aad(_ request: PairingRequest) -> Data {
        Data("\(format)|\(accountID.uuidString.lowercased())|".utf8) + request.digest + ephemeralKey
    }

    private static func key(_ secret: SharedSecret, ephemeral: Data, request: PairingRequest, accountID: UUID) throws -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: request.digest,
            sharedInfo: Data("keys-cloud/pairing/1|\(accountID.uuidString.lowercased())|".utf8) + ephemeral,
            outputByteCount: 32
        )
    }
}

extension AccountSecretKey {
    init(bytes: Data) { self.bytes = bytes }
}
