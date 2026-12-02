import CryptoKit
import Foundation

/// A device the account trusts: its signing key (whose signatures mark what it writes), its
/// key-agreement key (to receive keys when paired or when the vault key rotates), and who added it.
public struct DeviceRecord: Codable, Equatable, Hashable, Sendable {
    public static let maximumNameLength = 64

    public var deviceID: UUID
    /// Shown to the person; the app displays it sanitized (no control or bidi characters).
    public var name: String
    /// P256 signing public key, X9.63.
    public var signingKey: Data
    /// P256 key-agreement public key, X9.63.
    public var agreementKey: Data
    public var addedAtMillis: Int64
    public var addedBy: UUID

    public init(deviceID: UUID, name: String, signingKey: P256.Signing.PublicKey, agreementKey: P256.KeyAgreement.PublicKey, addedAt: Date = Date(), addedBy: UUID) {
        self.deviceID = deviceID
        self.name = String(name.prefix(Self.maximumNameLength))
        self.signingKey = signingKey.x963Representation
        self.agreementKey = agreementKey.x963Representation
        addedAtMillis = Int64((addedAt.timeIntervalSince1970 * 1000).rounded(.down))
        self.addedBy = addedBy
    }

    /// What makes a device the same device: its id and both its keys. Swapping a key under the
    /// same id is a removal plus an addition, and needs a rotation like any removal.
    var identity: String { "\(deviceID.uuidString.lowercased())|\(signingKey.base64EncodedString())|\(agreementKey.base64EncodedString())" }
}

/// A vault key of an earlier epoch, kept in the device list so a device holding the newest key can
/// still read what was sealed before a rotation (and a device paired after one can walk the chain).
public struct RetiredKey: Codable, Equatable, Sendable {
    public var epoch: UInt32
    public var key: Data
}

/// What a device list says, once opened: the devices trusted, the vault version a device newly
/// added starts from, and the keys of earlier epochs.
public struct DeviceListContents: Codable, Equatable, Sendable {
    public var devices: [DeviceRecord]
    /// A version of the vault the writer had accepted when writing the list; nil before any.
    public var checkpoint: ChainHead?
    public var retiredKeys: [RetiredKey]

    public init(devices: [DeviceRecord], checkpoint: ChainHead?, retiredKeys: [RetiredKey] = []) {
        self.devices = devices
        self.checkpoint = checkpoint
        self.retiredKeys = retiredKeys
    }

    /// The signing keys by device, as `CloudBlob` checks them (all valid: `open` refuses a list
    /// with a key that doesn't parse).
    public var trustedDevices: [UUID: P256.Signing.PublicKey] {
        var keys: [UUID: P256.Signing.PublicKey] = [:]
        for device in devices {
            if let key = try? P256.Signing.PublicKey(x963Representation: device.signingKey) { keys[device.deviceID] = key }
        }
        return keys
    }

    /// The vault key of `epoch`, from the retired keys (or nil).
    public func retiredKey(epoch: UInt32) -> VaultKey? {
        retiredKeys.first { $0.epoch == epoch }.flatMap { try? VaultKey(rawRepresentation: $0.key, epoch: $0.epoch) }
    }

    /// Ids, keys and names in bounds; no id or key twice; every key a valid P256 point.
    func validate() throws {
        guard !devices.isEmpty, devices.count <= 1000 else { throw KeysCore.Failure.unknownFormat }
        guard Set(devices.map(\.deviceID)).count == devices.count,
              Set(devices.map(\.signingKey)).count == devices.count,
              Set(devices.map(\.agreementKey)).count == devices.count else { throw KeysCore.Failure.unknownFormat }
        for device in devices {
            guard device.name.count <= DeviceRecord.maximumNameLength,
                  (try? P256.Signing.PublicKey(x963Representation: device.signingKey)) != nil,
                  (try? P256.KeyAgreement.PublicKey(x963Representation: device.agreementKey)) != nil else { throw KeysCore.Failure.unknownFormat }
        }
        guard Set(retiredKeys.map(\.epoch)).count == retiredKeys.count, retiredKeys.allSatisfy({ $0.key.count == 32 }) else { throw KeysCore.Failure.unknownFormat }
    }
}

/// A device list as the server stores it: sealed under the vault key (which the server lacks, so
/// it can neither read nor forge one), signed by a device already trusted, and chained like the
/// vault's versions. Removing a device (or changing one's keys) requires the next key epoch, so
/// what's written after it left is sealed under a key it never had.
public struct DeviceList: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-devices/1"
    /// The most a list may weigh sealed: well above a thousand devices, far below what would hurt.
    static let maximumSealedSize = 1 << 20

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
    public struct State: Codable, Equatable, Sendable {
        public let head: ChainHead
        public let contents: DeviceListContents

        public init(head: ChainHead, contents: DeviceListContents) {
            self.head = head
            self.contents = contents
        }
    }

    /// Writes `contents` as the list after `previous` (nil for the account's first list), signed
    /// by `signer`, who must be in `previous` (or, for the first, in `contents`).
    public static func write(_ contents: DeviceListContents, with vaultKey: VaultKey, accountID: UUID, after previous: State?, signer: DeviceSigner) throws -> DeviceList {
        let parent = previous?.head ?? .start
        guard parent.version < UInt64.max else { throw KeysCore.Failure.unknownFormat }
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

    /// The list, once it is this account's, the next link of the chain this device holds
    /// (`previous`; nil only for the account's first list), signed by a device the previous list
    /// trusted (checked before anything is decrypted or decoded), at the same epoch or the next
    /// (the next one at least when a device left or changed keys), and sealed under that epoch's
    /// key: `vaultKey`, or for a list sealed under an earlier epoch, the matching retired key the
    /// newest list holds (pass `retired`).
    public func open(with vaultKey: VaultKey, accountID expected: UUID, after previous: State?, retired: DeviceListContents? = nil) throws -> State {
        guard format == Self.format, previousHash.count == 32, sealed.count <= Self.maximumSealedSize else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected else { throw KeysCore.Failure.cannotOpen }
        let known = previous?.head ?? .start
        if version < known.version { throw KeysCore.Failure.rolledBack }
        if version == known.version {
            guard let previous, head.hash == known.hash else { throw KeysCore.Failure.forked }
            return previous
        }
        guard version == known.version + 1 else { throw KeysCore.Failure.missingVersions }
        guard previousHash == known.hash else { throw KeysCore.Failure.forked }
        if keyEpoch < known.epoch { throw KeysCore.Failure.rolledBack }
        // One step at a time: a jump would let a device push the epoch out of reach.
        guard previous == nil ? keyEpoch >= 1 : keyEpoch <= known.epoch + 1 else { throw KeysCore.Failure.unknownFormat }

        // A list after the first: its signer is checked before anything is opened or decoded.
        if let previous {
            guard let signerKey = previous.contents.trustedDevices[signerID],
                  DeviceSigner.verify(signature, of: signedBytes, for: .deviceList, by: signerKey) else { throw KeysCore.Failure.untrustedSignature }
        }

        let key: VaultKey
        if keyEpoch == vaultKey.epoch {
            key = vaultKey
        } else if keyEpoch < vaultKey.epoch, let older = retired?.retiredKey(epoch: keyEpoch) {
            key = older
        } else if keyEpoch < vaultKey.epoch {
            throw KeysCore.Failure.rolledBack
        } else {
            throw KeysCore.Failure.cannotOpen
        }
        let contents: DeviceListContents
        do {
            let data = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key.key, authenticating: header)
            contents = try JSONDecoder().decode(DeviceListContents.self, from: data)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
        try contents.validate()

        if let previous {
            // A device dropped, or its keys changed, keeps what it had: what comes after must be
            // under the next epoch.
            let before = Set(previous.contents.devices.map(\.identity))
            let after = Set(contents.devices.map(\.identity))
            if !before.subtracting(after).isEmpty, keyEpoch != known.epoch + 1 { throw KeysCore.Failure.rotationRequired }
        } else {
            // The first list: by a device it lists itself.
            guard let signerKey = contents.trustedDevices[signerID],
                  DeviceSigner.verify(signature, of: signedBytes, for: .deviceList, by: signerKey) else { throw KeysCore.Failure.untrustedSignature }
        }
        return State(head: head, contents: contents)
    }

    /// The list a pairing grant points to: trusted because the grant (whose sender the person
    /// confirmed with the code) names its head, so a new device starts from it with no chain of
    /// its own, and walks forward from there.
    public func openAnchored(at anchor: ChainHead, with vaultKey: VaultKey, accountID expected: UUID) throws -> State {
        guard format == Self.format, accountID == expected, sealed.count <= Self.maximumSealedSize else { throw KeysCore.Failure.unknownFormat }
        guard head == anchor, keyEpoch == vaultKey.epoch else { throw KeysCore.Failure.forked }
        let contents: DeviceListContents
        do {
            let data = try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: vaultKey.key, authenticating: header)
            contents = try JSONDecoder().decode(DeviceListContents.self, from: data)
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
        try contents.validate()
        guard let signerKey = contents.trustedDevices[signerID],
              DeviceSigner.verify(signature, of: signedBytes, for: .deviceList, by: signerKey) else { throw KeysCore.Failure.untrustedSignature }
        return State(head: head, contents: contents)
    }
}

// MARK: Delivering keys to one device

/// Keys sent to one listed device, readable only by it: sealed to its key-agreement key with an
/// ephemeral key (ECDH, HKDF, ChaCha20-Poly1305), signed by the sending device, and bound to the
/// account and to the device list (head) that lists the recipient. Used when pairing (the
/// secret key and the vault key) and when the vault key rotates (the new vault key, to each device
/// that stays). The server relays it and learns nothing.
public struct KeyDelivery: Codable, Equatable, Sendable {
    public static let format = "keys-cloud-delivery/1"

    public var format = KeyDelivery.format
    public var accountID: UUID
    public var recipientID: UUID
    public var senderID: UUID
    /// The device list (as written with the recipient in it) the recipient checks itself against.
    public var list: ChainHead
    public var ephemeralKey: Data
    public var sealed: Data
    public var signature: Data

    public struct Payload: Codable, Equatable, Sendable {
        public var secretKey: Data?
        public var vaultKey: Data
        public var keyEpoch: UInt32
    }

    var bound: Data {
        Data("\(format)|\(accountID.uuidString.lowercased())|\(recipientID.uuidString.lowercased())|\(senderID.uuidString.lowercased())|\(list.version)|\(list.hash.base64EncodedString())|\(list.epoch)|".utf8) + ephemeralKey
    }

    var signedBytes: Data { bound + Data("|".utf8) + sealed }

    /// Seals keys for `recipient` (its agreement key), from `sender`, with `ephemeral` (a fresh
    /// one per delivery; for pairing, the one whose public half went into the confirmation code).
    public static func seal(_ payload: Payload, to recipient: UUID, agreementKey: Data, accountID: UUID, list: ChainHead, from sender: DeviceSigner, ephemeral: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey()) throws -> KeyDelivery {
        guard let recipientKey = try? P256.KeyAgreement.PublicKey(x963Representation: agreementKey) else { throw KeysCore.Failure.unknownFormat }
        var delivery = KeyDelivery(accountID: accountID, recipientID: recipient, senderID: sender.deviceID, list: list, ephemeralKey: ephemeral.publicKey.x963Representation, sealed: Data(), signature: Data())
        let key = try Self.key(ephemeral.sharedSecretFromKeyAgreement(with: recipientKey), delivery.bound)
        delivery.sealed = try ChaChaPoly.seal(JSONEncoder().encode(payload), using: key, authenticating: delivery.bound).combined
        delivery.signature = try sender.sign(delivery.signedBytes, for: .keyDelivery)
        return delivery
    }

    /// The payload, on the recipient, once the delivery is to it, for this account, signed by
    /// `senderKey` (a device it trusts: from its list, or for pairing, the one it confirmed by
    /// code), and opens with its agreement key.
    public func open(as recipient: UUID, agreementKey: P256.KeyAgreement.PrivateKey, accountID expected: UUID, senderKey: P256.Signing.PublicKey) throws -> Payload {
        guard format == Self.format, sealed.count <= 4096 else { throw KeysCore.Failure.unknownFormat }
        guard accountID == expected, recipientID == recipient else { throw KeysCore.Failure.cannotOpen }
        guard DeviceSigner.verify(signature, of: signedBytes, for: .keyDelivery, by: senderKey) else { throw KeysCore.Failure.untrustedSignature }
        guard let ephemeral = try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralKey) else { throw KeysCore.Failure.unknownFormat }
        do {
            let key = try Self.key(agreementKey.sharedSecretFromKeyAgreement(with: ephemeral), bound)
            let payload = try JSONDecoder().decode(Payload.self, from: ChaChaPoly.open(ChaChaPoly.SealedBox(combined: sealed), using: key, authenticating: bound))
            guard payload.vaultKey.count == 32, payload.secretKey.map({ $0.count == 16 }) ?? true, payload.keyEpoch == list.epoch else { throw KeysCore.Failure.unknownFormat }
            return payload
        } catch {
            throw KeysCore.Failure.cannotOpen
        }
    }

    private static func key(_ secret: SharedSecret, _ bound: Data) throws -> SymmetricKey {
        secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(SHA256.hash(data: bound)), sharedInfo: Data("keys-cloud/key-delivery/1".utf8), outputByteCount: 32)
    }
}

// MARK: Pairing

/// What a new device offers to be added: its id and name, its two public keys, and a nonce. It is
/// first sent only as a commitment (its digest), revealed after the trusted device's challenge, so
/// no one relaying it can steer the confirmation code.
public struct PairingRequest: Codable, Equatable, Sendable {
    public var deviceID: UUID
    public var name: String
    public var signingKey: Data
    public var agreementKey: Data
    public var nonce: Data

    public init(deviceID: UUID, name: String, signingKey: P256.Signing.PublicKey, agreementKey: P256.KeyAgreement.PublicKey) {
        self.deviceID = deviceID
        self.name = String(name.prefix(DeviceRecord.maximumNameLength))
        self.signingKey = signingKey.x963Representation
        self.agreementKey = agreementKey.x963Representation
        nonce = KeyEnvelope.randomBytes(32)
    }

    /// The request's identity, and its commitment: every field, length-prefixed.
    public var digest: Data {
        Data(SHA256.hash(data: lengthPrefixed(Data("keys-cloud/pairing-request/1".utf8), [Data(deviceID.uuidString.lowercased().utf8), Data(name.utf8), signingKey, agreementKey, nonce])))
    }

    /// The record the paired device goes into the list as.
    public func record(addedBy: UUID, at date: Date = Date()) throws -> DeviceRecord {
        guard let signing = try? P256.Signing.PublicKey(x963Representation: signingKey),
              let agreement = try? P256.KeyAgreement.PublicKey(x963Representation: agreementKey) else { throw KeysCore.Failure.unknownFormat }
        return DeviceRecord(deviceID: deviceID, name: name, signingKey: signing, agreementKey: agreement, addedAt: date, addedBy: addedBy)
    }
}

/// The trusted device's answer to a commitment, sent before the request is revealed: a random
/// challenge, its signing key and id (whose signature the new device will check on the keys sent
/// later), the ephemeral key it will seal them with, and the account.
public struct PairingChallenge: Codable, Equatable, Sendable {
    public var commitment: Data
    public var challenge: Data
    public var senderID: UUID
    public var senderSigningKey: Data
    public var ephemeralKey: Data
    public var accountID: UUID

    /// Made on the trusted device for `commitment`; it keeps `ephemeral` to seal the keys with.
    public init(commitment: Data, sender: DeviceSigner, ephemeral: P256.KeyAgreement.PrivateKey, accountID: UUID) {
        self.commitment = commitment
        challenge = KeyEnvelope.randomBytes(32)
        senderID = sender.deviceID
        senderSigningKey = sender.publicKey.x963Representation
        ephemeralKey = ephemeral.publicKey.x963Representation
        self.accountID = accountID
    }

    /// Six digits both devices show once the request is revealed. They cover the request's nonce
    /// (secret until the reveal, and fixed by the commitment before the challenge was sent) and
    /// everything the trusted device sent (fixed before the nonce was known). A party in between
    /// must pick what it sends one side before it can compute the code that side will show, so it
    /// can't make the two sides agree except by a one-in-a-million guess per attempt. A request that
    /// doesn't match the commitment gives no code.
    public func confirmationCode(for request: PairingRequest) -> String? {
        guard request.digest == commitment, request.nonce.count == 32 else { return nil }
        return code(nonce: request.nonce)
    }

    /// The code for a given nonce: internal, so tests can play the relay that guesses it.
    func code(nonce: Data) -> String {
        let digest = SHA256.hash(data: lengthPrefixed(Data("keys-cloud/pairing-code/1".utf8), [nonce, commitment, challenge, Data(senderID.uuidString.lowercased().utf8), senderSigningKey, ephemeralKey, Data(accountID.uuidString.lowercased().utf8)]))
        let value = Data(digest).prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let code = String(value % 1_000_000)
        return String(repeating: "0", count: 6 - code.count) + code
    }

    /// The keys a pairing delivered, on the new device, checked against this challenge (the one
    /// whose code the person confirmed): sent by that device, sealed with that ephemeral key, for
    /// this account.
    public func open(_ delivery: KeyDelivery, request: PairingRequest, agreementKey: P256.KeyAgreement.PrivateKey) throws -> KeyDelivery.Payload {
        guard confirmationCode(for: request) != nil,
              delivery.senderID == senderID, delivery.ephemeralKey == ephemeralKey, delivery.accountID == accountID,
              agreementKey.publicKey.x963Representation == request.agreementKey,
              let senderKey = try? P256.Signing.PublicKey(x963Representation: senderSigningKey) else { throw KeysCore.Failure.untrustedSignature }
        let payload = try delivery.open(as: request.deviceID, agreementKey: agreementKey, accountID: accountID, senderKey: senderKey)
        guard payload.secretKey != nil else { throw KeysCore.Failure.unknownFormat }
        return payload
    }
}

/// Fields joined with a 4-byte big-endian length before each, after a label.
func lengthPrefixed(_ label: Data, _ fields: [Data]) -> Data {
    var data = label
    for field in fields {
        var length = UInt32(field.count).bigEndian
        data += Data(bytes: &length, count: 4) + field
    }
    return data
}

extension AccountSecretKey {
    public init?(bytes: Data) {
        guard bytes.count == 16 else { return nil }
        self.bytes = bytes
    }
}
