// Device list and pairing helpers (Foundation and CryptoKit stay out of the test files).
import CryptoKit
import Foundation
@testable import KeysCore

/// A device with both its keys, as a Mac or iPhone would hold them (in memory here).
struct PairedDevice {
    let id: UUID
    let signing = P256.Signing.PrivateKey()
    let agreement = P256.KeyAgreement.PrivateKey()
    /// A device, or (with `id`) the same id with new keys.
    init(id: UUID = UUID()) { self.id = id }
    var signer: DeviceSigner { DeviceSigner(deviceID: id, softwareKey: signing) }
    func record(addedBy: UUID? = nil) -> DeviceRecord {
        DeviceRecord(deviceID: id, name: "Mac", signingKey: signing.publicKey, agreementKey: agreement.publicKey, addedBy: addedBy ?? id)
    }
    func request() -> PairingRequest {
        PairingRequest(deviceID: id, name: "iPhone", signingKey: signing.publicKey, agreementKey: agreement.publicKey)
    }
}

func listSummary(_ state: DeviceList.State) -> String { "\(state.contents.devices.count) devices, v\(state.head.version)" }

enum ListScenario {
    case firstList, firstListSignerNotListed, addedByTrusted, signedByStranger
    case rolledBack, forked, skipped
    case removedWithoutRotation, removedWithRotation, removedDeviceReadsNext, keysSwappedWithoutRotation
    case epochJumps, epochGoesDown
    case tampered, otherAccount, duplicateDevice, sharedSigningKey, invalidKey, longName
    case walkAcrossRotation, walkWithoutRetiredKeys, anchored, anchoredElsewhere
}

/// Runs a device-list scenario: what the list read last says, or the failure.
func deviceList(_ scenario: ListScenario) -> String {
    describe {
        let key = VaultKey(), mac = PairedDevice(), phone = PairedDevice(), stranger = PairedDevice()
        let first = DeviceListContents(devices: [mac.record()], checkpoint: nil)
        if scenario == .firstListSignerNotListed {
            return listSummary(try DeviceList.write(first, with: key, accountID: account, after: nil, signer: stranger.signer).open(with: key, accountID: account, after: nil))
        }
        let v1 = try DeviceList.write(first, with: key, accountID: account, after: nil, signer: mac.signer)
        let s1 = try v1.open(with: key, accountID: account, after: nil)
        let both = DeviceListContents(devices: [mac.record(), phone.record(addedBy: mac.id)], checkpoint: nil)
        func next(_ contents: DeviceListContents, _ key: VaultKey, after state: DeviceList.State, by signer: DeviceSigner = mac.signer) throws -> DeviceList.State {
            try DeviceList.write(contents, with: key, accountID: account, after: state, signer: signer).open(with: key, accountID: account, after: state)
        }
        switch scenario {
        case .firstList: return listSummary(s1)
        case .firstListSignerNotListed: return "unreachable"
        case .addedByTrusted: return listSummary(try next(both, key, after: s1))
        case .signedByStranger:
            // Someone holding the vault key but not in the list (a device removed before a
            // rotation finished, say) writes a list adding itself: the signature stops it.
            let withStranger = DeviceListContents(devices: [mac.record(), stranger.record()], checkpoint: nil)
            return listSummary(try next(withStranger, key, after: s1, by: stranger.signer))
        case .rolledBack:
            let s2 = try next(both, key, after: s1)
            return listSummary(try v1.open(with: key, accountID: account, after: s2))
        case .forked:
            let s2 = try next(both, key, after: s1)
            let other = try DeviceList.write(first, with: key, accountID: account, after: s1, signer: mac.signer)
            return listSummary(try other.open(with: key, accountID: account, after: s2))
        case .skipped:
            let s2 = try next(both, key, after: s1)
            let v3 = try DeviceList.write(first, with: VaultKey(epoch: 2), accountID: account, after: s2, signer: mac.signer)
            return listSummary(try v3.open(with: VaultKey(epoch: 2), accountID: account, after: s1))
        case .removedWithoutRotation:
            return listSummary(try next(first, key, after: try next(both, key, after: s1)))
        case .removedWithRotation:
            return listSummary(try next(first, VaultKey(epoch: 2), after: try next(both, key, after: s1)))
        case .removedDeviceReadsNext:
            // The phone, removed, still has only the old key.
            let s2 = try next(both, key, after: s1)
            let v3 = try DeviceList.write(first, with: VaultKey(epoch: 2), accountID: account, after: s2, signer: mac.signer)
            return listSummary(try v3.open(with: key, accountID: account, after: s2))
        case .keysSwappedWithoutRotation:
            // Same id, new keys: the old keys may be in someone else's hands now.
            let swapped = DeviceListContents(devices: [mac.record(), PairedDevice(id: phone.id).record(addedBy: mac.id)], checkpoint: nil)
            return listSummary(try next(swapped, key, after: try next(both, key, after: s1)))
        case .epochJumps:
            return listSummary(try next(both, VaultKey(epoch: 3), after: s1))
        case .epochGoesDown:
            return listSummary(try next(both, key, after: try next(first, VaultKey(epoch: 2), after: s1)))
        case .tampered:
            var v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            v2.sealed[v2.sealed.count - 1] ^= 1
            return listSummary(try v2.open(with: key, accountID: account, after: s1))
        case .otherAccount:
            return listSummary(try v1.open(with: key, accountID: otherAccount, after: nil))
        case .duplicateDevice:
            return listSummary(try next(DeviceListContents(devices: [mac.record(), mac.record()], checkpoint: nil), key, after: s1))
        case .sharedSigningKey:
            var copy = phone.record(addedBy: mac.id)
            copy.signingKey = mac.record().signingKey
            return listSummary(try next(DeviceListContents(devices: [mac.record(), copy], checkpoint: nil), key, after: s1))
        case .invalidKey:
            var broken = phone.record(addedBy: mac.id)
            broken.agreementKey = Data(repeating: 4, count: 65)
            return listSummary(try next(DeviceListContents(devices: [mac.record(), broken], checkpoint: nil), key, after: s1))
        case .longName:
            var named = phone.record(addedBy: mac.id)
            named.name = String(repeating: "a", count: 65)
            return listSummary(try next(DeviceListContents(devices: [mac.record(), named], checkpoint: nil), key, after: s1))
        case .walkAcrossRotation, .walkWithoutRetiredKeys:
            // v1 and v2 under epoch 1, v3 (phone removed) under epoch 2 with epoch 1's key kept. A
            // device holding only the newest key reads the whole chain from the start.
            let newKey = VaultKey(epoch: 2)
            let kept = scenario == .walkAcrossRotation ? [RetiredKey(epoch: 1, key: key.rawRepresentation)] : []
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            let v3 = try DeviceList.write(DeviceListContents(devices: [mac.record()], checkpoint: nil, retiredKeys: kept), with: newKey, accountID: account, after: s2, signer: mac.signer)
            let latest = try v3.open(with: newKey, accountID: account, after: s2)
            var state: DeviceList.State?
            for list in [v1, v2, v3] { state = try list.open(with: newKey, accountID: account, after: state, retired: latest.contents) }
            return state.map(listSummary) ?? "none"
        case .anchored, .anchoredElsewhere:
            // A device paired at v2 starts from the head its pairing names, with no chain of its own.
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let anchor = scenario == .anchored ? v2.head : v1.head
            return listSummary(try v2.openAnchored(at: anchor, with: key, accountID: account))
        }
    }
}

/// A new device reading the vault from the checkpoint its device list gives, instead of trusting
/// the first version the server hands it: the next version opens; a fork of it doesn't.
func readFromCheckpoint(fork: Bool) -> String {
    describe {
        let key = VaultKey(), mac = PairedDevice()
        let v1 = try CloudBlob.seal(Data("v1".utf8), with: key, accountID: account, after: .start, device: mac.signer)
        let list = try DeviceList.write(DeviceListContents(devices: [mac.record()], checkpoint: v1.head), with: key, accountID: account, after: nil, signer: mac.signer)
        let state = try list.open(with: key, accountID: account, after: nil)
        guard let checkpoint = state.contents.checkpoint else { return "no checkpoint" }
        let v2 = try CloudBlob.seal(Data(fork ? "fork".utf8 : "v2".utf8), with: key, accountID: account, after: fork ? ChainHead(version: 1, hash: Data(repeating: 1, count: 32), epoch: 1) : v1.head, device: mac.signer)
        return String(decoding: try v2.open(with: key, accountID: account, trustedDevices: state.contents.trustedDevices, after: checkpoint), as: UTF8.self)
    }
}

// MARK: Pairing

/// The codes each side shows when the server relays honestly, and when it reveals a request that
/// isn't the one committed to.
func pairingCodes(revealOther: Bool) -> (new: String?, trusted: String?) {
    let phone = PairedDevice(), mac = PairedDevice()
    let request = phone.request()
    let challenge = PairingChallenge(commitment: request.digest, sender: mac.signer, ephemeral: .init(), accountID: account)
    var revealed = request
    if revealOther { revealed.agreementKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation }
    return (challenge.confirmationCode(for: request), challenge.confirmationCode(for: revealed))
}

func pairingCodeIsSixDigits() -> Bool {
    let request = PairedDevice().request()
    let code = PairingChallenge(commitment: request.digest, sender: PairedDevice().signer, ephemeral: .init(), accountID: account).confirmationCode(for: request)
    return code?.count == 6 && code?.allSatisfy(\.isNumber) == true
}

/// A server in the middle of a pairing, standing in for each side to the other: it commits its own
/// request to the Mac (and so knows the code the Mac shows), then grinds the challenge it sends the
/// phone, `tries` times, for one whose code it predicts matches. It can't know the phone's nonce
/// before it sends that challenge, so its prediction is a guess: how many of `rounds` attacks end
/// with both sides showing the same code.
func relayGrindingWins(rounds: Int, tries: Int) -> Int {
    var wins = 0
    for _ in 0..<rounds {
        let phone = PairedDevice(), mac = PairedDevice(), relay = PairedDevice()
        let phoneRequest = phone.request(), relayRequest = relay.request()
        let macChallenge = PairingChallenge(commitment: relayRequest.digest, sender: mac.signer, ephemeral: .init(), accountID: account)
        guard let macCode = macChallenge.confirmationCode(for: relayRequest) else { continue }
        var toPhone = PairingChallenge(commitment: phoneRequest.digest, sender: relay.signer, ephemeral: .init(), accountID: account)
        let guessedNonce = KeyEnvelope.randomBytes(32)
        for _ in 0..<tries where toPhone.code(nonce: guessedNonce) != macCode {
            toPhone.challenge = KeyEnvelope.randomBytes(32)
        }
        if toPhone.confirmationCode(for: phoneRequest) == macCode { wins += 1 }
    }
    return wins
}

enum DeliveryCase {
    case right, otherSender, otherEphemeral, otherAccount, tampered, wrongRecipientKey, epochMismatch, noSecretKey
}

/// A whole pairing: the phone commits, the Mac challenges, the phone reveals, both show the code,
/// the Mac adds the phone to the list and sends it the keys bound to that list. On the phone: "keys
/// match, 2 devices, v2" (the list it starts from, anchored by the delivery), or the failure.
func pairing(_ deliveryCase: DeliveryCase) -> String {
    describe {
        let phone = PairedDevice(), mac = PairedDevice(), relay = PairedDevice()
        let key = VaultKey(), secret = AccountSecretKey()
        let s1 = try DeviceList.write(DeviceListContents(devices: [mac.record()], checkpoint: nil), with: key, accountID: account, after: nil, signer: mac.signer).open(with: key, accountID: account, after: nil)

        let request = phone.request()
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let challenge = PairingChallenge(commitment: request.digest, sender: mac.signer, ephemeral: ephemeral, accountID: account)
        guard let code = challenge.confirmationCode(for: request) else { return "no code" }
        _ = code // both screens show it; the person confirms they match

        let v2 = try DeviceList.write(DeviceListContents(devices: [mac.record(), try request.record(addedBy: mac.id)], checkpoint: nil), with: key, accountID: account, after: s1, signer: mac.signer)
        var payload = KeyDelivery.Payload(secretKey: secret.bytes, vaultKey: key.rawRepresentation, keyEpoch: key.epoch)
        var sender = mac.signer, sealWith = ephemeral, openWith = phone.agreement
        switch deliveryCase {
        case .right, .otherAccount, .tampered: break
        case .otherSender: sender = relay.signer
        case .otherEphemeral: sealWith = P256.KeyAgreement.PrivateKey()
        case .wrongRecipientKey: openWith = relay.agreement
        case .epochMismatch: payload.keyEpoch = 2
        case .noSecretKey: payload.secretKey = nil
        }
        var delivery = try KeyDelivery.seal(payload, to: phone.id, agreementKey: request.agreementKey, accountID: deliveryCase == .otherAccount ? otherAccount : account, list: v2.head, from: sender, ephemeral: sealWith)
        if deliveryCase == .tampered { delivery.sealed[delivery.sealed.count - 1] ^= 1 }

        let opened = try challenge.open(delivery, request: request, agreementKey: openWith)
        let vaultKey = try VaultKey(rawRepresentation: opened.vaultKey, epoch: opened.keyEpoch)
        let start = try v2.openAnchored(at: delivery.list, with: vaultKey, accountID: account)
        let matches = opened.secretKey == secret.bytes && vaultKey.rawRepresentation == key.rawRepresentation
        return "\(matches ? "keys match" : "keys differ"), \(listSummary(start))"
    }
}

/// The Mac removes the phone and rotates the vault key, delivering the new one to the iPad, which
/// stays. The iPad (or, with `asRemoved`, the phone trying to read the iPad's delivery) opens it
/// and reads the new list with it.
func rotationDelivery(asRemoved: Bool = false) -> String {
    describe {
        let mac = PairedDevice(), phone = PairedDevice(), pad = PairedDevice()
        let key = VaultKey(), newKey = VaultKey(epoch: 2)
        let all = DeviceListContents(devices: [mac.record(), phone.record(addedBy: mac.id), pad.record(addedBy: mac.id)], checkpoint: nil)
        let s1 = try DeviceList.write(all, with: key, accountID: account, after: nil, signer: mac.signer).open(with: key, accountID: account, after: nil)
        let kept = DeviceListContents(devices: [mac.record(), pad.record(addedBy: mac.id)], checkpoint: nil, retiredKeys: [RetiredKey(epoch: 1, key: key.rawRepresentation)])
        let v2 = try DeviceList.write(kept, with: newKey, accountID: account, after: s1, signer: mac.signer)
        let delivery = try KeyDelivery.seal(.init(secretKey: nil, vaultKey: newKey.rawRepresentation, keyEpoch: 2), to: pad.id, agreementKey: pad.record().agreementKey, accountID: account, list: v2.head, from: mac.signer)

        let reader = asRemoved ? phone : pad
        guard let macKey = s1.contents.trustedDevices[mac.id] else { return "mac not trusted" }
        let payload = try delivery.open(as: reader.id, agreementKey: reader.agreement, accountID: account, senderKey: macKey)
        let received = try VaultKey(rawRepresentation: payload.vaultKey, epoch: payload.keyEpoch)
        return listSummary(try v2.open(with: received, accountID: account, after: s1))
    }
}
