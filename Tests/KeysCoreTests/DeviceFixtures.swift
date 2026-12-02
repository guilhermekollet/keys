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
    case epochJumps, epochGoesDown, rotationDropsRetiredKeys
    case tampered, otherAccount, duplicateDevice, sharedSigningKey, invalidKey, longName, heavyName
    case walkAcrossRotation, forgedChainByRemovedDevice, forgedChainBeforeTheRealOne, staleDeviceHeldBack
    case anchored, anchoredElsewhere
}

/// Runs a device-list scenario: what the list read last says, or the failure.
func deviceList(_ scenario: ListScenario) -> String {
    describe {
        let key = VaultKey(), newKey = VaultKey(epoch: 2)
        let mac = PairedDevice(), phone = PairedDevice(), stranger = PairedDevice()
        let first = DeviceListContents(devices: [mac.record()], checkpoint: nil)
        // After the phone is removed: the Mac alone, under epoch 2, keeping epoch 1's key.
        let rotated = DeviceListContents(devices: [mac.record()], checkpoint: nil, retiredKeys: [RetiredKey(key)])
        if scenario == .firstListSignerNotListed {
            return listSummary(try DeviceList.write(first, with: key, accountID: account, after: nil, signer: stranger.signer).open(with: key, accountID: account, after: nil))
        }
        let v1 = try DeviceList.write(first, with: key, accountID: account, after: nil, signer: mac.signer)
        let s1 = try v1.open(with: key, accountID: account, after: nil)
        let both = DeviceListContents(devices: [mac.record(), phone.record(addedBy: mac.id)], checkpoint: nil)
        func next(_ contents: DeviceListContents, _ key: VaultKey, after state: DeviceList.State, by signer: DeviceSigner = mac.signer) throws -> DeviceList.State {
            try DeviceList.write(contents, with: key, accountID: account, after: state, signer: signer).open(with: key, accountID: account, after: state)
        }
        func with(_ change: (inout DeviceRecord) -> Void) -> DeviceListContents {
            var record = phone.record(addedBy: mac.id)
            change(&record)
            return DeviceListContents(devices: [mac.record(), record], checkpoint: nil)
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
            let v3 = try DeviceList.write(rotated, with: newKey, accountID: account, after: s2, signer: mac.signer)
            return listSummary(try v3.open(with: newKey, accountID: account, after: s1))
        case .removedWithoutRotation:
            return listSummary(try next(first, key, after: try next(both, key, after: s1)))
        case .removedWithRotation:
            return listSummary(try next(rotated, newKey, after: try next(both, key, after: s1)))
        case .removedDeviceReadsNext:
            // The phone, removed, still has only the old key.
            let s2 = try next(both, key, after: s1)
            let v3 = try DeviceList.write(rotated, with: newKey, accountID: account, after: s2, signer: mac.signer)
            return listSummary(try v3.open(with: key, accountID: account, after: s2))
        case .keysSwappedWithoutRotation:
            // Same id, new keys: the old keys may be in someone else's hands now.
            let swapped = DeviceListContents(devices: [mac.record(), PairedDevice(id: phone.id).record(addedBy: mac.id)], checkpoint: nil)
            return listSummary(try next(swapped, key, after: try next(both, key, after: s1)))
        case .epochJumps:
            return listSummary(try next(both, VaultKey(epoch: 3), after: s1))
        case .epochGoesDown:
            return listSummary(try next(both, key, after: try next(rotated, newKey, after: s1)))
        case .rotationDropsRetiredKeys:
            return listSummary(try next(first, newKey, after: try next(both, key, after: s1)))
        case .tampered:
            var v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            v2.sealed[v2.sealed.count - 1] ^= 1
            return listSummary(try v2.open(with: key, accountID: account, after: s1))
        case .otherAccount:
            return listSummary(try v1.open(with: key, accountID: otherAccount, after: nil))
        case .duplicateDevice:
            return listSummary(try next(DeviceListContents(devices: [mac.record(), mac.record()], checkpoint: nil), key, after: s1))
        case .sharedSigningKey:
            return listSummary(try next(with { $0.signingKey = mac.record().signingKey }, key, after: s1))
        case .invalidKey:
            return listSummary(try next(with { $0.agreementKey = Data(repeating: 4, count: 65) }, key, after: s1))
        case .longName:
            return listSummary(try next(with { $0.name = String(repeating: "a", count: 129) }, key, after: s1))
        case .heavyName:
            // One character, thousands of bytes: the cap is in bytes.
            return listSummary(try next(with { $0.name = "a" + String(repeating: "\u{301}", count: 2000) }, key, after: s1))
        case .walkAcrossRotation, .forgedChainByRemovedDevice, .forgedChainBeforeTheRealOne, .staleDeviceHeldBack:
            // v1 and v2 under epoch 1, v3 (phone removed) under epoch 2.
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            let v3 = try DeviceList.write(rotated, with: newKey, accountID: account, after: s2, signer: mac.signer)
            // The removed phone, with the server, writes a chain of its own under the key it kept,
            // trusting a device of the server's.
            let server = PairedDevice()
            let theirs = DeviceListContents(devices: [phone.record(), server.record(addedBy: phone.id)], checkpoint: nil)
            let f1 = try DeviceList.write(theirs, with: key, accountID: account, after: nil, signer: phone.signer)
            let f2 = try DeviceList.write(theirs, with: key, accountID: account, after: try f1.open(with: key, accountID: account, after: nil), signer: phone.signer)
            let forgedNext = try DeviceList.write(both, with: key, accountID: account, after: s2, signer: phone.signer)
            switch scenario {
            // A device that got the newest key by password or recovery kit, reading from the start.
            case .walkAcrossRotation: return listSummary(try DeviceList.walk([v1, v2, v3], from: nil, with: newKey, accountID: account))
            case .forgedChainByRemovedDevice: return listSummary(try DeviceList.walk([f1, f2], from: nil, with: newKey, accountID: account))
            case .forgedChainBeforeTheRealOne: return listSummary(try DeviceList.walk([f1, f2, v3], from: nil, with: newKey, accountID: account))
            // A device at v2 that already holds epoch 2's key, shown a v3 the phone wrote.
            default: return listSummary(try DeviceList.walk([forgedNext], from: s2, with: newKey, accountID: account))
            }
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

enum PairingCase {
    case right, otherSender, otherEphemeral, otherAccount, tampered, listWithoutTheNewDevice
    case challengedAgain, revealedTwice, wrongRevealEndsIt, finishedTwice
}

/// A whole pairing through both sessions: the phone commits, the Mac challenges, the phone
/// reveals, both show the code, the Mac adds the phone to the list and sends it the keys bound to
/// that list. On the phone: "keys match, 2 devices, v2" (the list it starts from), or the failure.
func pairing(_ pairingCase: PairingCase) -> String {
    describe {
        let phone = PairedDevice(), mac = PairedDevice(), relay = PairedDevice()
        let key = VaultKey(), secret = AccountSecretKey()
        let s1 = try DeviceList.write(DeviceListContents(devices: [mac.record()], checkpoint: nil), with: key, accountID: account, after: nil, signer: mac.signer).open(with: key, accountID: account, after: nil)

        let newDevice = NewDeviceSession(deviceID: phone.id, name: "iPhone", signingKey: phone.signing.publicKey, agreementKey: phone.agreement)
        let trusted = try TrustedDeviceSession(commitment: newDevice.commitment, sender: mac.signer, accountID: account)
        let (revealed, phoneCode) = try newDevice.answer(trusted.challenge)
        if pairingCase == .challengedAgain {
            // A relay that learned the nonce from the reveal comes back with a challenge of its own.
            _ = try newDevice.answer(PairingChallenge(commitment: newDevice.commitment, sender: relay.signer, ephemeral: .init(), accountID: account))
        }
        if pairingCase == .wrongRevealEndsIt {
            _ = try? trusted.reveal(PairedDevice().request())
        }
        let macCode = try trusted.reveal(revealed)
        if pairingCase == .revealedTwice { _ = try trusted.reveal(revealed) }
        guard phoneCode == macCode else { return "codes differ" }

        let devices = pairingCase == .listWithoutTheNewDevice ? [mac.record()] : [mac.record(), try trusted.record()]
        let v2 = try DeviceList.write(DeviceListContents(devices: devices, checkpoint: nil), with: key, accountID: account, after: s1, signer: mac.signer)
        let s2 = try v2.open(with: key, accountID: account, after: s1)
        var delivery: KeyDelivery
        switch pairingCase {
        case .otherSender:
            delivery = try KeyDelivery.seal(.init(secretKey: secret, vaultKey: key), to: phone.id, agreementKey: revealed.agreementKey, accountID: account, list: v2.head, from: relay.signer)
        case .otherEphemeral:
            delivery = try KeyDelivery.seal(.init(secretKey: secret, vaultKey: key), to: phone.id, agreementKey: revealed.agreementKey, accountID: account, list: v2.head, from: mac.signer)
        default:
            delivery = try trusted.deliver(secretKey: secret, vaultKey: key, list: s2)
        }
        if pairingCase == .otherAccount { delivery.accountID = otherAccount }
        if pairingCase == .tampered { delivery.sealed[delivery.sealed.count - 1] ^= 1 }

        let paired = try newDevice.finish(delivery, list: v2)
        if pairingCase == .finishedTwice { _ = try newDevice.finish(delivery, list: v2) }
        let matches = paired.secretKey == secret && paired.vaultKey.rawRepresentation == key.rawRepresentation
        return "\(matches ? "keys match" : "keys differ"), \(listSummary(paired.state))"
    }
}

enum RotationCase { case stays, removedReadsIt, replayed, listSwapped, byANewerDevice, wrongRetiredKey, recipientKeysChanged }

/// The Mac removes the phone and rotates the vault key, delivering the new one to the iPad, which
/// stays and is at v1. What the iPad (or the phone, trying the iPad's delivery) ends up with.
/// With `byANewerDevice`, a Mac added at v2 (which the iPad hasn't seen) does the rotation at v3.
func rotation(_ rotationCase: RotationCase) -> String {
    describe {
        let mac = PairedDevice(), phone = PairedDevice(), pad = PairedDevice(), newMac = PairedDevice()
        let key = VaultKey(), newKey = VaultKey(epoch: 2)
        let all = DeviceListContents(devices: [mac.record(), phone.record(addedBy: mac.id), pad.record(addedBy: mac.id)], checkpoint: nil)
        let s1 = try DeviceList.write(all, with: key, accountID: account, after: nil, signer: mac.signer).open(with: key, accountID: account, after: nil)
        var padRecord = pad.record(addedBy: mac.id)
        if rotationCase == .recipientKeysChanged { padRecord.signingKey = PairedDevice().signing.publicKey.x963Representation }
        let retired = rotationCase == .wrongRetiredKey ? RetiredKey(epoch: 1, key: VaultKey().rawRepresentation) : RetiredKey(key)
        var lists: [DeviceList] = []
        var before = s1, rotator = mac
        if rotationCase == .byANewerDevice {
            let withNewMac = DeviceListContents(devices: all.devices + [newMac.record(addedBy: mac.id)], checkpoint: nil)
            let v2 = try DeviceList.write(withNewMac, with: key, accountID: account, after: s1, signer: mac.signer)
            before = try v2.open(with: key, accountID: account, after: s1)
            lists.append(v2)
            rotator = newMac
        }
        let staying = before.contents.devices.filter { $0.deviceID != phone.id }.map { $0.deviceID == pad.id ? padRecord : $0 }
        let last = try DeviceList.write(DeviceListContents(devices: staying, checkpoint: nil, retiredKeys: [retired]), with: newKey, accountID: account, after: before, signer: rotator.signer)
        lists.append(last)
        let v2 = last
        let delivery = try KeyDelivery.seal(.init(secretKey: nil, vaultKey: newKey), to: pad.id, agreementKey: pad.record().agreementKey, accountID: account, list: last.head, from: rotator.signer)

        switch rotationCase {
        case .stays, .byANewerDevice, .wrongRetiredKey, .recipientKeysChanged:
            let received = try DeviceList.receiveRotation(delivery, lists: lists, from: s1, holding: key, as: pad.signer, agreementKey: pad.agreement, accountID: account)
            return "epoch \(received.vaultKey.epoch), \(listSummary(received.state))"
        case .removedReadsIt:
            return listSummary(try DeviceList.receiveRotation(delivery, lists: [v2], from: s1, holding: key, as: phone.signer, agreementKey: phone.agreement, accountID: account).state)
        case .replayed:
            let received = try DeviceList.receiveRotation(delivery, lists: [v2], from: s1, holding: key, as: pad.signer, agreementKey: pad.agreement, accountID: account)
            return listSummary(try DeviceList.receiveRotation(delivery, lists: [v2], from: received.state, holding: received.vaultKey, as: pad.signer, agreementKey: pad.agreement, accountID: account).state)
        case .listSwapped:
            // The server hands over the real delivery with a list the removed phone wrote instead.
            let theirs = try DeviceList.write(all, with: key, accountID: account, after: s1, signer: phone.signer)
            return listSummary(try DeviceList.receiveRotation(delivery, lists: [theirs], from: s1, holding: key, as: pad.signer, agreementKey: pad.agreement, accountID: account).state)
        }
    }
}
