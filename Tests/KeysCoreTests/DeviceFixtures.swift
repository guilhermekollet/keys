// Device list and pairing helpers (Foundation and CryptoKit stay out of the test files).
import CryptoKit
import Foundation
@testable import KeysCore

/// A device with both its keys, as a Mac or iPhone would hold them (in memory here).
struct PairedDevice {
    let id = UUID()
    let signing = P256.Signing.PrivateKey()
    let agreement = P256.KeyAgreement.PrivateKey()
    var signer: DeviceSigner { DeviceSigner(deviceID: id, softwareKey: signing) }
    func record(addedBy: UUID? = nil) -> DeviceRecord {
        DeviceRecord(deviceID: id, name: "Mac", signingKey: signing.publicKey, agreementKey: agreement.publicKey, addedBy: addedBy ?? id)
    }
    func request() -> PairingRequest {
        PairingRequest(deviceID: id, name: "iPhone", signingKey: signing.publicKey, agreementKey: agreement.publicKey)
    }
}

enum ListScenario {
    case firstList, addedByTrusted, signedByStranger, firstListSignerNotListed
    case rolledBack, forked, skipped, removedWithoutRotation, removedWithRotation
    case removedDeviceReadsNext, tampered, otherAccount, duplicateDevice
}

/// Runs a device-list scenario: the devices of the list read last, or the failure.
func deviceList(_ scenario: ListScenario) -> String {
    describe {
        let key = VaultKey(), mac = PairedDevice(), phone = PairedDevice(), stranger = PairedDevice()
        let first = DeviceListContents(devices: [mac.record()], checkpoint: nil)
        switch scenario {
        case .firstListSignerNotListed:
            let list = try DeviceList.write(DeviceListContents(devices: [mac.record()], checkpoint: nil), with: key, accountID: account, after: nil, signer: stranger.signer)
            _ = list
            return "written"
        default: break
        }
        let v1 = try DeviceList.write(first, with: key, accountID: account, after: nil, signer: mac.signer)
        let s1 = try v1.open(with: key, accountID: account, after: nil)
        let both = DeviceListContents(devices: [mac.record(), phone.record(addedBy: mac.id)], checkpoint: nil)
        func names(_ state: DeviceList.State) -> String { "\(state.contents.devices.count) devices, v\(state.head.version)" }
        switch scenario {
        case .firstList: return names(s1)
        case .addedByTrusted:
            return names(try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer).open(with: key, accountID: account, after: s1))
        case .signedByStranger:
            // Someone holding the vault key but not in the list (a device removed before a
            // rotation finished, say) writes a list adding itself: the signature stops it.
            let withStranger = DeviceListContents(devices: [mac.record(), stranger.record()], checkpoint: nil)
            return names(try DeviceList.write(withStranger, with: key, accountID: account, after: s1, signer: stranger.signer).open(with: key, accountID: account, after: s1))
        case .rolledBack:
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            return names(try v1.open(with: key, accountID: account, after: s2))
        case .forked:
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            let other = try DeviceList.write(first, with: key, accountID: account, after: s1, signer: mac.signer)
            return names(try other.open(with: key, accountID: account, after: s2))
        case .skipped:
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            let v3 = try DeviceList.write(first, with: VaultKey(epoch: 2), accountID: account, after: s2, signer: mac.signer)
            return names(try v3.open(with: VaultKey(epoch: 2), accountID: account, after: s1))
        case .removedWithoutRotation, .removedWithRotation, .removedDeviceReadsNext:
            let v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            let s2 = try v2.open(with: key, accountID: account, after: s1)
            let next = scenario == .removedWithoutRotation ? key : VaultKey(epoch: 2)
            if scenario == .removedWithoutRotation {
                // Built by hand: `write` checks this itself.
                var v3 = DeviceList(accountID: account, version: 3, previousHash: s2.head.hash, keyEpoch: 1, signerID: mac.id, sealed: Data(), signature: Data())
                let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
                v3.sealed = try ChaChaPoly.seal(encoder.encode(first), using: key.key, authenticating: v3.header).combined
                v3.signature = try mac.signer.sign(v3.signedBytes, for: .deviceList)
                return names(try v3.open(with: key, accountID: account, after: s2))
            }
            let v3 = try DeviceList.write(first, with: next, accountID: account, after: s2, signer: mac.signer)
            if scenario == .removedDeviceReadsNext {
                // The phone, removed, still has only the old key.
                return names(try v3.open(with: key, accountID: account, after: s2))
            }
            return names(try v3.open(with: next, accountID: account, after: s2))
        case .tampered:
            var v2 = try DeviceList.write(both, with: key, accountID: account, after: s1, signer: mac.signer)
            v2.sealed[v2.sealed.count - 1] ^= 1
            return names(try v2.open(with: key, accountID: account, after: s1))
        case .otherAccount:
            return names(try v1.open(with: key, accountID: otherAccount, after: nil))
        case .duplicateDevice:
            return names(try DeviceList.write(DeviceListContents(devices: [mac.record(), mac.record()], checkpoint: nil), with: key, accountID: account, after: s1, signer: mac.signer).open(with: key, accountID: account, after: s1))
        case .firstListSignerNotListed: return "unreachable"
        }
    }
}

/// The confirmation codes the new device and the trusted device show, when the request reaches
/// the trusted device intact or with its agreement key swapped by someone in between.
func pairingCodes(swapped: Bool) -> (new: String, shown: String) {
    let phone = PairedDevice()
    let request = phone.request()
    var received = request
    if swapped { received.agreementKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation }
    return (request.confirmationCode, received.confirmationCode)
}

func pairingCodeIsSixDigits() -> Bool {
    let code = PairedDevice().request().confirmationCode
    return code.count == 6 && code.allSatisfy(\.isNumber)
}

enum GrantCase { case right, wrongDevice, otherRequest, otherAccount, tampered }

/// A pairing grant sealed for the phone's request, opened as asked: "keys match" or the failure.
func pairingGrant(_ grantCase: GrantCase) -> String {
    describe {
        let phone = PairedDevice(), other = PairedDevice()
        let request = phone.request()
        let secret = AccountSecretKey(), vault = VaultKey(epoch: 3)
        var grant = try PairingGrant.seal(secretKey: secret, vaultKey: vault, accountID: account, for: request)
        var openKey = phone.agreement, openRequest = request, openAccount = account
        switch grantCase {
        case .right: break
        case .wrongDevice: openKey = other.agreement
        case .otherRequest: openRequest = phone.request()
        case .otherAccount: openAccount = otherAccount
        case .tampered: grant.sealed[grant.sealed.count - 1] ^= 1
        }
        let opened = try grant.open(with: openKey, request: openRequest, accountID: openAccount)
        return opened.secretKey == secret && opened.vaultKey.rawRepresentation == vault.rawRepresentation && opened.vaultKey.epoch == 3 ? "keys match" : "keys differ"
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
