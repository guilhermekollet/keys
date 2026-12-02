import Testing
@testable import KeysCore

@Suite("Keys Cloud: the trusted devices")
struct DeviceListTests {
    @Test func theFirstListIsSignedByADeviceItLists() {
        #expect(deviceList(.firstList) == "1 devices, v1")
        #expect(deviceList(.firstListSignerNotListed) == "untrustedSignature")
    }

    @Test func onlyATrustedDeviceAddsAnother() {
        #expect(deviceList(.addedByTrusted) == "2 devices, v2")
        #expect(deviceList(.signedByStranger) == "untrustedSignature")
    }

    @Test func theListCannotGoBackForkOrSkip() {
        #expect(deviceList(.rolledBack) == "rolledBack")
        #expect(deviceList(.forked) == "forked")
        #expect(deviceList(.skipped) == "missingVersions")
    }

    @Test func removingADeviceRotatesTheKey() {
        #expect(deviceList(.removedWithoutRotation) == "rotationRequired")
        #expect(deviceList(.removedWithRotation) == "1 devices, v3")
        // The removed device, left with the old key, can't read what comes after.
        #expect(deviceList(.removedDeviceReadsNext) == "cannotOpen")
    }

    @Test func aChangedOrForeignListIsRefused() {
        #expect(deviceList(.tampered) == "cannotOpen")
        #expect(deviceList(.otherAccount) == "cannotOpen")
        #expect(deviceList(.duplicateDevice) == "unknownFormat")
    }

    @Test func aNewDeviceStartsFromTheListsCheckpoint() {
        #expect(readFromCheckpoint(fork: false) == "v2")
        #expect(readFromCheckpoint(fork: true) == "forked")
    }
}

@Suite("Keys Cloud: pairing a device")
struct PairingTests {
    @Test func bothDevicesShowTheSameCodeUnlessAKeyWasSwapped() {
        let intact = pairingCodes(swapped: false)
        #expect(intact.new == intact.shown)
        let swapped = pairingCodes(swapped: true)
        #expect(swapped.new != swapped.shown)
        #expect(pairingCodeIsSixDigits())
    }

    @Test func onlyThePairedDeviceOpensTheKeys() {
        #expect(pairingGrant(.right) == "keys match")
        #expect(pairingGrant(.wrongDevice) == "cannotOpen")
        #expect(pairingGrant(.otherRequest) == "cannotOpen")
        #expect(pairingGrant(.otherAccount) == "cannotOpen")
        #expect(pairingGrant(.tampered) == "cannotOpen")
    }
}
