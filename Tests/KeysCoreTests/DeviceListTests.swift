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
        // Holding the vault key isn't enough: the signer must be in the list before.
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
        // New keys under the same id count as a removal.
        #expect(deviceList(.keysSwappedWithoutRotation) == "rotationRequired")
    }

    @Test func theEpochMovesOneStepUpAtATime() {
        #expect(deviceList(.epochJumps) == "unknownFormat")
        #expect(deviceList(.epochGoesDown) == "rolledBack")
    }

    @Test func aChangedOrForeignListIsRefused() {
        #expect(deviceList(.tampered) == "untrustedSignature")
        #expect(deviceList(.otherAccount) == "cannotOpen")
    }

    @Test func everyDeviceIsDistinctAndWellFormed() {
        #expect(deviceList(.duplicateDevice) == "unknownFormat")
        #expect(deviceList(.sharedSigningKey) == "unknownFormat")
        #expect(deviceList(.invalidKey) == "unknownFormat")
        #expect(deviceList(.longName) == "unknownFormat")
    }

    @Test func aDeviceWithTheNewestKeyWalksTheWholeChain() {
        #expect(deviceList(.walkAcrossRotation) == "1 devices, v3")
        #expect(deviceList(.walkWithoutRetiredKeys) == "rolledBack")
    }

    @Test func aPairedDeviceStartsFromTheListItsPairingNames() {
        #expect(deviceList(.anchored) == "2 devices, v2")
        #expect(deviceList(.anchoredElsewhere) == "forked")
    }

    @Test func aNewDeviceStartsFromTheListsCheckpoint() {
        #expect(readFromCheckpoint(fork: false) == "v2")
        #expect(readFromCheckpoint(fork: true) == "forked")
    }
}

@Suite("Keys Cloud: pairing a device")
struct PairingTests {
    @Test func bothSidesShowTheSameCodeForTheCommittedRequest() {
        let honest = pairingCodes(revealOther: false)
        #expect(honest.new != nil)
        #expect(honest.new == honest.trusted)
        // A request other than the one committed to gives no code at all.
        #expect(pairingCodes(revealOther: true).trusted == nil)
        #expect(pairingCodeIsSixDigits())
    }

    @Test func aRelayCannotGrindTheCodesIntoMatching() {
        // Each round, the relay tries thousands of challenges; without the phone's nonce, it
        // still only guesses (one in a million).
        #expect(relayGrindingWins(rounds: 20, tries: 5000) == 0)
    }

    @Test func thePhoneTakesKeysOnlyFromTheDeviceItConfirmed() {
        #expect(pairing(.right) == "keys match, 2 devices, v2")
        #expect(pairing(.otherSender) == "untrustedSignature")
        #expect(pairing(.otherEphemeral) == "untrustedSignature")
        #expect(pairing(.otherAccount) == "untrustedSignature")
        #expect(pairing(.tampered) == "untrustedSignature")
        #expect(pairing(.wrongRecipientKey) == "untrustedSignature")
        #expect(pairing(.epochMismatch) == "cannotOpen")
        #expect(pairing(.noSecretKey) == "unknownFormat")
    }

    @Test func aRotatedKeyReachesOnlyTheDevicesThatStay() {
        #expect(rotationDelivery() == "2 devices, v2")
        #expect(rotationDelivery(asRemoved: true) == "cannotOpen")
    }
}
