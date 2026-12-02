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
        // A rotation keeps every earlier key, so the newest list holds them all.
        #expect(deviceList(.rotationDropsRetiredKeys) == "unknownFormat")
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
        #expect(deviceList(.heavyName) == "unknownFormat")
    }

    @Test func aDeviceWithTheNewestKeyWalksTheWholeChain() {
        #expect(deviceList(.walkAcrossRotation) == "1 devices, v3")
    }

    @Test func aRemovedDeviceCannotStopAnotherAtAListOfItsOwn() {
        // Its own chain, under the key it kept: never under the key the reader holds.
        #expect(deviceList(.forgedChainByRemovedDevice) == "rolledBack")
        // Put in front of the real list, it doesn't chain to it.
        #expect(deviceList(.forgedChainBeforeTheRealOne) == "forked")
        // A device that already holds the new key isn't held back at an older list.
        #expect(deviceList(.staleDeviceHeldBack) == "rolledBack")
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
        // The Mac sends keys only for a list that holds the new device.
        #expect(pairing(.listWithoutTheNewDevice) == "unknownFormat")
    }

    @Test func eachSideTakesEachStepOnce() {
        // A relay that learned the nonce can't come back with a challenge ground to match.
        #expect(pairing(.challengedAgain) == "pairingEnded")
        #expect(pairing(.revealedTwice) == "pairingEnded")
        #expect(pairing(.wrongRevealEndsIt) == "pairingEnded")
        #expect(pairing(.finishedTwice) == "pairingEnded")
    }

    @Test func aRotatedKeyReachesOnlyTheDevicesThatStay() {
        #expect(rotation(.stays) == "epoch 2, 2 devices, v2")
        #expect(rotation(.removedReadsIt) == "cannotOpen")
        #expect(rotation(.replayed) == "rolledBack")
        #expect(rotation(.listSwapped) == "forked")
        // A rotation by a device added since this one last looked is taken too.
        #expect(rotation(.byANewerDevice) == "epoch 2, 3 devices, v3")
        // The rotation must keep the very key it replaced, and this device's own keys.
        #expect(rotation(.wrongRetiredKey) == "unknownFormat")
        #expect(rotation(.recipientKeysChanged) == "untrustedSignature")
    }
}
