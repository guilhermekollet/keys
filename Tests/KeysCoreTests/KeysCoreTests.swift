import Testing
@testable import KeysCore

@Suite("Keys Cloud: what goes to the server")
struct CloudBlobTests {
    @Test func theNextVersionOpensForItsAccountWithItsKey() {
        #expect(blobChain(.none) == "v2")
        #expect(blobSurvivesJSON())
    }

    @Test func anyChangeOrWrongKeyIsRefused() {
        #expect(blobChain(.sealedByte) == "untrustedSignature")
        #expect(blobChain(.version) == "untrustedSignature")
        #expect(blobChain(.otherKey) == "cannotOpen")
        #expect(blobChain(.otherAccount) == "cannotOpen")
    }

    @Test func onlyTrustedDevicesAndOnlyForThisPurpose() {
        #expect(blobChain(.untrustedDevice) == "untrustedSignature")
        #expect(blobChain(.signedForAnotherPurpose) == "untrustedSignature")
    }

    @Test func theChainCannotGoBackForkOrSkip() {
        #expect(blobChain(.olderThanKnown) == "rolledBack")
        #expect(blobChain(.sameVersionOtherContent) == "forked")
        #expect(blobChain(.sameVersionSameContent) == "v2")
        #expect(blobChain(.wrongParent) == "forked")
        #expect(blobChain(.skipsAhead) == "missingVersions")
    }

    @Test func aRetiredKeyEpochIsRefused() {
        #expect(blobChain(.oldEpoch) == "rolledBack")
        #expect(sealingUnderARetiredKey() == "rolledBack")
        #expect(epochGoesBack() == "rolledBack")
    }

    @Test func aNewDeviceWalksTheChainAcrossARotation() {
        #expect(newDeviceAfterRotation() == "v2, v1: rolledBack")
    }

    @Test func aFirstVersionIsTrustedOnFirstUseOnly() {
        #expect(firstSeen() == "v2")
    }

    @Test func openedContentsStartAtIndexZero() {
        #expect(firstByteOfOpened() == 0x5A)
    }

    @Test func anAbsurdDateCannotCrashTheApp() {
        #expect(blobChain(.hugeDate) == "refused when read")
    }

    @Test func sizesAreRoundedAndContentsIntact() {
        let result = paddedSizes([0, 10, 4000, 4088, 4089, 10_000])
        #expect(result.intact)
        // Nonce (12) + tag (16) around whole 4 KiB blocks.
        #expect(result.sizes == [4124, 4124, 4124, 4124, 8220, 12316])
    }
}

@Suite("Keys Cloud: ways into the vault key")
struct KeyEnvelopeTests {
    @Test func pbkdf2MatchesAKnownVector() {
        // PBKDF2-HMAC-SHA256, "password", "salt", 1 round, 32 bytes.
        #expect(pbkdf2Hex("password", salt: "salt", iterations: 1) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    }

    @Test func thePasswordAndSecretKeyOpenAndNothingElse() {
        #expect(passwordEnvelope() == "same key")
        #expect(passwordEnvelope(attempt: "correct horse batterY") == "cannotOpen")
        #expect(passwordEnvelope(secret: AccountSecretKey()) == "cannotOpen")
        #expect(passwordEnvelope(openAs: otherAccount) == "cannotOpen")
        #expect(passwordEnvelope(openIdentity: "outra@example.com") == "cannotOpen")
        // The email is read without case or surrounding spaces.
        #expect(passwordEnvelope(openIdentity: "  Pessoa@Example.COM ") == "same key")
    }

    @Test func thePasswordReadsTheSameHoweverAccentsAreTyped() {
        #expect(passwordEnvelope(password: composedPassword, attempt: decomposedPassword) == "same key")
    }

    @Test func aServerCannotLowerRoundsOrShortenTheSalt() {
        #expect(deriveWith(iterations: 1, saltLength: 16) == "unknownFormat")
        #expect(deriveWith(iterations: 599_999, saltLength: 16) == "unknownFormat")
        #expect(deriveWith(iterations: Int(UInt32.max) + 1, saltLength: 16) == "unknownFormat")
        #expect(deriveWith(iterations: 600_000, saltLength: 8) == "unknownFormat")
        #expect(passwordEnvelopeChanged(iterations: 1000) == "unknownFormat")
        #expect(passwordEnvelopeChanged(iterations: 600_001) == "cannotOpen")
        #expect(passwordEnvelopeChanged(saltLength: 4) == "unknownFormat")
    }

    @Test func oneServerSaltCannotServeManyAccounts() {
        #expect(sameServerSaltGivesDifferentSecrets())
        #expect(pipeInIdentityIsUnambiguous())
    }

    @Test func theEmailIsReadTheSameEverywhere() {
        // The steps the web app follows too: trim ASCII spaces, tabs and line breaks, NFC, lower case.
        #expect(normalized("  Pessoa@Example.COM\n") == "pessoa@example.com")
        #expect(normalized("Jose\u{0301}@x.com") == "jos\u{00E9}@x.com")
        // Other spaces are part of the name, as JavaScript's own rules would differ on them.
        #expect(normalized("\u{00A0}a@x.com") == "\u{00A0}a@x.com")
    }

    @Test func theLoginSecretOpensNothingAndNeedsTheSecretKey() {
        let result = loginSecretIsApart()
        #expect(result.differs)
        #expect(result.stable)
        #expect(result.needsSecretKey)
    }

    @Test func anOldEnvelopeCannotBeReplayed() {
        #expect(envelopeEpoch(sealed: 2, current: 2) == "epoch 2")
        #expect(envelopeEpoch(sealed: 1, current: 2) == "rolledBack")
        #expect(envelopeEpochChanged() == "cannotOpen")
    }

    @Test func theRecoveryKeyOpensAndReadsForgivingly() {
        #expect(recoveryEnvelope(correctKey: true) == "same key")
        #expect(recoveryEnvelope(correctKey: false) == "cannotOpen")
        #expect(recoveryGroups() == 13)
        #expect(recoveryReadsBack { $0 })
        #expect(recoveryReadsBack { $0.lowercased() })
        #expect(recoveryReadsBack { $0.replacingOccurrences(of: "-", with: "") })
        #expect(recoveryReadsBack { $0.replacingOccurrences(of: "0", with: "O").replacingOccurrences(of: "1", with: "l") })
        #expect(!recoveryParses("ABCD-EFGH"))
        #expect(!recoveryParses(String(repeating: "U", count: 52)))
    }

    @Test func theSecretKeyIsPrintedAndReadBack() {
        #expect(secretKeyGroups() == 7)
        #expect(secretKeyReadsBack { $0 })
        #expect(secretKeyReadsBack { $0.lowercased().replacingOccurrences(of: "-", with: " ") })
    }

    @Test func aPasskeyOpensWithItsOwnFullPRFOnly() {
        #expect(passkeyEnvelope() == "same key")
        #expect(passkeyEnvelope(samePRF: false) == "cannotOpen")
        #expect(passkeyEnvelope(prfLength: 0) == "unknownFormat")
        #expect(passkeyEnvelope(prfLength: 16) == "unknownFormat")
        #expect(passkeyEnvelope(otherCredential: true) == "cannotOpen")
    }

    @Test func anEnvelopeOpensOnlyItsOwnWay() {
        #expect(envelopeOpenedTheWrongWay() == "cannotOpen")
    }
}
