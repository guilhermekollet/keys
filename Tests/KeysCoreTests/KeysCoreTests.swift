import Testing
@testable import KeysCore

@Suite("Keys Cloud: what goes to the server")
struct CloudBlobTests {
    @Test func aBlobOpensForItsAccountWithItsKey() {
        #expect(blobRoundTrip(.none) == "the vault")
        #expect(blobSurvivesJSON())
    }

    @Test func anyChangeOrWrongKeyIsRefused() {
        #expect(blobRoundTrip(.sealedByte) == "untrustedSignature")
        #expect(blobRoundTrip(.version) == "untrustedSignature")
        #expect(blobRoundTrip(.otherKey) == "cannotOpen")
        #expect(blobRoundTrip(.otherAccount) == "cannotOpen")
    }

    @Test func onlyTrustedDevicesAndNoGoingBack() {
        #expect(blobRoundTrip(.untrustedDevice) == "untrustedSignature")
        #expect(blobRoundTrip(.rolledBack) == "rolledBack")
    }
}

@Suite("Keys Cloud: ways into the vault key")
struct KeyEnvelopeTests {
    @Test func pbkdf2MatchesAKnownVector() {
        // PBKDF2-HMAC-SHA256, "password", "salt", 1 round, 32 bytes.
        #expect(pbkdf2Hex("password", salt: "salt", iterations: 1) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
    }

    @Test func theMasterPasswordOpensAndNothingElse() {
        #expect(passwordEnvelope(password: "correct horse", attempt: "correct horse") == "same key")
        #expect(passwordEnvelope(password: "correct horse", attempt: "correct horsE") == "cannotOpen")
        #expect(passwordEnvelope(password: "correct horse", attempt: "correct horse", openAs: otherAccount) == "cannotOpen")
    }

    @Test func thePasswordReadsTheSameHoweverAccentsAreTyped() {
        #expect(passwordEnvelope(password: composedPassword, attempt: decomposedPassword) == "same key")
    }

    @Test func storedRoundsCannotBeLowered() {
        #expect(passwordEnvelopeWithIterations(changedTo: 1000) == "unknownFormat")
        // Above the floor but not what was sealed: the header no longer matches.
        #expect(passwordEnvelopeWithIterations(changedTo: KeyEnvelope.minimumIterations + 1) == "cannotOpen")
    }

    @Test func theLoginSecretIsNotTheWrappingKey() {
        let result = loginSecretIsApart()
        #expect(result.differs)
        #expect(result.stable)
    }

    @Test func theRecoveryKeyOpensAndReadsForgivingly() {
        #expect(recoveryEnvelope(correctKey: true) == "same key")
        #expect(recoveryEnvelope(correctKey: false) == "cannotOpen")
        #expect(recoveryText().split(separator: "-").count == 13)
        #expect(recoveryReadsBack { $0 })
        #expect(recoveryReadsBack { $0.lowercased() })
        #expect(recoveryReadsBack { $0.replacingOccurrences(of: "-", with: "") })
        #expect(recoveryReadsBack { $0.replacingOccurrences(of: "0", with: "O").replacingOccurrences(of: "1", with: "l") })
        #expect(!recoveryParses("ABCD-EFGH"))
        #expect(!recoveryParses(String(repeating: "U", count: 52)))
    }

    @Test func aPasskeyOpensWithItsOwnPRFOnly() {
        #expect(passkeyEnvelope(samePRF: true) == "same key")
        #expect(passkeyEnvelope(samePRF: false) == "cannotOpen")
    }

    @Test func anEnvelopeOpensOnlyItsOwnWay() {
        #expect(envelopeOpenedTheWrongWay() == "cannotOpen")
    }
}
