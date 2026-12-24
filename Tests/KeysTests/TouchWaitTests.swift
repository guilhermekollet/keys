import Testing
@testable import Keys

@Suite("Waiting for a finger")
@MainActor
struct TouchWaitTests {
    /// A locked vault on a made-up Mac, and the sensor its lock screen waits at.
    private func lockedVault(on mac: FakeMac) -> Vault {
        let vault = mac.launch()
        vault.create()
        vault.lock()
        return vault
    }

    @Test func aFingerOpensTheVaultWithNoClickAndNoSecondQuestion() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        let before = mac.enclave.confirmations.count
        wait.isInFront = true
        await sensor.settle()
        #expect(sensor.isWaiting)
        #expect(vault.state == .locked)

        await sensor.rightFinger()
        #expect(vault.state == .unlocked)
        #expect(mac.enclave.confirmations.count == before)
        #expect(sensor.asked == 1)
    }

    @Test func itOnlyWaitsWhileTheWindowIsInFront() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.refresh()
        await sensor.settle()
        #expect(sensor.asked == 0)

        wait.isInFront = true
        await sensor.settle()
        wait.isInFront = false
        await sensor.settle()
        #expect(!sensor.isWaiting)
        #expect(!wait.isWaiting)

        wait.isInFront = true
        await sensor.settle()
        #expect(sensor.isWaiting)
        #expect(sensor.asked == 2)
        wait.stop()
    }

    @Test func aFingerAsTheWindowLeavesTheFrontOpensNothing() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.isInFront = true
        await sensor.settle()
        wait.isInFront = false
        await sensor.rightFinger()
        #expect(vault.state == .locked)
    }

    @Test func aWrongFingerIsAskedAgain() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.isInFront = true
        await sensor.settle()
        await sensor.fail(.authenticationFailed)
        #expect(sensor.asked == 2)
        await sensor.rightFinger()
        #expect(vault.state == .unlocked)
    }

    @Test func aLockedSensorLeavesOnlyThePassword() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        var unavailable = false
        wait.onUnavailable = { unavailable = true }
        wait.isInFront = true
        await sensor.settle()
        await sensor.fail(.biometryLockout)
        wait.refresh()
        await sensor.settle()
        #expect(unavailable)
        #expect(sensor.asked == 1)
        #expect(vault.problem == nil)
    }

    /// The system ended it: asking again at once could go round for ever.
    @Test func endedByTheSystemItWaitsForSomethingToChange() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.isInFront = true
        await sensor.settle()
        await sensor.fail(.systemCancel)
        wait.refresh()
        await sensor.settle()
        #expect(sensor.asked == 1)
        wait.tryAgain()
        await sensor.settle()
        #expect(sensor.asked == 2)
        wait.stop()
    }

    @Test func noFingerIsAskedForWhenTheKeychainRefuses() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        _ = lockedVault(on: mac)
        mac.keychain.readFailure = .denied
        let vault = mac.launch(), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.isInFront = true
        await sensor.settle()
        wait.refresh()
        await sensor.settle()
        #expect(sensor.asked == 0)
        #expect(vault.keyAccessFailed)
        #expect(vault.state == .locked)
    }

    @Test func lockedAgainItWaitsAgain() async {
        let mac = FakeMac()
        defer { mac.dispose() }
        let vault = lockedVault(on: mac), sensor = FakeSensor()
        let wait = sensor.wait(for: vault)
        wait.isInFront = true
        await sensor.settle()
        await sensor.rightFinger()
        vault.lock()
        wait.refresh()
        await sensor.settle()
        #expect(sensor.asked == 2)
        #expect(vault.state == .locked)
        wait.stop()
    }
}
