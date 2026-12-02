import Testing
@testable import Keys

@Suite("Password review")
struct PasswordReviewTests {
    @Test func easyPasswordsAreWeak() {
        for password in ["123456", "senha", "Senha@2024", "admin123!", "aaaaaaaaaaaa", "qwertyuiop12", "abcdefghijkl", "Flamengo1981", "shortPw1!", "onlylower"] {
            #expect(PasswordReview.isWeak(password), "\(password)")
        }
    }

    @Test func strongPasswordsAreNot() {
        for password in ["k7#Qm2!vRx9pLw", "correct-horse-battery-staple-91", "Tq8&zN3@wB5^mC", "twentylowercaseletter"] {
            #expect(!PasswordReview.isWeak(password), "\(password)")
        }
        // Whatever the generator makes.
        for _ in 0..<50 {
            #expect(!PasswordReview.isWeak(PasswordGenerator().generate()))
        }
        #expect(!PasswordReview.isWeak(""))
    }

    @Test func findsReusedWeakAndOldPasswords() {
        let now = dateAt(hour: 12)
        var shop = Project(name: "Shop")
        var old = Credential(title: "Old", password: "Zx9#kLq2!mWv7p")
        old.passwordChangedAt = now.addingTimeInterval(-3 * 365 * 24 * 3600)
        var fresh = Credential(title: "Fresh", password: "Rt5$hJ8@nQ2&cX")
        fresh.passwordChangedAt = now
        var reused = Credential(title: "Reused", password: "Rt5$hJ8@nQ2&cX")
        reused.passwordChangedAt = now
        var weak = Credential(title: "Weak", password: "123456")
        weak.passwordChangedAt = now
        shop.credentials = [old, fresh, reused, weak, Credential(title: "No password")]
        let findings = PasswordReview.review([shop], now: now)
        #expect(findings.map(\.credential.title) == ["Fresh", "Reused", "Weak", "Old"])
        #expect(findings.first { $0.credential.title == "Old" }?.concerns == [.old])
        #expect(PasswordReview.counts(findings) == PasswordReview.Counts(weak: 1, reused: 2, old: 1))
    }

    @Test func archivedProjectsAndEmptyPasswordsAreLeftOut() {
        var archived = Project(name: "Gone")
        archived.archivedAt = dateAt(hour: 12)
        archived.credentials = [Credential(title: "A", password: "123456")]
        #expect(PasswordReview.review([archived]).isEmpty)
    }

    @Test func aVaultFromBeforeUsesTheEditDate() {
        var credential = Credential(title: "A", password: "x")
        credential.updatedAt = dateAt(hour: 1)
        #expect(credential.passwordChangedAt == nil)
        #expect(credential.passwordDate == credential.updatedAt)
    }
}
