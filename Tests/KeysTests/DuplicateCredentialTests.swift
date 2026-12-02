import Testing
@testable import Keys

@Suite("Duplicating accesses")
struct DuplicateCredentialTests {
    private func vault() -> (projects: [Project], source: Project.ID, destination: Project.ID, access: Credential.ID) {
        var source = Project(name: "Source")
        var access = Credential(title: "Coolify", username: "admin", password: "secret")
        access.recoveryCodes = [RecoveryCode(code: "aaaa1-bbbb2")]
        access.movedAt = .distantPast
        source.credentials = [access, Credential(title: "Other")]
        var destination = Project(name: "Destination")
        destination.credentials = [Credential(title: "Already there")]
        return ([source, destination], source.id, destination.id, access.id)
    }

    @Test func theCopyGoesToTheEndOfTheDestinationAndTheOriginalStays() {
        let v = vault()
        let result = v.projects.duplicatingCredential(v.access, from: v.source, to: v.destination, at: .now)
        #expect(result.projects[0].credentials.map(\.title) == ["Coolify", "Other"])
        #expect(result.projects[0] == v.projects[0])
        #expect(result.projects[1].credentials.map(\.title) == ["Already there", "Coolify"])
        #expect(result.copy == result.projects[1].credentials.last?.id)
    }

    @Test func theCopyIsAnAccessOfItsOwn() {
        let v = vault()
        let result = v.projects.duplicatingCredential(v.access, from: v.source, to: v.destination, at: .now)
        let copy = result.projects[1].credentials.last!
        #expect(copy.id != v.access)
        #expect(copy.movedAt == nil)
        #expect(copy.username == "admin" && copy.password == "secret")
        // Recovery codes work once: they stay with the original only.
        #expect(copy.recoveryCodes.isEmpty)
        #expect(result.projects[0].credentials[0].recoveryCodes.count == 1)
    }

    @Test func nothingHappensForTheSameProjectOrAMissingAccess() {
        let v = vault()
        #expect(v.projects.duplicatingCredential(v.access, from: v.source, to: v.source, at: .now).copy == nil)
        #expect(v.projects.duplicatingCredential(Credential().id, from: v.source, to: v.destination, at: .now).copy == nil)
    }
}
