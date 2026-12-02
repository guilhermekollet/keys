import Testing
@testable import Keys

@Suite("Reading an access")
struct ReadFieldsTests {
    @Test func onlyLinesWithSomethingInThemShow() {
        #expect(Credential(username: "admin").readFields == [.username])
        #expect(Credential(url: "https://example.com", username: "admin", password: "x").readFields == [.username, .password, .url])
        #expect(Credential(title: "Only a name").readFields.isEmpty)
    }

    @Test func eachLineCopiesItsOwnValue() {
        let credential = Credential(url: "https://example.com", username: "admin", password: "secret")
        #expect(credential.value(of: .username) == "admin")
        #expect(credential.value(of: .password) == "secret")
        #expect(credential.value(of: .url) == "https://example.com")
    }
}
