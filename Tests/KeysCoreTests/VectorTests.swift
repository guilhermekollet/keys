import Testing
@testable import KeysCore

@Suite("Keys Cloud: the same bytes as the server")
struct VectorTests {
    @Test func theCoreAndTheAPIComputeTheSameHashesAndEmails() {
        #expect(vectorCount() == 10)
        #expect(vectorMismatches() == [])
    }
}
