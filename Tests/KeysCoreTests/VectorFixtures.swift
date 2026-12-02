// The vectors KeysCore shares with the Keys Cloud API (cloud/vectors/vectors.json).
import Foundation
@testable import KeysCore

private struct Vectors: Decodable {
    struct BlobCase: Decodable { let blob: CloudBlob; let hash: String }
    struct ListCase: Decodable { let list: DeviceList; let hash: String }
    struct IdentityCase: Decodable { let input: String; let normalized: String }
    let blobs: [BlobCase]
    let deviceLists: [ListCase]
    let identities: [IdentityCase]
}

private func vectors() throws -> Vectors {
    let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../cloud/vectors/vectors.json").standardized
    return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
}

/// Each vector the core disagrees with the API on: empty when they agree.
func vectorMismatches() -> [String] {
    do {
        let all = try vectors()
        var mismatches: [String] = []
        for item in all.blobs where item.blob.head.hash.base64EncodedString() != item.hash { mismatches.append("blob v\(item.blob.version)") }
        for item in all.deviceLists where item.list.head.hash.base64EncodedString() != item.hash { mismatches.append("list v\(item.list.version)") }
        for item in all.identities where MasterPassword.normalizedIdentity(item.input) != item.normalized { mismatches.append("identity \(item.input.debugDescription)") }
        return mismatches
    } catch {
        return ["unreadable: \(error)"]
    }
}

func vectorCount() -> Int { ((try? vectors()).map { $0.blobs.count + $0.deviceLists.count + $0.identities.count }) ?? 0 }
