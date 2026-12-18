import Foundation
import Testing
@testable import KeysCore

/// Runs a command-line tool that ships with macOS and returns what it printed. The keys these tests
/// make with it are made fresh in a temporary folder and thrown away.
private func run(_ tool: String, _ arguments: [String], input: String? = nil) throws -> String {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: tool)
    process.arguments = arguments
    let output = Pipe()
    process.standardOutput = output
    process.standardError = Pipe()
    let stdin = Pipe()
    process.standardInput = stdin
    try process.run()
    if let input { stdin.fileHandleForWriting.write(Data(input.utf8)) }
    try stdin.fileHandleForWriting.close()
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { throw ToolFailed(tool: tool, arguments: arguments) }
    return String(decoding: data, as: UTF8.self)
}

private struct ToolFailed: Error {
    let tool: String
    let arguments: [String]
}

private let sshKeygen = "/usr/bin/ssh-keygen"
private let openssl = "/usr/bin/openssl"

private func temporaryFolder() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("keys-tests-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

/// A key made by `ssh-keygen`: the private file's text and the public line.
private func sshKeygenKey(type: String, bits: Int? = nil, passphrase: String = "", rounds: Int = 16, comment: String = "test@keys") throws -> (privateText: String, publicLine: String, folder: URL) {
    let folder = try temporaryFolder()
    let path = folder.appendingPathComponent("key").path
    var arguments = ["-q", "-t", type, "-N", passphrase, "-C", comment, "-f", path, "-a", String(rounds)]
    if let bits { arguments += ["-b", String(bits)] }
    _ = try run(sshKeygen, arguments)
    return (try String(contentsOfFile: path, encoding: .utf8), try String(contentsOfFile: path + ".pub", encoding: .utf8), folder)
}

@Suite("Key formats: Blowfish and bcrypt_pbkdf")
struct BlowfishTests {
    /// Eric Young's published test vectors.
    @Test(arguments: [
        ("0000000000000000", "0000000000000000", "4EF997456198DD78"),
        ("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF", "51866FD5B85ECB8A"),
        ("3000000000000000", "1000000000000001", "7D856F9A613063F2"),
    ])
    func blowfishMatchesTheVectors(key: String, plain: String, cipher: String) {
        func bytes(_ hex: String) -> [UInt8] {
            stride(from: 0, to: hex.count, by: 2).map { UInt8(hex.dropFirst($0).prefix(2), radix: 16)! }
        }
        var blowfish = Blowfish(key: bytes(key))
        let block = bytes(plain)
        var left = block[0 ..< 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        var right = block[4 ..< 8].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        blowfish.encrypt(&left, &right)
        #expect(String(format: "%08X%08X", left, right) == cipher)
    }

    @Test func absurdRoundsAreRefusedWithoutWorking() {
        #expect(throws: KeyFormatError.unsupported("bcrypt rounds")) {
            try BCryptPBKDF.derive(passphrase: Data("a".utf8), salt: Data(count: 16), rounds: 1_000_000, count: 48)
        }
    }
}

@Suite("Key formats: OpenSSH files from ssh-keygen")
struct OpenSSHFileTests {
    @Test(arguments: [("ed25519", nil), ("ecdsa", 256), ("ecdsa", 384), ("ecdsa", 521), ("rsa", 3072)] as [(String, Int?)])
    func readsWhatSSHKeygenWritesWithTheSameFingerprint(type: String, bits: Int?) throws {
        let made = try sshKeygenKey(type: type, bits: bits)
        defer { try? FileManager.default.removeItem(at: made.folder) }
        let key = try ImportedKey.read(made.privateText)
        let fingerprint = try run(sshKeygen, ["-l", "-E", "sha256", "-f", made.folder.appendingPathComponent("key.pub").path])
        #expect(fingerprint.contains(key.fingerprint))
        #expect(key.comment == "test@keys")
        #expect(key.publicText == made.publicLine.trimmingCharacters(in: .whitespacesAndNewlines))
        #expect(key.hasPrivateKey)

        // The sealed form opens back into a key that signs, and the signature checks out.
        guard case let .ssh(opened) = try KeySecret(kind: .ssh, sealedForm: key.secret!) else { Issue.record("not SSH"); return }
        let data = Data("a challenge".utf8)
        #expect(opened.publicKey.isValidSignature(try opened.sign(data), for: data))
        #expect(!opened.publicKey.isValidSignature(try opened.sign(data), for: Data("another".utf8)))
    }

    @Test func aPassphraseIsAskedForAndAWrongOneRefused() throws {
        let made = try sshKeygenKey(type: "ed25519", passphrase: "correct horse")
        defer { try? FileManager.default.removeItem(at: made.folder) }
        #expect(ImportedKey.needsPassphrase(made.privateText))
        #expect(throws: KeyFormatError.passphraseRequired) { try ImportedKey.read(made.privateText) }
        #expect(throws: KeyFormatError.wrongPassphrase) { try ImportedKey.read(made.privateText, passphrase: "wrong horse") }
        let key = try ImportedKey.read(made.privateText, passphrase: "correct horse")
        #expect(key.publicText == made.publicLine.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    @Test func rsaWithAPassphraseOpensAndSigns() throws {
        let made = try sshKeygenKey(type: "rsa", bits: 3072, passphrase: "a passphrase")
        defer { try? FileManager.default.removeItem(at: made.folder) }
        let key = try ImportedKey.read(made.privateText, passphrase: "a passphrase")
        #expect(key.algorithm == "RSA 3072")
    }

    @Test(arguments: [SSHAlgorithm.ed25519, .ecdsaP256, .ecdsaP521, .rsa])
    func whatKeysWritesSSHKeygenReads(algorithm: SSHAlgorithm) throws {
        let folder = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let generated = try ImportedKey.generateSSH(algorithm, comment: "made by keys", rsaBits: 3072)
        guard case let .ssh(key) = try KeySecret(kind: .ssh, sealedForm: generated.secret!) else { Issue.record("not SSH"); return }
        let path = folder.appendingPathComponent("key").path

        // Without a passphrase, and with one.
        try OpenSSHKeyFile.write(key, comment: "made by keys").write(toFile: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        #expect(try run(sshKeygen, ["-y", "-f", path]).hasPrefix(key.publicKey.line()))

        try OpenSSHKeyFile.write(key, comment: "made by keys", passphrase: "a long passphrase", rounds: 16).write(toFile: path, atomically: true, encoding: .utf8)
        #expect(try run(sshKeygen, ["-y", "-P", "a long passphrase", "-f", path]).hasPrefix(key.publicKey.line()))
        #expect(throws: ToolFailed.self) { try run(sshKeygen, ["-y", "-P", "not it", "-f", path]) }

        // And Keys reads its own file back.
        let back = try ImportedKey.read(try String(contentsOfFile: path, encoding: .utf8), passphrase: "a long passphrase")
        #expect(back.fingerprint == generated.fingerprint)
        #expect(back.comment == "made by keys")
    }

    @Test func damagedFilesAreRefusedWithoutCrashing() throws {
        let made = try sshKeygenKey(type: "ed25519")
        defer { try? FileManager.default.removeItem(at: made.folder) }
        let block = try PEMBlock.all(in: made.privateText)[0]
        // Every truncation and a flipped byte at every position: an error, never a crash.
        for length in stride(from: 0, to: block.body.count, by: 7) {
            let cut = PEMBlock(label: block.label, headers: [], body: block.body.prefix(length)).armored()
            #expect(throws: (any Error).self) { try ImportedKey.read(cut) }
        }
        for position in stride(from: 0, to: block.body.count, by: 5) {
            var body = block.body
            body[position] ^= 0x55
            _ = try? ImportedKey.read(PEMBlock(label: block.label, headers: [], body: body).armored())
        }
    }

    /// Padding that runs past a block's worth once crashed the reader with an overflow.
    @Test func longPaddingIsRefusedWithoutCrashing() throws {
        let key = try SSHPrivateKey.generate(.ed25519)
        var inner = WireWriter()
        inner.uint32(7)
        inner.uint32(7)
        inner.raw(key.openSSHFields)
        inner.text("")
        for pad in 0..<300 { inner.byte(UInt8(truncatingIfNeeded: pad + 1)) }
        while inner.data.count % 8 != 0 { inner.byte(0) }
        var writer = WireWriter()
        writer.raw(Data("openssh-key-v1".utf8) + Data([0]))
        writer.text("none")
        writer.text("none")
        writer.string(Data())
        writer.uint32(1)
        writer.string(key.publicKey.blob)
        writer.string(inner.data)
        let text = PEMBlock(label: "OPENSSH PRIVATE KEY", headers: [], body: writer.data).armored(lineLength: 70)
        #expect(throws: KeyFormatError.malformed) { try OpenSSHKeyFile.read(text) }
    }

    @Test func dsaFIDOAndCertificatesAreNamed() throws {
        #expect(throws: KeyFormatError.weakKey("DSA")) {
            var writer = WireWriter()
            writer.text("ssh-dss")
            _ = try SSHPublicKey(blob: writer.data)
        }
        #expect(throws: KeyFormatError.unsupported("FIDO")) {
            var writer = WireWriter()
            writer.text("sk-ssh-ed25519@openssh.com")
            _ = try SSHPublicKey(blob: writer.data)
        }
        #expect(throws: KeyFormatError.unsupported("PuTTY")) { try ImportedKey.read("PuTTY-User-Key-File-3: ssh-ed25519\n") }
    }

    @Test func aSmallRSAKeyIsRefused() throws {
        let made = try sshKeygenKey(type: "rsa", bits: 1024)
        defer { try? FileManager.default.removeItem(at: made.folder) }
        #expect(throws: KeyFormatError.weakKey("RSA 1024")) { try ImportedKey.read(made.privateText) }
    }
}

@Suite("Key formats: PEM, JWK and public lines")
struct PEMAndJWKTests {
    @Test(arguments: [("ed25519", nil), ("ecdsa", 256), ("ecdsa", 384), ("rsa", 3072)] as [(String, Int?)])
    func pemFromSSHKeygenOpens(type: String, bits: Int?) throws {
        let made = try sshKeygenKey(type: type, bits: bits)
        defer { try? FileManager.default.removeItem(at: made.folder) }
        let path = made.folder.appendingPathComponent("key").path
        let original = try ImportedKey.read(made.privateText)

        // ssh-keygen converts in place to PKCS#8 PEM (and, for RSA and ECDSA, to the older forms).
        // (ssh-keygen doesn't convert Ed25519 keys; the export test covers PKCS#8 for them.)
        for format in type == "ed25519" ? [] : ["PKCS8", "PEM"] {
            try made.privateText.write(toFile: path, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
            _ = try run(sshKeygen, ["-q", "-p", "-N", "", "-P", "", "-m", format, "-f", path])
            let pem = try String(contentsOfFile: path, encoding: .utf8)
            #expect(!OpenSSHKeyFile.matches(pem))
            let read = try ImportedKey.read(pem)
            #expect(read.fingerprint == original.fingerprint, "\(format)")
            #expect(read.format == .pem)
        }

        // The public key as SubjectPublicKeyInfo (again not for Ed25519, which ssh-keygen won't export).
        guard type != "ed25519" else { return }
        let spki = try run(sshKeygen, ["-e", "-m", "PKCS8", "-f", path + ".pub"])
        #expect(try ImportedKey.read(spki).fingerprint == original.fingerprint)
    }

    @Test(arguments: [SSHAlgorithm.ed25519, .ecdsaP256, .ecdsaP384, .rsa])
    func whatKeysExportsComesBack(algorithm: SSHAlgorithm) throws {
        let generated = try ImportedKey.generateSSH(algorithm, comment: "c", rsaBits: 3072)
        let secret = try KeySecret(kind: .ssh, sealedForm: generated.secret!)
        for format in KeySecret.ExportFormat.allCases where secret.exportFormats.contains(format) {
            let text = try secret.export(format, comment: "c")
            #expect(try ImportedKey.read(text).fingerprint == generated.fingerprint, "\(format)")
        }
        guard case let .ssh(key) = secret else { return }
        #expect(try ImportedKey.read(PEMKey.writePublic(key.publicKey)).fingerprint == generated.fingerprint)
        #expect(try ImportedKey.read(JWK.writePublic(key.publicKey)).fingerprint == generated.fingerprint)
    }

    @Test func pkcs8FromOpenSSLOpens() throws {
        let folder = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let path = folder.appendingPathComponent("key.pem").path
        _ = try run(openssl, ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", path])
        let sec1 = try String(contentsOfFile: path, encoding: .utf8)
        let pkcs8 = try run(openssl, ["pkcs8", "-topk8", "-nocrypt", "-in", path])
        #expect(try ImportedKey.read(sec1).fingerprint == ImportedKey.read(pkcs8).fingerprint)
    }

    @Test func encryptedPEMIsRefusedWithAName() {
        let text = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
        #expect(throws: KeyFormatError.unsupported("encrypted PEM")) { try ImportedKey.read(text) }
        let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
        #expect(throws: KeyFormatError.unsupported("encrypted PEM")) { try ImportedKey.read(legacy) }
    }

    @Test func aJWKWhoseHalvesDontMatchIsRefused() throws {
        let one = try ImportedKey.generateSSH(.ecdsaP256, comment: "")
        let other = try ImportedKey.generateSSH(.ecdsaP256, comment: "")
        guard case let .ssh(a) = try KeySecret(kind: .ssh, sealedForm: one.secret!),
              case let .ssh(b) = try KeySecret(kind: .ssh, sealedForm: other.secret!) else { return }
        var members = try JSONSerialization.jsonObject(with: Data(JWK.writePrivate(a).utf8)) as! [String: String]
        members["d"] = b.scalar.base64URL
        let text = String(decoding: try JSONSerialization.data(withJSONObject: members), as: UTF8.self)
        #expect(throws: KeyFormatError.mismatchedPair) { try ImportedKey.read(text) }
    }

    /// p = 1 once crashed the reader, dividing by p - 1 = 0; huge parts took minutes.
    @Test func hostileRSAPartsAreRefusedQuickly() throws {
        let n = (Data([0x80]) + Data(repeating: 0xFF, count: 255)).base64URL
        func jwk(_ d: String, _ p: String, _ q: String) -> String {
            #"{"kty":"RSA","n":"\#(n)","e":"AQAB","d":"\#(d)","p":"\#(p)","q":"\#(q)","qi":"AQ"}"#
        }
        #expect(throws: KeyFormatError.malformed) { try JWK.read(jwk("AQ", "AQ", "AQ")) }
        #expect(throws: KeyFormatError.malformed) { try JWK.read(jwk("AQ", "Ag", "Aw")) }
        let huge = Data(repeating: 0xFF, count: 64 * 1024).base64URL
        let start = Date()
        #expect(throws: KeyFormatError.malformed) { try JWK.read(jwk(huge, huge, huge)) }
        #expect(Date().timeIntervalSince(start) < 1)
    }

    @Test func rsaExponentsThatSignNothingAreRefused() {
        let modulus = Data([0x80]) + Data(repeating: 0xFF, count: 255)
        for exponent in [Data([1]), Data([2]), Data([0x01, 0x00])] {
            let key = SSHPublicKey(algorithm: .rsa, point: Data(), modulus: modulus, exponent: exponent)
            #expect(throws: KeyFormatError.malformed) { try key.checkRSASize() }
        }
        #expect(throws: Never.self) { try SSHPublicKey(algorithm: .rsa, point: Data(), modulus: modulus, exponent: Data([1, 0, 1])).checkRSASize() }
    }

    @Test func aPublicLineKeepsItsComment() throws {
        let made = try sshKeygenKey(type: "ed25519", comment: "laptop key")
        defer { try? FileManager.default.removeItem(at: made.folder) }
        let key = try ImportedKey.read(made.publicLine)
        #expect(!key.hasPrivateKey)
        #expect(key.comment == "laptop key")
        #expect(key.format == .sshPublicLine)
    }

    @Test func thumbprintMatchesRFC7638() throws {
        // The RSA example key of RFC 7638, section 3.1.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
        let text = #"{"kty":"RSA","n":"\#(n)","e":"AQAB"}"#
        let key = try ImportedKey.read(text)
        #expect(JWK.thumbprint(key.sshPublicKey!) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    }
}

@Suite("Key formats: age, PGP and certificates")
struct OtherKeyTests {
    @Test(arguments: [AgeKey.Variant.postQuantum, .x25519])
    func ageRoundTrips(variant: AgeKey.Variant) throws {
        let generated = try ImportedKey.generateAge(variant)
        #expect(generated.publicText.hasPrefix(variant == .postQuantum ? "age1pq1" : "age1"))
        #expect(generated.algorithm == variant.algorithm)
        let secret = try KeySecret(kind: .age, sealedForm: generated.secret!)
        let text = try secret.export(.age, comment: "")
        let back = try ImportedKey.read(text)
        #expect(back.publicText == generated.publicText)
        #expect(try ImportedKey.read(generated.publicText).hasPrivateKey == false)
        // A changed character breaks the checksum.
        var broken = generated.publicText
        broken.removeLast()
        broken += generated.publicText.hasSuffix("q") ? "p" : "q"
        #expect(throws: KeyFormatError.malformed) { try ImportedKey.read(broken) }
    }

    /// The recipient age-keygen 1.3 gives for the identity whose seed is 32 bytes of 0x42.
    @Test func postQuantumRecipientMatchesAgeKeygen() throws {
        let identity = AgeKey.writeSecret(.postQuantum, seed: Data(repeating: 0x42, count: 32))
        let key = try ImportedKey.read("# created: 2026-12-18\n\(identity)\n")
        #expect(key.publicText.hasPrefix("age1pq1vzavuh6y346esvswzkjgwk5z43ugccvgv"))
        #expect(Data(key.publicText.utf8).sha256Hex().lowercased() == "b2da659c4e0591b57136911de6e7d8c814619610249fe43e6a7b69f7fba83857")
    }

    @Test(.enabled(if: FileManager.default.isExecutableFile(atPath: "/opt/homebrew/bin/age-keygen")), arguments: ["-pq=true", "-pq=false"])
    func ageKeygenAgrees(flag: String) throws {
        let identity = try run("/opt/homebrew/bin/age-keygen", [flag])
        let recipient = try run("/opt/homebrew/bin/age-keygen", ["-y"], input: identity)
        #expect(try ImportedKey.read(identity).publicText == recipient.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    @Test func pgpBlockShowsItsFingerprintAndPublicPart() throws {
        // A v4 Ed25519 public key packet and a user ID, built here (no PGP tool on macOS).
        var body = Data([4, 0x5f, 0x00, 0x00, 0x00, 22, 9, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01, 0x01, 0x07, 0x40])
        body += Data(repeating: 0x11, count: 32)
        let secretBody = body + Data([0x00, 0x00, 0xff]) + Data(repeating: 0x22, count: 32)
        let packets = PGPKeyInfo.encodePacket(tag: 5, body: secretBody) + PGPKeyInfo.encodePacket(tag: 13, body: Data("Test <t@example.com>".utf8))
        let armored = PGPKeyInfo.armor(packets, label: PGPKeyInfo.secretLabel)

        let key = try ImportedKey.read(armored)
        #expect(key.kind == .pgp)
        #expect(key.hasPrivateKey)
        #expect(key.comment == "Test <t@example.com>")
        #expect(key.algorithm == "PGP Ed25519")
        let publicKey = try ImportedKey.read(key.publicText)
        #expect(!publicKey.hasPrivateKey)
        #expect(publicKey.fingerprint == key.fingerprint)
        #expect(!key.publicText.contains(String(decoding: Data(repeating: 0x22, count: 4).base64EncodedData(), as: UTF8.self)))
    }

    @Test func aCertificateIsPublicOnly() throws {
        let folder = try temporaryFolder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let keyPath = folder.appendingPathComponent("k.pem").path
        let certificate = try run(openssl, ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", keyPath, "-subj", "/CN=keys.test", "-days", "2"])
        let key = try ImportedKey.read(certificate)
        #expect(key.kind == .certificate)
        #expect(key.comment == "keys.test")
        #expect(!key.hasPrivateKey)
    }
}
