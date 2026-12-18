import CommonCrypto
import CryptoKit
import Foundation
import Security

/// OpenSSH's own private key file, "openssh-key-v1" (PROTOCOL.key in OpenSSH), the format
/// `ssh-keygen` writes. Read with or without a passphrase; written with aes256-ctr and
/// `bcrypt_pbkdf` when there is a passphrase, as `ssh-keygen` does.
public enum OpenSSHKeyFile {
    static let label = "OPENSSH PRIVATE KEY"
    static let magic = Data("openssh-key-v1\0".utf8)
    /// The rounds Keys writes with: OpenSSH's default is 16, and a little more costs little.
    public static let defaultRounds = 24

    /// Whether `text` is such a file.
    public static func matches(_ text: String) -> Bool {
        text.contains("-----BEGIN \(label)-----")
    }

    /// Whether the file needs a passphrase, without trying one.
    public static func isEncrypted(_ text: String) throws -> Bool {
        let (cipher, _, _, _, _) = try envelope(text)
        return cipher != "none"
    }

    private static func envelope(_ text: String) throws -> (cipher: String, kdf: String, kdfOptions: Data, publicBlob: Data, sealed: WireReader) {
        guard let block = try PEMBlock.all(in: text).first(where: { $0.label == label }) else { throw KeyFormatError.malformed }
        var reader = WireReader(block.body)
        guard try reader.take(magic.count) == magic else { throw KeyFormatError.malformed }
        let cipher = try reader.text()
        let kdf = try reader.text()
        let kdfOptions = try reader.string()
        guard try reader.uint32() == 1 else { throw KeyFormatError.unsupported("several keys in one file") }
        let publicBlob = try reader.string()
        return (cipher, kdf, kdfOptions, publicBlob, reader)
    }

    /// The key and its comment. Throws `passphraseRequired` when the file has one and none was
    /// given, and `wrongPassphrase` when the one given doesn't open it.
    public static func read(_ text: String, passphrase: String? = nil) throws -> (key: SSHPrivateKey, comment: String) {
        let (cipherName, kdf, kdfOptions, publicBlob, envelopeReader) = try envelope(text)
        var reader = envelopeReader
        let expected = try SSHPublicKey(blob: publicBlob)
        var section = try reader.string()
        let cipher = try Cipher(name: cipherName)

        if cipher != .none {
            guard kdf == "bcrypt" else { throw KeyFormatError.unsupported(kdf) }
            guard let passphrase, !passphrase.isEmpty else { throw KeyFormatError.passphraseRequired }
            var options = WireReader(kdfOptions)
            let salt = try options.string()
            let rounds = Int(try options.uint32())
            guard options.isAtEnd else { throw KeyFormatError.malformed }
            let material = try BCryptPBKDF.derive(passphrase: Data(passphrase.utf8), salt: salt, rounds: rounds, count: cipher.keySize + cipher.ivSize)
            let key = material.prefix(cipher.keySize)
            let iv = material.suffix(cipher.ivSize)
            if cipher == .aes256GCM {
                let tag = try reader.take(16)
                do {
                    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: section, tag: tag)
                    section = try AES.GCM.open(box, using: SymmetricKey(data: key))
                } catch {
                    throw KeyFormatError.wrongPassphrase
                }
            } else {
                guard section.count % 16 == 0 else { throw KeyFormatError.malformed }
                section = try cipher.crypt(section, key: key, iv: iv, encrypt: false)
            }
        } else {
            guard kdf == "none", kdfOptions.isEmpty else { throw KeyFormatError.malformed }
            guard section.count % 8 == 0 else { throw KeyFormatError.malformed }
        }
        guard reader.isAtEnd else { throw KeyFormatError.malformed }

        var inner = WireReader(section)
        let check1 = try inner.uint32()
        let check2 = try inner.uint32()
        // Matching check words are how a wrong passphrase shows itself with AES-CTR and CBC.
        guard check1 == check2 else { throw cipher == .none ? KeyFormatError.malformed : KeyFormatError.wrongPassphrase }
        let key = try SSHPrivateKey.read(openSSHFields: &inner)
        let comment = try inner.text()
        // Padding: 1, 2, 3… shorter than a block (16 bytes at most for the ciphers read here).
        var expectedPad = 1
        while !inner.isAtEnd {
            guard expectedPad <= 16, try inner.byte() == UInt8(expectedPad) else { throw KeyFormatError.malformed }
            expectedPad += 1
        }
        guard key.publicKey == expected else { throw KeyFormatError.mismatchedPair }
        return (key, comment)
    }

    /// The file for `key`, encrypted with `passphrase` when there is one.
    public static func write(_ key: SSHPrivateKey, comment: String, passphrase: String? = nil, rounds: Int = defaultRounds) throws -> String {
        let cipher: Cipher = (passphrase?.isEmpty ?? true) ? .none : .aes256CTR
        var check = Data(count: 4)
        _ = check.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 4, $0.baseAddress!) }

        var inner = WireWriter()
        inner.raw(check)
        inner.raw(check)
        inner.raw(key.openSSHFields)
        inner.text(comment)
        var pad: UInt8 = 1
        while inner.data.count % cipher.blockSize != 0 {
            inner.byte(pad)
            pad += 1
        }

        var writer = WireWriter()
        writer.raw(magic)
        writer.text(cipher.name)
        if let passphrase, cipher != .none {
            var salt = Data(count: 16)
            _ = salt.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
            var options = WireWriter()
            options.string(salt)
            options.uint32(UInt32(rounds))
            writer.text("bcrypt")
            writer.string(options.data)
            writer.uint32(1)
            writer.string(key.publicKey.blob)
            let material = try BCryptPBKDF.derive(passphrase: Data(passphrase.utf8), salt: salt, rounds: rounds, count: cipher.keySize + cipher.ivSize)
            writer.string(try cipher.crypt(inner.data, key: material.prefix(cipher.keySize), iv: material.suffix(cipher.ivSize), encrypt: true))
        } else {
            writer.text("none")
            writer.string(Data())
            writer.uint32(1)
            writer.string(key.publicKey.blob)
            writer.string(inner.data)
        }
        return PEMBlock(label: label, headers: [], body: writer.data).armored(lineLength: 70)
    }

    /// The ciphers OpenSSH may have used. chacha20-poly1305 is refused: OpenSSH's construction
    /// of it isn't one CryptoKit has, and `ssh-keygen` can convert such a file.
    enum Cipher: Equatable {
        case none
        case aesCTR(keySize: Int)
        case aesCBC(keySize: Int)
        case aes256GCM

        static let aes256CTR = Cipher.aesCTR(keySize: 32)

        init(name: String) throws {
            switch name {
            case "none": self = .none
            case "aes128-ctr": self = .aesCTR(keySize: 16)
            case "aes192-ctr": self = .aesCTR(keySize: 24)
            case "aes256-ctr": self = .aesCTR(keySize: 32)
            case "aes128-cbc": self = .aesCBC(keySize: 16)
            case "aes192-cbc": self = .aesCBC(keySize: 24)
            case "aes256-cbc": self = .aesCBC(keySize: 32)
            case "aes256-gcm@openssh.com": self = .aes256GCM
            default: throw KeyFormatError.unsupported(name)
            }
        }

        var name: String {
            switch self {
            case .none: "none"
            case let .aesCTR(size): "aes\(size * 8)-ctr"
            case let .aesCBC(size): "aes\(size * 8)-cbc"
            case .aes256GCM: "aes256-gcm@openssh.com"
            }
        }

        var keySize: Int {
            switch self {
            case .none: 0
            case let .aesCTR(size), let .aesCBC(size): size
            case .aes256GCM: 32
            }
        }

        var ivSize: Int {
            switch self {
            case .none: 0
            case .aes256GCM: 12
            default: 16
            }
        }

        var blockSize: Int { self == .none ? 8 : 16 }

        /// AES in CTR or CBC mode, without padding: the format pads itself.
        func crypt(_ data: Data, key: Data, iv: Data, encrypt: Bool) throws -> Data {
            let mode: CCMode
            switch self {
            case .aesCTR: mode = CCMode(kCCModeCTR)
            case .aesCBC: mode = CCMode(kCCModeCBC)
            default: throw KeyFormatError.malformed
            }
            var cryptor: CCCryptorRef?
            var status = key.withUnsafeBytes { keyBytes in
                iv.withUnsafeBytes { ivBytes in
                    CCCryptorCreateWithMode(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), mode, CCAlgorithm(kCCAlgorithmAES), CCPadding(ccNoPadding),
                        ivBytes.baseAddress, keyBytes.baseAddress, key.count, nil, 0, 0,
                        0, &cryptor
                    )
                }
            }
            guard status == kCCSuccess, let cryptor else { throw KeyFormatError.malformed }
            defer { CCCryptorRelease(cryptor) }
            var output = Data(count: data.count)
            var moved = 0
            status = data.withUnsafeBytes { input in
                output.withUnsafeMutableBytes { out in
                    CCCryptorUpdate(cryptor, input.baseAddress, data.count, out.baseAddress, data.count, &moved)
                }
            }
            guard status == kCCSuccess, moved == data.count else { throw KeyFormatError.malformed }
            return output
        }
    }
}
