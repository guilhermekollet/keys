import CryptoKit
import Foundation

/// Reads `known_hosts` files, to name the host a session-bind's host key belongs to and to find
/// a host's keys when one is added to a key's rules. Understood: plain, wildcard and hashed
/// names, `[host]:port`, and `@cert-authority` lines (for adding a host); `@revoked` is skipped.
public enum KnownHosts {
    /// One line: its names (or hashed names) and its key.
    struct Entry {
        let patterns: [String]
        let key: SSHPublicKey
        /// An `@cert-authority` line: the key signs the hosts' certificates.
        var isAuthority = false
    }

    static func entries(in text: String) -> [Entry] {
        text.split(whereSeparator: \.isNewline).compactMap { raw in
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { return nil }
            var fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            var isAuthority = false
            if fields.first?.hasPrefix("@") == true {
                guard fields.first == "@cert-authority" else { return nil }
                isAuthority = true
                fields.removeFirst()
            }
            guard fields.count >= 3, let blob = Data(base64Encoded: fields[2]),
                  let key = try? SSHPublicKey(blob: blob), key.algorithm.sshName == fields[1] else { return nil }
            return Entry(patterns: fields[0].split(separator: ",").map(String.init), key: key, isAuthority: isAuthority)
        }
    }

    /// The names `hostKey` is known by. Hashed entries are named only when one of `hints` (the
    /// names on the `ssh` command line, say) hashes to them; a hint is never taken on its own.
    public static func names(for hostKey: SSHPublicKey, in text: String, hints: [String] = []) -> [String] {
        var names: [String] = []
        for entry in entries(in: text) where entry.key == hostKey && !entry.isAuthority {
            for pattern in entry.patterns where !pattern.hasPrefix("!") {
                if pattern.hasPrefix("|1|") {
                    names += hints.filter { matches(hashed: pattern, name: $0) }
                } else if !pattern.contains("*"), !pattern.contains("?") {
                    names.append(pattern)
                }
            }
        }
        var seen = Set<String>()
        return names.map(displayName).filter { seen.insert($0).inserted }
    }

    /// The keys known for `host` (a name, `host:port` or `[host]:port`), and the authorities
    /// trusted to certify it.
    public static func keys(for host: String, in text: String) -> [SSHPublicKey] {
        let name = lookupName(host)
        var keys: [SSHPublicKey] = []
        for entry in entries(in: text) where entry.patterns.contains(where: { matches(pattern: $0, name: name) })
            && !entry.patterns.contains(where: { $0.hasPrefix("!") && matches(pattern: String($0.dropFirst()), name: name) }) {
            if !keys.contains(entry.key) { keys.append(entry.key) }
        }
        return keys
    }

    /// How `ssh` writes a name in `known_hosts`: as is on port 22, `[host]:port` otherwise.
    static func lookupName(_ host: String) -> String {
        let trimmed = host.trimmingCharacters(in: .whitespaces).lowercased()
        if trimmed.hasPrefix("[") { return trimmed }
        let parts = trimmed.split(separator: ":")
        if parts.count == 2, let port = Int(parts[1]) {
            return port == 22 ? String(parts[0]) : "[\(parts[0])]:\(port)"
        }
        return trimmed
    }

    static func displayName(_ pattern: String) -> String {
        if pattern.hasPrefix("["), pattern.hasSuffix("]:22") { return String(pattern.dropFirst().dropLast(4)) }
        if pattern.hasPrefix("["), let close = pattern.firstIndex(of: "]") {
            return String(pattern[pattern.index(after: pattern.startIndex) ..< close]) + String(pattern[pattern.index(after: close)...])
        }
        return pattern
    }

    static func matches(pattern: String, name: String) -> Bool {
        if pattern.hasPrefix("|1|") { return matches(hashed: pattern, name: name) }
        // A few wildcards at most, so a crafted line can't make matching take forever.
        guard pattern.count(where: { $0 == "*" }) <= 4 else { return false }
        return glob(Array(pattern.lowercased()), Array(name))
    }

    /// `ssh_config`'s patterns: `*` for any run of characters, `?` for one.
    static func glob(_ pattern: [Character], _ name: [Character]) -> Bool {
        guard let first = pattern.first else { return name.isEmpty }
        if first == "*" {
            return (0 ... name.count).contains { glob(Array(pattern.dropFirst()), Array(name.dropFirst($0))) }
        }
        guard let character = name.first, first == "?" || first == character else { return false }
        return glob(Array(pattern.dropFirst()), Array(name.dropFirst()))
    }

    /// `|1|salt|hash`: HMAC-SHA1 of the name under the salt, both base64.
    static func matches(hashed pattern: String, name: String) -> Bool {
        let parts = pattern.split(separator: "|", omittingEmptySubsequences: false)
        guard parts.count == 4, let salt = Data(base64Encoded: String(parts[2])), let hash = Data(base64Encoded: String(parts[3])) else { return false }
        let code = HMAC<Insecure.SHA1>.authenticationCode(for: Data(lookupName(name).utf8), using: SymmetricKey(data: salt))
        return Data(code) == hash
    }
}
