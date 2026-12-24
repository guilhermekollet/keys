import CryptoKit
import Foundation

/// Checks passwords against Have I Been Pwned's list of passwords seen in breaches, without the
/// password leaving the Mac: its SHA-1 is computed here and only the first five characters of that
/// hash are sent (k-anonymity). The service answers with every hash ending it knows under that
/// prefix (padded to hundreds, so the answer's size says nothing either), and the match is made
/// here. On by default, and can be turned off in Settings: with the sites' icons (see SiteIcon), it
/// is all in the app that reaches the network.
/// https://haveibeenpwned.com/API/v3#PwnedPasswords
enum BreachCheck {
    /// A password's SHA-1, in upper-case hex, cut where the service wants it: the five characters
    /// sent, and the rest kept here.
    static func hashParts(_ password: String) -> (prefix: String, suffix: String) {
        let digest = Insecure.SHA1.hash(data: Data(password.utf8))
        let hex = digest.map { String(format: "%02X", $0) }.joined()
        return (String(hex.prefix(5)), String(hex.dropFirst(5)))
    }

    /// How many times `suffix` was seen, from a range answer ("SUFFIX:COUNT" lines). Padding
    /// lines, with a count of 0, count as not seen.
    static func count(of suffix: String, in body: String) -> Int {
        for line in body.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":")
            guard parts.count == 2, parts[0].uppercased() == suffix else { continue }
            return Int(parts[1].trimmingCharacters(in: .whitespaces)) ?? 0
        }
        return 0
    }

    /// Fetches the hash endings under a five-character prefix.
    protocol Fetcher: Sendable {
        func range(_ prefix: String) async throws -> String
    }

    /// The real service, asked over an ephemeral session so nothing is cached on disk, with
    /// padding on, and a plain app name as the user agent (nothing about the person).
    struct Service: Fetcher {
        func range(_ prefix: String) async throws -> String {
            guard prefix.count == 5, let url = URL(string: "https://api.pwnedpasswords.com/range/\(prefix)") else {
                throw URLError(.badURL)
            }
            var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            request.setValue("true", forHTTPHeaderField: "Add-Padding")
            request.setValue("Keys-macOS", forHTTPHeaderField: "User-Agent")
            let session = URLSession(configuration: .ephemeral)
            defer { session.finishTasksAndInvalidate() }
            let (data, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
            return String(decoding: data, as: UTF8.self)
        }
    }

    /// How many times each password was seen, asking once per prefix however many passwords share it.
    static func counts(for passwords: Set<String>, using fetcher: Fetcher) async throws -> [String: Int] {
        var byPrefix: [String: [(password: String, suffix: String)]] = [:]
        for password in passwords where !password.isEmpty {
            let parts = hashParts(password)
            byPrefix[parts.prefix, default: []].append((password, parts.suffix))
        }
        var result: [String: Int] = [:]
        for (prefix, entries) in byPrefix {
            let body = try await fetcher.range(prefix)
            for entry in entries { result[entry.password] = count(of: entry.suffix, in: body) }
        }
        return result
    }

    /// After this long, a password is checked again: breaches keep being added.
    static let recheckAfter: TimeInterval = 7 * 24 * 3600

    /// Whether `credential` should be checked now.
    static func isDue(_ credential: Credential, now: Date = Date()) -> Bool {
        guard !credential.password.isEmpty else { return false }
        guard let checked = credential.breachCheckedAt else { return true }
        return now.timeIntervalSince(checked) > recheckAfter
    }

    /// `projects` with the counts written into the accesses whose password is still the one
    /// checked; an access changed meanwhile waits for the next check.
    static func applying(_ counts: [String: Int], at date: Date, to projects: [Project]) -> [Project] {
        projects.map { project in
            var project = project
            for index in project.credentials.indices {
                let password = project.credentials[index].password
                guard let count = counts[password] else { continue }
                project.credentials[index].breachCount = count
                project.credentials[index].breachCheckedAt = date
            }
            return project
        }
    }
}
