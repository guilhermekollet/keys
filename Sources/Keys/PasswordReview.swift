import Foundation

/// A gentle look at the vault's passwords: which are easy to guess, used more than once, or not
/// changed in a long time. It only recommends; nothing is required or blocked. It all runs on the
/// Mac, from what the vault holds.
enum PasswordReview {
    /// Why a password is worth changing, the most pressing first.
    enum Concern: Comparable, Hashable {
        /// Seen in public breaches this many times (only once breach checks are on).
        case breached(Int)
        case reused, weak, old

        var label: String {
            switch self {
            case .breached(let times): localized("Apareceu em \(times) vazamentos")
            case .reused: localized("Repetida em outro acesso")
            case .weak: localized("Senha fraca")
            case .old: localized("Sem troca há mais de 2 anos")
            }
        }
    }

    /// An access with something worth a look, and the project it's in.
    struct Finding: Identifiable {
        let project: Project
        let credential: Credential
        let concerns: [Concern]
        /// For a reused password, the other accesses that have it.
        var sameAs: [String] = []
        var id: Credential.ID { credential.id }
    }

    /// How many accesses have each concern, for the start page.
    struct Counts: Equatable {
        var breached = 0, weak = 0, reused = 0, old = 0
        var total: Int { breached + weak + reused + old }
    }

    /// After this long without a change, a password is suggested for a change.
    static let maximumAge: TimeInterval = 2 * 365 * 24 * 3600

    /// The accesses in projects in use with something worth a look, the most pressing first.
    static func review(_ projects: [Project], now: Date = Date(), breaches: Bool = Preferences.checkBreaches) -> [Finding] {
        let active = projects.filter { !$0.isArchived }
        var holders: [String: [Credential]] = [:]
        for credential in active.flatMap(\.credentials) where !credential.password.isEmpty {
            holders[credential.password, default: []].append(credential)
        }
        var findings: [Finding] = []
        for project in active {
            for credential in project.credentials where !credential.password.isEmpty {
                var concerns: [Concern] = []
                if breaches, let times = credential.breachCount, times > 0 { concerns.append(.breached(times)) }
                let others = holders[credential.password, default: []].filter { $0.id != credential.id }
                if !others.isEmpty { concerns.append(.reused) }
                if isWeak(credential.password) { concerns.append(.weak) }
                if now.timeIntervalSince(credential.passwordDate) > maximumAge { concerns.append(.old) }
                if !concerns.isEmpty {
                    let names = others.map { $0.displayTitle.isEmpty ? localized("Sem nome") : $0.displayTitle }
                    findings.append(Finding(project: project, credential: credential, concerns: concerns, sameAs: names))
                }
            }
        }
        return findings.sorted { ($0.concerns.first ?? .old, $0.credential.displayTitle) < ($1.concerns.first ?? .old, $1.credential.displayTitle) }
    }

    static func counts(_ findings: [Finding]) -> Counts {
        var counts = Counts()
        for finding in findings {
            if case .breached? = finding.concerns.first { counts.breached += 1 }
            if finding.concerns.contains(.weak) { counts.weak += 1 }
            if finding.concerns.contains(.reused) { counts.reused += 1 }
            if finding.concerns.contains(.old) { counts.old += 1 }
        }
        return counts
    }

    /// Whether `password` is easy to guess: short, of one kind of character, a run or a repeat
    /// ("123456", "aaaaaa", "qwerty"), or among the most common ones, whatever their case and
    /// digits at the end ("Senha2024").
    static func isWeak(_ password: String) -> Bool {
        let characters = Array(password)
        guard !characters.isEmpty else { return false }
        if characters.count < 10 { return true }
        let kinds = [
            characters.contains(where: \.isLowercase),
            characters.contains(where: \.isUppercase),
            characters.contains(where: \.isNumber),
            characters.contains { !$0.isLetter && !$0.isNumber },
        ].filter { $0 }.count
        if kinds < 2 && characters.count < 16 { return true }
        if Set(characters).count <= 3 { return true }
        let lowered = password.lowercased()
        if isRun(lowered) { return true }
        // A common word with numbers or symbols around it: "Senha@2024", "admin123!".
        let core = lowered.trimmingCharacters(in: CharacterSet.decimalDigits.union(.punctuationCharacters).union(.symbols))
        if common.contains(core) || common.contains(lowered) { return true }
        return false
    }

    /// Whether `text` is mostly one run along the keyboard or the alphabet and digits.
    private static func isRun(_ text: String) -> Bool {
        let runs = ["0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm", "1qaz2wsx", "qazwsx"]
        // The run makes up most of the password once a common pattern is stripped.
        for run in runs {
            for length in stride(from: min(run.count, text.count), through: 6, by: -1) {
                for start in 0...(run.count - length) {
                    let piece = String(Array(run)[start..<(start + length)])
                    if text.contains(piece), piece.count * 10 >= text.count * 7 { return true }
                }
            }
        }
        return false
    }

    /// Passwords people pick most, in English and Portuguese, compared in lower case.
    static let common: Set<String> = [
        "password", "passw0rd", "senha", "minhasenha", "123456", "12345678", "123456789", "1234567890",
        "qwerty", "qwerty123", "abc123", "admin", "administrator", "root", "letmein", "welcome", "bemvindo",
        "iloveyou", "teamo", "monkey", "dragon", "football", "futebol", "baseball", "master", "sunshine",
        "princess", "login", "trustno1", "changeme", "mudar", "mudarsenha", "trocar", "default", "secret",
        "segredo", "brasil", "flamengo", "corinthians", "palmeiras", "saopaulo", "vasco", "gremio",
        "internacional", "cruzeiro", "santos", "botafogo", "fluminense", "jesus", "deus", "familia",
        "amor", "teste", "test", "guest", "user", "usuario", "senha123", "admin123", "password1",
        "superman", "batman", "starwars", "pokemon", "matrix", "shadow", "michael", "jordan", "charlie",
        "computer", "internet", "access", "master123", "qazwsx", "zaq12wsx", "aaaaaa", "111111",
        "000000", "654321", "123123", "121212", "abcdef", "abcd1234", "1q2w3e4r", "1q2w3e", "q1w2e3r4",
    ]
}

extension PasswordReview.Finding {
    /// Why it's worth a look, in a few words: "Seen in 12 breaches", "Same as Supabase", "Weak
    /// password · Not changed in over 2 years".
    var reason: String {
        concerns.map { concern in
            if concern == .reused, let first = sameAs.first {
                return sameAs.count == 1 ? localized("Igual a \(first)") : localized("Igual a \(first) e mais \(sameAs.count - 1)")
            }
            return concern.label
        }
        .joined(separator: " · ")
    }
}

extension Credential {
    /// When the password was last set: its own date, or, in vaults from before that was kept,
    /// when the access was last edited.
    var passwordDate: Date { passwordChangedAt ?? updatedAt }
}
