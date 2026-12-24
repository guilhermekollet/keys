import Foundation

/// The sidebar's search: which projects a query finds, best first, and where each was found.
///
/// Text is compared folded (no case, no accents) and cut into words at anything that isn't a
/// letter or a digit, so "traf" finds "Tráfego", and "dot-pag", "dot_pag" and "dot pag" read
/// alike. Every word of the query has to be found. A word counts most in the project's name (the
/// whole word, then its start, then anywhere inside it), less in the names above it, its tags and
/// its summary, and least in what it holds (accesses, links, variables, addresses, context), where
/// only the start of a word counts: "fic" finds no "tráfico" in a note. Secret values are never
/// searched.
enum ProjectSearch {
    /// Where a project was found, when it wasn't by its own name.
    enum Reason: Equatable {
        case path, tags, summary
        case access(String), accessFolder(String), link(String), variable(String), address, context, folder

        var label: String {
            switch self {
            case .path: localized("no projeto acima")
            case .tags: localized("nas etiquetas")
            case .summary: localized("na descrição")
            case .access(let title): localized("acesso \(title)")
            case .accessFolder(let name): localized("pasta \(name)")
            case .link(let title): localized("link \(title)")
            case .variable(let key): localized("variável \(key)")
            case .address: localized("num endereço")
            case .context: localized("no contexto")
            case .folder: localized("na pasta")
            }
        }
    }

    struct Hit: Identifiable {
        let project: Project
        let score: Int
        /// Nil when the name alone found it.
        let reason: Reason?
        var id: Project.ID { project.id }
    }

    /// How a word sits in a piece of text.
    enum Fit: Int, Comparable {
        case inside = 1, start, whole
        static func < (a: Fit, b: Fit) -> Bool { a.rawValue < b.rawValue }
    }

    /// `text` without case or accents.
    static func fold(_ text: String) -> String {
        text.folding(options: [.caseInsensitive, .diacriticInsensitive, .widthInsensitive], locale: Locale(identifier: "en_US_POSIX"))
    }

    /// The words of `text`, folded, cut at anything but letters and digits.
    static func words(_ text: String) -> [String] {
        fold(text).split { !$0.isLetter && !$0.isNumber }.map(String.init)
    }

    /// The best way `word` fits one of `words`; `inside` only when `allowInside`.
    static func fit(_ word: String, in words: [String], allowInside: Bool) -> Fit? {
        var best: Fit?
        for candidate in words {
            let fit: Fit?
            if candidate == word { fit = .whole }
            else if candidate.hasPrefix(word) { fit = .start }
            else if allowInside, word.count >= 2, candidate.contains(word) { fit = .inside }
            else { fit = nil }
            if let fit, fit > (best ?? .inside) || best == nil { best = fit }
            if best == .whole { break }
        }
        return best
    }

    /// A piece of a project to look in: its words, what a fit there is worth, and where it is.
    private struct Field {
        let words: [String]
        let weight: Int
        let allowInside: Bool
        let reason: Reason?
    }

    private static func fields(of project: Project, among projects: [Project]) -> [Field] {
        var fields = [
            Field(words: words(project.name), weight: 100, allowInside: true, reason: nil),
            Field(words: ProjectTree.ancestors(of: project, in: projects).flatMap { words($0.name) }, weight: 40, allowInside: true, reason: .path),
            Field(words: project.tags.flatMap(words), weight: 30, allowInside: false, reason: .tags),
            Field(words: words(project.summary), weight: 15, allowInside: false, reason: .summary),
        ]
        // A thing without a name is said as such, never as an empty "access ".
        let unnamed = localized("Sem nome")
        fields += project.credentials.map { Field(words: words($0.title) + words($0.username), weight: 10, allowInside: false, reason: .access($0.displayTitle.isEmpty ? unnamed : $0.displayTitle)) }
        fields += project.folders.map { Field(words: words($0.name), weight: 10, allowInside: false, reason: .accessFolder($0.displayName)) }
        fields += project.links.map { Field(words: words($0.title), weight: 10, allowInside: false, reason: .link($0.title.isEmpty ? unnamed : $0.title)) }
        fields += project.environments.flatMap(\.variables).map { Field(words: words($0.key), weight: 8, allowInside: false, reason: .variable($0.key)) }
        fields.append(Field(words: (project.credentials.map(\.url) + project.links.map(\.url)).flatMap(words), weight: 6, allowInside: false, reason: .address))
        fields.append(Field(words: words(project.context), weight: 5, allowInside: false, reason: .context))
        fields.append(Field(words: words(project.localPath), weight: 3, allowInside: false, reason: .folder))
        return fields
    }

    /// What a fit is worth in a field: the whole word most, then its start, then inside it.
    private static func points(_ fit: Fit, weight: Int) -> Int {
        switch fit {
        case .whole: weight * 4
        case .start: weight * 3
        case .inside: weight * 1
        }
    }

    /// The projects in use that `query` finds, best first (by name among equals), each with
    /// where it was found. Empty for an empty query.
    static func rank(_ projects: [Project], query: String) -> [Hit] {
        let terms = words(query)
        guard !terms.isEmpty else { return [] }
        let folded = words(query).joined(separator: " ")
        var hits: [Hit] = []
        for project in projects where !project.isArchived {
            let fields = fields(of: project, among: projects)
            var score = 0
            var reasons: [(Reason?, Int)] = []
            var found = true
            for term in terms {
                var best: (points: Int, reason: Reason?)?
                for field in fields {
                    guard let fit = fit(term, in: field.words, allowInside: field.allowInside) else { continue }
                    let value = points(fit, weight: field.weight)
                    if value > (best?.points ?? 0) { best = (value, field.reason) }
                }
                guard let best else { found = false; break }
                score += best.points
                reasons.append((best.reason, best.points))
            }
            guard found else { continue }
            // The name read as a whole: "trafego ia" before a project with both words apart.
            let name = words(project.name).joined(separator: " ")
            if name == folded { score += 500 } else if name.hasPrefix(folded) { score += 200 }
            // The reason shown is where the words weighed least: the name is said only when
            // every word was found there.
            let reason = reasons.allSatisfy { $0.0 == nil } ? nil : reasons.filter { $0.0 != nil }.min { $0.1 < $1.1 }?.0
            hits.append(Hit(project: project, score: score, reason: reason ?? nil))
        }
        return hits.sorted {
            $0.score != $1.score ? $0.score > $1.score : $0.project.name.localizedStandardCompare($1.project.name) == .orderedAscending
        }
    }
}
