import Foundation

/// Everything in the vault, encoded to JSON and encrypted as a whole (see VaultFile).
struct VaultContents: Codable, Equatable {
    var projects: [Project] = []
    /// The keyring holding these projects' private keys (see Keyring); nil until the first one.
    var keyring: KeyringBinding?

    /// Whether earlier versions of the app could open these contents without losing anything:
    /// they would drop the keys, so a vault with keys is saved as version 2, which they refuse.
    var needsVersion2: Bool {
        keyring != nil || projects.contains { !$0.keys.isEmpty }
    }
}

/// Which keyring a vault uses: its id and a hash of its sealed secrets key. Both sit in the
/// keyring file in the clear, so anyone who can write to the folder could copy the id into a
/// keyring of their own, sealed for this Mac's public key with a secrets key they know; the hash,
/// kept inside the encrypted vault, is what tells that keyring apart from this one.
struct KeyringBinding: Codable, Equatable {
    var id: UUID
    var commitment: Data
}

/// A project and everything needed to pick it up again months later: what it is, how it runs,
/// its environment variables and the accesses that go with it.
struct Project: Codable, Identifiable, Hashable {
    var id = UUID()
    var name: String
    var symbol = "shippingbox"
    /// A picture shown instead of the symbol: a site's icon or one the person picked.
    var image: IconImage?
    /// One line on what the project is.
    var summary = ""
    var tags: [String] = []
    /// Free text, in Markdown: how to run it, how it's deployed, decisions, who to ask.
    var context = ""
    /// Where the code is on this Mac.
    var localPath = ""
    var links: [ProjectLink] = []
    var environments: [EnvironmentSet] = [EnvironmentSet(name: "development")]
    var credentials: [Credential] = []
    /// What its accesses are grouped in, if the person made any (see CredentialFolder).
    var folders: [CredentialFolder] = []
    /// SSH keys, age and PGP keys, certificates (see KeyItem).
    var keys: [KeyItem] = []
    var createdAt = Date()
    var updatedAt = Date()
    /// The project this one belongs to, such as a company and its products; nil at the top level.
    var parentID: Project.ID?
    /// When the project was archived: kept, but out of the way. It leaves the sidebar, searches and
    /// the menu bar, and shows only in Settings › Archived. Nil while it's in use.
    var archivedAt: Date?
    /// The color of the project's symbol, to tell projects apart at a glance.
    var tint = Tint.lavender
    /// How its icon is drawn: in thin lines, in bold lines, or filled.
    var iconStyle = IconStyle.line
    /// Where it sits among the projects beside it, once they were put in an order by dragging;
    /// nil keeps it after those, by name.
    var position: Double?

    var isArchived: Bool { archivedAt != nil }

    /// Soft tones that sit well on the background, dark or light; lavender, the default, comes first.
    enum Tint: String, Codable, CaseIterable, Identifiable {
        case lavender, sky, mint, lime, amber, coral, rose, slate
        var id: Self { self }
    }

    /// Line, the default, comes first.
    enum IconStyle: String, Codable, CaseIterable, Identifiable {
        case line, bold, filled
        var id: Self { self }
    }
}

/// A one-time code that gets back into an account when its usual way in is lost, and when it
/// was used, if it was: a used code doesn't work again.
struct RecoveryCode: Codable, Identifiable, Hashable {
    var id = UUID()
    var code: String
    var usedAt: Date?

    var isUsed: Bool { usedAt != nil }

    /// The codes in `text` as services show them: one per line (or separated by commas or
    /// spaces), each maybe numbered ("1.", "2)", "#3") or bulleted, in order, repeats left out.
    static func parse(_ text: String) -> [String] {
        var codes: [String] = []
        let pieces = text.components(separatedBy: CharacterSet(charactersIn: "\n\r,;\t"))
        for piece in pieces {
            var line = piece.trimmingCharacters(in: .whitespaces)
            // Numbering or a bullet before the code.
            if let range = line.range(of: #"^(#\d{1,3}[.):]?|\d{1,3}[.):]|[-•*·])\s*"#, options: .regularExpression) {
                line.removeSubrange(range)
            }
            // Several codes on one line, separated by spaces.
            for word in line.split(whereSeparator: \.isWhitespace) {
                let code = String(word)
                if !code.isEmpty, !codes.contains(code) { codes.append(code) }
            }
        }
        return codes
    }
}

struct ProjectLink: Codable, Identifiable, Hashable {
    var id = UUID()
    var title = ""
    var url = ""
}

/// One set of environment variables: development, staging, production…
struct EnvironmentSet: Codable, Identifiable, Hashable {
    var id = UUID()
    var name: String
    var variables: [Variable] = []
}

struct Variable: Codable, Identifiable, Hashable {
    var id = UUID()
    var key = ""
    var value = ""
    /// Secret values are hidden on screen and copied as concealed, so clipboard managers skip them.
    var isSecret = false

    /// Whether a variable called `key` most likely holds a secret, for variables that arrive by import.
    static func looksSecret(_ key: String) -> Bool {
        let key = key.uppercased()
        return ["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PASS", "KEY", "PRIVATE", "CREDENTIAL", "AUTH", "DSN", "DATABASE_URL"]
            .contains { key.contains($0) }
    }
}

/// An access: a login, a database, a server, an API key.
struct Credential: Codable, Identifiable, Hashable {
    var id = UUID()
    var kind = Kind.website
    var title = ""
    var url = ""
    var username = ""
    var password = ""
    var notes = ""
    /// The icon picked for this access; without one it shows its kind's.
    var symbol: String?
    /// A picture shown instead of the icon: the site's own or one the person picked.
    var image: IconImage?
    var updatedAt = Date()
    /// When it last moved to another project, so merging a backup knows which place is current.
    /// Nil while it's where it was created.
    var movedAt: Date?
    /// One-time codes to get back into the account, in the order the service gave them.
    var recoveryCodes: [RecoveryCode] = []
    /// When the password was last set, for the password review; nil in vaults from before it was
    /// kept (see `passwordDate`).
    var passwordChangedAt: Date?
    /// How many times this password was seen in public breaches, and when that was checked (see
    /// BreachCheck); nil until checked, and cleared when the password changes.
    var breachCount: Int?
    var breachCheckedAt: Date?
    /// The folder of its project it is in; nil in none (see `Project.folder(of:)`).
    var folderID: CredentialFolder.ID?

    enum Kind: String, Codable, CaseIterable, Identifiable {
        case website, database, server, apiKey, email, other
        var id: String { rawValue }
    }

    /// The title, or the address when there is none.
    var displayTitle: String {
        if !title.isEmpty { return title }
        return URL(string: url)?.host() ?? url
    }

    /// Nothing typed in it yet: a new access closed like this isn't kept.
    var isEmpty: Bool {
        title.isEmpty && url.isEmpty && username.isEmpty && password.isEmpty && notes.isEmpty && recoveryCodes.isEmpty
    }

    /// The icon shown for this access when it has no picture.
    var displaySymbol: String { symbol ?? kind.symbol }

    /// A line the access's panel shows when read: what it holds there, and whether that is secret.
    enum Field: String, CaseIterable {
        case username, password, url
    }

    /// The lines worth showing when reading, in order: those with something in them.
    var readFields: [Field] {
        Field.allCases.filter { value(of: $0).isEmpty == false }
    }

    func value(of field: Field) -> String {
        switch field {
        case .username: username
        case .password: password
        case .url: url
        }
    }
}

extension EnvironmentSet {
    /// Adds `entries` (from a .env file) to the set: a key it already has takes the new value, a
    /// new key is added at the end, marked secret when its name suggests one. When a file repeats
    /// a key, the last value wins, as dotenv loaders do.
    @discardableResult
    mutating func merge(_ entries: [DotEnv.Entry]) -> (added: Int, updated: Int) {
        var added = 0
        var updated = 0
        for entry in entries {
            if let index = variables.firstIndex(where: { $0.key == entry.key }) {
                if variables[index].value != entry.value {
                    variables[index].value = entry.value
                    updated += 1
                }
            } else {
                variables.append(Variable(key: entry.key, value: entry.value, isSecret: Variable.looksSecret(entry.key)))
                added += 1
            }
        }
        return (added, updated)
    }

    /// Makes the set what `entries` (an edited .env file) say, in their order: a key it already had
    /// keeps its variable (and whether it's secret) with the new value, a new key is added and
    /// marked secret when its name suggests one, and a key no longer there is removed. When the
    /// text repeats a key, the last value wins, as dotenv loaders do. Variables still without a
    /// name aren't in the text, so they stay, at the end.
    @discardableResult
    mutating func replaceVariables(with entries: [DotEnv.Entry]) -> (added: Int, updated: Int, removed: Int) {
        var order: [String] = []
        var values: [String: String] = [:]
        for entry in entries {
            if values[entry.key] == nil { order.append(entry.key) }
            values[entry.key] = entry.value
        }
        var added = 0
        var updated = 0
        var result: [Variable] = order.map { key in
            let value = values[key] ?? ""
            if var variable = variables.first(where: { $0.key == key }) {
                if variable.value != value {
                    variable.value = value
                    updated += 1
                }
                return variable
            }
            added += 1
            return Variable(key: key, value: value, isSecret: Variable.looksSecret(key))
        }
        let named = variables.filter { !$0.key.isEmpty }
        let removed = named.filter { values[$0.key] == nil }.count
        result += variables.filter { $0.key.isEmpty }
        variables = result
        return (added, updated, removed)
    }

    var dotEnv: String {
        DotEnv.format(variables.filter { !$0.key.isEmpty }.map { DotEnv.Entry(key: $0.key, value: $0.value) })
    }
}

// MARK: Tree

/// Projects inside projects: a company and its products, a product and its services. Every
/// question about the tree goes through here, so a parent that no longer exists, or a loop the
/// vault somehow ended up with, never hides a project: it is simply shown at the top level.
enum ProjectTree {
    /// The projects directly inside `parent`, in their order; `nil` gives the top level.
    static func children(of parent: Project.ID?, in projects: [Project]) -> [Project] {
        projects
            // A project in a loop is shown at the top level only, so walking down the tree always ends.
            .filter { parent == nil ? isTopLevel($0, in: projects) : $0.parentID == parent && !isTopLevel($0, in: projects) }
            .sorted(by: inOrder)
    }

    /// The order of projects side by side: those put in order by dragging first, by their
    /// position; the rest after them, by name.
    static func inOrder(_ a: Project, _ b: Project) -> Bool {
        switch (a.position, b.position) {
        case let (x?, y?) where x != y: x < y
        case (_?, nil): true
        case (nil, _?): false
        default: a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
    }

    /// A line of the sidebar's tree: the project, how deep it is, and the list it is in (the
    /// parent whose subprojects it is among; nil for the top of the sidebar).
    struct Row: Identifiable, Equatable {
        let project: Project
        let depth: Int
        let group: Project.ID?
        let hasChildren: Bool
        var id: Project.ID { project.id }
    }

    /// The sidebar's lines from the top: projects in use, each followed by its subprojects when
    /// it is in `unfolded`.
    static func visibleRows(unfolded: Set<Project.ID>, in projects: [Project]) -> [Row] {
        var rows: [Row] = []
        func walk(_ project: Project, depth: Int, group: Project.ID?) {
            let children = children(of: project.id, in: projects).filter { !$0.isArchived }
            rows.append(Row(project: project, depth: depth, group: group, hasChildren: !children.isEmpty))
            guard unfolded.contains(project.id) else { return }
            children.forEach { walk($0, depth: depth + 1, group: project.id) }
        }
        roots(archived: false, in: projects).forEach { walk($0, depth: 0, group: nil) }
        return rows
    }

    /// `projects` after the line at `source` of `rows` is dropped before the line at
    /// `destination` (or at the end). It moves only among the projects of its own list, to the
    /// place among them nearest the drop; its subprojects go with it. Those projects are given
    /// positions in their new order, so it lasts.
    static func moving(_ source: Int, to destination: Int, in rows: [Row], projects: [Project]) -> [Project] {
        guard rows.indices.contains(source) else { return projects }
        let moved = rows[source]
        var siblings = rows.filter { $0.group == moved.group }.map(\.id)
        let slot = rows.prefix(max(0, min(destination, rows.count))).filter { $0.group == moved.group && $0.id != moved.id }.count
        siblings.removeAll { $0 == moved.id }
        siblings.insert(moved.id, at: min(slot, siblings.count))
        var projects = projects
        for (index, id) in siblings.enumerated() {
            if let i = projects.firstIndex(where: { $0.id == id }) { projects[i].position = Double(index) }
        }
        return projects
    }

    /// Whether `project` is shown at the top level: it has no parent, its parent is gone, or
    /// following the parents goes round in a loop.
    static func isTopLevel(_ project: Project, in projects: [Project]) -> Bool {
        guard let parentID = project.parentID, projects.contains(where: { $0.id == parentID }) else { return true }
        return ancestors(of: project, in: projects).isEmpty
    }

    /// The projects above `project`, from the top level down to its parent. Empty for a project
    /// at the top level, and when its parents go round in a loop.
    static func ancestors(of project: Project, in projects: [Project]) -> [Project] {
        var chain: [Project] = []
        var seen: Set<Project.ID> = [project.id]
        var next = project.parentID
        while let id = next {
            guard let parent = projects.first(where: { $0.id == id }) else { break }
            guard seen.insert(parent.id).inserted else { return [] }
            chain.insert(parent, at: 0)
            next = parent.parentID
        }
        return chain
    }

    /// Every project inside `id`, at any depth.
    static func descendantIDs(of id: Project.ID, in projects: [Project]) -> Set<Project.ID> {
        var found: Set<Project.ID> = []
        var queue = [id]
        while let current = queue.popLast() {
            for child in projects where child.parentID == current && !found.contains(child.id) && child.id != id {
                found.insert(child.id)
                queue.append(child.id)
            }
        }
        return found
    }

    /// Where `id` can be moved: any project but itself and those inside it, which would make a loop.
    static func possibleParents(for id: Project.ID, in projects: [Project]) -> [Project] {
        let excluded = descendantIDs(of: id, in: projects).union([id])
        return projects
            .filter { !excluded.contains($0.id) }
            .sorted { path(of: $0, in: projects).localizedStandardCompare(path(of: $1, in: projects)) == .orderedAscending }
    }

    /// "Grupo Fazolli › Reallead": the project's name after those above it.
    static func path(of project: Project, in projects: [Project]) -> String {
        (ancestors(of: project, in: projects) + [project]).map(\.name).joined(separator: " › ")
    }

    /// `projects` with `id` archived (at `date`) or back in use (`date` nil), along with
    /// everything inside it: archiving a company archives its products too, and unarchiving brings
    /// them all back.
    static func settingArchived(_ id: Project.ID, at date: Date?, in projects: [Project]) -> [Project] {
        let affected = descendantIDs(of: id, in: projects).union([id])
        return projects.map { project in
            guard affected.contains(project.id) else { return project }
            var project = project
            project.archivedAt = date
            return project
        }
    }

    /// The projects at the top of a list of those in use (the sidebar) or of those archived
    /// (Settings). An archived project inside one still in use (or the other way round) heads
    /// its own list.
    static func roots(archived: Bool, in projects: [Project]) -> [Project] {
        projects
            .filter { $0.isArchived == archived }
            .filter { project in
                guard !isTopLevel(project, in: projects), let parent = projects.first(where: { $0.id == project.parentID }) else { return true }
                return parent.isArchived != archived
            }
            .sorted(by: inOrder)
    }

    /// `projects` without `id` and everything inside it: deleting an archived group for good takes
    /// its products, archived with it, along.
    static func removingWithSubprojects(_ id: Project.ID, from projects: [Project]) -> [Project] {
        let gone = descendantIDs(of: id, in: projects).union([id])
        return projects.filter { !gone.contains($0.id) }
    }

    /// `projects` without `id`. What was inside it moves up one level, so deleting a company
    /// never deletes its products along with it.
    static func removing(_ id: Project.ID, from projects: [Project]) -> [Project] {
        let parent = projects.first { $0.id == id }?.parentID
        return projects.compactMap { project in
            guard project.id != id else { return nil }
            var project = project
            if project.parentID == id { project.parentID = parent }
            return project
        }
    }
}

// MARK: Moving accesses

/// A project an access can move to, named by its path.
struct CredentialDestination: Identifiable {
    let id: Project.ID
    let path: String
}

extension [Project] {
    /// Where an access in `source` can move: every other project in use, at any depth, by path.
    func credentialDestinations(from source: Project.ID) -> [CredentialDestination] {
        filter { $0.id != source && !$0.isArchived }
            .map { CredentialDestination(id: $0.id, path: ProjectTree.path(of: $0, in: self)) }
            .sorted { $0.path.localizedStandardCompare($1.path) == .orderedAscending }
    }

    /// The projects with the access taken out of `source` and added at the end of `destination`,
    /// both changed at `date`. Unchanged when it can't move there, so it is never left in neither.
    func movingCredential(_ id: Credential.ID, from source: Project.ID, to destination: Project.ID, at date: Date) -> [Project] {
        guard source != destination,
              let from = firstIndex(where: { $0.id == source }),
              let to = firstIndex(where: { $0.id == destination }), !self[to].isArchived,
              let index = self[from].credentials.firstIndex(where: { $0.id == id }) else { return self }
        var result = self
        var credential = result[from].credentials.remove(at: index)
        credential.movedAt = date
        // Folders are the project's own.
        credential.folderID = nil
        result[to].credentials.append(credential)
        result[from].updatedAt = date
        result[to].updatedAt = date
        return result
    }

    /// A copy of the access `id` put at the end of `destination`, and the copy's id; the original
    /// stays as it is. The copy is an access of its own (new id, never moved). Recovery codes stay
    /// with the original: each works once, and two lists of them would drift apart as they're used.
    func duplicatingCredential(_ id: Credential.ID, from source: Project.ID, to destination: Project.ID, at date: Date) -> (projects: [Project], copy: Credential.ID?) {
        guard source != destination,
              let from = firstIndex(where: { $0.id == source }),
              let to = firstIndex(where: { $0.id == destination }), !self[to].isArchived,
              var copy = self[from].credentials.first(where: { $0.id == id }) else { return (self, nil) }
        copy.id = UUID()
        copy.movedAt = nil
        copy.updatedAt = date
        copy.recoveryCodes = []
        copy.folderID = nil
        var result = self
        result[to].credentials.append(copy)
        result[to].updatedAt = date
        return (result, copy.id)
    }
}

// MARK: Search

// What the project's list search looks at: names, usernames and addresses, never a value or a
// password, like every search in the app.

extension Variable {
    func matches(_ query: String) -> Bool { Search.contains(query, in: [key]) }
}

extension Credential {
    var searchFields: [String] { [title, url, username, kind.rawValue] }
    func matches(_ query: String) -> Bool { Search.contains(query, in: searchFields) }
}

extension ProjectLink {
    func matches(_ query: String) -> Bool { Search.contains(query, in: [title, url]) }
}

/// What the menu bar's search finds: an access or a variable, with the project it belongs to.
struct QuickMatch: Identifiable, Hashable {
    enum Item: Hashable {
        case credential(Credential)
        case variable(Variable, environment: String)
    }

    let projectID: UUID
    let projectName: String
    let item: Item
    /// The name of the folder an access is in.
    var folder: String?

    var id: String {
        switch item {
        case .credential(let credential): "\(projectID)/c/\(credential.id)"
        case .variable(let variable, _): "\(projectID)/v/\(variable.id)"
        }
    }
}

enum Search {
    static func words(_ query: String) -> [String] {
        query.split(whereSeparator: \.isWhitespace).map(String.init)
    }

    /// Whether every word of `query` appears in `fields`, ignoring case and accents; an empty
    /// query matches everything.
    static func contains(_ query: String, in fields: [String]) -> Bool {
        let text = fields.joined(separator: " ")
        return words(query).allSatisfy { text.range(of: $0, options: [.caseInsensitive, .diacriticInsensitive]) != nil }
    }

    /// Accesses and variables whose project and own name, together, contain every word of
    /// `query`: "fazon prod database" finds the database URL in Fazon's production set.
    /// Archived projects are left out: they show only in Settings.
    static func quickMatches(in projects: [Project], query: String, limit: Int = 30) -> [QuickMatch] {
        let words = words(query)
        guard !words.isEmpty else { return [] }
        return Array(projects.lazy.filter { !$0.isArchived }.flatMap { matches(in: $0, among: projects, words: words) }.prefix(limit))
    }

    /// What the menu bar lists inside one project. While `query` is empty, the project's own
    /// accesses and then its variables environment by environment (its subprojects are listed
    /// apart). A search also looks inside its subprojects, at any depth: searching a company
    /// finds the database of one of its products.
    static func items(in project: Project, among projects: [Project], query: String) -> [QuickMatch] {
        let words = words(query)
        guard !words.isEmpty else { return matches(in: project, among: projects, words: []) }
        let inside = ProjectTree.descendantIDs(of: project.id, in: projects)
        let scope = [project] + projects.filter { inside.contains($0.id) && !$0.isArchived }
        return scope.flatMap { matches(in: $0, among: projects, words: words) }
    }

    /// The project's accesses and variables that contain every word, counting the names of the
    /// projects above it as part of each one ("fazolli reallead banco").
    private static func matches(in project: Project, among projects: [Project], words: [String]) -> [QuickMatch] {
        func matches(_ text: String) -> Bool {
            words.allSatisfy { text.range(of: $0, options: [.caseInsensitive, .diacriticInsensitive]) != nil }
        }
        var found: [QuickMatch] = []
        let base = ProjectTree.ancestors(of: project, in: projects).map(\.name) + [project.name] + project.tags
        for credential in project.credentials {
            let folder = project.folder(of: credential)?.displayName
            let text = (base + credential.searchFields + [folder ?? ""]).joined(separator: " ")
            if matches(text) { found.append(QuickMatch(projectID: project.id, projectName: project.name, item: .credential(credential), folder: folder)) }
        }
        for environment in project.environments {
            for variable in environment.variables where !variable.key.isEmpty {
                let text = (base + [environment.name, variable.key]).joined(separator: " ")
                if matches(text) {
                    found.append(QuickMatch(projectID: project.id, projectName: project.name, item: .variable(variable, environment: environment.name)))
                }
            }
        }
        return found
    }
}

// MARK: Decoding

// Every field falls back to its default when missing, so a vault saved before a field existed
// still opens after an update. The initializers live in extensions to keep the memberwise ones.

extension KeyedDecodingContainer {
    fileprivate func value<T: Decodable>(_ key: Key, or fallback: @autoclosure () -> T) throws -> T {
        try decodeIfPresent(T.self, forKey: key) ?? fallback()
    }
}

extension VaultContents {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        projects = try container.value(.projects, or: [])
        keyring = try container.decodeIfPresent(KeyringBinding.self, forKey: .keyring)
    }
}

extension Project {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let fallback = Project(name: "")
        id = try container.value(.id, or: UUID())
        name = try container.value(.name, or: "")
        symbol = try container.value(.symbol, or: fallback.symbol)
        // One that can't be used is left out: an icon must never keep a vault from opening.
        image = try? container.decodeIfPresent(IconImage.self, forKey: .image)
        summary = try container.value(.summary, or: "")
        tags = try container.value(.tags, or: [])
        context = try container.value(.context, or: "")
        localPath = try container.value(.localPath, or: "")
        links = try container.value(.links, or: [])
        environments = try container.value(.environments, or: [])
        credentials = try container.value(.credentials, or: [])
        folders = try container.value(.folders, or: [])
        keys = try container.value(.keys, or: [])
        createdAt = try container.value(.createdAt, or: Date())
        updatedAt = try container.value(.updatedAt, or: createdAt)
        parentID = try container.decodeIfPresent(UUID.self, forKey: .parentID)
        archivedAt = try container.decodeIfPresent(Date.self, forKey: .archivedAt)
        tint = (try? container.value(.tint, or: Tint.lavender)) ?? .lavender
        // Missing in vaults from before icon styles, and unknown if a later build adds one.
        iconStyle = (try? container.value(.iconStyle, or: IconStyle.line)) ?? .line
        position = try? container.decodeIfPresent(Double.self, forKey: .position)
        // Vaults from before archiving had a status instead; only "archived" carries over.
        if archivedAt == nil, (try? decoder.container(keyedBy: LegacyKeys.self).decodeIfPresent(String.self, forKey: .status)) == "archived" {
            archivedAt = updatedAt
        }
    }

    private enum LegacyKeys: String, CodingKey {
        case status
    }
}

extension RecoveryCode {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.value(.id, or: UUID())
        code = try container.value(.code, or: "")
        usedAt = try container.decodeIfPresent(Date.self, forKey: .usedAt)
    }
}

extension ProjectLink {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.value(.id, or: UUID())
        title = try container.value(.title, or: "")
        url = try container.value(.url, or: "")
    }
}

extension EnvironmentSet {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.value(.id, or: UUID())
        name = try container.value(.name, or: "")
        variables = try container.value(.variables, or: [])
    }
}

extension Variable {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.value(.id, or: UUID())
        key = try container.value(.key, or: "")
        value = try container.value(.value, or: "")
        isSecret = try container.value(.isSecret, or: false)
    }
}

extension Credential {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.value(.id, or: UUID())
        kind = (try? container.value(.kind, or: Kind.other)) ?? .other
        title = try container.value(.title, or: "")
        url = try container.value(.url, or: "")
        username = try container.value(.username, or: "")
        password = try container.value(.password, or: "")
        notes = try container.value(.notes, or: "")
        symbol = try? container.decodeIfPresent(String.self, forKey: .symbol)
        image = try? container.decodeIfPresent(IconImage.self, forKey: .image)
        updatedAt = try container.value(.updatedAt, or: Date())
        movedAt = try container.decodeIfPresent(Date.self, forKey: .movedAt)
        recoveryCodes = try container.value(.recoveryCodes, or: [])
        passwordChangedAt = try? container.decodeIfPresent(Date.self, forKey: .passwordChangedAt)
        breachCount = try? container.decodeIfPresent(Int.self, forKey: .breachCount)
        breachCheckedAt = try? container.decodeIfPresent(Date.self, forKey: .breachCheckedAt)
        folderID = try? container.decodeIfPresent(UUID.self, forKey: .folderID)
    }
}
