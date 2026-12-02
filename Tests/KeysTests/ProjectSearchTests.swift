import Testing
@testable import Keys

@Suite("Sidebar search")
struct ProjectSearchTests {
    private func names(_ query: String, in projects: [Project]) -> [String] {
        ProjectSearch.rank(projects, query: query).map(\.project.name)
    }

    @Test func theNameComesBeforeWhatTheProjectHolds() {
        var dotpag = Project(name: "DOTPAG")
        dotpag.context = "Campanhas de tráfego pago"
        let ads = Project(name: "Tráfego IA")
        #expect(names("traf", in: [dotpag, ads]) == ["Tráfego IA", "DOTPAG"])
    }

    @Test func caseAccentsAndPunctuationDoNotMatter() {
        let project = Project(name: "Dot-Pag Ação")
        #expect(names("dot pag", in: [project]) == ["Dot-Pag Ação"])
        #expect(names("ACAO", in: [project]) == ["Dot-Pag Ação"])
        #expect(names("dot_pag", in: [project]) == ["Dot-Pag Ação"])
    }

    @Test func insideAWordCountsOnlyInNames() {
        var noisy = Project(name: "Loja")
        noisy.context = "O tráfico de dados"
        let named = Project(name: "Pontífice")
        // "fic" is inside "Pontífice" (a name) and inside "tráfico" (a note): only the name counts.
        #expect(names("fic", in: [noisy, named]) == ["Pontífice"])
    }

    @Test func everyWordHasToBeFoundAndTheParentCounts() {
        let group = Project(name: "Grupo Fazolli")
        var child = Project(name: "Tráfego IA")
        child.parentID = group.id
        let other = Project(name: "Tráfego Loja")
        #expect(names("fazolli trafego", in: [group, child, other]) == ["Tráfego IA"])
    }

    @Test func theWholeNameBeatsItsWordsApart() {
        let exact = Project(name: "Tráfego IA")
        var apart = Project(name: "IA")
        apart.summary = "tráfego"
        #expect(names("trafego ia", in: [apart, exact]).first == "Tráfego IA")
    }

    @Test func eachResultSaysWhereItWasFound() {
        var withAccess = Project(name: "Alphatac")
        withAccess.credentials = [Credential(title: "Coolify")]
        var withContext = Project(name: "Bolsofy")
        withContext.context = "Deploy no Coolify"
        let byName = Project(name: "Coolify Panel")
        let hits = ProjectSearch.rank([withAccess, withContext, byName], query: "coolify")
        #expect(hits.map(\.project.name) == ["Coolify Panel", "Alphatac", "Bolsofy"])
        #expect(hits.map(\.reason) == [nil, .access("Coolify"), .context])
    }

    @Test func secretsAndArchivedProjectsAreNotSearched() {
        var project = Project(name: "Loja")
        project.credentials = [Credential(title: "Banco", password: "hunter2")]
        var archived = Project(name: "Hunter")
        archived.archivedAt = .now
        #expect(names("hunter", in: [project, archived]).isEmpty)
    }

    @Test func anEmptyQueryFindsNothing() {
        #expect(names("  - ", in: [Project(name: "Loja")]).isEmpty)
    }

    @Test func aThingWithoutANameIsNotSaidEmpty() {
        var project = Project(name: "Loja")
        project.credentials = [Credential(username: "deploybot")]
        let hit = ProjectSearch.rank([project], query: "deploy").first
        #expect(hit?.reason == .access(localized("Sem nome")))
    }
}
