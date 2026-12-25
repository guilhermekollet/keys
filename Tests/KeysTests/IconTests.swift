import Testing
@testable import Keys

@Suite("Icons: pictures")
struct IconImageTests {
    @Test(arguments: [
        ("png", "128x128 from 48"), ("large", "128x128 from 1000"), ("wide", "128x128 from 400"), ("jpeg", "128x128 from 300"),
        ("tiff", "128x128 from 64"), ("gif", "128x128 from 64"), ("ico", "128x128 from 48"),
    ])
    func everyPictureEndsUpAPNGOfOneSize(name: String, result: String) {
        #expect(iconMade(from: picture(name)) == result)
    }

    @Test(arguments: ["pixel", "clear", "svg", "html", "cut", "empty"])
    func whatIsNoPictureIsRefused(name: String) {
        #expect(iconMade(from: picture(name)) == "notAnImage")
    }

    @Test(arguments: ["too large", "too long", "ico too large", "heavy"])
    func whatIsTooLargeIsRefusedBeforeItIsDecoded(name: String) {
        #expect(iconMade(from: picture(name)) == "tooLarge")
    }

    @Test func aPhotosPlaceIsLeftOut() {
        #expect(photoPlace() == (inPhoto: true, inIcon: false))
    }

    @Test func seeThroughMarksGetABackdropTheyShowOn() {
        #expect(backdrop(gray: 0, filling: false) == "light")
        #expect(backdrop(gray: 1, filling: false) == "dark")
        #expect(backdrop(gray: 0, filling: true) == "none")
        #expect(backdrop(gray: 1, filling: true) == "none")
    }

    @Test func onlyAnImageFileCanBePicked() {
        #expect(iconsFromFiles() == ["made", "notAnImage", "notAnImage"])
    }
}

@Suite("Icons: sites")
struct SiteIconTests {
    @Test(arguments: [
        ("https://vercel.com/login?next=/x#top", "vercel.com"), ("https://ana:secret@vercel.com/", "vercel.com"),
        ("HTTPS://Vercel.COM.", "vercel.com"), ("http://vercel.com/a", "vercel.com"), ("  vercel.com/login ", "vercel.com"),
        ("https://vercel.com\\@evil.com/", "vercel.com"), ("https://painel.site.com:8443/x", "painel.site.com:8443"),
        ("https://café.com.br", "xn--caf-dma.com.br"), ("https://vercel.com:443", "vercel.com"),
    ])
    func onlyTheSiteIsKeptFromAnAddress(address: String, name: String) {
        #expect(siteName(address) == name)
    }

    @Test(arguments: [
        "", "vercel", "ana@vercel.com", "db.site.com:5432", "postgres://db.site.com/x", "ssh://deploy@site.com", "file:///etc/passwd",
        "https://localhost", "https://localhost:3000", "https://mac.local", "https://router.lan", "https://api.internal", "https://x.home.arpa",
        "https://127.0.0.1", "https://127.1", "https://2130706433", "https://0x7f.0.0.0x1", "https://192.168.0.1", "https://8.8.8.8", "https://[::1]",
        "https://site.com:22", "http://site.com:8080", "https://a..com", "https:///x", "javascript:alert(1)",
    ])
    func whatIsNotASiteOnTheInternetIsNeverAsked(address: String) {
        #expect(siteName(address) == nil)
    }

    @Test func theAddressesASiteGivesAreChecked() {
        #expect(mayAsk("https://cdn.site.com/icon.png?v=2"))
        #expect(!mayAsk("http://site.com/icon.png"))
        #expect(!mayAsk("https://192.168.0.1/icon.png"))
        #expect(!mayAsk("https://[fe80::1]/icon.png"))
        #expect(!mayAsk("https://router.local/icon.png"))
        #expect(!mayAsk("https://a:b@site.com/icon.png"))
        #expect(!mayAsk("https://site.com:25/icon.png"))
        #expect(!mayAsk("file:///etc/passwd"))
        #expect(!mayAsk("data:image/png;base64,AAAA"))
    }

    @Test func aPagesIconsComeBestFirst() {
        let page = """
        <!-- <link rel="icon" href="/old.png" sizes="128x128"> --><script>var a = '<link rel="icon" href="/js.png">'</script>
        <LINK REL='shortcut icon' HREF='/favicon.ico'><link rel=icon href=/s16.png sizes=16x16><link rel="stylesheet" href="/a.css">
        <link rel="icon" type="image/svg+xml" href="/v.svg"><link rel="icon" href="/v2.svg"><link rel="mask-icon" href="/mask.svg">
        <link rel="icon" sizes="512x512" href="https://cdn.site.com/512.png?a=1&amp;b=2"/><link rel="apple-touch-icon" href="touch.png">
        """
        #expect(iconLinks(page, at: "https://site.com/app/") == [
            "https://site.com/app/touch.png", "https://cdn.site.com/512.png?a=1&b=2", "https://site.com/favicon.ico", "https://site.com/s16.png",
        ])
        #expect(iconLinks(#"<base href="https://cdn.site.com/x/"><link rel="icon" href="i.png">"#) == ["https://cdn.site.com/x/i.png"])
        #expect(iconLinks(#"<link rel="icon" href="/never-ends"#).isEmpty)
    }

    @Test(arguments: ["<link ", "<link rel=\"", "<!--", "<script", "<", "<link rel=icon href=/a.svg>"])
    func aPageMadeToBeSlowIsNot(piece: String) {
        #expect(secondsForHostilePage(piece) < 5)
    }

    @Test func onlyTheFrontPageAndItsIconAreAsked() async {
        let sites = FakeSites([
            "https://vercel.com/": FakeSites.page(#"<link rel="apple-touch-icon" href="/touch.png">"#), "https://vercel.com/touch.png": FakeSites.picture(180),
        ])
        let looked = await lookFor("https://ana:secret@vercel.com/team/x?token=abc", in: sites)
        #expect(looked.result == "found")
        #expect(looked.asked == ["https://vercel.com/", "https://vercel.com/touch.png"])
    }

    @Test func aPageThatRefusesStillGivesItsIcon() async {
        let looked = await lookFor("vercel.com", in: FakeSites(["https://vercel.com/favicon.ico": FakeSites.picture(32)]))
        #expect(looked.result == "found")
        #expect(looked.asked == ["https://vercel.com/", "https://vercel.com/apple-touch-icon.png", "https://vercel.com/favicon.ico"])
    }

    @Test func aLoginElsewhereDoesNotLendItsIcon() async {
        let sites = FakeSites([
            "https://painel.site.com/": FakeSites.page(#"<link rel="icon" href="/login.png">"#, end: "https://login.other.com/start"),
            "https://login.other.com/login.png": FakeSites.picture(180), "https://painel.site.com/favicon.ico": FakeSites.picture(64),
        ])
        let looked = await lookFor("https://painel.site.com", in: sites)
        #expect(looked.result == "found")
        #expect(!looked.asked.contains("https://login.other.com/login.png"))
    }

    @Test func aPanelWithoutAnIconTakesItsParents() async {
        let google = await lookFor("https://admin.google.com", in: FakeSites(["https://google.com/favicon.ico": FakeSites.picture(32)]))
        #expect(google.result == "found")
        // "com.br" and "site.com" are nobody's parent here.
        #expect(await lookFor("https://loja.com.br", in: FakeSites([:])).asked.allSatisfy { $0.hasPrefix("https://loja.com.br/") })
        #expect(await lookFor("https://site.com", in: FakeSites([:])).asked.allSatisfy { $0.hasPrefix("https://site.com/") })
    }

    @Test func aSiteThatDoesNotAnswerIsAskedOnce() async {
        let looked = await lookFor("vercel.com", in: FakeSites(["https://vercel.com/": FakeSites.offline]))
        #expect(looked.result == #"unreachable("vercel.com")"#)
        #expect(looked.asked.count == 1)
    }

    @Test func aSiteWithoutAnIconIsNotAskedForever() async {
        let links = (1...30).map { #"<link rel="icon" href="/\#($0).png">"# }.joined()
        let looked = await lookFor("vercel.com", in: FakeSites(["https://vercel.com/": FakeSites.page(links)]))
        #expect(looked.result == #"noIcon("vercel.com")"#)
        #expect(looked.asked.count == 7)
    }

    @Test func aSiteCannotSendTheAppIntoTheNetworkItIsOn() async {
        let page = #"<link rel="icon" href="https://192.168.0.1/i.png"><link rel="icon" href="http://vercel.com/i.png"><link rel="icon" href="file:///etc/hosts">"#
        let looked = await lookFor("vercel.com", in: FakeSites(["https://vercel.com/": FakeSites.page(page)]))
        #expect(looked.asked == ["https://vercel.com/", "https://vercel.com/apple-touch-icon.png", "https://vercel.com/favicon.ico"])
    }
}

@Suite("Icons: asking", .serialized)
struct SiteIconServiceTests {
    @Test func answersHaveALimit() async {
        #expect(await serviceAnswer("/") == "5 from site.com")
        #expect(await serviceAnswer("/long") == "too long")
        #expect(await serviceAnswer("/declared-long") == "too long")
        #expect(await serviceAnswer("/long", truncating: true) == "2000 from site.com")
        #expect(await serviceAnswer("/missing") == "refused")
    }

    @Test func redirectsAreFollowedOnlyToSitesAndNotForever() async {
        #expect(await serviceAnswer("/moved") == "5 from cdn.site.com")
        #expect(await serviceAnswer("/loop") != "5 from site.com")
        #expect(await serviceAnswer("/to-http") != "5 from site.com")
        #expect(await serviceAnswer("/to-router") != "5 from 192.168.0.1")
    }

    @Test func aRequestSaysNothingAboutWhoAsks() {
        let request = whatARequestTells()
        #expect(request.headers == ["User-Agent": "Mozilla/5.0", "Accept-Language": "*"])
        #expect(request.keepsNothing)
    }

    @Test(.timeLimit(.minutes(1))) func aCancelledRequestEnds() async {
        #expect(await cancelledRequestEnds())
    }
}

@Suite("Icons: in the vault")
@MainActor
struct VaultIconTests {
    @Test func iconsAreSavedWithWhatTheyBelongTo() {
        #expect(iconsAfterSaving())
        #expect(iconFollowsItsAccess() == [true, true, true])
    }

    @Test func aVaultFromBeforeIconsOpensWhole() {
        let old = vaultFromBeforeIcons()
        #expect(old.access == "Vercel|ana|p|cloud|true")
        #expect(old.nothingLost)
    }

    @Test(arguments: ["huge", "text"])
    func aBadIconNeverKeepsAVaultFromOpening(kind: String) {
        #expect(accessWithBadIcon(kind) == "Vercel|p|true")
        #expect(strangePicturesDraw() == [false, false, false])
    }

    @Test func typingAnAddressBringsItsIcon() async {
        let sites = FakeSites.plain(["vercel.com"])
        let vault = Vault.holding([Credential(title: "Vercel")], sites: sites)
        await vault.editAddress(to: "https://vercel.com/login")
        #expect(vault.iconSites == ["vercel.com"])
        // It came by itself: it doesn't count as the person's edit.
        #expect(vault.projectsStayUnstamped)
        // Another page of the same site changes nothing.
        let asked = sites.asked.count
        await vault.editAddress(to: "https://vercel.com/other")
        #expect(sites.asked.count == asked)
    }

    @Test func anotherSiteNeverKeepsTheOldIcon() async {
        let vault = Vault.holding([Credential(title: "x", url: "https://a.com")], sites: FakeSites([:]))
        vault.projects[0].credentials[0].image = icon(site: "a.com")
        await vault.editAddress(to: "https://b.com")
        #expect(vault.iconSites == ["-"])
    }

    @Test func whatThePersonChoseStays() async {
        let sites = FakeSites.plain(["b.com"])
        let own = Vault.holding([Credential(title: "x", url: "https://a.com")], sites: sites)
        own.projects[0].credentials[0].image = icon()
        await own.editAddress(to: "https://b.com")
        #expect(own.iconSites == ["own"])
        let symbol = Vault.holding([Credential(title: "x", url: "https://a.com", symbol: "star")], sites: sites)
        await symbol.editAddress(to: "https://b.com")
        #expect(symbol.iconSites == ["-"])
        #expect(sites.asked.isEmpty)
    }

    @Test func aSiteAlreadyInTheVaultIsNotAskedAgain() async {
        let sites = FakeSites.plain(["a.com"])
        var known = Credential(title: "known", url: "https://a.com")
        known.image = icon(site: "a.com")
        let vault = Vault.holding([Credential(title: "new"), known], sites: sites)
        await vault.editAddress(to: "https://a.com/x")
        #expect(vault.iconSites == ["a.com", "a.com"])
        #expect(sites.asked.isEmpty)
    }

    @Test(.timeLimit(.minutes(1))) func anIconThatArrivesLateDoesNotUndoAnEdit() async {
        let sites = FakeSites.plain(["a.com"], holding: true)
        let vault = Vault.holding([Credential(title: "x")], sites: sites)
        let id = vault.projects[0].credentials[0].id
        vault.projects[0].credentials[0].url = "https://a.com"
        vault.addressChanged(of: id, from: "")
        while !sites.isHolding { await Task.yield() }
        vault.projects[0].credentials[0].image = icon()
        let settled = Task { await vault.iconsSettled() }
        while sites.asked.count < 2 { sites.release(); await Task.yield() }
        sites.release()
        while !vault.iconDownloads.isEmpty { sites.release(); await Task.yield() }
        await settled.value
        #expect(vault.iconSites == ["own"])
    }

    @Test(.timeLimit(.minutes(1)), arguments: ["a.com", "without.com"])
    func anAccessShowsItsIconIsOnItsWayUntilItComesOrNot(site: String) async {
        let sites = FakeSites.plain(["a.com"], holding: true)
        let vault = Vault.holding([Credential(title: "x", url: "https://\(site)"), Credential(title: "y")], sites: sites)
        let id = vault.projects[0].credentials[0].id
        #expect(vault.loadingIcons.isEmpty)
        vault.addressChanged(of: id, from: "")
        #expect(vault.loadingIcons == [id])
        while !vault.loadingIcons.isEmpty { sites.release(); await Task.yield() }
        #expect(vault.iconSites == [site == "a.com" ? "a.com" : "-", "-"])
    }

    @Test(.timeLimit(.minutes(1))) func anUndoneEditDropsItsIcon() async {
        let sites = FakeSites.plain(["a.com"], holding: true)
        let vault = Vault.holding([Credential(title: "x", url: "https://a.com")], sites: sites)
        let id = vault.projects[0].credentials[0].id
        vault.addressChanged(of: id, from: "")
        let download = vault.iconDownloads[id]
        while !sites.isHolding { await Task.yield() }
        vault.stopIcon(of: id)
        #expect(vault.loadingIcons.isEmpty)
        let ended = Task { await download?.value; return true }
        // Whatever it still asks is answered, so it can end.
        for _ in 0..<200 { sites.release(); try? await Task.sleep(for: .milliseconds(2)) }
        #expect(await ended.value)
        #expect(vault.iconSites == ["-"])
    }

    @Test func missingIconsAreAskedOncePerSite() async {
        let sites = FakeSites.plain(["a.com", "b.com"])
        let vault = Vault.holding([
            Credential(title: "1", url: "https://a.com/x"), Credential(title: "2", url: "https://a.com/y"), Credential(title: "3", url: "b.com"),
            Credential(title: "4", url: "https://c.com"), Credential(title: "5", url: "postgres://a.com"), Credential(title: "6", url: "https://a.com", symbol: "star"),
        ], sites: sites)
        await vault.downloadMissingIcons()
        #expect(vault.iconSites == ["a.com", "a.com", "b.com", "-", "-", "-"])
        #expect(vault.missingIcons == .finished(found: 3, without: 1))
        #expect(sites.asked.filter { $0 == "https://a.com/" }.count == 1)
        #expect(vault.projectsStayUnstamped)
    }

    // MARK: Asking again

    @Test func askingAgainBringsTheSitesNewIcon() async {
        let sites = FakeSites.plain(["a.com"])
        var chosen = Credential(title: "chosen", url: "https://a.com")
        chosen.image = icon()
        let vault = Vault.holding([.on("a.com"), .on("a.com"), chosen, .on("b.com")], sites: sites)
        let old = vault.projects[0].credentials.map(\.image)
        guard case .updated(let replaced) = await vault.refreshed(0) else { Issue.record("not updated"); return }
        let new = vault.projects[0].credentials.map(\.image)
        // It asked, though the vault had one, and the other access on the site follows.
        #expect(!sites.asked.isEmpty)
        #expect(new[0] != old[0] && new[1] == new[0])
        #expect(new[2...] == old[2...])
        #expect(vault.projectsStayUnstamped)
        #expect(await vault.refreshed(0) == .same)
        // The second time replaced nothing, so the first can still be undone.
        vault.undoIconRefresh(replaced)
        #expect(vault.projects[0].credentials.map(\.image) == old)
        #expect(vault.replacedIcons == nil)
    }

    @Test func withoutAnAnswerTheIconStays() async {
        let vault = Vault.holding([.on("a.com"), .on("b.com")], sites: FakeSites(["https://a.com/": FakeSites.offline]))
        let old = vault.projects
        #expect(await vault.refreshed(0) == .failed(.unreachable("a.com")))
        #expect(await vault.refreshed(1) == .failed(.noIcon("b.com")))
        #expect(vault.projects == old)
        #expect(vault.loadingIcons.isEmpty)
    }

    @Test func aChosenIconChangesOnlyWhenAskedAndComesBack() async {
        var picture = Credential(title: "picture", url: "https://a.com")
        picture.image = icon()
        let vault = Vault.holding([picture, Credential(title: "symbol", url: "https://a.com", symbol: "star")], sites: .plain(["a.com"]))
        let old = vault.projects[0].credentials
        for index in old.indices {
            guard case .updated(let replaced) = await vault.refreshed(index) else { Issue.record("not updated"); return }
            #expect(vault.projects[0].credentials[index].hasSiteIcon)
            vault.undoIconRefresh(replaced)
            #expect(vault.projects[0].credentials == old)
        }
    }

    @Test(.timeLimit(.minutes(1))) func aRefreshThatArrivesLateDoesNotUndoAnEdit() async {
        let sites = FakeSites.plain(["a.com"], holding: true)
        let vault = Vault.holding([.on("a.com")], sites: sites)
        let id = vault.projects[0].credentials[0].id
        var told = false
        vault.refreshIcon(of: id) { _, _ in told = true }
        #expect(vault.loadingIcons == [id])
        vault.projects[0].credentials[0].image = icon()
        while !vault.loadingIcons.isEmpty { sites.release(); await Task.yield() }
        #expect(vault.iconSites == ["own"])
        #expect(!told)
    }

    @Test func anAccessWithoutASiteHasNothingToAsk() {
        let vault = Vault.holding([Credential(title: "x", url: "postgres://a.com")], sites: FakeSites([:]))
        vault.refreshIcon(of: vault.projects[0].credentials[0].id)
        #expect(vault.loadingIcons.isEmpty)
    }

    @Test func refreshingThemAllLeavesWhatWasChosen() async {
        let sites = FakeSites.plain(["a.com", "c.com"])
        var chosen = Credential(title: "chosen", url: "https://c.com")
        chosen.image = icon()
        let vault = Vault.holding([.on("a.com"), .on("a.com"), .on("b.com"), chosen, Credential(title: "bare", url: "https://c.com")], sites: sites)
        let old = vault.projects[0].credentials.map(\.image)
        await vault.refreshIcons()
        guard case .finished(updated: 2, without: 1, let replaced?) = vault.iconRefresh else { Issue.record("\(vault.iconRefresh)"); return }
        let new = vault.projects[0].credentials.map(\.image)
        #expect(new[0] != old[0] && new[1] == new[0])
        #expect(new[2...] == old[2...])
        // Each site once, and only those whose icon is in use.
        #expect(sites.asked.filter { $0 == "https://a.com/" }.count == 1)
        #expect(!sites.asked.contains { $0.contains("c.com") })
        #expect(!vault.isAskingSites && vault.iconDownloads.isEmpty)
        vault.undoIconRefresh(replaced)
        #expect(vault.projects[0].credentials.map(\.image) == old)
        #expect(vault.iconRefresh == .idle)
    }

    @Test func lockingForgetsTheReplacedIcons() async {
        let vault = Vault.holding([.on("a.com")], sites: .plain(["a.com"]))
        await vault.refreshIcons()
        #expect(vault.replacedIcons != nil)
        vault.forgetIcons()
        #expect(vault.replacedIcons == nil)
        #expect(vault.iconRefresh == .idle)
    }

    // MARK: A project's

    @Test func aProjectTakesTheIconOfTheSiteTyped() async throws {
        let vault = Vault.holding([], sites: .plain(["a.com"]))
        let id = vault.projects[0].id
        try await vault.downloadIcon(ofProject: id, from: #require(SiteIcon.site(of: "a.com")))
        #expect(vault.projects[0].image?.site == "a.com")
        // The person asked for it: it counts as their edit.
        #expect(!vault.projectsStayUnstamped)
        #expect(vault.loadingIcons.isEmpty)
    }

    @Test func aProjectKeepsItsLookWithoutAnAnswer() async throws {
        let vault = Vault.holding([], sites: FakeSites(["https://a.com/": FakeSites.offline]))
        vault.projects[0].image = icon()
        let old = vault.projects
        await #expect(throws: SiteIcon.Failure.unreachable("a.com")) {
            try await vault.downloadIcon(ofProject: old[0].id, from: #require(SiteIcon.site(of: "a.com")))
        }
        await #expect(throws: SiteIcon.Failure.noIcon("b.com")) {
            try await vault.downloadIcon(ofProject: old[0].id, from: #require(SiteIcon.site(of: "b.com")))
        }
        #expect(vault.projects == old)
        #expect(vault.loadingIcons.isEmpty)
    }

    @Test(.timeLimit(.minutes(1)), arguments: [true, false])
    func aProjectsIconThatArrivesLateChangesNothing(locked: Bool) async throws {
        let sites = FakeSites.plain(["a.com"], holding: true)
        let vault = Vault.holding([], sites: sites)
        let id = vault.projects[0].id
        let site = try #require(SiteIcon.site(of: "a.com"))
        let download = Task { try await vault.downloadIcon(ofProject: id, from: site) }
        while !sites.isHolding { await Task.yield() }
        #expect(vault.loadingIcons == [id])
        if locked { vault.forgetIcons() } else { vault.projects[0].symbol = "star" }
        let chosen = vault.projects
        let ended = Task { await download.result }
        while !vault.loadingIcons.isEmpty { sites.release(); await Task.yield() }
        for _ in 0..<200 { sites.release(); try await Task.sleep(for: .milliseconds(2)) }
        switch await ended.value {
        case .success: #expect(!locked)
        case .failure(let error): #expect(locked && error is CancellationError)
        }
        #expect(vault.projects == chosen)
    }

    @Test(arguments: ["a.com", "https://a.com:8443/x"])
    func aSitesNameLeadsBackToIt(address: String) throws {
        let site = try #require(SiteIcon.site(of: address))
        #expect(SiteIcon.site(of: SiteIcon.address(of: site.name)) == site)
    }

    @Test func iconsReachTheDiskOnlySealed() async throws {
        let mac = FakeMac()
        defer { mac.dispose() }
        try mac.installEarlierVersion(holding: "Base")
        let vault = mac.launch()
        await vault.unlock()
        var access = Credential(title: "x", url: "https://vercel.com")
        access.image = icon(site: "vercel.com")
        vault.projects[0].credentials = [access]
        #expect(access.image.flatMap(IconCache.drawn) != nil)
        vault.lock()
        #expect(IconCache.isEmpty)
        #expect(mac.files() == ["Backups", "vault.keys"])
        #expect(!mac.disk(shows: "vercel.com"))
        await vault.unlock()
        #expect(vault.projects[0].credentials == [access])
        vault.lock()
    }
}
