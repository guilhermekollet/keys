import Foundation

/// How far the download of every icon missing in the vault is.
enum MissingIcons: Equatable {
    case idle
    case running(done: Int, total: Int)
    /// Accesses that got an icon, and sites that had none to give.
    case finished(found: Int, without: Int)
}

/// How far asking again for every icon that came from a site is.
enum IconRefresh: Equatable {
    case idle
    case running(done: Int, total: Int)
    /// Accesses whose icon changed, sites that sent none, and the change's name, to undo it.
    case finished(updated: Int, without: Int, replaced: UUID?)
}

/// What came of asking again for one access's icon.
enum RefreshedIcon: Equatable {
    /// `replaced` names the change, to undo it.
    case updated(replaced: UUID)
    case same
    /// The icon it had stays.
    case failed(SiteIcon.Failure)
}

/// The icons the last refresh took the place of, kept in the vault's memory only, to undo it.
struct ReplacedIcons {
    let id = UUID()
    let icons: [Credential.ID: (before: IconImage?, after: IconImage)]
}

/// The accesses' site icons: one asked for when its address is typed, or all those missing at once.
extension Vault {
    /// After an access's address was edited: an icon of the site it was on goes, and the new
    /// site's is asked for, unless the person chose the access's icon or turned this off. Called
    /// when the address field is left or editing ends, never while typing: "vercel.co" is somebody else's site.
    func addressChanged(of id: Credential.ID, from old: String) {
        guard state == .unlocked, let credential = credential(id) else { return }
        let site = SiteIcon.site(of: credential.url)
        guard site != SiteIcon.site(of: old) else { return }
        iconDownloads.removeValue(forKey: id)?.cancel()
        if let from = credential.image?.site, from != site?.name {
            updateCredentials { if $0.id == id { $0.image = nil } }
        }
        guard Preferences.siteIcons, let site, let now = self.credential(id), now.lacksIcon else { return }
        iconDownloads[id] = Task { [weak self] in
            guard let self else { return }
            let icon = try? await findIcon(of: site)
            // Cancelled, another download may already be in its place.
            guard !Task.isCancelled else { return }
            iconDownloads[id] = nil
            // Without an answer nothing changes: it keeps its kind's icon.
            if let icon { give(icon, of: site) { $0.id == id } }
        }
    }

    /// The accesses and projects whose icon is on its way, which show it (see CredentialIcon and
    /// ProjectBadge).
    var loadingIcons: Set<UUID> { Set(iconDownloads.keys) }

    func address(of id: Credential.ID) -> String? { credential(id)?.url }

    /// Drops the icon on its way to an access, whose edit was undone.
    func stopIcon(of id: Credential.ID) {
        iconDownloads.removeValue(forKey: id)?.cancel()
    }

    /// The accesses in use without an icon of their own, by the site to ask.
    var sitesWithoutIcon: [SiteIcon.Site: Int] {
        projects.filter { !$0.isArchived }.flatMap(\.credentials).reduce(into: [:]) { sites, credential in
            guard credential.lacksIcon, let site = SiteIcon.site(of: credential.url) else { return }
            sites[site, default: 0] += 1
        }
    }

    /// Asks every site in `sitesWithoutIcon` for its icon, a few at a time. Only when the person
    /// asks: it tells the network, all at once, which sites the vault holds.
    func downloadMissingIcons() async {
        guard !isAskingSites else { return }
        let sites = Array(sitesWithoutIcon.keys)
        guard state == .unlocked, !sites.isEmpty else { return }
        missingIcons = .running(done: 0, total: sites.count)
        let work = Task { [weak self] in
            let icons = await Self.ask(sites) { [weak self] in
                try await self?.findIcon(of: $0)
            } progress: { [weak self] in
                self?.missingIcons = .running(done: $0, total: sites.count)
            }
            guard let self, !Task.isCancelled, state == .unlocked else { return }
            // All in one change, so the vault is saved once.
            var found = 0
            updateCredentials { credential in
                guard credential.lacksIcon, let site = SiteIcon.site(of: credential.url), let icon = icons[site] else { return }
                credential.image = icon
                found += 1
            }
            missingIcons = .finished(found: found, without: sites.count - icons.count)
        }
        await finish(work)
    }

    // MARK: Asking again

    /// The accesses in use showing an icon that came from their site, by the site to ask.
    var sitesWithIcon: [SiteIcon.Site: Int] {
        projects.filter { !$0.isArchived }.flatMap(\.credentials).reduce(into: [:]) { sites, credential in
            guard credential.hasSiteIcon, let site = SiteIcon.site(of: credential.url) else { return }
            sites[site, default: 0] += 1
        }
    }

    /// Asks an access's site for its icon again, never settling for the one in the vault. It takes
    /// the place of whatever the access shows, even something the person chose: only they ask for
    /// this. The other accesses with that site's icon change along. Without an answer nothing does.
    func refreshIcon(of id: Credential.ID, report: ((RefreshedIcon, SiteIcon.Site) -> Void)? = nil) {
        guard state == .unlocked, iconDownloads[id] == nil,
              let asked = credential(id), let site = SiteIcon.site(of: asked.url) else { return }
        let report = report ?? { [weak self] in self?.tell($0, about: $1) }
        iconDownloads[id] = Task { [weak self] in
            guard let self else { return }
            let answer: Result<IconImage, Error>
            do { answer = .success(try await SiteIcon.icon(of: site, using: iconFetcher)) } catch { answer = .failure(error) }
            // Cancelled, another download may already be in its place.
            guard !Task.isCancelled else { return }
            iconDownloads[id] = nil
            // Edited meanwhile, the access isn't the one that was asked about.
            guard state == .unlocked, let now = credential(id), SiteIcon.site(of: now.url) == site,
                  now.image == asked.image, now.symbol == asked.symbol else { return }
            switch answer {
            case .success(let icon):
                let changed = replaceIcons { credential in
                    guard credential.id == id || (credential.hasSiteIcon && SiteIcon.site(of: credential.url) == site) else { return nil }
                    return icon
                }
                if changed > 0, let replaced = replacedIcons?.id {
                    report(.updated(replaced: replaced), site)
                } else {
                    report(.same, site)
                }
            case .failure(let error):
                report(.failed(error as? SiteIcon.Failure ?? .unreachable(site.name)), site)
            }
        }
    }

    /// Asks every site in `sitesWithIcon` again, a few at a time. What the person chose isn't
    /// touched. Only when they ask, for the same reason as `downloadMissingIcons`.
    func refreshIcons() async {
        guard !isAskingSites else { return }
        let sites = Array(sitesWithIcon.keys)
        guard state == .unlocked, !sites.isEmpty else { return }
        iconRefresh = .running(done: 0, total: sites.count)
        let fetcher = iconFetcher
        let work = Task { [weak self] in
            let icons = await Self.ask(sites) {
                try await SiteIcon.icon(of: $0, using: fetcher)
            } progress: { [weak self] in
                self?.iconRefresh = .running(done: $0, total: sites.count)
            }
            guard let self, !Task.isCancelled, state == .unlocked else { return }
            let updated = replaceIcons { credential in
                guard credential.hasSiteIcon, let site = SiteIcon.site(of: credential.url) else { return nil }
                return icons[site]
            }
            iconRefresh = .finished(updated: updated, without: sites.count - icons.count, replaced: updated > 0 ? replacedIcons?.id : nil)
        }
        await finish(work)
    }

    /// Brings back the icons a refresh replaced, where they weren't changed again since.
    func undoIconRefresh(_ id: UUID) {
        guard state == .unlocked, let replaced = replacedIcons, replaced.id == id else { return }
        updateCredentials { credential in
            guard let icon = replaced.icons[credential.id], credential.image == icon.after else { return }
            credential.image = icon.before
        }
        replacedIcons = nil
        if case .finished(_, _, id) = iconRefresh { iconRefresh = .idle }
    }

    /// Gives each access the icon `new` has for it, and keeps the ones replaced. Returns how many changed.
    private func replaceIcons(_ new: (Credential) -> IconImage?) -> Int {
        var replaced: [Credential.ID: (before: IconImage?, after: IconImage)] = [:]
        updateCredentials { credential in
            guard let icon = new(credential), credential.image != icon else { return }
            replaced[credential.id] = (credential.image, icon)
            credential.image = icon
        }
        // Nothing replaced leaves the last change there to undo.
        if !replaced.isEmpty { replacedIcons = ReplacedIcons(icons: replaced) }
        return replaced.count
    }

    /// Says at the foot of the window what came of a refresh.
    private func tell(_ result: RefreshedIcon, about site: SiteIcon.Site) {
        switch result {
        case .updated(let replaced):
            Toaster.shared.show(Toast(
                text: localized("Ícone atualizado"), symbol: "arrow.clockwise", seconds: 6, countdown: true,
                actionTitle: localized("Desfazer"), action: { [weak self] in self?.undoIconRefresh(replaced) }
            ))
        case .same:
            Toaster.shared.show(Toast(text: localized("O ícone já é o mais recente"), symbol: "checkmark", seconds: 2.5))
        case .failed(.unreachable):
            Toaster.shared.show(Toast(text: localized("\(site.name) não respondeu. O ícone continua o mesmo."), symbol: "wifi.exclamationmark", seconds: 5))
        case .failed(.noIcon):
            Toaster.shared.show(Toast(text: localized("\(site.name) não tem um ícone para usar. O ícone continua o mesmo."), symbol: "photo", seconds: 5))
        }
    }

    // MARK: A project's

    /// Gives a project the icon of the site whose address the person typed, which counts as their
    /// edit. Without one the project keeps what it shows, and so it does when the vault locks or
    /// something else is chosen meanwhile.
    func downloadIcon(ofProject id: Project.ID, from site: SiteIcon.Site) async throws {
        guard state == .unlocked, let asked = project(id) else { return }
        iconDownloads.removeValue(forKey: id)?.cancel()
        let answer = Task { try await SiteIcon.icon(of: site, using: iconFetcher) }
        // What the vault cancels when it locks.
        let download = Task {
            await withTaskCancellationHandler { _ = await answer.result } onCancel: { answer.cancel() }
        }
        iconDownloads[id] = download
        await download.value
        // Cancelled, another download may already be in its place.
        guard !download.isCancelled else { throw CancellationError() }
        iconDownloads[id] = nil
        let icon = try await answer.value
        guard state == .unlocked, let index = projects.firstIndex(where: { $0.id == id }),
              projects[index].image == asked.image, projects[index].symbol == asked.symbol,
              projects[index].image != icon else { return }
        var project = projects[index]
        project.image = icon
        project.updatedAt = Date()
        projects[index] = project
    }

    // MARK: Many sites at once

    /// Whether many sites are being asked at once, for the missing icons or for new ones.
    var isAskingSites: Bool {
        if case .running = missingIcons { return true }
        if case .running = iconRefresh { return true }
        return false
    }

    /// Asks `sites` with `find`, four at a time, telling how many are done. Those without an
    /// answer aren't in the result.
    private static func ask(
        _ sites: [SiteIcon.Site],
        _ find: @escaping @MainActor (SiteIcon.Site) async throws -> IconImage?,
        progress: @MainActor (Int) -> Void
    ) async -> [SiteIcon.Site: IconImage] {
        var icons: [SiteIcon.Site: IconImage] = [:]
        var done = 0
        await withTaskGroup(of: (SiteIcon.Site, IconImage?).self) { group in
            var waiting = sites[...]
            func startNext() {
                guard let site = waiting.popFirst() else { return }
                group.addTask { (site, try? await find(site)) }
            }
            for _ in 0..<4 { startNext() }
            while let (site, icon) = await group.next() {
                guard !Task.isCancelled else { return }
                done += 1
                icons[site] = icon
                progress(done)
                startNext()
            }
        }
        return icons
    }

    /// Waits for `work`, which locking the vault cancels meanwhile.
    private func finish(_ work: Task<Void, Never>) async {
        let id = UUID()
        iconDownloads[id] = work
        await work.value
        iconDownloads[id] = nil
    }

    /// When the vault closes: what is on its way is dropped, and so are the decoded icons, which
    /// would show the sites of a locked vault to whoever reads the app's memory.
    func forgetIcons() {
        iconDownloads.values.forEach { $0.cancel() }
        iconDownloads = [:]
        missingIcons = .idle
        iconRefresh = .idle
        replacedIcons = nil
        IconCache.empty()
    }

    /// The icon of `site`: from another access that already has it, or asked for.
    private func findIcon(of site: SiteIcon.Site) async throws -> IconImage {
        if let known = projects.lazy.flatMap(\.credentials).compactMap(\.image).first(where: { $0.site == site.name }) { return known }
        return try await SiteIcon.icon(of: site, using: iconFetcher)
    }

    /// Gives `icon` to the accesses that `fit`, are still on `site` and still have none.
    private func give(_ icon: IconImage, of site: SiteIcon.Site, to fit: (Credential) -> Bool) {
        guard state == .unlocked else { return }
        updateCredentials { credential in
            guard fit(credential), credential.lacksIcon, SiteIcon.site(of: credential.url) == site else { return }
            credential.image = icon
        }
    }

    private func credential(_ id: Credential.ID) -> Credential? {
        projects.lazy.flatMap(\.credentials).first { $0.id == id }
    }

    /// Changes accesses in one go. Their projects aren't stamped as edited: an icon that arrived
    /// by itself must not win over a real edit made on another Mac when a backup is merged.
    private func updateCredentials(_ change: (inout Credential) -> Void) {
        var updated = projects
        for p in updated.indices {
            for c in updated[p].credentials.indices { change(&updated[p].credentials[c]) }
        }
        if updated != projects { projects = updated }
    }
}

extension Credential {
    /// Whether it shows only its kind's icon: no picture, and none picked by the person.
    var lacksIcon: Bool { image == nil && symbol == nil }

    /// Whether it shows the icon its site gave, not something the person chose.
    var hasSiteIcon: Bool {
        guard let from = image?.site else { return false }
        return from == SiteIcon.site(of: url)?.name
    }
}
