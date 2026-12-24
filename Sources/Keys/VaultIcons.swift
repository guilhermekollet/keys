import Foundation

/// How far the download of every icon missing in the vault is.
enum MissingIcons: Equatable {
    case idle
    case running(done: Int, total: Int)
    /// Accesses that got an icon, and sites that had none to give.
    case finished(found: Int, without: Int)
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

    /// The accesses whose icon is on its way, which show it (see CredentialIcon).
    var loadingIcons: Set<Credential.ID> { Set(iconDownloads.keys) }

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
        if case .running = missingIcons { return }
        let sites = Array(sitesWithoutIcon.keys)
        guard state == .unlocked, !sites.isEmpty else { return }
        missingIcons = .running(done: 0, total: sites.count)
        let work = Task { [weak self] in
            var icons: [SiteIcon.Site: IconImage] = [:]
            var done = 0
            await withTaskGroup(of: (SiteIcon.Site, IconImage?).self) { group in
                var waiting = sites[...]
                func startNext() {
                    guard let site = waiting.popFirst() else { return }
                    group.addTask { [weak self] in (site, try? await self?.findIcon(of: site)) }
                }
                for _ in 0..<4 { startNext() }
                while let (site, icon) = await group.next() {
                    guard !Task.isCancelled else { return }
                    done += 1
                    icons[site] = icon
                    self?.missingIcons = .running(done: done, total: sites.count)
                    startNext()
                }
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
}
