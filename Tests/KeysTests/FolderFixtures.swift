import Foundation
@testable import Keys

/// A project with four accesses, "a" to "d", and folders "Prod" (b, c) and "Ads" (none).
struct Foldered {
    var project: Project
    var prod: CredentialFolder.ID { id("Prod") }
    var ads: CredentialFolder.ID { id("Ads") }

    init() {
        project = Project(name: "Shop", credentials: ["a", "b", "c", "d"].map { Credential(title: $0) })
        project.addFolder(named: "Prod")
        project.addFolder(named: "Ads")
        project.putCredential(access("b"), in: prod)
        project.putCredential(access("c"), in: prod)
    }

    func id(_ name: String) -> CredentialFolder.ID { project.folders.first { $0.name == name }?.id ?? UUID() }
    func access(_ title: String) -> Credential.ID { project.credentials.first { $0.title == title }?.id ?? UUID() }
    var layout: String { project.folderLayout }
}

extension Project {
    /// "a d | Ads: | Prod: b c": the accesses in no folder, then each folder, as listed.
    var folderLayout: String {
        ([credentials(in: nil).map(\.title).joined(separator: " ")]
            + sortedFolders.map { folder in ([folder.name + ":"] + credentials(in: folder.id).map(\.title)).joined(separator: " ") })
            .joined(separator: " | ")
    }
}

/// A foldered project after being saved and read again.
func foldersAfterSaving() -> Bool {
    let contents = VaultContents(projects: [Foldered().project])
    return (try? Vault.decode(Vault.encode(contents))) == contents
}

/// A vault from before folders: what it reads as, whether saving loses nothing it had.
func vaultFromBeforeFolders() -> (layout: String, nothingLost: Bool) {
    guard let project = decodedProject(#""credentials":[{"title":"a","password":"p"},{"title":"b"}]"#) else { return ("failed", false) }
    return (project.folderLayout, project.credentials.first?.password == "p" && vaultFromBeforeIcons().nothingLost)
}

/// Accesses that point at a folder that isn't there, or at something that isn't an id.
func accessesInFoldersThatAreNot() -> String {
    decodedProject(#""folders":[{"id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0001","name":"Prod"}],"credentials":[{"title":"a","folderID":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0009"},{"title":"b","folderID":7},{"title":"c","folderID":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0001"}]"#)?.folderLayout ?? "failed"
}

private func decodedProject(_ fields: String) -> Project? {
    (try? Vault.decode(Data("{\"projects\":[{\"name\":\"Shop\",\(fields)}]}".utf8)))?.projects.first
}

/// An access of a folder moved and copied to another project: how both projects end up.
func folderedAccessLeaves(copying: Bool) -> [String] {
    let shop = Foldered()
    let other = Project(name: "Blog")
    let projects = [shop.project, other]
    let result = copying
        ? projects.duplicatingCredential(shop.access("b"), from: shop.project.id, to: other.id, at: Date()).projects
        : projects.movingCredential(shop.access("b"), from: shop.project.id, to: other.id, at: Date())
    return result.map(\.folderLayout) + ["\(result.flatMap(\.credentials).filter { $0.folderID != nil }.count) in folders"]
}

/// Merging a backup where "b" was since moved here to a folder of another project: the backup's
/// copy, with a newer password, must bring neither its old folder nor its old project.
func mergedFolders() -> [String] {
    let shop = Foldered()
    var blog = Project(name: "Blog")
    blog.addFolder(named: "Hosting")
    let old = [shop.project, blog]
    var mine = old.movingCredential(shop.access("b"), from: shop.project.id, to: blog.id, at: Date())
    mine[1].putCredential(shop.access("b"), in: blog.folders[0].id)
    var theirs = old
    theirs[0].credentials[1].password = "newer"
    theirs[0].credentials[1].updatedAt = Date().addingTimeInterval(60)
    let merged = VaultContents(projects: mine).merging(VaultContents(projects: theirs)).contents.projects
    return merged.map(\.folderLayout) + [merged[1].credentials.first?.password ?? ""]
}

/// Deleting a folder in a vault, then undoing it after `meanwhile`.
@MainActor
func folderDeletedAndPutBack(meanwhile: (inout Foldered) -> Void = { _ in }) -> (deleted: String, back: String) {
    var shop = Foldered()
    let prod = shop.prod
    let vault = Vault(previewing: .unlocked)
    vault.projects = [shop.project]
    vault.deleteFolder(prod, from: shop.project.id)
    shop.project = vault.projects[0]
    let deleted = shop.layout
    meanwhile(&shop)
    vault.projects = [shop.project]
    Toaster.shared.current?.action?()
    Toaster.shared.dismiss()
    return (deleted, vault.projects[0].folderLayout)
}

/// What searching a foldered project finds, in its list, in the menu bar and in the sidebar.
func foundByFolder(_ query: String) -> (list: [String], menuBar: [String], sidebar: String?) {
    let shop = Foldered().project
    let list = shop.credentials.filter { shop.matches($0, query) }.map(\.title)
    let menuBar = Search.quickMatches(in: [shop], query: query).map { match in
        guard case .credential(let access) = match.item else { return "" }
        return access.title + (match.folder.map { "@\($0)" } ?? "")
    }
    return (list, menuBar, ProjectSearch.rank([shop], query: query).first.map { "\($0.reason.map { "\($0)" } ?? "name")" })
}
