import CoreTransferable
import UniformTypeIdentifiers

/// A folder that groups accesses inside a project. It holds nothing itself: each access says which
/// folder it is in (`Credential.folderID`), so an access is always in its project's list, and one
/// whose folder no longer exists is simply shown outside of any. Folders don't go inside folders:
/// subprojects already do that.
struct CredentialFolder: Codable, Identifiable, Hashable {
    var id = UUID()
    var name = ""

    var displayName: String { name.isEmpty ? localized("Sem nome") : name }
}

extension CredentialFolder {
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        name = try container.decodeIfPresent(String.self, forKey: .name) ?? ""
    }
}

/// A folder taken out of a project and the accesses that were in it, to put it back.
struct RemovedFolder: Equatable {
    let folder: CredentialFolder
    let index: Int
    let members: [Credential.ID]
}

extension Project {
    /// The folders as listed: by name.
    var sortedFolders: [CredentialFolder] {
        folders.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// The folder an access is in; nil when it's in none, or in one that no longer exists.
    func folder(of credential: Credential) -> CredentialFolder? {
        guard let id = credential.folderID else { return nil }
        return folders.first { $0.id == id }
    }

    /// The accesses directly in a folder or, with nil, those in none, in the project's order.
    func credentials(in folder: CredentialFolder.ID?) -> [Credential] {
        credentials.filter { self.folder(of: $0)?.id == folder }
    }

    /// Whether the access is found by `query`, by its own fields or its folder's name.
    func matches(_ credential: Credential, _ query: String) -> Bool {
        Search.contains(query, in: credential.searchFields + [folder(of: credential)?.name ?? ""])
    }

    /// Adds a folder; nil when the name is blank.
    @discardableResult
    mutating func addFolder(named name: String) -> CredentialFolder.ID? {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return nil }
        let folder = CredentialFolder(name: name)
        folders.append(folder)
        return folder.id
    }

    /// Renames a folder; a blank name changes nothing.
    mutating func renameFolder(_ id: CredentialFolder.ID, to name: String) {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, let index = folders.firstIndex(where: { $0.id == id }) else { return }
        folders[index].name = name
    }

    /// Puts an access in a folder of this project or, with nil, in none. False when either isn't here.
    @discardableResult
    mutating func putCredential(_ id: Credential.ID, in folder: CredentialFolder.ID?) -> Bool {
        guard folder == nil || folders.contains(where: { $0.id == folder }),
              let index = credentials.firstIndex(where: { $0.id == id }) else { return false }
        credentials[index].folderID = folder
        return true
    }

    /// Takes a folder out. Its accesses stay in the project, in no folder.
    mutating func removeFolder(_ id: CredentialFolder.ID) -> RemovedFolder? {
        guard let index = folders.firstIndex(where: { $0.id == id }) else { return nil }
        let members = credentials.filter { $0.folderID == id }.map(\.id)
        let folder = folders.remove(at: index)
        for i in credentials.indices where credentials[i].folderID == id { credentials[i].folderID = nil }
        return RemovedFolder(folder: folder, index: index, members: members)
    }

    /// Puts a folder back with the accesses it had, except those since deleted, moved to another
    /// project or put in another folder.
    mutating func restoreFolder(_ removed: RemovedFolder) {
        guard !folders.contains(where: { $0.id == removed.folder.id }) else { return }
        folders.insert(removed.folder, at: min(removed.index, folders.count))
        for i in credentials.indices where removed.members.contains(credentials[i].id) && folder(of: credentials[i]) == nil {
            credentials[i].folderID = removed.folder.id
        }
    }
}

extension Vault {
    /// Deletes a folder, keeping its accesses, with a way to put it back for a few seconds.
    func deleteFolder(_ id: CredentialFolder.ID, from projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }) else { return }
        var project = projects[p]
        guard let removed = project.removeFolder(id) else { return }
        project.updatedAt = Date()
        projects[p] = project
        Toaster.shared.deleted(localized("Pasta apagada")) { [weak self] in
            self?.restoreFolder(removed, in: projectID)
        }
    }

    func restoreFolder(_ removed: RemovedFolder, in projectID: Project.ID) {
        guard let p = projects.firstIndex(where: { $0.id == projectID }) else { return }
        var project = projects[p]
        project.restoreFolder(removed)
        project.updatedAt = Date()
        projects[p] = project
    }
}

/// An access being dragged to a folder: only its id, and only inside the app.
struct DraggedAccess: Codable, Transferable {
    let id: Credential.ID

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: .keysAccess).visibility(.ownProcess)
    }
}

extension UTType {
    /// Declared in Info.plist.
    static let keysAccess = UTType(exportedAs: "com.guilhermekollet.keys.access")
}
