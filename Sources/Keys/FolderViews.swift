import SwiftUI

/// What the folder name alert is for.
enum FolderPrompt: Equatable {
    /// A new folder and, if any, the access that goes in it.
    case new(Credential.ID?)
    case rename(CredentialFolder.ID)
}

/// The items of a "Move to folder" menu: the project's folders, none, and a new one.
struct FolderDestinations: View {
    let folders: [CredentialFolder]
    /// The folder the access is in.
    let current: CredentialFolder.ID?
    let put: (CredentialFolder.ID?) -> Void
    let create: () -> Void

    var body: some View {
        ForEach(folders) { folder in
            Button(folder.displayName, systemImage: "folder") { put(folder.id) }
                .disabled(folder.id == current)
        }
        if !folders.isEmpty {
            Button(localized("Sem pasta"), systemImage: "tray") { put(nil) }
                .disabled(current == nil)
            Divider()
        }
        Button(localized("Nova pasta…"), systemImage: "folder.badge.plus", action: create)
    }
}

/// One folder in the project's list: its name, which folds it, and its menu, then its accesses.
/// An access dropped anywhere on it goes in.
struct FolderSection<Content: View>: View {
    let folder: CredentialFolder
    let count: Int
    /// While searching, folders are open and say nothing about being empty.
    let searching: Bool
    @Binding var folded: Bool
    let add: () -> Void
    let rename: () -> Void
    let delete: () -> Void
    let drop: (Credential.ID) -> Bool
    @ViewBuilder let content: Content
    @State private var confirmingDelete = false
    @State private var targeted = false

    private var open: Bool { searching || !folded }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            header
            if open {
                if count > 0 {
                    content
                } else {
                    Text(localized("Pasta vazia. Arraste um acesso para cá ou crie um aqui."))
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.muted)
                        .padding(.vertical, 4)
                        .padding(.leading, 18)
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .contentShape(Rectangle())
        .accessDrop(targeted: $targeted, perform: drop)
        .background(
            // Past the folder's edges, so the highlight frames it without moving anything.
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(Theme.accent.opacity(targeted ? 0.07 : 0))
                .strokeBorder(Theme.accent.opacity(targeted ? 0.5 : 0), lineWidth: 1.5)
                .padding(-6)
        )
        .animation(.easeOut(duration: 0.12), value: targeted)
        .confirmationDialog(localized("Apagar a pasta \(folder.displayName)?"), isPresented: $confirmingDelete) {
            Button(localized("Apagar pasta"), role: .destructive, action: delete)
        } message: {
            Text(localized("Os acessos dela não são apagados: continuam no projeto, fora de pasta."))
        }
    }

    private var header: some View {
        HStack(spacing: 8) {
            Button {
                withAnimation(.easeInOut(duration: 0.18)) { folded.toggle() }
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(Theme.muted)
                        .rotationEffect(.degrees(open ? 90 : 0))
                        .frame(width: 10)
                    Image(systemName: open ? "folder" : "folder.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.accent)
                    Text(folder.displayName)
                        .font(.system(size: 12.5, weight: .semibold))
                        .lineLimit(1)
                    Text("\(count)")
                        .font(.system(size: 11).monospacedDigit())
                        .foregroundStyle(Theme.muted)
                }
                .frame(minHeight: 24)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(searching)
            .accessibilityLabel(localized("Pasta \(folder.displayName)"))
            .accessibilityValue(open ? localized("aberta") : localized("fechada"))
            Spacer(minLength: 8)
            IconButton(symbol: "plus", help: localized("Novo acesso nesta pasta"), action: add)
            Menu {
                actions
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 11, weight: .medium))
                    .frame(width: 24, height: 24)
                    .contentShape(Circle())
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize()
            .help(localized("Renomear ou apagar a pasta"))
        }
        .contentShape(Rectangle())
        .contextMenu { actions }
    }

    @ViewBuilder
    private var actions: some View {
        Button(localized("Novo acesso nesta pasta"), action: add)
        Button(localized("Renomear…"), action: rename)
        Divider()
        Button(localized("Apagar…"), role: .destructive) {
            // An empty folder takes nothing with it, and can be put back.
            if count == 0 && !searching { delete() } else { confirmingDelete = true }
        }
    }
}

extension View {
    /// Takes an access dragged from the list.
    func accessDrop(targeted: Binding<Bool>, perform: @escaping (Credential.ID) -> Bool) -> some View {
        dropDestination(for: DraggedAccess.self) { dropped, _ in
            guard let access = dropped.first else { return false }
            return withAnimation(.easeInOut(duration: 0.2)) { perform(access.id) }
        } isTargeted: {
            targeted.wrappedValue = $0
        }
    }

    /// Asks for a folder's name, new or not.
    func folderPrompt(_ prompt: Binding<FolderPrompt?>, in project: Binding<Project>, created: @escaping () -> Void) -> some View {
        modifier(FolderPromptAlert(prompt: prompt, project: project, created: created))
    }
}

private struct FolderPromptAlert: ViewModifier {
    @Binding var prompt: FolderPrompt?
    @Binding var project: Project
    let created: () -> Void
    @State private var name = ""

    func body(content: Content) -> some View {
        content
            .onChange(of: prompt) { _, new in
                switch new {
                case .new: name = ""
                case .rename(let id): name = project.folders.first { $0.id == id }?.name ?? ""
                case nil: break
                }
            }
            .alert(localized("Nome da pasta"), isPresented: Binding(get: { prompt != nil }, set: { if !$0 { prompt = nil } }), presenting: prompt) { prompt in
                TextField(localized("Produção, Financeiro, Redes sociais…"), text: $name)
                Button(localized("Salvar")) { save(prompt) }
                Button(localized("Cancelar"), role: .cancel) {}
            }
    }

    private func save(_ prompt: FolderPrompt) {
        // In one change, so the vault is saved once.
        var changed = project
        switch prompt {
        case .new(let access):
            guard let folder = changed.addFolder(named: name) else { return }
            if let access { changed.putCredential(access, in: folder) }
            withAnimation(.easeInOut(duration: 0.2)) { project = changed }
            created()
        case .rename(let id):
            changed.renameFolder(id, to: name)
            project = changed
        }
    }
}
