import SwiftUI

/// The project's accesses in its list: logins, databases, servers and API keys, those matching
/// `query` while there's a search. Opening and deleting are the project's (see ProjectView).
struct CredentialsSection: View {
    let credentials: [Credential]
    /// The access open in the side panel, highlighted in the list.
    let selected: Credential.ID?
    let open: (Credential.ID) -> Void
    /// The projects an access here can move to.
    let destinations: () -> [CredentialDestination]
    let move: (Credential.ID, Project.ID) -> Void
    /// Puts a copy of the access in another project; the original stays.
    var duplicate: (Credential.ID, Project.ID) -> Void = { _, _ in }
    /// The project's folders, and putting an access in one, in none (nil) or in a new one.
    let folders: [CredentialFolder]
    let put: (Credential.ID, CredentialFolder.ID?) -> Void
    let putInNewFolder: (Credential.ID) -> Void
    let delete: (Credential.ID) -> Void
    @EnvironmentObject private var vault: Vault

    var body: some View {
        Card {
            VStack(spacing: 0) {
                ForEach(credentials) { credential in
                    if credential.id != credentials.first?.id { RowDivider() }
                    CredentialRow(credential: credential, selected: credential.id == selected) { open(credential.id) }
                        .draggable(DraggedAccess(id: credential.id))
                        .contextMenu {
                            Button(localized("Abrir")) { open(credential.id) }
                            Menu(localized("Mover para a pasta")) {
                                FolderDestinations(
                                    folders: folders,
                                    current: folders.first { $0.id == credential.folderID }?.id,
                                    put: { put(credential.id, $0) },
                                    create: { putInNewFolder(credential.id) }
                                )
                            }
                            .disabled(credential.isEmpty)
                            Menu(localized("Mover para")) {
                                CredentialDestinations(destinations: destinations) { move(credential.id, $0) }
                            }
                            .disabled(credential.isEmpty)
                            Menu(localized("Duplicar em")) {
                                CredentialDestinations(destinations: destinations) { duplicate(credential.id, $0) }
                            }
                            .disabled(credential.isEmpty)
                            RefreshIconItem(credential: credential, vault: vault)
                            Divider()
                            Button(localized("Apagar acesso…"), role: .destructive) { delete(credential.id) }
                        }
                }
            }
        }
    }
}

/// The items of a "Move to" menu: projects and subprojects by their path.
struct CredentialDestinations: View {
    let destinations: () -> [CredentialDestination]
    let move: (Project.ID) -> Void

    var body: some View {
        let available = destinations()
        if available.isEmpty {
            Text(localized("Nenhum outro projeto"))
        }
        ForEach(available) { destination in
            Button(destination.path.isEmpty ? localized("Sem nome") : destination.path) { move(destination.id) }
        }
    }
}

struct CredentialRow: View {
    let credential: Credential
    var selected = false
    let open: () -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 12) {
            CredentialIcon(credential: credential, size: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(credential.displayTitle.isEmpty ? localized("Sem nome") : credential.displayTitle)
                    .font(.system(size: 13, weight: .medium))
                Text(credential.username.isEmpty ? credential.kind.label : credential.username)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.muted)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            if !credential.username.isEmpty {
                CopyButton(value: credential.username, symbol: "person", help: localized("Copiar o usuário"))
            }
            CopyButton(value: credential.password, secret: true, symbol: "key", help: localized("Copiar a senha"))
            if let url = URL(string: credential.url), let scheme = url.scheme, ["http", "https"].contains(scheme) {
                IconButton(symbol: "arrow.up.right", help: localized("Abrir \(url.host() ?? credential.url)")) {
                    NSWorkspace.shared.open(url)
                }
            }
        }
        .padding(.vertical, 7)
        .padding(.horizontal, 8)
        .background(
            Theme.paper.opacity(selected ? 0.08 : hovering ? 0.04 : 0),
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        // Back out to the card's edge, so the highlight doesn't shift the row.
        .padding(.horizontal, -8)
        .contentShape(Rectangle())
        // A click anywhere but on the buttons opens the access: theirs come first.
        .onTapGesture(perform: open)
        .onHover { hovering = $0 }
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(selected ? [.isButton, .isSelected] : .isButton)
        .accessibilityAction(.default, open)
    }
}

/// An access's picture or, without one, its icon on its tinted tile. While its site's icon is on
/// its way, a ring turns in the icon's place; if none comes, the icon is back.
struct CredentialIcon: View {
    let credential: Credential
    var size: CGFloat = 28
    /// Follows the project the access is in (see ProjectView).
    @Environment(\.iconStyle) private var style
    @Environment(\.loadingIcons) private var loadingIcons

    private var loading: Bool { loadingIcons.contains(credential.id) }

    var body: some View {
        ZStack {
            if !loading, let drawn = credential.image.flatMap(IconCache.drawn) {
                IconTile(drawn: drawn, size: size)
                    .transition(.opacity)
            } else {
                Image(systemName: credential.displaySymbol)
                    .iconStyle(style, size: size * 0.46)
                    .foregroundStyle(Theme.accent)
                    .opacity(loading ? 0 : 1)
                    .frame(width: size, height: size)
                    .background(Theme.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
                    .overlay { if loading { LoadingRing(size: size * 0.5).transition(.opacity) } }
            }
        }
        // A site's icon arrives a moment after its address is typed.
        .animation(.easeOut(duration: 0.25), value: credential.image)
        .animation(.easeOut(duration: 0.2), value: loading)
    }
}

/// An access's icon that asks its site for it again on a click, with an arrow over its corner
/// while the pointer is there. One the person chose is only shown: the menu can replace it.
struct RefreshableIcon: View {
    let credential: Credential
    let size: CGFloat
    /// Shows the arrow from the start, for the screenshots `--snapshot` takes.
    var pointed = false
    @EnvironmentObject private var vault: Vault
    @Environment(\.loadingIcons) private var loadingIcons
    @State private var hovering = false

    var body: some View {
        if let site = SiteIcon.site(of: credential.url), credential.lacksIcon || credential.hasSiteIcon {
            let loading = loadingIcons.contains(credential.id)
            Button { vault.refreshIcon(of: credential.id) } label: {
                CredentialIcon(credential: credential, size: size)
                    .overlay(alignment: .bottomTrailing) {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(Theme.ink)
                            .frame(width: 20, height: 20)
                            .background(Theme.accent, in: Circle())
                            .offset(x: 5, y: 5)
                            .opacity((hovering || pointed) && !loading ? 1 : 0)
                            .animation(.easeOut(duration: 0.15), value: hovering)
                    }
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .onHover { hovering = $0 }
            .help(localized("Pede o ícone direto a \(site.name), sem enviar o resto do endereço"))
            .accessibilityLabel(credential.refreshIconTitle)
        } else {
            CredentialIcon(credential: credential, size: size)
        }
    }
}

/// The same in an access's menus, where there is a site to ask.
struct RefreshIconItem: View {
    let credential: Credential
    let vault: Vault

    var body: some View {
        if SiteIcon.site(of: credential.url) != nil {
            Divider()
            Button(credential.refreshIconTitle) { vault.refreshIcon(of: credential.id) }
                .disabled(vault.loadingIcons.contains(credential.id))
        }
    }
}

private extension Credential {
    /// Says when it takes the place of something the person chose.
    var refreshIconTitle: String {
        if hasSiteIcon { return localized("Atualizar ícone do site") }
        return lacksIcon ? localized("Baixar o ícone do site") : localized("Usar o ícone do site")
    }
}

/// A ring that turns while something is on its way. With reduced motion it stays still and
/// breathes instead.
struct LoadingRing: View {
    let size: CGFloat
    var color = Theme.accent
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let width = max(1.5, size * 0.11)
        TimelineView(.animation) { context in
            let time = context.date.timeIntervalSinceReferenceDate
            ZStack {
                Circle().stroke(color.opacity(0.18), lineWidth: width)
                Circle()
                    .trim(from: 0, to: 0.28)
                    .stroke(color, style: StrokeStyle(lineWidth: width, lineCap: .round))
                    .rotationEffect(.degrees(reduceMotion ? -90 : time.truncatingRemainder(dividingBy: 0.9) / 0.9 * 360))
            }
            .opacity(reduceMotion ? 0.65 + 0.35 * sin(time * 3) : 1)
        }
        .padding(width / 2)
        .frame(width: size, height: size)
        .accessibilityElement()
        .accessibilityLabel(localized("Baixando o ícone…"))
    }
}

/// One access in the panel floating on the project's right; the changes apply as they are typed.
/// What is done most, opening and copying, sits on top; the details to edit come below, and moving
/// and deleting wait in "More", away from a stray click.
/// One access in the panel floating on the project's right. It opens to read, as in Passwords: a
/// click on a line copies it, and the password shows while the pointer is over it. Edit turns the
/// lines into fields (a new access starts there); Cancel puts back what was there when editing
/// began, Done goes back to reading. Changes apply as they are typed, as before.
struct CredentialEditor: View {
    @Binding var credential: Credential
    @EnvironmentObject private var vault: Vault
    let close: () -> Void
    let destinations: () -> [CredentialDestination]
    let move: (Project.ID) -> Void
    var duplicate: (Project.ID) -> Void = { _ in }
    /// The project's folders, and asking the name of a new one to put the access in.
    var folders: [CredentialFolder] = []
    var putInNewFolder: () -> Void = {}
    /// Opens on the fields, for the screenshots `--snapshot` takes.
    var startsEditing = false
    /// Why the password review suggests changing this access's password, if it does.
    var concerns: [PasswordReview.Concern] = []
    let delete: () -> Void
    @State private var editing = false
    /// The access as it was when editing began, for Cancel.
    @State private var before: Credential?
    /// The address whose site's icon was last seen to.
    @State private var settledURL = ""
    @FocusState private var addressFocused: Bool
    @State private var revealed = false
    @State private var generator = PasswordGenerator()
    @State private var showsGenerator = false
    @State private var choosingSymbol = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if editing {
                editHeader
                    .padding([.horizontal, .top], 18)
                    .padding(.bottom, 14)
            } else {
                HStack {
                    Spacer()
                    IconButton(symbol: "xmark", help: localized("Fechar"), action: close)
                        .keyboardShortcut(.cancelAction)
                }
                .padding([.horizontal, .top], 12)
            }
            ScrollView {
                Group {
                    if editing { editContent } else { readContent }
                }
                .padding(.horizontal, 18)
                .padding(.bottom, 18)
            }
            .scrollBounceBehavior(.basedOnSize)
            footer
        }
        .foregroundStyle(Theme.paper)
        .tint(Theme.accent)
        .onChange(of: credential.password) {
            credential.updatedAt = Date()
            credential.passwordChangedAt = credential.updatedAt
            // A new password hasn't been checked yet.
            credential.breachCount = nil
            credential.breachCheckedAt = nil
        }
        .onChange(of: credential.recoveryCodes) { credential.updatedAt = Date() }
        .onAppear {
            // A new access has nothing to read yet.
            if credential.isEmpty || startsEditing { beginEditing() }
        }
        // Closed, or gone to another access, in the middle of editing: that ends it too.
        .onDisappear(perform: settleAddress)
    }

    // MARK: Reading

    private var readContent: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(spacing: 8) {
                RefreshableIcon(credential: credential, size: 56)
                Text(credential.displayTitle.isEmpty ? localized("Sem nome") : credential.displayTitle)
                    .font(Theme.display(21))
                    .multilineTextAlignment(.center)
                    .lineLimit(2)
                Text(localized("Editado \(credential.updatedAt.formatted(.relative(presentation: .named).locale(Interface.locale)))"))
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.muted)
            }
            .frame(maxWidth: .infinity)
            .padding(.bottom, 4)

            let fields = credential.readFields
            if !fields.isEmpty {
                VStack(spacing: 0) {
                    ForEach(fields, id: \.self) { field in
                        if field != fields.first { RowDivider() }
                        CopyRow(field: field, value: credential.value(of: field), webURL: field == .url ? webURL : nil)
                    }
                }
                .padding(.horizontal, 12)
                .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            if case .breached(let times)? = concerns.first {
                // The one firm note: a password seen in breaches is tried first by attackers.
                Label(localized("Esta senha apareceu em \(times) vazamentos públicos. Troque assim que puder."), systemImage: "exclamationmark.shield")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.color(.amber))
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.color(.amber).opacity(0.1), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            } else if !concerns.isEmpty {
                // A suggestion, not a warning: quiet, and gone once the password changes.
                Label(concerns.map(\.label).joined(separator: " · ") + ". " + localized("Vale trocar quando puder."), systemImage: "shield.lefthalf.filled")
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.muted)
                    .padding(.horizontal, 4)
            }
            if !credential.recoveryCodes.isEmpty {
                RecoveryCodesSection(codes: $credential.recoveryCodes)
            }
            if !credential.notes.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text(localized("Notas"))
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(Theme.muted)
                    Text(credential.notes)
                        .font(.system(size: 12.5))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(12)
                .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
    }

    // MARK: Editing

    private var editContent: some View {
        VStack(alignment: .leading, spacing: 16) {
            section(localized("Detalhes")) {
                VStack(spacing: 0) {
                    row(localized("Tipo")) {
                        Picker(localized("Tipo"), selection: $credential.kind) {
                            ForEach(Credential.Kind.allCases) { kind in
                                Label(kind.label, systemImage: kind.symbol).tag(kind)
                            }
                        }
                        .labelsHidden()
                        .pickerStyle(.menu)
                        .buttonStyle(.plain)
                        .fixedSize()
                        Spacer(minLength: 0)
                    }
                    RowDivider()
                    row(localized("Nome")) {
                        TextField(localized("Painel da Vercel, banco de produção…"), text: $credential.title)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5))
                    }
                    if !folders.isEmpty {
                        RowDivider()
                        row(localized("Pasta")) {
                            Picker(localized("Pasta"), selection: folder) {
                                Text(localized("Sem pasta")).tag(CredentialFolder.ID?.none)
                                ForEach(folders) { Label($0.displayName, systemImage: "folder").tag(Optional($0.id)) }
                            }
                            .labelsHidden()
                            .pickerStyle(.menu)
                            .buttonStyle(.plain)
                            .fixedSize()
                            Spacer(minLength: 0)
                        }
                    }
                    RowDivider()
                    row(localized("Endereço")) {
                        TextField("https://", text: $credential.url)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                            .focused($addressFocused)
                            // Left with an address in it, it brings its site's icon right away.
                            .onChange(of: addressFocused) { if !addressFocused { settleAddress() } }
                    }
                    RowDivider()
                    row(localized("Usuário")) {
                        TextField(localized("Usuário"), text: $credential.username)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12.5, design: .monospaced))
                    }
                    RowDivider()
                    row(localized("Senha")) {
                        Group {
                            if revealed {
                                TextField(localized("Senha"), text: $credential.password)
                            } else {
                                SecureField(localized("Senha"), text: $credential.password)
                            }
                        }
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5, design: .monospaced))
                        IconButton(symbol: revealed ? "eye.slash" : "eye", help: revealed ? localized("Ocultar") : localized("Mostrar")) {
                            withAnimation(.easeOut(duration: 0.15)) { revealed.toggle() }
                        }
                        IconButton(symbol: "wand.and.stars", help: localized("Gerar senha"), color: Theme.accent) {
                            showsGenerator.toggle()
                        }
                        .popover(isPresented: $showsGenerator, arrowEdge: .bottom) {
                            GeneratorPopover(generator: $generator) { password in
                                credential.password = password
                                revealed = true
                                showsGenerator = false
                            }
                        }
                    }
                }
                .padding(.horizontal, 12)
                .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
            RecoveryCodesSection(codes: $credential.recoveryCodes)
            section(localized("Notas")) {
                TextEditor(text: $credential.notes)
                    .font(.system(size: 12.5))
                    .scrollContentBackground(.hidden)
                    .padding(6)
                    .frame(minHeight: 96)
                    .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            }
        }
    }

    private func beginEditing() {
        before = credential
        settledURL = credential.url
        withAnimation(.easeOut(duration: 0.18)) { editing = true }
    }

    /// Asks for the icon of the address typed so far, once per address.
    private func settleAddress() {
        guard let before, let url = vault.address(of: before.id) else { return }
        vault.addressChanged(of: before.id, from: settledURL)
        settledURL = url
    }

    /// Back to reading, keeping the changes.
    private func finishEditing() {
        // Any change counts as an edit for "Edited…", not only the password's (Cancel brings
        // back what was there, so it changes nothing).
        if let before, before != credential { credential.updatedAt = Date() }
        settleAddress()
        before = nil
        revealed = false
        // A new access closed without anything in it isn't kept (see ProjectView).
        if credential.isEmpty { close(); return }
        withAnimation(.easeOut(duration: 0.18)) { editing = false }
    }

    /// Puts back the access as it was when editing began.
    private func cancelEditing() {
        if let before {
            vault.stopIcon(of: before.id)
            settledURL = before.url
            credential = before
            // Putting the password back stamps the access as just edited (see `body`); it wasn't.
            DispatchQueue.main.async {
                credential.updatedAt = before.updatedAt
                credential.passwordChangedAt = before.passwordChangedAt
                credential.breachCount = before.breachCount
                credential.breachCheckedAt = before.breachCheckedAt
            }
        }
        finishEditing()
    }

    private var footer: some View {
        HStack(spacing: 8) {
            if editing {
                Button(localized("Cancelar"), action: cancelEditing)
                    .buttonStyle(PillButtonStyle(prominent: false))
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button(localized("Concluir"), action: finishEditing)
                    .buttonStyle(PillButtonStyle())
                    .keyboardShortcut(.defaultAction)
            } else {
                moreMenu
                Spacer()
                Button(action: beginEditing) {
                    Label(localized("Editar"), systemImage: "pencil")
                }
                .buttonStyle(PillButtonStyle())
                .keyboardShortcut("e", modifiers: .command)
                .help(localized("Editar (⌘E)"))
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 14)
        .overlay(alignment: .top) { Rectangle().fill(Theme.hairline).frame(height: 1) }
    }

    /// The address, when it is a page the browser can open.
    private var webURL: URL? {
        guard let url = URL(string: credential.url), let scheme = url.scheme, ["http", "https"].contains(scheme) else { return nil }
        return url
    }

    /// The folder it is in; one that no longer exists reads as none.
    private var folder: Binding<CredentialFolder.ID?> {
        Binding(
            get: { folders.first { $0.id == credential.folderID }?.id },
            set: { credential.folderID = $0 }
        )
    }

    private var moreMenu: some View {
        Menu {
            Menu(localized("Mover para a pasta")) {
                FolderDestinations(folders: folders, current: folder.wrappedValue, put: { folder.wrappedValue = $0 }, create: putInNewFolder)
            }
            .disabled(credential.isEmpty)
            Menu(localized("Mover para")) {
                CredentialDestinations(destinations: destinations, move: move)
            }
            // An access with nothing in it isn't kept, so there's nothing to move or copy.
            .disabled(credential.isEmpty)
            Menu(localized("Duplicar em")) {
                CredentialDestinations(destinations: destinations, move: duplicate)
            }
            .disabled(credential.isEmpty)
            RefreshIconItem(credential: credential, vault: vault)
            Divider()
            Button(localized("Apagar acesso…"), role: .destructive, action: delete)
        } label: {
            Label(localized("Mais"), systemImage: "ellipsis")
                .labelStyle(.titleAndIcon)
        }
        .menuStyle(.button)
        .buttonStyle(PillButtonStyle(prominent: false))
        .menuIndicator(.hidden)
        .fixedSize()
    }

    private var editHeader: some View {
        HStack(spacing: 12) {
            Button {
                choosingSymbol.toggle()
            } label: {
                CredentialIcon(credential: credential, size: 40)
                    .overlay(alignment: .bottomTrailing) {
                        Image(systemName: "pencil")
                            .font(.system(size: 8, weight: .bold))
                            .foregroundStyle(Theme.ink)
                            .frame(width: 15, height: 15)
                            .background(Theme.accent, in: Circle())
                            .offset(x: 4, y: 4)
                    }
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(localized("Trocar o ícone"))
            .accessibilityLabel(localized("Trocar o ícone"))
            .iconDropOnIcon { credential.image = $0 }
            .popover(isPresented: $choosingSymbol, arrowEdge: .bottom) {
                CredentialSymbolPicker(credential: $credential)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(credential.displayTitle.isEmpty ? localized("Novo acesso") : credential.displayTitle)
                    .font(Theme.display(19))
                    .lineLimit(1)
                Text(webURL?.host() ?? credential.kind.label)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.muted)
                    .lineLimit(1)
            }
            Spacer(minLength: 8)
            IconButton(symbol: "xmark", help: localized("Fechar"), action: close)
        }
    }

    private func section<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Theme.muted)
                .padding(.leading, 2)
            content()
        }
    }

    /// A line of the details: its name on the left, what to edit on the right.
    private func row<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 8) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.muted)
                .frame(width: 66, alignment: .leading)
            content()
        }
        .frame(minHeight: 36)
    }
}

/// A line of an access being read: its name and its value (the password masked, shown while the
/// pointer is over it if Settings allow). A click anywhere on it copies the value: the line gives a
/// little as it's pressed, the value turns into "Copied" for a moment, and the trackpad taps. The
/// address also has a button to open it.
struct CopyRow: View {
    let field: Credential.Field
    let value: String
    var webURL: URL?
    @AppStorage(Preferences.revealOnHoverKey) private var revealOnHover = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false
    @State private var pressed = false
    @State private var revealed = false
    @State private var copied = false
    /// Counts copies, so each one taps the trackpad.
    @State private var copies = 0

    private var secret: Bool { field == .password }

    private var label: String {
        switch field {
        case .username: localized("Usuário")
        case .password: localized("Senha")
        case .url: localized("Site")
        }
    }

    private var showsValue: Bool { !secret || revealed || (revealOnHover && hovering) }

    /// What the line shows on the right: the value, the mask, or that it was copied.
    private var shown: String {
        if copied { return localized("Copiado") }
        if !showsValue { return String(repeating: "•", count: 12) }
        return field == .url ? webURL?.host() ?? value : value
    }

    private var swap: AnyTransition {
        reduceMotion ? .opacity : AnyTransition(BlurReplaceTransition(configuration: .downUp))
    }

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 8) {
                Text(label)
                    .font(.system(size: 11.5))
                    .foregroundStyle(Theme.paper.opacity(hovering ? 0.75 : 0.6))
                    .frame(width: 66, alignment: .leading)
                ZStack(alignment: .trailing) {
                    HStack(spacing: 5) {
                        if copied {
                            Image(systemName: "checkmark")
                                .font(.system(size: 10.5, weight: .bold))
                        }
                        Text(shown)
                            .font(.system(size: 12.5, weight: copied ? .medium : .regular, design: secret && !copied ? .monospaced : .default))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .foregroundStyle(copied ? Theme.paper : Theme.paper.opacity(showsValue ? 0.95 : 0.55))
                    .id(shown)
                    .transition(swap)
                }
                .frame(maxWidth: .infinity, alignment: .trailing)
            }
            .contentShape(Rectangle())
            .scaleEffect(pressed && !reduceMotion ? 0.985 : 1, anchor: .center)
            // Pressed and released here: a copy, unless the pointer left the line on the way.
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in if !pressed { pressed = true } }
                    .onEnded { end in
                        pressed = false
                        if abs(end.translation.width) < 12, abs(end.translation.height) < 12 { copy() }
                    }
            )
            if secret && !revealOnHover {
                IconButton(symbol: revealed ? "eye.slash" : "eye", help: revealed ? localized("Ocultar") : localized("Mostrar")) {
                    withAnimation(.easeOut(duration: 0.15)) { revealed.toggle() }
                }
            }
            if let webURL {
                IconButton(symbol: "arrow.up.right", help: localized("Abrir \(webURL.host() ?? value)")) {
                    NSWorkspace.shared.open(webURL)
                }
            }
        }
        .frame(minHeight: 38)
        .padding(.horizontal, 8)
        .background(
            Theme.paper.opacity(copied ? 0.1 : pressed ? 0.08 : hovering ? 0.045 : 0),
            in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )
        .padding(.horizontal, -8)
        .onHover { hovering = $0 }
        .pointerStyle(.link)
        .animation(.easeOut(duration: 0.14), value: hovering)
        .animation(.spring(response: 0.22, dampingFraction: 0.7), value: pressed)
        .animation(.easeOut(duration: 0.2), value: shown)
        .sensoryFeedback(.alignment, trigger: copies)
        .help(localized("Clique para copiar"))
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(label)
        .accessibilityAction(named: localized("Copiar"), copy)
    }

    private func copy() {
        Clipboard.copy(value, secret: secret)
        copies += 1
        copied = true
        Task {
            try? await Task.sleep(for: .seconds(1.2))
            copied = false
        }
    }
}

/// An access's icon: the site's own or a picture, above the grid of symbols. Picking a symbol
/// takes the picture's place; with neither, it follows the access's kind.
struct CredentialSymbolPicker: View {
    @Binding var credential: Credential
    @Environment(\.dismiss) private var dismiss
    @Environment(\.iconStyle) private var style

    var body: some View {
        let automatic = credential.kind.symbol
        VStack(alignment: .leading, spacing: 12) {
            IconPictureSection(
                image: credential.image,
                sites: SiteIcon.site(of: credential.url).map { [$0] } ?? [],
                hintWithoutSite: localized("Preencha o endereço do acesso para baixar o ícone do site, ou solte uma imagem aqui.")
            ) { image in
                // The address may have changed while its icon was on the way.
                if let site = image?.site, site != SiteIcon.site(of: credential.url)?.name { return }
                credential.image = image
            }
            HStack {
                Text(localized("Ícone"))
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(Theme.muted)
                Spacer()
                Button(localized("Usar o do tipo")) { pick(nil) }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(credential.lacksIcon ? Theme.muted : Theme.accent)
                    .disabled(credential.lacksIcon)
            }
            SymbolGrid(categories: Credential.symbolCategories, selected: credential.image == nil ? credential.displaySymbol : "", color: Theme.accent, style: style) { option in
                pick(option == automatic ? nil : option)
            }
        }
        .padding(16)
        .frame(width: SymbolGrid.width + 32)
        .keysSurface()
    }

    private func pick(_ symbol: String?) {
        credential.symbol = symbol
        credential.image = nil
        dismiss()
    }
}

struct GeneratorPopover: View {
    @Binding var generator: PasswordGenerator
    let use: (String) -> Void
    @State private var preview = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(preview)
                .font(.system(size: 13, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(3)
                .frame(width: 300, alignment: .leading)
                .padding(10)
                .background(Theme.surface, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            HStack(spacing: 10) {
                Text(localized("\(generator.length) caracteres"))
                    .font(.system(size: 12))
                    .monospacedDigit()
                    .frame(width: 92, alignment: .leading)
                Slider(
                    value: Binding(get: { Double(generator.length) }, set: { generator.length = Int($0) }),
                    in: Double(PasswordGenerator.lengths.lowerBound)...Double(PasswordGenerator.lengths.upperBound),
                    step: 1
                )
            }
            HStack(spacing: 14) {
                Toggle("A–Z", isOn: $generator.uppercase)
                Toggle("a–z", isOn: $generator.lowercase)
                Toggle("0–9", isOn: $generator.digits)
                Toggle("!#%", isOn: $generator.symbols)
            }
            .toggleStyle(.checkbox)
            .font(.system(size: 12))
            HStack {
                Button(localized("Outra")) { preview = generator.generate() }
                    .buttonStyle(PillButtonStyle(prominent: false))
                Spacer()
                Button(localized("Usar esta senha")) { use(preview) }
                    .buttonStyle(PillButtonStyle())
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .keysSurface()
        .onAppear { preview = generator.generate() }
        .onChange(of: generator) { preview = generator.generate() }
    }
}

/// An access's recovery codes: masked until asked, each copied on its own and marked once used,
/// with how many are left. Added by pasting the list the service gave, numbering and all.
struct RecoveryCodesSection: View {
    @Binding var codes: [RecoveryCode]
    @State private var revealed = false
    @State private var adding = false
    @State private var draft = ""
    @State private var confirmingDelete = false

    /// The same mask for every code, so the screen doesn't tell how long they are.
    static let mask = "•••••-•••••"

    private var available: Int { codes.filter { !$0.isUsed }.count }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            header
            if adding {
                editor
            } else if codes.isEmpty {
                empty
            } else {
                list
            }
        }
        .confirmationDialog(localized("Apagar os códigos de recuperação?"), isPresented: $confirmingDelete) {
            Button(localized("Apagar códigos"), role: .destructive) { codes = [] }
        } message: {
            Text(localized("Eles saem do cofre. Guarde-os em outro lugar antes, se ainda precisar deles."))
        }
    }

    private var header: some View {
        HStack(spacing: 6) {
            Text(localized("Códigos de recuperação"))
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Theme.muted)
            if !codes.isEmpty {
                Text(localized("\(available) de \(codes.count) disponíveis"))
                    .font(.system(size: 11).monospacedDigit())
                    .contentTransition(.numericText(value: Double(available)))
                    .foregroundStyle(available == 0 ? Theme.color(.amber) : Theme.paper.opacity(0.45))
            }
            Spacer(minLength: 4)
            if !codes.isEmpty && !adding {
                IconButton(symbol: revealed ? "eye.slash" : "eye", help: revealed ? localized("Ocultar os códigos") : localized("Mostrar os códigos")) {
                    withAnimation(.easeOut(duration: 0.15)) { revealed.toggle() }
                }
                Menu {
                    Button(localized("Adicionar códigos…")) { startAdding() }
                    Button(localized("Copiar os disponíveis")) {
                        Clipboard.copy(codes.filter { !$0.isUsed }.map(\.code).joined(separator: "\n"), secret: true)
                    }
                    .disabled(available == 0)
                    Divider()
                    Button(localized("Apagar todos…"), role: .destructive) { confirmingDelete = true }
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
                .help(localized("Adicionar, copiar ou apagar os códigos"))
            }
        }
        .padding(.leading, 2)
    }

    private var empty: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(localized("Os códigos de uso único que o serviço dá para entrar se você perder a senha ou o segundo fator."))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.muted)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 6) {
                Button(localized("Colar da área de transferência")) {
                    let pasted = RecoveryCode.parse(NSPasteboard.general.string(forType: .string) ?? "")
                    if pasted.isEmpty { startAdding() } else { add(pasted) }
                }
                .buttonStyle(PillButtonStyle(prominent: false))
                Button(localized("Digitar…"), action: startAdding)
                    .buttonStyle(PillButtonStyle(prominent: false))
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Theme.paper.opacity(0.14), style: StrokeStyle(lineWidth: 1, dash: [4, 3])))
    }

    private var editor: some View {
        let found = RecoveryCode.parse(draft)
        return VStack(alignment: .leading, spacing: 8) {
            TextEditor(text: $draft)
                .font(.system(size: 12.5, design: .monospaced))
                .scrollContentBackground(.hidden)
                .autocorrectionDisabled()
                .padding(6)
                .frame(height: 120)
                .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            HStack(spacing: 8) {
                Text(localized("Um por linha. A numeração é ignorada."))
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.muted)
                Spacer(minLength: 4)
                Button(localized("Cancelar")) { adding = false }
                    .buttonStyle(PillButtonStyle(prominent: false))
                    .keyboardShortcut(.cancelAction)
                Button(found.count == 1 ? localized("Adicionar 1 código") : localized("Adicionar \(found.count) códigos")) {
                    add(found)
                }
                .buttonStyle(PillButtonStyle())
                .disabled(found.isEmpty)
            }
        }
    }

    private var list: some View {
        VStack(spacing: 0) {
            ForEach(Array(codes.enumerated()), id: \.element.id) { index, code in
                if index > 0 { RowDivider() }
                RecoveryCodeRow(
                    number: index + 1,
                    code: code,
                    revealed: revealed,
                    toggleUsed: { setUsed(code.id, !code.isUsed) }
                )
            }
        }
        .padding(.horizontal, 12)
        .background(Theme.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }

    private func startAdding() {
        draft = ""
        adding = true
    }

    /// Adds the codes not already here, after the others.
    private func add(_ new: [String]) {
        let known = Set(codes.map(\.code))
        codes += new.filter { !known.contains($0) }.map { RecoveryCode(code: $0) }
        adding = false
    }

    private func setUsed(_ id: RecoveryCode.ID, _ used: Bool) {
        guard let index = codes.firstIndex(where: { $0.id == id }) else { return }
        withAnimation(.easeOut(duration: 0.2)) {
            codes[index].usedAt = used ? Date() : nil
        }
    }
}

struct RecoveryCodeRow: View {
    let number: Int
    let code: RecoveryCode
    let revealed: Bool
    let toggleUsed: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Text("\(number)")
                .font(.system(size: 11).monospacedDigit())
                .foregroundStyle(Theme.paper.opacity(0.3))
                .frame(width: 18, alignment: .trailing)
            Text(revealed ? code.code : RecoveryCodesSection.mask)
                .font(.system(size: 12.5, design: .monospaced))
                .contentTransition(.opacity)
                .strikethrough(code.isUsed)
                .foregroundStyle(Theme.paper.opacity(code.isUsed ? 0.35 : (revealed ? 0.95 : 0.5)))
                .textSelection(.enabled)
                .lineLimit(1)
            Spacer(minLength: 4)
            if !code.isUsed {
                CopyButton(value: code.code, secret: true, help: localized("Copiar o código"))
            }
            IconButton(
                symbol: code.isUsed ? "checkmark.circle.fill" : "circle",
                help: code.isUsed ? localized("Marcar como não usado") : localized("Marcar como usado"),
                color: code.isUsed ? Theme.paper.opacity(0.45) : Theme.paper.opacity(0.7),
                action: toggleUsed
            )
        }
        .frame(minHeight: 32)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(code.isUsed ? localized("Código \(number), usado") : localized("Código \(number)"))
    }
}
