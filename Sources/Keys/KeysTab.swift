import KeysCore
import SwiftUI
import UniformTypeIdentifiers

/// The two ways to add a key to a project, as sheets.
enum KeySheet: String, Identifiable {
    case generate, `import`
    var id: Self { self }
}

/// A key's id, as an item a sheet can be presented for.
struct IdentifiedKey: Identifiable {
    let id: KeyItem.ID
}

// MARK: Lists

/// A project's keys, one row each; a click opens the key.
struct KeysList: View {
    let keys: [KeyItem]
    var projectName: (KeyItem) -> String? = { _ in nil }
    let open: (KeyItem.ID) -> Void

    var body: some View {
        Card {
            VStack(spacing: 0) {
                ForEach(keys) { key in
                    if key.id != keys.first?.id { RowDivider() }
                    KeyRowView(key: key, projectName: projectName(key)) { open(key.id) }
                }
            }
        }
    }
}

struct KeyRowView: View {
    let key: KeyItem
    var projectName: String?
    let open: () -> Void
    @EnvironmentObject private var vault: Vault
    @State private var hovering = false

    var body: some View {
        Button(action: open) {
            HStack(spacing: 11) {
                Image(systemName: key.symbol)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.paper.opacity(0.8))
                    .frame(width: 28, height: 28)
                    .background(Theme.paper.opacity(0.07), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                VStack(alignment: .leading, spacing: 2) {
                    Text(key.displayName)
                        .font(.system(size: 13, weight: .medium))
                        .lineLimit(1)
                    Text([projectName, key.subtitle].compactMap { $0 }.joined(separator: " · "))
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.muted)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                KeyStorageBadge(key: key, available: vault.privateKeyAvailable(key))
                Text(key.shortFingerprint)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(Theme.muted)
                CopyButton(value: key.publicText, help: localized("Copiar a chave pública"))
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 4)
            .background(Theme.paper.opacity(hovering ? 0.04 : 0), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
    }
}

/// Where the private key is: in the keyring, in the Secure Enclave, nowhere, or unavailable here.
struct KeyStorageBadge: View {
    let key: KeyItem
    let available: Bool

    var body: some View {
        let (text, symbol) = label
        Label(text, systemImage: symbol)
            .font(.system(size: 10.5, weight: .medium))
            .foregroundStyle(available || key.storage == .publicOnly ? Theme.paper.opacity(0.7) : .orange)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Theme.paper.opacity(0.07), in: Capsule())
            .fixedSize()
    }

    private var label: (String, String) {
        switch key.storage {
        case .publicOnly: (localized("Só pública"), "eye")
        case .secureEnclave: available ? (localized("Secure Enclave"), "cpu") : (localized("Indisponível aqui"), "exclamationmark.triangle")
        case .keyring: available ? (localized("Privada selada"), "lock.fill") : (localized("Indisponível aqui"), "exclamationmark.triangle")
        }
    }
}

/// The sidebar's place for every key, under the start page.
struct KeysRow: View {
    @EnvironmentObject private var vault: Vault
    @State private var hovering = false

    var body: some View {
        let selected = vault.selection == nil && vault.showingKeys
        Button {
            vault.selection = nil
            vault.showingKeys = true
        } label: {
            HStack(spacing: 11) {
                Image(systemName: "key.horizontal.fill")
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(Theme.paper.opacity(0.8))
                    .frame(width: 32, height: 32)
                    .background(Theme.paper.opacity(0.08), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                Text(localized("Chaves (as guardadas no cofre, não o app)"))
                    .font(.system(size: 14, weight: selected ? .semibold : .regular))
                    .foregroundStyle(selected ? Theme.paper : Theme.paper.opacity(0.85))
                Spacer(minLength: 0)
                let count = vault.allKeys.count
                if count > 0 {
                    Text("\(count)")
                        .font(.system(size: 11.5).monospacedDigit())
                        .foregroundStyle(Theme.muted)
                }
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 7)
            .background(
                Theme.paper.opacity(selected ? 0.09 : hovering ? 0.04 : 0),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovering = $0 }
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// Every key in the vault, by project, searchable.
struct AllKeysView: View {
    @EnvironmentObject private var vault: Vault
    @State private var query = ""
    @State private var opened: (project: Project.ID, key: KeyItem.ID)?

    var body: some View {
        let matching = vault.allKeys.filter { $0.key.matches(query) || Search.contains(query, in: [$0.project.name]) }
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(localized("Chaves (as guardadas no cofre, não o app)"))
                        .font(Theme.display(26))
                    Text(localized("Chaves SSH, de age e PGP e certificados de todos os projetos."))
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.muted)
                }
                Spacer()
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundStyle(Theme.muted)
                    TextField(localized("Buscar chaves"), text: $query)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12.5))
                }
                .padding(.horizontal, 9)
                .frame(width: 200, height: 28)
                .background(Theme.paper.opacity(0.06), in: Capsule())
            }
            .padding(.horizontal, 24)
            .padding(.top, 22)
            .padding(.bottom, 14)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let problem = vault.keyringProblem {
                        KeyringProblemNote(text: problem)
                    }
                    if vault.allKeys.isEmpty {
                        EmptyTab(symbol: "key.horizontal", title: localized("Nenhuma chave ainda"), text: localized("Abra um projeto e use Adicionar › Gerar chave ou Importar chave. A parte privada fica selada fora do cofre, e as chaves do Secure Enclave nunca saem deste Mac."))
                    } else if matching.isEmpty {
                        Text(localized("Nada encontrado."))
                            .font(.system(size: 12.5))
                            .foregroundStyle(Theme.muted)
                    } else {
                        KeysList(keys: matching.map(\.key), projectName: { key in
                            matching.first { $0.key.id == key.id }?.project.name
                        }) { id in
                            if let match = matching.first(where: { $0.key.id == id }) { opened = (match.project.id, id) }
                        }
                    }
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 20)
            }
        }
        .frame(maxWidth: ProjectView.contentWidth)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .sheet(item: Binding(get: { opened.map { OpenedKey(project: $0.project, key: $0.key) } }, set: { opened = $0.map { ($0.project, $0.key) } })) { item in
            KeyDetailSheet(projectID: item.project, keyID: item.key)
        }
        .navigationTitle(localized("Chaves (as guardadas no cofre, não o app)"))
    }

    private struct OpenedKey: Identifiable {
        let project: Project.ID
        let key: KeyItem.ID
        var id: KeyItem.ID { key }
    }
}

struct KeyringProblemNote: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "exclamationmark.triangle.fill")
            .font(.system(size: 12))
            .foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

// MARK: A key

/// One key: its name and notes to edit, the public half to copy or save, and the private half to
/// show, copy or export after Touch ID.
struct KeyDetailSheet: View {
    let projectID: Project.ID
    let keyID: KeyItem.ID
    @EnvironmentObject private var vault: Vault
    @Environment(\.dismiss) private var dismiss
    @State private var revealed: String?
    @State private var hiding: Task<Void, Never>?
    @State private var problem: String?
    @State private var exporting = false
    @State private var confirmingDelete = false

    private var key: KeyItem? {
        vault.projects.first { $0.id == projectID }?.keys.first { $0.id == keyID }
    }

    private func binding(_ path: WritableKeyPath<KeyItem, String>) -> Binding<String> {
        Binding(
            get: { key?[keyPath: path] ?? "" },
            set: { value in
                guard let p = vault.projects.firstIndex(where: { $0.id == projectID }),
                      let k = vault.projects[p].keys.firstIndex(where: { $0.id == keyID }),
                      vault.projects[p].keys[k][keyPath: path] != value else { return }
                vault.projects[p].keys[k][keyPath: path] = value
                vault.projects[p].keys[k].updatedAt = Date()
                vault.projects[p].updatedAt = Date()
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let key {
                header(key)
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        publicCard(key)
                        privateCard(key)
                        Card(localized("Notas")) {
                            TextField(localized("Onde ela está cadastrada, para que serve"), text: binding(\.notes), axis: .vertical)
                                .textFieldStyle(.field)
                                .lineLimit(2 ... 6)
                        }
                    }
                }
                .frame(maxHeight: 520)
                footer(key)
            } else {
                Text(localized("Esta chave não está mais no projeto."))
                    .foregroundStyle(Theme.muted)
                Button(localized("Fechar")) { dismiss() }
                    .buttonStyle(PillButtonStyle())
            }
        }
        .padding(22)
        .frame(width: 560)
        .keysSurface()
        .onDisappear { revealed = nil; hiding?.cancel() }
        .sheet(isPresented: $exporting) {
            if let key { ExportKeySheet(key: key) }
        }
        .confirmationDialog(localized("Apagar a chave \(key?.displayName ?? "")?"), isPresented: $confirmingDelete) {
            Button(localized("Apagar chave"), role: .destructive, action: delete)
        } message: {
            Text(deleteMessage)
        }
    }

    private var deleteMessage: String {
        guard let key else { return "" }
        switch key.storage {
        case .secureEnclave: return localized("A chave do Secure Enclave deixa de existir quando o cofre trancar e não volta por nenhum backup. Remova-a antes dos servidores onde ela está cadastrada.")
        case .keyring: return localized("A parte privada sai do chaveiro quando o cofre trancar. Até lá, dá para desfazer.")
        case .publicOnly: return localized("Só a parte pública estava guardada.")
        }
    }

    private func header(_ key: KeyItem) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: key.symbol)
                .font(.system(size: 18, weight: .medium))
                .frame(width: 40, height: 40)
                .background(Theme.paper.opacity(0.08), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            VStack(alignment: .leading, spacing: 4) {
                TextField(localized("Nome da chave"), text: binding(\.name))
                    .font(Theme.display(20))
                    .textFieldStyle(.plain)
                HStack(spacing: 8) {
                    Text(key.subtitle)
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.muted)
                    KeyStorageBadge(key: key, available: vault.privateKeyAvailable(key))
                }
            }
            Spacer()
        }
    }

    private func publicCard(_ key: KeyItem) -> some View {
        Card(localized("Parte pública"), hint: publicHint(key)) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top, spacing: 6) {
                    Text(key.publicText.count > 600 ? String(key.publicText.prefix(600)) + "…" : key.publicText)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(8)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    CopyButton(value: key.publicText, help: localized("Copiar a chave pública"))
                }
                .padding(8)
                .background(Theme.paper.opacity(0.05), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                HStack(spacing: 6) {
                    Text(localized("Impressão digital"))
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.muted)
                    Text(key.fingerprint)
                        .font(.system(size: 11.5, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    CopyButton(value: key.fingerprint, symbol: "number", help: localized("Copiar a impressão digital"))
                }
                if !key.comment.isEmpty {
                    HStack(spacing: 6) {
                        Text(key.kind == .certificate ? localized("Titular") : key.kind == .pgp ? localized("Identidade") : localized("Comentário"))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.muted)
                        Text(key.comment)
                            .font(.system(size: 11.5))
                            .textSelection(.enabled)
                            .lineLimit(1)
                    }
                }
            }
        }
    }

    private func publicHint(_ key: KeyItem) -> String? {
        switch key.kind {
        case .ssh: localized("Cole em GitHub › Settings › SSH keys ou no ~/.ssh/authorized_keys do servidor.")
        case .age: localized("Quem cifra um arquivo para você usa este destinatário: age -r.")
        case .pgp: localized("O bloco público, para compartilhar. A parte privada nunca entra nele.")
        case .certificate: nil
        }
    }

    @ViewBuilder
    private func privateCard(_ key: KeyItem) -> some View {
        Card(localized("Parte privada")) {
            VStack(alignment: .leading, spacing: 8) {
                switch key.storage {
                case .publicOnly:
                    Text(key.kind == .certificate ? localized("Certificados são públicos: não há parte privada guardada.") : localized("Só a parte pública foi guardada."))
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.muted)
                case .secureEnclave:
                    Text(localized("Nasceu no Secure Enclave deste Mac e nunca sai dele: não pode ser vista, copiada nem exportada, e não vai para backups. Se o Mac for apagado, ela se perde; tenha uma chave de reserva cadastrada nos mesmos servidores."))
                        .font(.system(size: 12))
                        .foregroundStyle(Theme.muted)
                        .fixedSize(horizontal: false, vertical: true)
                case .keyring:
                    if !vault.privateKeyAvailable(key) {
                        KeyringProblemNote(text: vault.keyringProblem ?? KeyringError.missingKey.localizedDescription)
                    } else if let revealed {
                        HStack(alignment: .top, spacing: 6) {
                            ScrollView {
                                // Not selectable: ⌘C would copy it past the local-only, self-clearing
                                // copy of the button beside it.
                                Text(revealed)
                                    .font(.system(size: 11, design: .monospaced))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(maxHeight: 140)
                            VStack(spacing: 2) {
                                IconButton(symbol: "doc.on.doc", help: localized("Copiar a chave privada")) {
                                    Clipboard.copy(revealed, secret: true, localOnly: true)
                                }
                                IconButton(symbol: "eye.slash", help: localized("Ocultar")) { hide() }
                            }
                        }
                        .padding(8)
                        .background(Theme.paper.opacity(0.05), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
                        Text(localized("Some sozinha em um minuto. A cópia fica só neste Mac e sai da área de transferência depois de alguns segundos."))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.muted)
                    } else {
                        HStack(spacing: 8) {
                            Text("••••••••••••••••")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(Theme.muted)
                            Spacer()
                            Button(localized("Mostrar"), systemImage: "touchid") { reveal(key) }
                                .buttonStyle(PillButtonStyle(prominent: false))
                            Button(localized("Exportar…")) { exporting = true }
                                .buttonStyle(PillButtonStyle(prominent: false))
                        }
                        Text(localized("Selada no chaveiro, fora do cofre. Mostrar, copiar e exportar pedem Touch ID."))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.muted)
                    }
                }
                if let problem {
                    Text(problem)
                        .font(.system(size: 12))
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func footer(_ key: KeyItem) -> some View {
        HStack {
            Button(localized("Apagar chave…"), role: .destructive) { confirmingDelete = true }
                .buttonStyle(PillButtonStyle(prominent: false))
            Menu(localized("Salvar a parte pública")) {
                ForEach(PublicExport.options(for: key), id: \.title) { option in
                    Button(option.title) { savePublic(key, option) }
                }
            }
            .menuStyle(.button)
            .buttonStyle(PillButtonStyle(prominent: false))
            .fixedSize()
            Spacer()
            Button(localized("Pronto")) { dismiss() }
                .buttonStyle(PillButtonStyle())
                .keyboardShortcut(.defaultAction)
        }
    }

    private func reveal(_ key: KeyItem) {
        problem = nil
        Task {
            do {
                let secret = try await vault.revealSecret(of: key, reason: localized("mostrar a chave privada \(key.displayName)"))
                revealed = try secret.revealed(comment: key.comment)
                hiding?.cancel()
                hiding = Task {
                    try? await Task.sleep(for: .seconds(60))
                    guard !Task.isCancelled else { return }
                    revealed = nil
                }
            } catch where DeviceKey.isCancellation(error) {
            } catch {
                problem = error.localizedDescription
            }
        }
    }

    private func hide() {
        hiding?.cancel()
        revealed = nil
    }

    private func savePublic(_ key: KeyItem, _ option: PublicExport) {
        do {
            let text = try option.text(key)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = option.fileName(key)
            guard panel.runModal() == .OK, let url = panel.url else { return }
            try Data(text.utf8).write(to: url, options: .atomic)
        } catch {
            problem = error.localizedDescription
        }
    }

    private func delete() {
        guard let p = vault.projects.firstIndex(where: { $0.id == projectID }),
              let index = vault.projects[p].keys.firstIndex(where: { $0.id == keyID }) else { return }
        let gone = vault.projects[p].keys.remove(at: index)
        vault.projects[p].updatedAt = Date()
        dismiss()
        let vault = vault
        let projectID = projectID
        Toaster.shared.deleted(localized("Chave apagada")) {
            guard let p = vault.projects.firstIndex(where: { $0.id == projectID }),
                  !vault.projects[p].keys.contains(where: { $0.id == gone.id }) else { return }
            vault.projects[p].keys.insert(gone, at: min(index, vault.projects[p].keys.count))
        }
    }
}

/// The public half's formats, for saving to a file.
struct PublicExport {
    let title: String
    let fileExtension: String
    let text: (KeyItem) throws -> String

    func fileName(_ key: KeyItem) -> String {
        let base = key.displayName.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: " ", with: "_")
        return "\(base.isEmpty ? "key" : base).\(fileExtension)"
    }

    static func options(for key: KeyItem) -> [PublicExport] {
        var options = [PublicExport(title: key.kind == .ssh ? localized("OpenSSH (.pub)") : localized("Texto"), fileExtension: key.kind == .ssh ? "pub" : key.kind == .pgp ? "asc" : key.kind == .certificate ? "pem" : "txt") { $0.publicText + "\n" }]
        if key.kind == .ssh {
            options.append(PublicExport(title: localized("PEM (SubjectPublicKeyInfo)"), fileExtension: "pem") { key in
                PEMKey.writePublic(try ImportedKey.read(key.publicText).sshPublicKey!)
            })
            options.append(PublicExport(title: localized("JWK"), fileExtension: "jwk") { key in
                JWK.writePublic(try ImportedKey.read(key.publicText).sshPublicKey!)
            })
        }
        return options
    }
}

/// Saves the private half to a file, in a format the person picks, after Touch ID.
struct ExportKeySheet: View {
    let key: KeyItem
    @EnvironmentObject private var vault: Vault
    @Environment(\.dismiss) private var dismiss
    @State private var format = KeySecret.ExportFormat.openSSH
    @State private var passphrase = ""
    @State private var confirmation = ""
    @State private var problem: String?
    @State private var saved: URL?

    private var formats: [KeySecret.ExportFormat] {
        switch key.kind {
        case .ssh: [.openSSH, .pkcs8, .jwk]
        case .age: [.age]
        case .pgp: [.pgp]
        case .certificate: []
        }
    }

    private func title(_ format: KeySecret.ExportFormat) -> String {
        switch format {
        case .openSSH: localized("OpenSSH, o formato do ssh-keygen")
        case .pkcs8: localized("PEM PKCS#8, sem frase-senha")
        case .jwk: localized("JWK, sem frase-senha")
        case .age: localized("Identidade age")
        case .pgp: localized("Bloco PGP, como foi importado")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(localized("Exportar a chave privada"))
                .font(Theme.display(20))
            if let saved {
                Label(localized("Salva em \(saved.lastPathComponent), legível só por você."), systemImage: "checkmark.circle.fill")
                    .font(.system(size: 13))
                HStack {
                    Spacer()
                    Button(localized("Pronto")) { dismiss() }
                        .buttonStyle(PillButtonStyle())
                        .keyboardShortcut(.defaultAction)
                }
            } else {
                Text(localized("Uma cópia fora do Chaves deixa de ter a proteção dele. Prefira o formato do OpenSSH com uma frase-senha."))
                    .font(.system(size: 12.5))
                    .foregroundStyle(Theme.muted)
                    .fixedSize(horizontal: false, vertical: true)
                Picker(localized("Formato"), selection: $format) {
                    ForEach(formats, id: \.self) { Text(title($0)).tag($0) }
                }
                .pickerStyle(.radioGroup)
                if format == .openSSH {
                    Card(hint: passphrase.isEmpty ? localized("Sem frase-senha, quem tiver o arquivo usa a chave.") : nil) {
                        VStack(spacing: 8) {
                            SecureField(localized("Frase-senha (recomendada)"), text: $passphrase)
                                .textFieldStyle(.field)
                            SecureField(localized("Repita a frase-senha"), text: $confirmation)
                                .textFieldStyle(.field)
                        }
                    }
                }
                if let problem {
                    Text(problem)
                        .font(.system(size: 12))
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button(localized("Cancelar")) { dismiss() }
                        .buttonStyle(PillButtonStyle(prominent: false))
                        .keyboardShortcut(.cancelAction)
                    Button(localized("Exportar…"), action: export)
                        .buttonStyle(PillButtonStyle())
                        .keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(22)
        .frame(width: 440)
        .keysSurface()
        .onAppear { format = formats.first ?? .openSSH }
    }

    private func export() {
        problem = nil
        if format == .openSSH, passphrase != confirmation {
            return problem = localized("As duas frases-senha não são iguais.")
        }
        let panel = NSSavePanel()
        let base = key.displayName.replacingOccurrences(of: "/", with: "-").replacingOccurrences(of: " ", with: "_")
        panel.nameFieldStringValue = format == .openSSH ? "id_\(base.isEmpty ? "key" : base)" : "\(base.isEmpty ? "key" : base).\(format == .jwk ? "jwk" : format == .pgp ? "asc" : format == .age ? "txt" : "pem")"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let chosen = format
        let phrase = passphrase
        Task {
            do {
                let secret = try await vault.revealSecret(of: key, reason: localized("exportar a chave privada \(key.displayName)"))
                let text = try await Task.detached { try secret.export(chosen, comment: key.comment, passphrase: phrase.isEmpty ? nil : phrase) }.value
                try writePrivately(Data(text.utf8), to: url)
                passphrase = ""
                confirmation = ""
                saved = url
            } catch where DeviceKey.isCancellation(error) {
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}

// MARK: Adding

/// Makes a new key in the project.
struct NewKeySheet: View {
    let projectID: Project.ID
    let added: (KeyItem.ID) -> Void
    @EnvironmentObject private var vault: Vault
    @Environment(\.dismiss) private var dismiss
    @State private var kind = Vault.NewKey.ed25519
    @State private var name = ""
    @State private var comment = ""
    @State private var working = false
    @State private var problem: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(localized("Gerar chave"))
                .font(Theme.display(22))
            VStack(alignment: .leading, spacing: 6) {
                ForEach(Vault.NewKey.allCases.filter { $0 != .secureEnclave || DeviceKey.isAvailable }) { option in
                    Button {
                        kind = option
                    } label: {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: kind == option ? "largecircle.fill.circle" : "circle")
                                .font(.system(size: 13))
                                .foregroundStyle(kind == option ? Theme.accent : Theme.muted)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(option.title)
                                    .font(.system(size: 13, weight: .medium))
                                Text(option.detail)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.muted)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(8)
                        .background(Theme.paper.opacity(kind == option ? 0.07 : 0), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            Card {
                VStack(spacing: 8) {
                    TextField(localized("Nome, como GitHub pessoal ou Deploy produção"), text: $name)
                        .textFieldStyle(.field)
                    if kind != .age {
                        TextField(localized("Comentário na chave pública (opcional)"), text: $comment)
                            .textFieldStyle(.field)
                    }
                }
            }
            if let problem {
                Text(problem)
                    .font(.system(size: 12))
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if working {
                    ProgressView().controlSize(.small)
                }
                Spacer()
                Button(localized("Cancelar")) { dismiss() }
                    .buttonStyle(PillButtonStyle(prominent: false))
                    .keyboardShortcut(.cancelAction)
                Button(localized("Gerar"), action: generate)
                    .buttonStyle(PillButtonStyle())
                    .keyboardShortcut(.defaultAction)
                    .disabled(working || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(22)
        .frame(width: 480)
        .keysSurface()
    }

    private func generate() {
        problem = nil
        working = true
        Task {
            defer { working = false }
            do {
                let trimmed = comment.trimmingCharacters(in: .whitespacesAndNewlines)
                let key = try await vault.generateKey(kind, name: name, comment: trimmed, to: projectID)
                dismiss()
                added(key.id)
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}

/// Brings in a key from a file or pasted text.
struct ImportKeySheet: View {
    let projectID: Project.ID
    let added: (KeyItem.ID) -> Void
    @EnvironmentObject private var vault: Vault
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var fileName: String?
    @State private var passphrase = ""
    @State private var needsPassphrase = false
    @State private var name = ""
    @State private var parsed: ImportedKey?
    @State private var problem: String?
    @State private var reading: Task<Void, Never>?

    /// A key file is never this big; anything larger isn't one.
    static let largestFile = 512 * 1024

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(localized("Importar chave"))
                .font(Theme.display(22))
            Text(localized("Cole a chave ou arraste o arquivo: OpenSSH, PEM, JWK, age, PGP ou um certificado. A parte privada é conferida contra a pública e selada fora do cofre."))
                .font(.system(size: 12.5))
                .foregroundStyle(Theme.muted)
                .fixedSize(horizontal: false, vertical: true)
            ZStack(alignment: .topLeading) {
                TextEditor(text: $text)
                    .font(.system(size: 11, design: .monospaced))
                    .scrollContentBackground(.hidden)
                    .frame(height: 140)
                    .padding(6)
                    .background(Theme.paper.opacity(0.06), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                if text.isEmpty {
                    Text(verbatim: "-----BEGIN OPENSSH PRIVATE KEY-----…")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Theme.muted)
                        .padding(12)
                        .allowsHitTesting(false)
                }
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard let url = urls.first else { return false }
                load(url)
                return true
            }
            HStack {
                Button(localized("Escolher arquivo…"), action: chooseFile)
                    .buttonStyle(PillButtonStyle(prominent: false))
                if let fileName {
                    Text(fileName)
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.muted)
                }
                Spacer()
            }
            if needsPassphrase {
                SecureField(localized("Frase-senha da chave"), text: $passphrase)
                    .textFieldStyle(.field)
                    .onSubmit { read() }
            }
            if let parsed {
                Card {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("\(parsed.kind.title) · \(parsed.algorithm)", systemImage: parsed.hasPrivateKey ? "lock.fill" : "eye")
                            .font(.system(size: 12.5, weight: .medium))
                        Text(parsed.fingerprint)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(Theme.muted)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Text(parsed.hasPrivateKey ? localized("Com a parte privada, que vai selada para o chaveiro.") : localized("Só a parte pública."))
                            .font(.system(size: 11.5))
                            .foregroundStyle(Theme.muted)
                        if let existing = vault.existingKey(fingerprint: parsed.fingerprint) {
                            Text(localized("Esta chave já está no cofre, em \(existing.project.name), como \(existing.key.displayName)."))
                                .font(.system(size: 11.5))
                                .foregroundStyle(.orange)
                        }
                        TextField(localized("Nome"), text: $name)
                            .textFieldStyle(.field)
                    }
                }
                if parsed.hasPrivateKey, fileName != nil {
                    Text(localized("O arquivo original continua no disco. Depois de usar a chave pelo Chaves, apague-o ou gire a chave."))
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if let problem {
                Text(problem)
                    .font(.system(size: 12))
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button(localized("Cancelar")) { dismiss() }
                    .buttonStyle(PillButtonStyle(prominent: false))
                    .keyboardShortcut(.cancelAction)
                if needsPassphrase && parsed == nil {
                    Button(localized("Abrir"), action: { read() })
                        .buttonStyle(PillButtonStyle())
                        .keyboardShortcut(.defaultAction)
                        .disabled(passphrase.isEmpty)
                } else {
                    Button(localized("Guardar"), action: save)
                        .buttonStyle(PillButtonStyle())
                        .keyboardShortcut(.defaultAction)
                        .disabled(parsed == nil)
                }
            }
        }
        .padding(22)
        .frame(width: 520)
        .keysSurface()
        .onChange(of: text) {
            parsed = nil
            problem = nil
            guard text.utf8.count <= Self.largestFile else {
                reading?.cancel()
                problem = KeyFormatError.malformed.localizedDescription
                return
            }
            needsPassphrase = ImportedKey.needsPassphrase(text)
            if !needsPassphrase { read(after: .milliseconds(300)) }
        }
        .onDisappear {
            text = ""
            passphrase = ""
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.showsHiddenFiles = true
        let ssh = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        if FileManager.default.fileExists(atPath: ssh.path) { panel.directoryURL = ssh }
        panel.message = localized("Escolha o arquivo da chave")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        load(url)
    }

    private func load(_ url: URL) {
        problem = nil
        guard let size = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size <= Self.largestFile,
              let data = try? Data(contentsOf: url), let contents = String(data: data, encoding: .utf8) else {
            problem = KeyFormatError.malformed.localizedDescription
            return
        }
        fileName = url.lastPathComponent
        text = contents
    }

    /// Reads what is in the editor, off the main thread: a passphrase takes a moment to stretch.
    /// While typing, it waits for a pause first, so a long paste isn't read once per keystroke.
    private func read(after pause: Duration = .zero) {
        let current = text
        let phrase = needsPassphrase ? passphrase : nil
        guard !current.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        reading?.cancel()
        reading = Task {
            if pause > .zero {
                try? await Task.sleep(for: pause)
                guard !Task.isCancelled else { return }
            }
            let result = await Task.detached { () -> Result<ImportedKey, Error> in
                Result { try ImportedKey.read(current, passphrase: phrase) }
            }.value
            guard !Task.isCancelled, current == text else { return }
            switch result {
            case let .success(key):
                parsed = key
                problem = nil
                if name.isEmpty { name = key.comment.isEmpty ? (fileName ?? "") : key.comment }
            case let .failure(error):
                parsed = nil
                problem = error.localizedDescription
            }
        }
    }

    private func save() {
        guard let parsed else { return }
        do {
            let item = try vault.addKey(parsed, name: name, to: projectID)
            text = ""
            passphrase = ""
            dismiss()
            added(item.id)
        } catch {
            problem = error.localizedDescription
        }
    }
}

/// Writes `data` to `url` readable only by the person from its first byte: written to a new file
/// made with mode 0600, then moved over `url`, so a file already there is replaced whole.
func writePrivately(_ data: Data, to url: URL) throws {
    let folder = url.deletingLastPathComponent()
    let temporary = folder.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
    let descriptor = open(temporary.path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw CocoaError(.fileWriteNoPermission) }
    let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    do {
        try handle.write(contentsOf: data)
        try handle.synchronize()
        try handle.close()
        guard rename(temporary.path, url.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    } catch {
        try? FileManager.default.removeItem(at: temporary)
        throw error
    }
}
