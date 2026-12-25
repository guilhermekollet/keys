import SwiftUI

let settingsWindowID = "settings"

/// Settings: the sections by name in a sidebar, as in the main window, and the open one beside it.
struct SettingsView: View {
    static let size = CGSize(width: 720, height: 560)

    @State private var tab: Tab

    /// `tab` opens Settings on another section (used by Snapshot).
    init(tab: Tab = .general) {
        _tab = State(initialValue: tab)
    }

    enum Tab: CaseIterable, Identifiable {
        case general, security, vault, agent, archived
        var id: Self { self }

        var title: String {
            switch self {
            case .general: localized("Geral")
            case .security: localized("Segurança")
            case .vault: localized("Cofre e backup")
            case .agent: localized("Agente SSH")
            case .archived: localized("Arquivados")
            }
        }

        var symbol: String {
            switch self {
            case .general: "gearshape"
            case .security: "lock"
            case .vault: "externaldrive"
            case .agent: "terminal"
            case .archived: "archivebox"
            }
        }
    }

    var body: some View {
        HStack(spacing: 0) {
            SettingsSidebar(tab: $tab)
            VStack(alignment: .leading, spacing: 0) {
                Text(tab.title)
                    .font(Theme.display(22))
                    .accessibilityAddTraits(.isHeader)
                    .padding(.horizontal, 22 + SettingsRowMetrics.inset)
                    .padding(.top, 16)
                    .padding(.bottom, 14)
                // The window keeps one size and the content scrolls, as in Mara: resizing a window
                // on every switch has crashed AppKit on macOS 26.
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        switch tab {
                        case .general: GeneralSettings()
                        case .security: SecuritySettings()
                        case .vault: VaultSettings()
                        case .agent: AgentSettings()
                        case .archived: ArchivedSettings()
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .topLeading)
                    .padding(.horizontal, 22)
                    .padding(.bottom, 22)
                }
                .scrollBounceBehavior(.basedOnSize)
                // Each section starts at the top.
                .id(tab)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .frame(width: Self.size.width, height: Self.size.height)
        .keysSurface()
    }
}

/// The sections, under the window's controls, and the app's version at the foot.
private struct SettingsSidebar: View {
    @Binding var tab: SettingsView.Tab

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            ForEach(SettingsView.Tab.allCases) { item in
                let active = tab == item
                Button { tab = item } label: {
                    HStack(spacing: 9) {
                        Image(systemName: item.symbol)
                            .font(.system(size: 13, weight: .medium))
                            .frame(width: 18)
                        Text(item.title)
                            .font(.system(size: 13, weight: active ? .semibold : .medium))
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 9)
                    .frame(height: 32)
                    .background(Theme.paper.opacity(active ? 0.12 : 0), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(active ? .isSelected : [])
            }
            Spacer()
            VStack(alignment: .leading, spacing: 3) {
                Text("\(appName) \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev")")
                    .foregroundStyle(Theme.muted)
                Link(localized("Código-fonte no GitHub"), destination: URL(string: "https://github.com/guilhermekollet/keys")!)
                    .foregroundStyle(Theme.accent)
            }
            .font(.system(size: 11.5))
            .padding(.horizontal, 9)
        }
        .padding(.horizontal, 10)
        // Room for the window's controls, which sit over the sidebar.
        .padding(.top, 52)
        .padding(.bottom, 14)
        .frame(width: 192)
        .frame(maxHeight: .infinity)
        .background(Theme.sidebar)
    }
}

/// The app's look, its place in the menu bar and the sites' icons.
private struct GeneralSettings: View {
    @AppStorage(Preferences.appearanceKey) private var appearance = Preferences.Appearance.system
    @AppStorage(Preferences.menuBarIconKey) private var showMenuBarIcon = true

    var body: some View {
        SettingsGroup(localized("Aparência")) {
            SettingsRow(localized("Tema")) {
                CapsuleChoice(title: localized("Tema"), choices: Preferences.Appearance.allCases, selection: $appearance, label: \.title)
            }
            SettingsSwitch(
                localized("Mostrar o Keys na barra de menus"),
                detail: localized("Sem o ícone, o Keys continua aberto no Dock."),
                isOn: $showMenuBarIcon
            )
        }
        .onChange(of: appearance) { Preferences.applyAppearance() }

        SiteIconsGroup()
    }
}

/// When the vault locks, and how passwords are shown, copied and checked.
private struct SecuritySettings: View {
    @EnvironmentObject private var vault: Vault
    @AppStorage(Preferences.unlockMinutesKey) private var unlockMinutes = 120
    @AppStorage(Preferences.lockMinutesKey) private var lockMinutes = 0
    @AppStorage(Preferences.lockOnSleepKey) private var lockOnSleep = true
    @AppStorage(Preferences.revealOnHoverKey) private var revealOnHover = true
    @AppStorage(Preferences.checkBreachesKey) private var checkBreaches = true
    @AppStorage(Preferences.clipboardSecondsKey) private var clipboardSeconds = 30

    var body: some View {
        SettingsGroup(localized("Trancar o cofre"), note: localized("O cofre também tranca quando você encerra o Keys.")) {
            SettingsMenu(
                localized("Ficar destrancado por"),
                detail: localized("Depois desse tempo, o Keys pede o Touch ID de novo."),
                selection: $unlockMinutes, choices: Preferences.unlockMinuteChoices, label: Preferences.duration
            )
            SettingsMenu(
                localized("Trancar antes, sem uso do Mac após"),
                selection: $lockMinutes, choices: Preferences.lockMinuteChoices
            ) { $0 == 0 ? localized("Nunca") : Preferences.duration($0) }
            SettingsSwitch(localized("Trancar quando o Mac dormir ou a tela bloquear"), isOn: $lockOnSleep)
        }

        SettingsGroup(localized("Senhas")) {
            SettingsMenu(
                localized("Limpar senhas copiadas após"),
                detail: localized("O que você copia não entra no histórico de gerenciadores de área de transferência."),
                selection: $clipboardSeconds, choices: Preferences.clipboardSecondChoices
            ) { $0 == 0 ? localized("Nunca") : localized("\($0) s") }
            SettingsSwitch(
                localized("Mostrar a senha ao passar o ponteiro"),
                detail: localized("Desligue se você compartilha a tela: a senha passa a aparecer só pelo olho."),
                isOn: $revealOnHover
            )
            SettingsSwitch(
                localized("Verificar se as senhas apareceram em vazamentos"),
                detail: localized("Envia ao Have I Been Pwned só os 5 primeiros caracteres do hash. A senha nunca sai do Mac."),
                isOn: $checkBreaches
            )
            .onChange(of: checkBreaches) { _, on in if on { vault.scheduleBreachCheck(after: 0) } }
        }
    }
}

/// The vault's file and copies on this Mac, and taking it to another one.
private struct VaultSettings: View {
    @EnvironmentObject private var vault: Vault

    var body: some View {
        SettingsGroup(localized("Neste Mac"), note: localized("O arquivo e as cópias são criptografados e só abrem neste Mac, com a chave do Secure Enclave.")) {
            SettingsRow(
                localized("Arquivo do cofre"),
                detail: (vault.fileURL.path as NSString).abbreviatingWithTildeInPath,
                monospacedDetail: true
            ) {
                Button(localized("Mostrar no Finder")) {
                    NSWorkspace.shared.activateFileViewerSelecting([vault.fileURL])
                }
                .disabled(vault.isSample)
            }
            SettingsRow(
                localized("Cópias de segurança"),
                detail: localized("As \(Vault.backupCount) cópias mais recentes, uma por sessão.")
            ) {
                Button(localized("Abrir pasta")) { NSWorkspace.shared.open(vault.backupsURL) }
                    .disabled(!FileManager.default.fileExists(atPath: vault.backupsURL.path))
            }
        }

        BackupGroup()
    }
}

/// Whether accesses get their site's icon by themselves, a button for those still without one, and
/// one to ask again for the icons already there.
struct SiteIconsGroup: View {
    @EnvironmentObject private var vault: Vault
    @AppStorage(Preferences.siteIconsKey) private var siteIcons = true

    var body: some View {
        SettingsGroup(localized("Ícones dos sites")) {
            SettingsSwitch(
                localized("Baixar o ícone ao preencher um endereço"),
                detail: localized("O pedido vai direto ao site, por HTTPS e sem cookies. Nunca leva o resto do endereço, o usuário ou a senha."),
                isOn: $siteIcons
            )
            SettingsRow(status, detail: localized("O Keys pede o ícone a cada site e guarda no cofre.")) {
                HStack(spacing: 10) {
                    if isRunning { ProgressView().controlSize(.small) }
                    Button(localized("Baixar")) { Task { await vault.downloadMissingIcons() } }
                        .disabled(vault.isAskingSites || missing == 0)
                        .accessibilityLabel(localized("Baixar os que faltam"))
                }
            }
            SettingsRow(refreshStatus, detail: localized("Pede de novo os que vieram dos sites. O que você escolheu não muda.")) {
                HStack(spacing: 10) {
                    if isRefreshing { ProgressView().controlSize(.small) }
                    // Until something else is replaced: only the last change can be undone.
                    if case .finished(_, _, let replaced?) = vault.iconRefresh, vault.replacedIcons?.id == replaced {
                        Button(localized("Desfazer")) { vault.undoIconRefresh(replaced) }
                            .accessibilityLabel(localized("Voltar aos ícones de antes"))
                    }
                    Button(localized("Atualizar")) { Task { await vault.refreshIcons() } }
                        .disabled(vault.isAskingSites || downloaded == 0)
                        .accessibilityLabel(localized("Atualizar os ícones dos sites"))
                }
            }
        }
    }

    private var isRunning: Bool {
        if case .running = vault.missingIcons { return true }
        return false
    }

    private var isRefreshing: Bool {
        if case .running = vault.iconRefresh { return true }
        return false
    }

    private var downloaded: Int { vault.sitesWithIcon.values.reduce(0, +) }

    private var refreshStatus: String {
        switch vault.iconRefresh {
        case .running(let done, let total):
            return localized("\(done) de \(total) sites")
        case .finished(let updated, let without, _):
            let changed = switch updated {
            case 0: localized("Nenhum ícone mudou")
            case 1: localized("1 ícone atualizado")
            default: localized("\(updated) ícones atualizados")
            }
            guard without > 0 else { return changed }
            return changed + " · " + (without == 1 ? localized("1 site não enviou ícone") : localized("\(without) sites não enviaram ícone"))
        case .idle:
            if vault.state != .unlocked { return localized("O cofre está trancado.") }
            if downloaded == 0 { return localized("Nenhum ícone baixado") }
            return downloaded == 1 ? localized("1 ícone baixado") : localized("\(downloaded) ícones baixados")
        }
    }

    private var missing: Int { vault.sitesWithoutIcon.values.reduce(0, +) }

    private var status: String {
        switch vault.missingIcons {
        case .running(let done, let total):
            return localized("\(done) de \(total) sites")
        case .finished(let found, let without):
            let got = found == 1 ? localized("1 acesso ganhou ícone") : localized("\(found) acessos ganharam ícone")
            guard without > 0 else { return got }
            return got + " · " + (without == 1 ? localized("1 site sem ícone") : localized("\(without) sites sem ícone"))
        case .idle:
            if vault.state != .unlocked { return localized("O cofre está trancado.") }
            if missing == 0 { return localized("Nenhum acesso à espera de ícone") }
            return missing == 1 ? localized("1 acesso sem ícone") : localized("\(missing) acessos sem ícone")
        }
    }
}

/// The archived projects, the only place they show: bring one back, or delete it for good.
private struct ArchivedSettings: View {
    @EnvironmentObject private var vault: Vault
    @State private var deleting: Project.ID?

    var body: some View {
        Group {
            if vault.state != .unlocked {
                EmptyTab(symbol: "lock", title: localized("O cofre está trancado."), text: localized("Destranque o cofre para ver os projetos arquivados."))
                    .padding(.horizontal, SettingsRowMetrics.inset)
            } else if archived.isEmpty {
                EmptyTab(symbol: "archivebox", title: localized("Nenhum projeto arquivado"), text: localized("Arquive pelo cabeçalho do projeto ou pelo clique direito na barra lateral. O projeto sai da barra lateral, das buscas e da barra de menus, e fica aqui."))
                    .padding(.horizontal, SettingsRowMetrics.inset)
            } else {
                SettingsGroup(note: localized("Desarquivar devolve o projeto, com os subprojetos, ao lugar de antes. Apagar não tem volta aqui; a cópia de segurança de antes desta sessão continua em Backups.")) {
                    ForEach(archived) { project in
                        ArchivedRow(project: project) { deleting = project.id }
                    }
                }
            }
        }
        .confirmationDialog(
            localized("Apagar \(vault.project(deleting)?.name ?? "") de vez?"),
            isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } })
        ) {
            Button(localized("Apagar de vez"), role: .destructive) {
                if let deleting { vault.deleteWithSubprojects(deleting) }
            }
        } message: {
            let inside = deleting.map { ProjectTree.descendantIDs(of: $0, in: vault.projects).count } ?? 0
            if inside > 0 {
                Text(localized("O contexto, as variáveis e os acessos saem do cofre, junto com os subprojetos arquivados com ele (\(inside)). A cópia de segurança de antes desta sessão continua em Backups."))
            } else {
                Text(localized("O contexto, as variáveis e os acessos saem do cofre. A cópia de segurança de antes desta sessão continua em Backups."))
            }
        }
    }

    /// The archived projects at the top of their tree; their archived subprojects go with them.
    private var archived: [Project] {
        ProjectTree.roots(archived: true, in: vault.projects)
    }
}

private struct ArchivedRow: View {
    let project: Project
    let delete: () -> Void
    @EnvironmentObject private var vault: Vault

    var body: some View {
        let inside = ProjectTree.descendantIDs(of: project.id, in: vault.projects).count
        let parent = ProjectTree.ancestors(of: project, in: vault.projects).last
        HStack(spacing: 10) {
            ProjectBadge(project: project, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(project.name.isEmpty ? localized("Sem nome") : project.name)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
                HStack(spacing: 6) {
                    if let archivedAt = project.archivedAt {
                        Text(localized("Arquivado em \(archivedAt.formatted(date: .numeric, time: .omitted))"))
                    }
                    if let parent {
                        Text("·")
                        Text(localized("Em \(parent.name)"))
                    }
                    if inside > 0 {
                        Label("\(inside)", systemImage: "folder")
                            .labelStyle(.titleAndIcon)
                            .help(localized("Subprojetos arquivados com ele"))
                    }
                }
                .font(.system(size: 11))
                .foregroundStyle(Theme.muted)
                .lineLimit(1)
            }
            Spacer(minLength: 8)
            Button(localized("Desarquivar")) { vault.setArchived(project.id, false) }
                .buttonStyle(PillButtonStyle(prominent: false))
                .fixedSize()
            IconButton(symbol: "trash", help: localized("Apagar de vez…"), color: .red.opacity(0.85), action: delete)
        }
        .padding(.vertical, 9)
    }
}
