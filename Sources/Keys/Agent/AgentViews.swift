import KeysCore
import SwiftUI
import UserNotifications

/// A key's rules for the SSH agent, in its detail sheet. Saved to the keyring as they change.
struct AgentRulesCard: View {
    let key: KeyItem
    @EnvironmentObject private var vault: Vault
    @State private var rules = AgentKeyRules()
    @State private var newHost = ""
    @State private var problem: String?

    var body: some View {
        Card(localized("Agente SSH"), hint: hint) {
            VStack(alignment: .leading, spacing: 10) {
                Toggle(localized("Usar no agente SSH"), isOn: $rules.enabled)
                    .toggleStyle(.switch)
                    .tint(Theme.paper.opacity(0.55))
                if rules.enabled {
                    row(localized("Uso")) {
                        Picker(localized("Uso"), selection: $rules.usage) {
                            Text(localized("Entrar em servidores")).tag(AgentKeyRules.Usage.login)
                            Text(localized("Assinar commits e arquivos")).tag(AgentKeyRules.Usage.files)
                            Text(localized("Os dois")).tag(AgentKeyRules.Usage.both)
                        }
                    }
                    if rules.usage != .files {
                        row(localized("Aprovação")) {
                            Picker(localized("Aprovação"), selection: $rules.rememberMinutes) {
                                ForEach(AgentKeyRules.rememberChoices, id: \.self) { minutes in
                                    Text(minutes == 0 ? localized("A cada uso") : localized("Lembrar por \(minutes) min")).tag(minutes)
                                }
                            }
                        }
                        if rules.rememberMinutes > 0 {
                            Text(localized("Depois de um Touch ID, o mesmo programa, no mesmo app, entra no mesmo host sem perguntar até o tempo acabar, a tela travar ou o Mac dormir. Cada entrada assim aparece numa notificação."))
                                .font(.system(size: 11))
                                .foregroundStyle(Theme.muted)
                        }
                        hosts
                    }
                    if rules.usage != .login {
                        gitSigning
                    }
                }
                if let problem {
                    Text(problem)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.orange)
                }
            }
        }
        .onAppear { rules = vault.agentRules(for: key) }
        .onChange(of: rules) { _, updated in save(updated) }
    }

    private var hint: String {
        localized("O ssh e o git pedem a assinatura ao Chaves, que mostra a chave, o host e o programa e pede Touch ID. A chave privada nunca vai para ~/.ssh.")
    }

    private var hosts: some View {
        VStack(alignment: .leading, spacing: 8) {
            row(localized("Hosts")) {
                Picker(localized("Hosts"), selection: Binding(
                    get: { rules.hosts != nil },
                    set: { limited in rules.hosts = limited ? (rules.hosts ?? []) : nil; if !limited { rules.allowForwarding = false } }
                )) {
                    Text(localized("Qualquer um")).tag(false)
                    Text(localized("Só os da lista")).tag(true)
                }
            }
            if let list = rules.hosts {
                ForEach(list, id: \.self) { host in
                    HStack(alignment: .top) {
                        Image(systemName: "server.rack")
                            .foregroundStyle(Theme.muted)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(host.name)
                                .font(.system(size: 12.5))
                            // Taken from known_hosts, which any program can write to: shown so a
                            // key that shouldn't be there can be seen.
                            ForEach(host.hostKeys, id: \.self) { blob in
                                Text(Self.describe(blob))
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(Theme.muted)
                                    .textSelection(.enabled)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                        }
                        Spacer()
                        IconButton(symbol: "minus.circle", help: localized("Tirar da lista")) {
                            rules.hosts?.removeAll { $0 == host }
                        }
                    }
                }
                HStack {
                    TextField(localized("github.com ou host:porta"), text: $newHost)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(addHost)
                    Button(localized("Adicionar"), action: addHost)
                        .buttonStyle(PillButtonStyle(prominent: false))
                        .disabled(newHost.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                if list.isEmpty {
                    Text(localized("Com a lista vazia, a chave não entra em lugar nenhum."))
                        .font(.system(size: 11))
                        .foregroundStyle(Theme.muted)
                }
                Toggle(localized("Permitir o agente encaminhado (ssh -A) através desses hosts"), isOn: $rules.allowForwarding)
                    .toggleStyle(.switch)
                    .tint(Theme.paper.opacity(0.55))
                    .disabled(list.isEmpty)
                    .help(localized("Cada uso encaminhado pede Touch ID e nunca é lembrado."))
            }
        }
    }

    private var gitSigning: some View {
        let commands = """
        git config --global gpg.format ssh
        git config --global user.signingkey "key::\(key.publicText)"
        git config --global commit.gpgsign true
        """
        return VStack(alignment: .leading, spacing: 6) {
            Text(localized("Para o Git assinar com esta chave, o ssh-keygen precisa achar o agente: ligue o SSH_AUTH_SOCK nos Ajustes do agente."))
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.muted)
            HStack(alignment: .top, spacing: 6) {
                Text(commands)
                    .font(.system(size: 10.5, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(4)
                    .truncationMode(.middle)
                    .frame(maxWidth: .infinity, alignment: .leading)
                CopyButton(value: commands, help: localized("Copiar os comandos"))
            }
            .padding(8)
            .background(Theme.paper.opacity(0.05), in: RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
    }

    private func addHost() {
        let name = newHost.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { return }
        let keys = KnownHosts.keys(for: name, in: SystemKeyringSource().knownHosts())
        guard !keys.isEmpty, name.count <= 253 else {
            problem = localized("\(name) não está no known_hosts. Entre nele uma vez com ssh e adicione de novo.")
            return
        }
        problem = nil
        var list = rules.hosts ?? []
        list.removeAll { $0.name == name }
        list.append(AllowedHost(name: name, hostKeys: keys.map(\.blob)))
        rules.hosts = list
        newHost = ""
    }

    /// "ssh-ed25519 SHA256:…".
    static func describe(_ blob: Data) -> String {
        guard let key = try? SSHPublicKey(blob: blob) else { return "?" }
        return "\(key.algorithm.sshName) \(key.fingerprint)"
    }

    private func save(_ updated: AgentKeyRules) {
        do {
            try vault.setAgentRules(updated, for: key)
            if problem != nil, problem == localized("As regras não puderam ser salvas.") { problem = nil }
        } catch {
            problem = localized("As regras não puderam ser salvas.")
        }
        // A remembered approval is only used when the agent can say so in a notification.
        if updated.rememberMinutes > 0 {
            Task { _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert]) }
        }
    }

    private func row<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        HStack {
            Text(title)
                .font(.system(size: 12.5))
            Spacer()
            content()
                .labelsHidden()
                .fixedSize()
        }
    }
}

/// Settings › SSH agent: turning it on, pointing `ssh` at it, and the record of what it signed.
struct AgentSettings: View {
    @State private var status = AgentSetup.Status.off
    @State private var running = false
    @State private var configState = SSHConfigSetup.State.notSet
    @State private var setsAuthSock = AgentEnvironment.isOn
    @State private var records: [AgentLog.Record] = []
    @State private var problem: String?
    private let config = SSHConfigSetup()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Card(localized("Agente SSH"), hint: localized("O ssh, o git e o scp pedem as assinaturas ao Chaves, com Touch ID, sem arquivo de chave privada em ~/.ssh. Funciona com o cofre trancado: o agente abre só o chaveiro, nunca o cofre.")) {
                VStack(alignment: .leading, spacing: 8) {
                    Toggle(localized("Ligar o agente SSH"), isOn: Binding(get: { status == .on || status == .needsApproval }, set: turn))
                        .toggleStyle(.switch)
                        .tint(Theme.paper.opacity(0.55))
                        .disabled(status == .unavailable)
                    Label(statusText, systemImage: running ? "checkmark.circle" : "circle.dashed")
                        .font(.system(size: 11.5))
                        .foregroundStyle(Theme.muted)
                    if status == .needsApproval {
                        Button(localized("Abrir Itens de Início")) { AgentSetup.openLoginItems() }
                            .buttonStyle(PillButtonStyle(prominent: false))
                    }
                }
            }

            Card(localized("Onde o ssh encontra o agente"), hint: localized("O Chaves escreve ~/.ssh/keys.conf e põe “Include keys.conf” no topo do ~/.ssh/config. Como no ssh_config vale o primeiro valor, o agente do Chaves passa à frente de outros IdentityAgent. Desligar o agente desfaz isso.")) {
                VStack(alignment: .leading, spacing: 10) {
                    switch configState {
                    case .set:
                        HStack {
                            Label(localized("O ssh já usa o agente do Chaves."), systemImage: "checkmark.circle")
                                .font(.system(size: 12))
                            Spacer()
                            Button(localized("Desfazer")) { run { try config.remove() } }
                                .buttonStyle(PillButtonStyle(prominent: false))
                        }
                    case .linkedConfig:
                        Text(localized("O ~/.ssh/config é um link, então o Chaves não o edita. Ponha esta linha no topo do arquivo de verdade:"))
                            .font(.system(size: 11.5))
                        HStack {
                            Text(SSHConfigSetup.includeLine)
                                .font(.system(size: 11.5, design: .monospaced))
                                .textSelection(.enabled)
                            CopyButton(value: SSHConfigSetup.includeLine)
                            Spacer()
                            // The line reads ~/.ssh/keys.conf, which only the app writes.
                            if config.hasConf {
                                Label(localized("keys.conf criado"), systemImage: "checkmark.circle")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(Theme.muted)
                            } else {
                                Button(localized("Criar o keys.conf")) { run { try config.apply() } }
                                    .buttonStyle(PillButtonStyle(prominent: false))
                            }
                        }
                    case .notSet:
                        Button(localized("Configurar o ssh")) { run { try config.apply() } }
                            .buttonStyle(PillButtonStyle())
                            .disabled(!agentOn)
                    }
                    Toggle(localized("Definir SSH_AUTH_SOCK para apps e para a assinatura do Git"), isOn: $setsAuthSock)
                        .toggleStyle(.switch)
                        .tint(Theme.paper.opacity(0.55))
                        // Pointing apps at an agent that isn't running would only cut them off
                        // from the one they used.
                        .disabled(!agentOn && !setsAuthSock)
                        .help(localized("O ssh-keygen (que o Git usa para assinar), o Tower e o VS Code leem SSH_AUTH_SOCK, não o ~/.ssh/config. Vale para apps abertos depois de ligar."))
                        .onChange(of: setsAuthSock) { _, on in
                            UserDefaults.standard.set(on, forKey: AgentEnvironment.preferenceKey)
                            if on { AgentEnvironment.setOn() } else { AgentEnvironment.setOff() }
                        }
                }
            }

            Card(localized("Registro"), hint: localized("Cada pedido de assinatura: quando, qual programa, qual chave, para onde e o que foi decidido. Fica fora do cofre e não guarda chaves nem o que foi assinado.")) {
                VStack(alignment: .leading, spacing: 6) {
                    if records.isEmpty {
                        Text(localized("Nenhum pedido ainda."))
                            .font(.system(size: 12))
                            .foregroundStyle(Theme.muted)
                    }
                    ForEach(Array(records.prefix(20).enumerated()), id: \.offset) { _, record in
                        AgentRecordRow(record: record)
                    }
                    Button(localized("Mostrar no Finder")) {
                        NSWorkspace.shared.activateFileViewerSelecting([AgentLog.defaultURL])
                    }
                    .buttonStyle(PillButtonStyle(prominent: false))
                    .disabled(records.isEmpty)
                }
            }

            if let problem {
                Text(problem)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.orange)
            }
        }
        .task { await refresh() }
    }

    private var agentOn: Bool { status == .on || status == .needsApproval }

    private var statusText: String {
        switch status {
        case .unavailable: localized("Disponível só no Chaves instalado (Keys.app).")
        case .needsApproval: localized("Esperando sua permissão em Ajustes do Sistema › Geral › Itens de Início.")
        case .off: running ? localized("Desligado, mas um agente ainda responde no socket.") : localized("Desligado.")
        case .on: running ? localized("Ligado, em ~/.keys/agent.sock.") : localized("Ligado, iniciando…")
        }
    }

    private func turn(_ on: Bool) {
        run {
            if on {
                try AgentSetup.turnOn()
            } else {
                try AgentSetup.turnOff(config: config)
                setsAuthSock = false
            }
        }
    }

    private func run(_ action: () throws -> Void) {
        do {
            try action()
            problem = nil
        } catch {
            problem = error.localizedDescription
        }
        Task { await refresh() }
    }

    @MainActor
    private func refresh() async {
        status = AgentSetup.status
        configState = config.state
        try? await Task.sleep(for: .milliseconds(300))
        running = AgentSetup.isRunning()
        records = AgentLog(url: AgentLog.defaultURL).recent(20)
    }
}

private struct AgentRecordRow: View {
    let record: AgentLog.Record

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: record.decision.hasPrefix("signed") ? "checkmark.seal" : "xmark.octagon")
                .foregroundStyle(record.decision.hasPrefix("signed") ? Theme.accent : .orange)
            VStack(alignment: .leading, spacing: 2) {
                Text([record.key, record.purpose].compactMap { $0 }.joined(separator: " · "))
                    .font(.system(size: 12))
                Text("\(record.client) · \(record.time.formatted(date: .abbreviated, time: .shortened))\(record.refusal.map { " · \($0)" } ?? "")")
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.muted)
            }
        }
    }
}
