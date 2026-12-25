import AppKit
import SwiftUI

/// Development tool behind `Keys --snapshot folder`: draws every screen with the sample vault into
/// PNG files and quits, so the interface can be checked (and shown in a pull request) without
/// Touch ID, a real vault or permission to record the screen.
@MainActor
enum Snapshot {
    static func run(into folder: URL) async {
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let vault = Vault.shared
        // The main window SwiftUI opened on launch, drawn with its toolbar, once per tab.
        try? await Task.sleep(for: .seconds(1.5))
        if let window = NSApp.windows.first(where: { $0.identifier?.rawValue == mainWindowID }) {
            window.setContentSize(NSSize(width: 1080, height: 680))
            for section in ProjectSection.allCases {
                vault.section = section
                try? await Task.sleep(for: .milliseconds(600))
                write(window, to: folder.appendingPathComponent("main-\(section.rawValue).png"))
            }
            // Accesses in folders: one open, one folded, one empty.
            if let index = vault.projects.firstIndex(where: { $0.id == vault.selection }) {
                let before = vault.projects[index]
                var project = before
                for title in ["Servidor de imagens", "Cache"] {
                    project.credentials.append(Credential(kind: .server, title: title, username: "deploy", folderID: project.sortedFolders.first?.id))
                }
                if let folded = project.addFolder(named: "Fornecedores") {
                    project.credentials.append(Credential(kind: .email, title: "Transportadora", folderID: folded))
                    vault.foldedFolders.insert(folded)
                }
                vault.projects[index] = project
                vault.section = .credentials
                try? await Task.sleep(for: .milliseconds(600))
                write(window, to: folder.appendingPathComponent("main-folders.png"))
                vault.projects[index] = before
            }
            vault.section = .all
            // The start page, with nothing open.
            let open = vault.selection
            vault.selection = nil
            try? await Task.sleep(for: .milliseconds(600))
            write(window, to: folder.appendingPathComponent("home.png"))
            vault.selection = open
            // A project with subprojects: its chips, and the tree in the sidebar.
            let selected = vault.selection
            vault.selection = vault.projects.first { !ProjectTree.children(of: $0.id, in: vault.projects).isEmpty }?.id
            try? await Task.sleep(for: .milliseconds(600))
            write(window, to: folder.appendingPathComponent("main-group.png"))
            vault.selection = selected
            // A vault just created, with one new project: what the person sees first.
            let projects = vault.projects
            vault.projects = []
            vault.addProject()
            try? await Task.sleep(for: .milliseconds(800))
            write(window, to: folder.appendingPathComponent("main-new-project.png"))
            vault.projects = projects
            // The smallest window the app allows, on the project with the most in its header.
            window.setContentSize(NSSize(width: 860, height: 540))
            vault.selection = vault.projects.first { !ProjectTree.children(of: $0.id, in: vault.projects).isEmpty }?.id
            try? await Task.sleep(for: .milliseconds(800))
            write(window, to: folder.appendingPathComponent("main-smallest.png"))
            window.setContentSize(NSSize(width: 1080, height: 680))
            // The search, opened with ⌘F as a person would, then with something typed in it.
            if let search = keyDown("f", modifiers: .command, in: window) {
                window.performKeyEquivalent(with: search)
                try? await Task.sleep(for: .milliseconds(700))
                write(window, to: folder.appendingPathComponent("main-search-open.png"))
                window.firstResponder?.insertText("aurora")
                try? await Task.sleep(for: .milliseconds(700))
                write(window, to: folder.appendingPathComponent("main-search.png"))
                window.performKeyEquivalent(with: search)
                try? await Task.sleep(for: .milliseconds(700))
            }
            vault.selection = selected
            // Every key, from the sidebar.
            vault.selection = nil
            vault.showingKeys = true
            try? await Task.sleep(for: .milliseconds(600))
            write(window, to: folder.appendingPathComponent("all-keys.png"))
            vault.showingKeys = false
            vault.selection = selected
        }

        await draw(RootView().environmentObject(Vault(previewing: .new)), size: CGSize(width: 860, height: 620), to: folder, name: "lock-new")
        await draw(RootView().environmentObject(Vault(previewing: .locked)), size: CGSize(width: 860, height: 620), to: folder, name: "lock-locked")
        await draw(
            RootView().environmentObject(Vault(previewing: .locked, accessError: KeychainAccessError(status: errSecInteractionNotAllowed))),
            size: CGSize(width: 860, height: 620), to: folder, name: "lock-keychain"
        )
        await draw(
            RootView().environmentObject(Vault(previewing: .unreadable(VaultError.otherDeviceKey.localizedDescription))),
            size: CGSize(width: 860, height: 620), to: folder, name: "lock-unreadable"
        )
        for tab in SettingsView.Tab.allCases {
            await draw(SettingsView(tab: tab).environmentObject(vault), size: nil, to: folder, name: "settings-\(tab)")
        }
        if let key = vault.allKeys.map(\.key).first(where: { $0.kind == .ssh }) {
            await draw(AgentRulesCard(key: key).frame(width: 516).padding(22).keysSurface().environmentObject(vault), size: nil, to: folder, name: "key-agent-rules")
        }
        await draw(MenuBarPanel().environmentObject(vault), size: nil, to: folder, name: "panel")
        await draw(MenuBarPanel(query: "aurora prod").environmentObject(vault), size: nil, to: folder, name: "panel-search")
        await draw(MenuBarPanel(project: vault.projects.first?.id).environmentObject(vault), size: nil, to: folder, name: "panel-project")
        await draw(MenuBarPanel(project: vault.selection).environmentObject(vault), size: nil, to: folder, name: "panel-subproject")
        await draw(MenuBarPanel(query: "prod", project: vault.projects.first?.id).environmentObject(vault), size: nil, to: folder, name: "panel-project-search")
        await draw(MenuBarPanel().environmentObject(Vault(previewing: .locked)), size: nil, to: folder, name: "panel-locked")
        if let credential = vault.projects.first?.credentials.last {
            await draw(CredentialEditor(credential: .constant(credential), close: {}, destinations: { [] }, move: { _ in }) {}.environmentObject(vault).frame(width: 360, height: 600).background(Theme.panel), size: nil, to: folder, name: "credential-editor")
            await draw(CredentialEditor(credential: .constant(credential), close: {}, destinations: { [] }, move: { _ in }, startsEditing: true) {}.environmentObject(vault).frame(width: 360, height: 760).background(Theme.panel), size: nil, to: folder, name: "credential-editor-editing")
        }
        if let project = vault.projects.first(where: { !$0.folders.isEmpty }), let credential = project.credentials.last {
            await draw(CredentialEditor(credential: .constant(credential), close: {}, destinations: { [] }, move: { _ in }, folders: project.sortedFolders, startsEditing: true) {}.environmentObject(vault).frame(width: 360, height: 760).background(Theme.panel), size: nil, to: folder, name: "credential-editor-folder")
        }
        // An access with recovery codes (made up), two of them used.
        if var credential = vault.projects.first?.credentials.last {
            credential.recoveryCodes = ["a7k2p-9xq4m", "m3r8t-2wz6c", "q5n1v-7ty3b", "h4d9s-6pl2e", "x8c3f-1gu7k", "e2w6j-5rn9a"].enumerated().map { index, code in
                RecoveryCode(code: code, usedAt: index < 2 ? Date() : nil)
            }
            await draw(CredentialEditor(credential: .constant(credential), close: {}, destinations: { [] }, move: { _ in }) {}.environmentObject(vault).frame(width: 360, height: 760).background(Theme.panel), size: nil, to: folder, name: "credential-editor-codes")
        }
        if let environment = vault.projects.first(where: { !$0.environments.isEmpty })?.environments.first {
            await draw(DotEnvView(variables: environment.variables, dotEnv: environment.dotEnv) { _ in }.padding(20).frame(width: 640).background(Theme.ink), size: nil, to: folder, name: "variables-dotenv")
            await draw(DotEnvView(variables: environment.variables, dotEnv: environment.dotEnv, startsEditing: true) { _ in }.padding(20).frame(width: 640).background(Theme.ink), size: nil, to: folder, name: "variables-dotenv-editing")
        }
        if let credential = vault.projects.flatMap(\.credentials).first(where: { $0.image != nil }) {
            await draw(CredentialSymbolPicker(credential: .constant(credential)).environmentObject(vault), size: nil, to: folder, name: "access-icon-picker")
        }
        // An access whose site's icon is on its way, at the sizes the app shows it.
        let waiting = Credential(kind: .website, title: "Vercel")
        let icons = HStack(spacing: 18) {
            ForEach([28, 40, 56], id: \.self) { size in
                CredentialIcon(credential: waiting, size: size).environment(\.loadingIcons, [waiting.id])
                CredentialIcon(credential: waiting, size: size)
            }
        }
        await draw(icons.padding(20).background(Theme.ink), size: nil, to: folder, name: "access-icon-loading")
        // The icon that asks its site again, as with the pointer over it.
        var refreshed = Credential(kind: .website, title: "Vercel")
        refreshed.url = "https://vercel.com"
        await draw(RefreshableIcon(credential: refreshed, size: 56, pointed: true).environmentObject(vault).padding(24).background(Theme.panel), size: nil, to: folder, name: "access-icon-refresh")
        await draw(ProjectLookPicker(symbol: .constant("cart"), tint: .constant(.amber), style: .constant(.bold), image: .constant(nil), sites: vault.projects.flatMap(\.linkedSites)) { _ in }.environmentObject(vault), size: nil, to: folder, name: "look-picker")
        let styles = HStack(spacing: 18) {
            ForEach(Project.IconStyle.allCases) { style in
                VStack(spacing: 8) {
                    HStack(spacing: 8) {
                        ForEach(["cart", "server.rack", "key", "leaf", "gamecontroller"], id: \.self) { symbol in
                            var project = Project(name: symbol)
                            let _ = { project.symbol = symbol; project.iconStyle = style; project.tint = .sky }()
                            ProjectBadge(project: project, size: 34)
                        }
                    }
                    Text(style.label).font(.system(size: 11)).foregroundStyle(Theme.muted)
                }
            }
        }
        await draw(styles.padding(20).background(Theme.ink), size: nil, to: folder, name: "icon-styles")
        // The password review, open, on made-up accesses.
        do {
            var shop = Project(name: "Loja Aurora")
            var leaked = Credential(kind: .website, title: "Coolify", password: "sample-password-1")
            leaked.breachCount = 12
            leaked.passwordChangedAt = Date()
            var a = Credential(kind: .database, title: "Postgres de produção", password: "Same-pass-2024!x")
            a.passwordChangedAt = Date()
            var b = Credential(kind: .website, title: "Supabase", password: "Same-pass-2024!x")
            b.passwordChangedAt = Date()
            var weak = Credential(kind: .email, title: "Webmail", password: "123456")
            weak.passwordChangedAt = Date()
            shop.credentials = [leaked, a, b, weak]
            let findings = PasswordReview.review([shop], breaches: true)
            await draw(PasswordReviewCard(findings: findings).environmentObject(vault).padding(20).frame(width: 760).background(Theme.ink), size: nil, to: folder, name: "password-review")
        }
        await draw(GeneratorPopover(generator: .constant(PasswordGenerator())) { _ in }, size: nil, to: folder, name: "generator")
        await draw(ExportBackupSheet().environmentObject(vault), size: nil, to: folder, name: "backup-export")
        let sampleBackup = BackupFile(url: URL(fileURLWithPath: "/Users/you/\(VaultBackup.suggestedFileName())"))
        await draw(ImportBackupSheet(file: sampleBackup).environmentObject(Vault(previewing: .new)), size: nil, to: folder, name: "backup-import-new-mac")
        await draw(ImportBackupSheet(file: sampleBackup).environmentObject(vault), size: nil, to: folder, name: "backup-import-merge")
        if let project = vault.projects.first(where: { !$0.keys.isEmpty }) {
            for key in project.keys {
                await draw(KeyDetailSheet(projectID: project.id, keyID: key.id).environmentObject(vault), size: nil, to: folder, name: "key-\(key.storage.rawValue)")
            }
            await draw(NewKeySheet(projectID: project.id) { _ in }.environmentObject(vault), size: nil, to: folder, name: "key-new")
            await draw(ImportKeySheet(projectID: project.id) { _ in }.environmentObject(vault), size: nil, to: folder, name: "key-import")
            if let key = project.keys.first {
                var ssh = key
                ssh.storage = .keyring
                await draw(ExportKeySheet(key: ssh).environmentObject(vault), size: nil, to: folder, name: "key-export")
            }
        }
        print("Snapshots in \(folder.path)")
        NSApp.terminate(nil)
    }

    /// Hosts `view` in a window off screen, lets it lay out, and writes what it drew.
    private static func draw<Content: View>(_ view: Content, size: CGSize?, to folder: URL, name: String) async {
        let host = NSHostingView(rootView: view)
        // A fixed size stays fixed: by default the hosting view resizes its window to fit.
        if size != nil { host.sizingOptions = [] }
        let fitting = size ?? host.fittingSize
        let window = NSWindow(
            contentRect: NSRect(origin: NSPoint(x: -20_000, y: -20_000), size: fitting),
            styleMask: [.borderless], backing: .buffered, defer: false
        )
        window.appearance = NSApp.effectiveAppearance
        window.contentView = host
        window.setContentSize(fitting)
        window.orderFrontRegardless()
        try? await Task.sleep(for: .milliseconds(800))
        write(window, to: folder.appendingPathComponent("\(name).png"))
        window.orderOut(nil)
    }

    /// The window's whole frame (title bar and toolbar included) as a PNG.
    private static func write(_ window: NSWindow, to url: URL) {
        guard let view = window.contentView?.superview ?? window.contentView,
              let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        view.cacheDisplay(in: view.bounds, to: bitmap)
        try? bitmap.representation(using: .png, properties: [:])?.write(to: url)
    }

    /// A key press for `window`, to run a keyboard shortcut the way a person would.
    private static func keyDown(_ key: String, modifiers: NSEvent.ModifierFlags, in window: NSWindow) -> NSEvent? {
        NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: modifiers, timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber, context: nil, characters: key, charactersIgnoringModifiers: key,
            isARepeat: false, keyCode: 3
        )
    }
}
