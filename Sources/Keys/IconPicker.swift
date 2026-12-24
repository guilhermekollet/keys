import SwiftUI
import UniformTypeIdentifiers

/// The picture part of an icon popover: get it from the site, choose a file (or drop one), or go
/// back to a symbol. Accesses and projects share it.
struct IconPictureSection: View {
    let image: IconImage?
    /// The sites an icon can come from: the access's address, or the project's links.
    let sites: [SiteIcon.Site]
    /// Said when there is no site to ask.
    let hintWithoutSite: String
    let set: (IconImage?) -> Void
    @EnvironmentObject private var vault: Vault
    @State private var asking: SiteIcon.Site?
    @State private var problem: String?
    @State private var targeted = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(localized("Imagem"))
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(Theme.muted)
                Spacer()
                if image != nil {
                    Button(localized("Remover imagem")) {
                        problem = nil
                        set(nil)
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(Theme.accent)
                }
            }
            HStack(spacing: 8) {
                siteButton
                Button(localized("Escolher imagem…"), action: chooseFile)
                    .buttonStyle(PillButtonStyle(prominent: false))
                if asking != nil {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel(localized("Baixando o ícone…"))
                }
                Spacer(minLength: 0)
            }
            Text(problem ?? (sites.isEmpty ? hintWithoutSite : localized("Ou solte uma imagem aqui.")))
                .font(.system(size: 11))
                .foregroundStyle(problem == nil ? Theme.muted : Theme.color(.amber))
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(10)
        .background(Theme.paper.opacity(targeted ? 0.12 : 0.04), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .iconDrop(targeted: $targeted) { use($0) }
    }

    @ViewBuilder
    private var siteButton: some View {
        if sites.count > 1 {
            Menu {
                ForEach(sites, id: \.self) { site in
                    Button(site.name) { download(site) }
                }
            } label: {
                Label(localized("Baixar do site"), systemImage: "arrow.down.circle")
            }
            .menuStyle(.button)
            .buttonStyle(PillButtonStyle())
            .menuIndicator(.hidden)
            .fixedSize()
            .disabled(asking != nil)
        } else {
            Button {
                if let site = sites.first { download(site) }
            } label: {
                Label(localized("Baixar do site"), systemImage: "arrow.down.circle")
            }
            .buttonStyle(PillButtonStyle())
            .disabled(sites.isEmpty || asking != nil)
            .help(sites.first.map { localized("Pede o ícone direto a \($0.name), sem enviar o resto do endereço") } ?? hintWithoutSite)
        }
    }

    private func download(_ site: SiteIcon.Site) {
        problem = nil
        asking = site
        Task {
            defer { asking = nil }
            do {
                set(try await SiteIcon.icon(of: site, using: vault.iconFetcher))
            } catch {
                problem = error.localizedDescription
            }
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.prompt = localized("Usar imagem")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        use(url)
    }

    private func use(_ file: URL) {
        problem = nil
        Task {
            do {
                set(try await IconImage.reading(file))
            } catch {
                problem = error.localizedDescription
            }
        }
    }
}

extension IconImage {
    /// `make(fromFile:)` off the main thread: a large photo takes a moment.
    static func reading(_ file: URL) async throws -> IconImage {
        try await Task.detached { try make(fromFile: file) }.value
    }
}

extension View {
    /// Takes an image file dropped here.
    func iconDrop(targeted: Binding<Bool> = .constant(false), use: @escaping (URL) -> Void) -> some View {
        dropDestination(for: URL.self) { urls, _ in
            guard let file = urls.first(where: \.isFileURL) else { return false }
            use(file)
            return true
        } isTargeted: { targeted.wrappedValue = $0 }
    }

    /// Takes an image file dropped straight on an icon, and says so if it can't be used.
    func iconDropOnIcon(set: @escaping (IconImage) -> Void) -> some View {
        iconDrop { file in
            Task {
                do {
                    set(try await IconImage.reading(file))
                } catch {
                    Toaster.shared.show(Toast(text: error.localizedDescription, symbol: "photo", seconds: 5))
                }
            }
        }
    }
}
