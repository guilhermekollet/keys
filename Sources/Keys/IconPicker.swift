import SwiftUI
import UniformTypeIdentifiers

/// The picture part of an icon popover: get it from a site, choose a file (or drop one), or go back
/// to a symbol. Accesses and projects share it; a project has no address of its own, so it takes
/// one typed or pasted here.
struct IconPictureSection: View {
    let image: IconImage?
    /// The sites an icon can come from: the access's address, or the project's links.
    let sites: [SiteIcon.Site]
    /// Said when there is no site to ask.
    var hintWithoutSite = ""
    /// Gets the icon of the site typed here (see `Vault.downloadIcon(ofProject:from:)`). Without it,
    /// there is only a button for `sites`.
    var getTyped: ((SiteIcon.Site) async throws -> Void)?
    let set: (IconImage?) -> Void
    @EnvironmentObject private var vault: Vault
    @State private var asking: SiteIcon.Site?
    @State private var problem: String?
    @State private var targeted = false
    @State private var address = ""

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
            if getTyped != nil { addressField }
            HStack(spacing: 8) {
                if getTyped == nil { siteButton }
                Button(localized("Escolher imagem…"), action: chooseFile)
                    .buttonStyle(PillButtonStyle(prominent: false))
                if asking != nil, getTyped == nil {
                    ProgressView()
                        .controlSize(.small)
                        .accessibilityLabel(localized("Baixando o ícone…"))
                }
                Spacer(minLength: 0)
            }
            Text(problem ?? (sites.isEmpty && getTyped == nil ? hintWithoutSite : localized("Ou solte uma imagem aqui.")))
                .font(.system(size: 11))
                .foregroundStyle(problem == nil ? Theme.muted : Theme.color(.amber))
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(10)
        .background(Theme.paper.opacity(targeted ? 0.12 : 0.04), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .iconDrop(targeted: $targeted) { use($0) }
        .onAppear {
            // Ready to ask again, or for the site the project already links to.
            address = image?.site.map(SiteIcon.address) ?? sites.first.map { SiteIcon.address(of: $0.name) } ?? ""
        }
    }

    /// Any site's address, with the project's links at hand.
    private var addressField: some View {
        HStack(spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "globe")
                    .font(.system(size: 11))
                    .foregroundStyle(Theme.muted)
                TextField(localized("Endereço de um site"), text: $address)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12.5))
                    .onSubmit(downloadTyped)
                    .onChange(of: address) { problem = nil }
                if sites.count > 1 {
                    Menu {
                        ForEach(sites, id: \.self) { site in
                            Button(site.name) {
                                address = SiteIcon.address(of: site.name)
                                download(site)
                            }
                        }
                    } label: {
                        Image(systemName: "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(Theme.muted)
                            .frame(width: 18, height: 18)
                            .contentShape(Rectangle())
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .disabled(asking != nil)
                    .help(localized("Sites dos links do projeto"))
                    .accessibilityLabel(localized("Sites dos links do projeto"))
                }
            }
            .padding(.horizontal, 9)
            .frame(height: 28)
            .background(Theme.paper.opacity(0.06), in: Capsule())
            Button(action: downloadTyped) {
                // The words keep their place, so the field doesn't move.
                Text(localized("Baixar"))
                    .opacity(asking == nil ? 1 : 0)
                    .overlay {
                        if asking != nil { LoadingRing(size: 13, color: Theme.ink) }
                    }
            }
            .buttonStyle(PillButtonStyle())
            .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .help(localized("Pede o ícone direto ao site, sem enviar o resto do endereço"))
        }
    }

    private func downloadTyped() {
        guard asking == nil, !address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        guard let site = SiteIcon.site(of: address) else {
            problem = localized("Este não é o endereço de um site. Use um como vercel.com.")
            return
        }
        download(site)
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
                if let getTyped {
                    try await getTyped(site)
                } else {
                    set(try await SiteIcon.icon(of: site, using: vault.iconFetcher))
                }
            } catch is CancellationError {
                // The vault locked, or another choice took its place.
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
