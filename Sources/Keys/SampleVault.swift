import AppKit
import KeysCore

/// The made-up vault `Keys --sample` opens, for screenshots and UI work. Every value is fake.
enum SampleVault {
    static var projects: [Project] {
        let now = Date()
        let infrastructure = CredentialFolder(name: "Infraestrutura")
        let marketing = CredentialFolder(name: "Marketing")
        var projects = [
            Project(
                name: "Loja Aurora",
                symbol: "cart",
                summary: "E-commerce em Next.js com Supabase e pagamentos por Pix.",
                tags: ["next.js", "supabase", "vercel"],
                context: """
                ## Como rodar
                npm install
                npm run dev  # http://localhost:3000

                ## Deploy
                Push na main publica na Vercel. As migrations rodam com `supabase db push`.

                ## Onde está o quê
                - Pagamentos: app/api/checkout
                - E-mails transacionais: emails/

                ## Decisões
                - O carrinho fica no banco, não no navegador, para recuperar carrinhos abandonados.

                ## Contatos
                - Design: Ana (Figma da loja)
                """,
                localPath: "~/Code/loja-aurora",
                links: [
                    ProjectLink(title: "Repositório", url: "https://github.com/example/loja-aurora"),
                    ProjectLink(title: "Produção", url: "https://aurora.example.com"),
                    ProjectLink(title: "Supabase", url: "https://supabase.com/dashboard/project/example"),
                ],
                environments: [
                    EnvironmentSet(name: "development", variables: [
                        Variable(key: "NEXT_PUBLIC_SUPABASE_URL", value: "http://127.0.0.1:54321"),
                        Variable(key: "SUPABASE_SERVICE_ROLE_KEY", value: "sample-service-role-key", isSecret: true),
                        Variable(key: "PIX_WEBHOOK_SECRET", value: "sample-webhook-secret", isSecret: true),
                    ]),
                    EnvironmentSet(name: "production", variables: [
                        Variable(key: "NEXT_PUBLIC_SUPABASE_URL", value: "https://example.supabase.co"),
                        Variable(key: "SUPABASE_SERVICE_ROLE_KEY", value: "sample-production-key", isSecret: true),
                        Variable(key: "PIX_WEBHOOK_SECRET", value: "sample-production-secret", isSecret: true),
                    ]),
                ],
                credentials: [
                    Credential(kind: .website, title: "Vercel", url: "https://vercel.com/login", username: "dev@example.com", password: "sample-password-1", image: icon(.systemIndigo, site: "vercel.com")),
                    Credential(kind: .database, title: "Postgres de produção", url: "postgres://db.example.supabase.co:5432/postgres", username: "postgres", password: "sample-password-2", folderID: infrastructure.id),
                ],
                folders: [infrastructure, marketing],
                updatedAt: now
            ),
            Project(
                name: "API de Cobranças",
                symbol: "creditcard",
                summary: "NestJS que emite boletos e assinaturas; só correções.",
                tags: ["nestjs", "postgres", "docker"],
                context: """
                ## Como rodar
                docker compose up -d
                npm run start:dev

                ## Armadilhas
                - O webhook do gateway reenvia eventos: toda escrita precisa ser idempotente.
                """,
                localPath: "~/Code/api-cobrancas",
                links: [ProjectLink(title: "Repositório", url: "https://github.com/example/api-cobrancas")],
                environments: [
                    EnvironmentSet(name: "development", variables: [
                        Variable(key: "DATABASE_URL", value: "postgres://postgres:postgres@localhost:5432/cobrancas", isSecret: true),
                        Variable(key: "GATEWAY_API_KEY", value: "sample-sandbox-key", isSecret: true),
                    ]),
                    EnvironmentSet(name: "staging", variables: [
                        Variable(key: "GATEWAY_API_KEY", value: "sample-staging-key", isSecret: true),
                    ]),
                ],
                credentials: [
                    Credential(kind: .server, title: "VPS de staging", url: "ssh://deploy@203.0.113.10", username: "deploy", password: "sample-password-3"),
                    Credential(kind: .apiKey, title: "Gateway (sandbox)", url: "https://sandbox.example.com", password: "sample-api-key"),
                ],
                updatedAt: now.addingTimeInterval(-86_400 * 3)
            ),
            Project(
                name: "Site institucional",
                symbol: "globe",
                image: icon(.systemTeal),
                summary: "Astro, publicado no GitHub Pages.",
                tags: ["astro"],
                updatedAt: now.addingTimeInterval(-86_400 * 40)
            ),
            Project(
                name: "App do Clube",
                symbol: "iphone",
                summary: "App em React Native, desligado em 2025.",
                updatedAt: now.addingTimeInterval(-86_400 * 300)
            ),
        ]
        // A company with its products inside it, as projects inside a project.
        let group = Project(
            name: "Grupo Aurora",
            symbol: "building.2",
            summary: "A empresa e os produtos dela.",
            tags: ["empresa"],
            context: """
            ## Contatos
            - Financeiro: Bia
            - Infra: Rafa

            ## Decisões
            - Cada produto tem o próprio banco; o login é compartilhado.
            """,
            links: [ProjectLink(title: "Drive da empresa", url: "https://drive.example.com")],
            environments: [],
            credentials: [
                Credential(kind: .email, title: "Google Workspace", url: "https://admin.google.com", username: "admin@example.com", password: "sample-password-4"),
            ],
            updatedAt: now.addingTimeInterval(-86_400)
        )
        for index in projects.indices where ["Loja Aurora", "API de Cobranças"].contains(projects[index].name) {
            projects[index].parentID = group.id
        }
        let tints: [String: Project.Tint] = ["Loja Aurora": .amber, "API de Cobranças": .mint, "Site institucional": .sky, "App do Clube": .rose]
        for index in projects.indices {
            projects[index].tint = tints[projects[index].name] ?? .lavender
        }
        // Made-up keys, made fresh each launch: only their public halves are kept here.
        for index in projects.indices where projects[index].name == "Loja Aurora" {
            projects[index].keys = sampleKeys(now: now)
        }
        for index in projects.indices where projects[index].name == "App do Clube" {
            projects[index].archivedAt = now.addingTimeInterval(-86_400 * 200)
        }
        return [group] + projects
    }

    /// A made-up icon, drawn here: a ring on a colored square.
    private static func icon(_ color: NSColor, site: String? = nil) -> IconImage? {
        let image = NSImage(size: NSSize(width: 128, height: 128), flipped: false) { square in
            color.setFill()
            square.fill()
            NSColor.white.setStroke()
            let ring = NSBezierPath(ovalIn: square.insetBy(dx: 38, dy: 38))
            ring.lineWidth = 14
            ring.stroke()
            return true
        }
        return image.tiffRepresentation.flatMap { try? IconImage.make(from: $0, limits: .file, site: site).icon }
    }

    private static func sampleKeys(now: Date) -> [KeyItem] {
        var keys: [KeyItem] = []
        if let deploy = try? ImportedKey.generateSSH(.ed25519, comment: "deploy@loja-aurora") {
            keys.append(KeyItem(deploy, name: "Deploy na Vercel", storage: .publicOnly, now: now))
        }
        if let server = try? ImportedKey.generateSSH(.ecdsaP256, comment: "ana@macbook") {
            var item = KeyItem(server, name: "Servidor de produção", storage: .publicOnly, now: now)
            item.storage = .secureEnclave
            keys.append(item)
        }
        if let age = try? ImportedKey.generateAge(.x25519) {
            keys.append(KeyItem(age, name: "Backups do banco", storage: .publicOnly, now: now))
        }
        return keys
    }
}
