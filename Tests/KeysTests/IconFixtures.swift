// Helpers for the icon tests that need Foundation and ImageIO (see Fixtures.swift for why they
// aren't in the test file). No test here reaches the network.
import CoreGraphics
import Foundation
import ImageIO
@testable import Keys

// MARK: Pictures

enum Picture {
    /// A filled square or rectangle in a format; "clear" has nothing in it.
    static func data(_ width: Int, _ height: Int, as type: String = "public.png", gray: CGFloat = 0.5, alpha: CGFloat = 1, inset: CGFloat = 0, properties: [CFString: Any] = [:]) -> Data {
        let opaque = type == "public.jpeg"
        let context = CGContext(
            data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0, space: CGColorSpace(name: CGColorSpace.sRGB)!,
            bitmapInfo: (opaque ? CGImageAlphaInfo.noneSkipLast : .premultipliedLast).rawValue
        )!
        context.setFillColor(CGColor(srgbRed: gray, green: gray, blue: gray, alpha: alpha))
        context.fill(CGRect(x: 0, y: 0, width: width, height: height).insetBy(dx: CGFloat(width) * inset, dy: CGFloat(height) * inset))
        let output = NSMutableData()
        let destination = CGImageDestinationCreateWithData(output, type as CFString, 1, nil)!
        CGImageDestinationAddImage(destination, context.makeImage()!, properties as CFDictionary)
        CGImageDestinationFinalize(destination)
        return output as Data
    }

    /// An .ico holding PNGs of these sides, each listed as 32 by 32 whatever it is.
    static func ico(_ sides: [Int]) -> Data {
        func little<T: FixedWidthInteger>(_ value: T) -> Data { withUnsafeBytes(of: value.littleEndian) { Data($0) } }
        let images = sides.map { data($0, $0) }
        var header = little(UInt16(0)) + little(UInt16(1)) + little(UInt16(images.count))
        var offset = 6 + 16 * images.count
        for image in images {
            header += Data([32, 32, 0, 0]) + little(UInt16(1)) + little(UInt16(32)) + little(UInt32(image.count)) + little(UInt32(offset))
            offset += image.count
        }
        return images.reduce(header, +)
    }

    static let svg = Data(#"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64"/></svg>"#.utf8)
}

/// What an icon made from each kind of picture is: "128x128 from 48", or the error.
func iconMade(from data: Data, limits: IconImage.Limits = .site) -> String {
    do {
        let made = try IconImage.make(from: data, limits: limits)
        return "\(pixelSize(made.icon.png)) from \(made.side)"
    } catch {
        return "\(error)"
    }
}

private func pixelSize(_ png: Data) -> String {
    guard let source = CGImageSourceCreateWithData(png as CFData, nil), CGImageSourceGetType(source) as String? == "public.png",
          let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any] else { return "not a png" }
    return "\(properties[kCGImagePropertyPixelWidth] ?? 0)x\(properties[kCGImagePropertyPixelHeight] ?? 0)"
}

func picture(_ name: String) -> Data {
    switch name {
    case "png": Picture.data(48, 48)
    case "large": Picture.data(1_000, 1_000)
    case "wide": Picture.data(400, 100)
    case "jpeg": Picture.data(300, 200, as: "public.jpeg")
    case "tiff": Picture.data(64, 64, as: "public.tiff")
    case "gif": Picture.data(64, 64, as: "com.compuserve.gif")
    case "ico": Picture.ico([16, 48, 32])
    case "ico too large": Picture.ico([5_000])
    case "too large": Picture.data(5_000, 5_000)
    case "too long": Picture.data(5_000, 10)
    case "pixel": Picture.data(1, 1)
    case "clear": Picture.data(64, 64, alpha: 0)
    case "svg": Picture.svg
    case "html": Data("<!doctype html><title>Not found</title>".utf8)
    case "cut": Picture.data(64, 64).prefix(40)
    case "heavy": Data(count: (1 << 20) + 1)
    default: Data()
    }
}

/// Whether where a photo was taken is still in the icon made from it, and was in the photo.
func photoPlace() -> (inPhoto: Bool, inIcon: Bool) {
    let photo = Picture.data(200, 200, as: "public.jpeg", properties: [
        kCGImagePropertyGPSDictionary: [kCGImagePropertyGPSLatitude: 23.5, kCGImagePropertyGPSLatitudeRef: "S"],
        kCGImagePropertyTIFFDictionary: [kCGImagePropertyTIFFArtist: "Ana"],
    ])
    func hasPlace(_ data: Data) -> Bool {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any] else { return false }
        return properties[kCGImagePropertyGPSDictionary] != nil || data.range(of: Data("Ana".utf8)) != nil
    }
    guard let icon = try? IconImage.make(from: photo, limits: .file).icon else { return (false, true) }
    return (hasPlace(photo), hasPlace(icon.png))
}

/// What goes behind a mark of this gray: one that fills its square, or a see-through one.
func backdrop(gray: Double, filling: Bool) -> String {
    let data = Picture.data(64, 64, gray: gray, inset: filling ? 0 : 0.3)
    return (try? IconImage.make(from: data, limits: .site).icon.drawn()).flatMap { $0 }.map { "\($0.backdrop)" } ?? "nothing"
}

/// A picture picked from a file, and a folder and a missing file in its place.
func iconsFromFiles() -> [String] {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent("keys-icons-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: folder) }
    try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let file = folder.appendingPathComponent("logo.png")
    try? Picture.data(300, 300).write(to: file)
    return [file, folder, folder.appendingPathComponent("missing.png")].map { url in
        do { return try IconImage.make(fromFile: url).site == nil ? "made" : "from a site" } catch { return "\(error)" }
    }
}

func icon(site: String? = nil, gray: Double = 0.5) -> IconImage {
    var icon = try! IconImage.make(from: Picture.data(64, 64, gray: gray), limits: .site).icon
    icon.site = site
    return icon
}

// MARK: Sites

/// The icons a page at `address` names, best first.
func iconLinks(_ html: String, at address: String = "https://site.com/") -> [String] {
    SiteIcon.links(in: Data(html.utf8), of: URL(string: address)!).map(\.absoluteString)
}

func siteName(_ address: String) -> String? { SiteIcon.site(of: address)?.name }

func mayAsk(_ address: String) -> Bool { URL(string: address).map(SiteIcon.isAllowed) ?? false }

/// Seconds of processor time to read a page made to be slow: half a megabyte of tags that never
/// end. A busy Mac makes it wait, which doesn't count.
func secondsForHostilePage(_ piece: String) -> Double {
    let page = Data(String(repeating: piece, count: 512 * 1024 / piece.utf8.count).utf8)
    let start = clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID)
    _ = SiteIcon.links(in: page, of: URL(string: "https://site.com/")!)
    return Double(clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID) - start) / 1_000_000_000
}

/// Answers from a table, and keeps what it was asked. "offline" as an answer is no connection.
final class FakeSites: SiteIcon.Fetcher, @unchecked Sendable {
    struct Answer {
        var data = Data()
        /// Where it was in the end, when it redirects.
        var end: String?
        var offline = false
    }

    private let lock = NSLock()
    private var answers: [String: Answer]
    private var requests: [String] = []
    /// Held back until `release`, to do something while an icon is on its way.
    private var gate: CheckedContinuation<Void, Never>?
    private let holds: Bool

    init(_ answers: [String: Answer], holding: Bool = false) {
        self.answers = answers
        holds = holding
    }

    var asked: [String] { lock.withLock { requests } }
    var isHolding: Bool { lock.withLock { gate != nil } }

    func release() { lock.withLock { let waiting = gate; gate = nil; return waiting }?.resume() }

    func get(_ url: URL, limit: Int, truncating: Bool) async throws -> (data: Data, url: URL) {
        let answer = lock.withLock { requests.append(url.absoluteString); return answers[url.absoluteString] }
        if holds { await withCheckedContinuation { waiting in lock.withLock { gate = waiting } } }
        guard let answer else { throw URLError(.badServerResponse) }
        if answer.offline { throw URLError(.notConnectedToInternet) }
        return (answer.data, answer.end.flatMap(URL.init(string:)) ?? url)
    }

    static func page(_ html: String, end: String? = nil) -> Answer { Answer(data: Data(html.utf8), end: end) }
    static func picture(_ side: Int) -> Answer { Answer(data: Picture.data(side, side)) }
    static let offline = Answer(offline: true)
    /// A site at `name` with one good icon at the usual place.
    static func plain(_ names: [String], holding: Bool = false) -> FakeSites {
        FakeSites(Dictionary(uniqueKeysWithValues: names.map { ("https://\($0)/apple-touch-icon.png", picture(180)) }), holding: holding)
    }
}

/// What looking for a site's icon ends in ("found", or the error), and everything that was asked for.
func lookFor(_ address: String, in sites: FakeSites) async -> (result: String, asked: [String]) {
    guard let site = SiteIcon.site(of: address) else { return ("no site", sites.asked) }
    do {
        let icon = try await SiteIcon.icon(of: site, using: sites)
        return (icon.site == site.name ? "found" : "found, of another site", sites.asked)
    } catch {
        return ("\(error)", sites.asked)
    }
}

// MARK: The real service, on a made-up network

/// Stands in for the network under URLSession: nothing here leaves the Mac.
final class FakeNetwork: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var seen: [URLRequest] = []
    static var requests: [URLRequest] { lock.withLock { seen } }
    static func reset() { lock.withLock { seen = [] } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let url = request.url!
        Self.lock.withLock { Self.seen.append(request) }
        func respond(_ status: Int, _ headers: [String: String] = [:], _ data: Data = Data()) {
            let response = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
            if let location = headers["Location"] {
                client?.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: location)!), redirectResponse: response)
                client?.urlProtocolDidFinishLoading(self)
                return
            }
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            // In pieces, as a network delivers it.
            for start in stride(from: 0, to: data.count, by: 1_000) {
                client?.urlProtocol(self, didLoad: data.subdata(in: start..<min(start + 1_000, data.count)))
            }
            client?.urlProtocolDidFinishLoading(self)
        }
        switch url.path {
        case "/": respond(200, ["Set-Cookie": "id=1; Path=/"], Data("hello".utf8))
        case "/long": respond(200, [:], Data(count: 5_000))
        case "/declared-long": respond(200, ["Content-Length": "5000"], Data(count: 5_000))
        case "/missing": respond(404, [:], Data("hello".utf8))
        case "/moved": respond(302, ["Location": "https://cdn.site.com/"])
        case "/loop": respond(302, ["Location": "https://site.com/loop"])
        case "/to-http": respond(302, ["Location": "http://site.com/"])
        case "/to-router": respond(302, ["Location": "https://192.168.0.1/"])
        default: respond(500)
        }
    }
}

/// What the real service gives for `path` on site.com, reading up to 2,000 bytes.
func serviceAnswer(_ path: String, truncating: Bool = false) async -> String {
    let service = SiteIcon.Service(protocolClasses: [FakeNetwork.self])
    do {
        let answer = try await service.get(URL(string: "https://site.com\(path)")!, limit: 2_000, truncating: truncating)
        return "\(answer.data.count) from \(answer.url.host() ?? "")"
    } catch let error as URLError {
        switch error.code {
        case .dataLengthExceedsMaximum: return "too long"
        case .badServerResponse: return "refused"
        default: return "error \(error.code.rawValue)"
        }
    } catch {
        return "\(error)"
    }
}

/// What a request carries that could say who is asking, and the session's stores.
func whatARequestTells() -> (headers: [String: String], keepsNothing: Bool) {
    let request = SiteIcon.Service.request(for: URL(string: "https://site.com/")!)
    let session = SiteIcon.Service.configuration
    let keepsNothing = session.httpCookieStorage == nil && session.urlCache == nil && session.urlCredentialStorage == nil
        && !session.httpShouldSetCookies && !request.httpShouldHandleCookies
    return (request.allHTTPHeaderFields ?? [:], keepsNothing)
}

/// Whether a request cancelled before it starts still ends.
func cancelledRequestEnds() async -> Bool {
    let task = Task { () -> String in
        while !Task.isCancelled { await Task.yield() }
        return await serviceAnswer("/")
    }
    task.cancel()
    return await task.value.hasPrefix("error")
}

// MARK: In the vault

/// An access's and a project's icon after a trip through the vault file.
func iconsAfterSaving() -> Bool {
    var project = Project(name: "Shop")
    project.image = icon(gray: 0.2)
    var access = Credential(title: "Vercel", url: "https://vercel.com")
    access.image = icon(site: "vercel.com")
    project.credentials = [access]
    let contents = VaultContents(projects: [project])
    guard let data = try? Vault.encode(contents) else { return false }
    return (try? Vault.decode(data)) == contents
}

/// A vault as the app saved it before pictures existed, read by this version and saved again: the
/// accesses' fields, and whether anything of it was lost.
func vaultFromBeforeIcons() -> (access: String, nothingLost: Bool) {
    let json = #"""
    {"projects":[{"archivedAt":null,"context":"## Deploy","createdAt":700000000,"credentials":[{"breachCount":0,"id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0001","kind":"website","notes":"n","password":"p","passwordChangedAt":700000100,"recoveryCodes":[{"code":"aaa","id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0002"}],"symbol":"cloud","title":"Vercel","updatedAt":700000100,"url":"https://vercel.com","username":"ana"}],"environments":[{"id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0003","name":"production","variables":[{"id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0004","isSecret":true,"key":"K","value":"v"}]}],"iconStyle":"bold","id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0005","keys":[],"links":[{"id":"6F1D0F4E-1111-4B6B-9C53-0D5B0C9B0006","title":"Site","url":"https://a.com"}],"localPath":"~/x","name":"Loja","position":2,"summary":"s","symbol":"cart","tags":["t"],"tint":"mint","updatedAt":700000200}]}
    """#
    func values(_ any: Any, at path: String = "") -> Set<String> {
        switch any {
        case let object as [String: Any]: object.reduce(into: []) { $0.formUnion(values($1.value, at: "\(path)/\($1.key)")) }
        case let list as [Any]: list.enumerated().reduce(into: []) { $0.formUnion(values($1.element, at: "\(path)/\($1.offset)")) }
        case is NSNull: []
        default: ["\(path)=\(any)"]
        }
    }
    guard let contents = try? Vault.decode(Data(json.utf8)), let access = contents.projects.first?.credentials.first,
          let saved = try? Vault.encode(contents),
          let before = try? JSONSerialization.jsonObject(with: Data(json.utf8)), let after = try? JSONSerialization.jsonObject(with: saved)
    else { return ("failed", false) }
    return ("\(access.title)|\(access.username)|\(access.password)|\(access.displaySymbol)|\(access.image == nil)", values(before).isSubset(of: values(after)))
}

/// The access in a vault whose icon is unusable: too large, or not even data.
func accessWithBadIcon(_ kind: String) -> String {
    let image = kind == "huge" ? #"{"png":"\#(Data(count: IconImage.maximumStoredBytes + 1).base64EncodedString())"}"# : #""x""#
    let json = #"{"projects":[{"name":"Shop","image":\#(image),"credentials":[{"title":"Vercel","password":"p","image":\#(image)}]}]}"#
    guard let project = (try? Vault.decode(Data(json.utf8)))?.projects.first, let access = project.credentials.first else { return "failed" }
    return "\(access.title)|\(access.password)|\(access.image == nil && project.image == nil)"
}

/// Data that isn't an icon of this app's making draws nothing.
func strangePicturesDraw() -> [Bool] {
    [Picture.data(64, 64), Picture.data(128, 128, as: "public.jpeg"), Data("x".utf8)].map { IconImage(png: $0, site: nil).drawn() != nil }
}

extension Credential {
    /// An access showing an icon its site gave some time ago, unlike the one `FakeSites` gives now.
    static func on(_ site: String) -> Credential {
        var access = Credential(title: site, url: "https://\(site)")
        access.image = icon(site: site, gray: 0.1)
        return access
    }
}

extension Vault {
    /// An open vault in memory with these accesses in one project.
    static func holding(_ accesses: [Credential], sites: FakeSites) -> Vault {
        let vault = Vault(previewing: .unlocked)
        vault.iconFetcher = sites
        var project = Project(name: "Shop")
        project.updatedAt = Date(timeIntervalSinceReferenceDate: 0)
        project.credentials = accesses
        vault.projects = [project]
        return vault
    }

    /// Edits the first access's address, as the panel does when editing ends, and waits for its icon.
    func editAddress(to url: String) async {
        let access = projects[0].credentials[0]
        projects[0].credentials[0].url = url
        addressChanged(of: access.id, from: access.url)
        await iconsSettled()
    }

    /// Asks again for the icon of the access at `index`, and what came of it.
    func refreshed(_ index: Int) async -> RefreshedIcon? {
        var result: RefreshedIcon?
        refreshIcon(of: projects[0].credentials[index].id) { answer, _ in result = answer }
        await iconsSettled()
        return result
    }

    func iconsSettled() async { for download in iconDownloads.values { await download.value } }

    /// Each access's icon: the site it is from, "own" for the person's, "-" for none.
    var iconSites: [String] { projects.flatMap(\.credentials).map { $0.image.map { $0.site ?? "own" } ?? "-" } }
    var projectsStayUnstamped: Bool { projects.allSatisfy { $0.updatedAt == Date(timeIntervalSinceReferenceDate: 0) } }
}

/// An access with an icon moved, duplicated, and merged from a backup: whether it is still there.
func iconFollowsItsAccess() -> [Bool] {
    var access = Credential(title: "Vercel", url: "https://vercel.com")
    access.image = icon(site: "vercel.com")
    var a = Project(name: "A")
    a.credentials = [access]
    let b = Project(name: "B")
    let moved = [a, b].movingCredential(access.id, from: a.id, to: b.id, at: Date())
    let copied = [a, b].duplicatingCredential(access.id, from: a.id, to: b.id, at: Date()).projects
    let merged = VaultContents(projects: [b]).merging(VaultContents(projects: [a, b])).contents.projects
    return [moved[1], copied[1], merged[1]].map { $0.credentials.first?.image == access.image }
}

extension FakeMac {
    /// Whether any file of the vault, in the clear, has `text` or a PNG in it, as is or in base64.
    func disk(shows text: String) -> Bool {
        let folder = url(.standard)
        let needles = [Data(text.utf8), Data([0x89, 0x50, 0x4E, 0x47]), Data("iVBORw0KGgo".utf8)]
        let files = (FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil)?.allObjects as? [URL]) ?? []
        return files.contains { file in
            guard let data = try? Data(contentsOf: file) else { return false }
            return needles.contains { data.range(of: $0) != nil }
        }
    }
}
