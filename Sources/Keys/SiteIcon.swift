import Foundation

/// Finds a site's own icon, to show on its access. The site itself is asked, never an icon service,
/// which would learn every site in the vault; and all it is told is that someone wants its front
/// page: HTTPS only, no path, query, user or password from the address kept in the vault, no
/// cookies, and nothing that names the app.
///
/// What comes back is untrusted: every answer has a limit of size, time and redirects, and the
/// image goes through `IconImage.make`.
enum SiteIcon {
    // MARK: Which site

    /// A site, without anything else its address had.
    struct Site: Hashable, Sendable {
        /// "vercel.com", or with the port when it isn't the usual one: "panel.example.com:8443".
        let name: String

        var page: URL { URL(string: "https://\(name)/")! }
        /// Where icons sit by custom, whether the page names them or not.
        var customaryIcons: [URL] { ["apple-touch-icon.png", "favicon.ico"].map(page.appendingPathComponent) }

        /// "google.com" for "admin.google.com". Nil at the top: "loja.com.br" isn't a part of
        /// "com.br", which a short name under the ending gives away.
        var parent: Site? {
            guard !name.contains(":") else { return nil }
            let rest = name.split(separator: ".").dropFirst()
            guard rest.count >= 3 || (rest.count == 2 && rest.first!.count > 3) else { return nil }
            return Site(name: rest.joined(separator: "."))
        }
    }

    /// The site `address` is on, or nil when there is none to ask: not a web address, or one on
    /// this Mac or its network, which has no icon worth knocking on a router's door for.
    static func site(of address: String) -> Site? {
        var rest = Substring(address.trimmingCharacters(in: .whitespacesAndNewlines))
        var secure = true
        let typedScheme = rest.range(of: "://")
        if let typedScheme {
            switch rest[..<typedScheme.lowerBound].lowercased() {
            case "https": break
            case "http": secure = false
            default: return nil
            }
            rest = rest[typedScheme.upperBound...]
        }
        // Only the site is looked at from here on. A browser ends it at a backslash too.
        rest = rest.prefix { !"/\\?#".contains($0) }
        if let at = rest.lastIndex(of: "@") {
            // Typed without "https://", it reads as an e-mail address.
            guard typedScheme != nil else { return nil }
            rest = rest[rest.index(after: at)...]
        }
        guard !rest.isEmpty, let parts = URLComponents(string: "https://\(rest)"),
              let host = parts.encodedHost.map(cleaned), isPublic(host) else { return nil }
        guard let port = parts.port, port != (secure ? 443 : 80) else { return Site(name: host) }
        // "db.example.com:5432" is a server, not a page, and what answers on a port of plain HTTP
        // doesn't speak HTTPS.
        guard typedScheme != nil, secure, allowed(port: port) else { return nil }
        return Site(name: "\(host):\(port)")
    }

    /// What to type to get to the site called `name`: one on a port of its own needs the "https://".
    static func address(of name: String) -> String { name.contains(":") ? "https://\(name)" : name }

    private static func cleaned(_ host: String) -> String {
        let host = host.lowercased()
        return host.hasSuffix(".") ? String(host.dropLast()) : host
    }

    /// Whether `host` is a name on the internet. IP addresses are refused in every form, along with
    /// names that only mean something on this Mac or its network. A public name that points into
    /// the network gets no further than the TLS handshake: nothing there can prove to be it.
    static func isPublic(_ host: String) -> Bool {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard host.utf8.count <= 253, labels.count >= 2, let last = labels.last else { return false }
        guard labels.allSatisfy({ label in
            !label.isEmpty && label.utf8.count <= 63
                && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95 }
        }) else { return false }
        // "127.1" and "0x7f.0x1" are addresses too: no real name ends in a number.
        guard last.first?.isNumber == false else { return false }
        return !privateEndings.contains(String(last)) && !host.hasSuffix(".home.arpa")
    }

    private static let privateEndings: Set<String> = [
        "localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp", "private", "test", "invalid", "onion",
    ]

    private static func allowed(port: Int?) -> Bool {
        guard let port else { return true }
        return port == 443 || (1024...65535).contains(port)
    }

    /// Whether an address the site gave (an icon's, or where it redirects to) may be asked for.
    static func isAllowed(_ url: URL) -> Bool {
        guard url.scheme?.lowercased() == "https", url.user == nil, url.password == nil, url.absoluteString.utf8.count <= 2_048,
              let host = url.host(percentEncoded: true) else { return false }
        return isPublic(cleaned(host)) && allowed(port: url.port)
    }

    // MARK: Finding it

    enum Failure: LocalizedError, Equatable {
        case unreachable(String)
        case noIcon(String)

        var errorDescription: String? {
            switch self {
            case .unreachable(let site):
                localized("\(site) não respondeu. Confira o endereço e a conexão, ou escolha uma imagem.")
            case .noIcon(let site):
                localized("\(site) não tem um ícone que o Keys consiga usar. Escolha uma imagem.")
            }
        }
    }

    /// An icon this large is good at every size the app shows, so the search ends there.
    private static let goodSide = 64
    private static let maximumTries = 6
    private static let pageBytes = 512 * 1024
    /// After this long no other address is tried.
    static let patience: TimeInterval = 20

    /// The best icon `site` offers: those its front page names, best first, then the addresses
    /// where icons sit by custom. A panel on a subdomain often has none: then its parent's.
    static func icon(of site: Site, using fetcher: Fetcher) async throws -> IconImage {
        let deadline = Date().addingTimeInterval(patience)
        let customary = site.customaryIcons
        var candidates = customary
        do {
            let page = try await fetcher.get(site.page, limit: pageBytes, truncating: true)
            let named = links(in: page.data, of: page.url)
            // A front page that sends you to another site (to log in, say) names that one's icon.
            candidates = isSame(page.url, site) ? named + customary : customary + named
        } catch let error as URLError where error.meansUnreachable {
            throw Failure.unreachable(site.name)
        } catch {
            // Some sites turn away anything but a browser and still give out their icon.
            try Task.checkCancellation()
        }
        var best: (icon: IconImage, side: Int)?
        var tried: Set<URL> = []
        func look(in candidates: [URL], tries: Int) async throws -> IconImage? {
            var tries = tries
            for url in candidates where isAllowed(url) && !tried.contains(url) {
                guard tries > 0, Date() < deadline else { break }
                tries -= 1
                tried.insert(url)
                try Task.checkCancellation()
                guard let answer = try? await fetcher.get(url, limit: IconImage.Limits.site.bytes, truncating: false),
                      let found = try? IconImage.make(from: answer.data, limits: .site, site: site.name) else { continue }
                if found.side >= goodSide { return found.icon }
                if found.side > (best?.side ?? 0) { best = found }
            }
            try Task.checkCancellation()
            return best?.icon
        }
        if let icon = try await look(in: candidates, tries: maximumTries) { return icon }
        if let parent = site.parent, let icon = try await look(in: parent.customaryIcons, tries: 2) { return icon }
        throw Failure.noIcon(site.name)
    }

    /// Whether `url` is on `site`, give or take a "www." or another subdomain.
    private static func isSame(_ url: URL, _ site: Site) -> Bool {
        func bare(_ host: String) -> String { host.hasPrefix("www.") ? String(host.dropFirst(4)) : host }
        guard let host = url.host(percentEncoded: true).map(cleaned), let asked = site.page.host(percentEncoded: true) else { return false }
        let a = bare(host), b = bare(asked)
        return a == b || a.hasSuffix(".\(b)") || b.hasSuffix(".\(a)")
    }

    // MARK: Reading the page

    /// The icons a page names in its `<link>` tags, best first. A page is read as bytes in one
    /// pass, whatever its encoding: tags and attributes are ASCII in all of them.
    static func links(in page: Data, of url: URL) -> [URL] {
        var reader = TagReader(bytes: [UInt8](page))
        var base = url
        var found: [(url: URL, side: Int)] = []
        while found.count < 32, let tag = reader.next() {
            guard let href = tag.attributes["href"].map(unescaped), !href.isEmpty,
                  let target = URL(string: href, relativeTo: base)?.absoluteURL else { continue }
            if tag.name == "base" {
                base = target
                continue
            }
            let rel = Set((tag.attributes["rel"] ?? "").lowercased().split(whereSeparator: \.isWhitespace))
            let touch = rel.contains("apple-touch-icon") || rel.contains("apple-touch-icon-precomposed")
            guard touch || rel.contains("icon") else { continue }
            // Not a format that is read (see IconImage).
            if tag.attributes["type"]?.lowercased().contains("svg") == true || target.pathExtension.lowercased() == "svg" { continue }
            let sizes = (tag.attributes["sizes"] ?? "").lowercased().split(whereSeparator: \.isWhitespace)
                .compactMap { Int($0.prefix { $0.isNumber }) }
            found.append((target, sizes.max() ?? (touch ? 180 : 32)))
        }
        // The smallest that fills an icon, then larger ones, then the largest of those that don't.
        func order(_ side: Int) -> (Int, Int) { side >= IconImage.side ? (0, side) : (1, -side) }
        return found.enumerated()
            .sorted { a, b in
                let (x, y) = (order(a.element.side), order(b.element.side))
                return x == y ? a.offset < b.offset : x < y
            }
            .map(\.element.url)
    }

    /// The few escapes that show up in addresses.
    private static func unescaped(_ text: String) -> String {
        text.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "&#x2F;", with: "/", options: .caseInsensitive)
            .replacingOccurrences(of: "&#47;", with: "/")
            .replacingOccurrences(of: "&#38;", with: "&")
            .replacingOccurrences(of: "&amp;", with: "&")
    }

    /// Finds the `<link>` and `<base>` tags of a page, skipping comments, scripts and styles.
    private struct TagReader {
        let bytes: [UInt8]
        private var index = 0
        /// Tags given up on. A page full of them isn't worth more time.
        private var broken = 0

        init(bytes: [UInt8]) { self.bytes = bytes }

        private static let maximumTag = 4_096

        mutating func next() -> (name: String, attributes: [String: String])? {
            while index < bytes.count, broken < 64 {
                guard bytes[index] == UInt8(ascii: "<") else { index += 1; continue }
                switch index + 1 < bytes.count ? lower(bytes[index + 1]) : 0 {
                case UInt8(ascii: "!") where starts("<!--"): skip(past: "-->")
                case UInt8(ascii: "s") where starts("<script"): skip(past: "</script")
                case UInt8(ascii: "s") where starts("<style"): skip(past: "</style")
                case UInt8(ascii: "l") where starts("<link") && isBreak(at: index + 5): if let tag = tag("link") { return tag }
                case UInt8(ascii: "b") where starts("<base") && isBreak(at: index + 5): if let tag = tag("base") { return tag }
                default: index += 1
                }
            }
            return nil
        }

        /// The tag at `index`, which it moves past; one that never ends is passed over.
        private mutating func tag(_ name: String) -> (name: String, attributes: [String: String])? {
            index += name.utf8.count + 1
            if let attributes = attributes() { return (name, attributes) }
            broken += 1
            return nil
        }

        private func starts(_ text: StaticString) -> Bool {
            guard index + text.utf8CodeUnitCount <= bytes.count else { return false }
            for offset in 0..<text.utf8CodeUnitCount where lower(bytes[index + offset]) != text.utf8Start[offset] { return false }
            return true
        }

        private mutating func skip(past text: StaticString) {
            index += 1
            while index < bytes.count, bytes[index] != text.utf8Start[0] || !starts(text) { index += 1 }
            index += text.utf8CodeUnitCount
        }

        private func lower(_ byte: UInt8) -> UInt8 { (65...90).contains(byte) ? byte + 32 : byte }

        private func isSpace(_ byte: UInt8) -> Bool { [9, 10, 12, 13, 32].contains(byte) }

        private func isBreak(at index: Int) -> Bool {
            guard index < bytes.count else { return false }
            return isSpace(bytes[index]) || bytes[index] == UInt8(ascii: "/") || bytes[index] == UInt8(ascii: ">")
        }

        /// The attributes from `index` to the end of the tag, which it moves past; nil, without
        /// moving, when the tag doesn't end within reason.
        private mutating func attributes() -> [String: String]? {
            let end = min(bytes.count, index + Self.maximumTag)
            var i = index
            var result: [String: String] = [:]
            while i < end {
                if isSpace(bytes[i]) || bytes[i] == UInt8(ascii: "/") { i += 1; continue }
                if bytes[i] == UInt8(ascii: ">") {
                    index = i + 1
                    return result
                }
                let nameStart = i
                i += 1
                while i < end, !isBreak(at: i), bytes[i] != UInt8(ascii: "=") { i += 1 }
                let name = String(decoding: bytes[nameStart..<i], as: UTF8.self).lowercased()
                while i < end, isSpace(bytes[i]) { i += 1 }
                guard i < end, bytes[i] == UInt8(ascii: "=") else { continue }
                i += 1
                while i < end, isSpace(bytes[i]) { i += 1 }
                guard i < end else { return nil }
                let valueStart: Int
                if bytes[i] == UInt8(ascii: "\"") || bytes[i] == UInt8(ascii: "'") {
                    let quote = bytes[i]
                    i += 1
                    valueStart = i
                    while i < end, bytes[i] != quote { i += 1 }
                    guard i < end else { return nil }
                    i += 1
                    if result[name] == nil { result[name] = String(decoding: bytes[valueStart..<i - 1], as: UTF8.self) }
                } else {
                    valueStart = i
                    while i < end, !isSpace(bytes[i]), bytes[i] != UInt8(ascii: ">") { i += 1 }
                    if result[name] == nil { result[name] = String(decoding: bytes[valueStart..<i], as: UTF8.self) }
                }
            }
            return nil
        }
    }

    // MARK: Asking

    /// Asks for one address; tests put a fake here.
    protocol Fetcher: Sendable {
        /// What `url` answers and where it was in the end, after redirects. An answer longer than
        /// `limit` is an error, or is cut there when `truncating`.
        func get(_ url: URL, limit: Int, truncating: Bool) async throws -> (data: Data, url: URL)
    }

    struct Service: Fetcher, @unchecked Sendable {
        static let maximumRedirects = 5
        /// Tests answer in the network's place.
        var protocolClasses: [AnyClass] = []

        /// No cookies, no saved passwords, nothing written to disk.
        static var configuration: URLSessionConfiguration {
            let configuration = URLSessionConfiguration.ephemeral
            configuration.httpCookieStorage = nil
            configuration.httpShouldSetCookies = false
            configuration.httpCookieAcceptPolicy = .never
            configuration.urlCredentialStorage = nil
            configuration.urlCache = nil
            configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
            configuration.waitsForConnectivity = false
            configuration.timeoutIntervalForRequest = 8
            configuration.timeoutIntervalForResource = 10
            configuration.tlsMinimumSupportedProtocolVersion = .TLSv12
            return configuration
        }

        /// Headers that say nothing about the person or the app: by default the system would send
        /// the app's name, the macOS version and the person's languages.
        static func request(for url: URL) -> URLRequest {
            var request = URLRequest(url: url)
            request.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
            request.setValue("*", forHTTPHeaderField: "Accept-Language")
            request.httpShouldHandleCookies = false
            return request
        }

        func get(_ url: URL, limit: Int, truncating: Bool) async throws -> (data: Data, url: URL) {
            guard SiteIcon.isAllowed(url) else { throw URLError(.unsupportedURL) }
            let download = Download(limit: limit, truncating: truncating)
            let configuration = Self.configuration
            configuration.protocolClasses = protocolClasses + (configuration.protocolClasses ?? [])
            let session = URLSession(configuration: configuration, delegate: download, delegateQueue: nil)
            defer { session.invalidateAndCancel() }
            let task = session.dataTask(with: Self.request(for: url))
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    download.start(task, continuation)
                }
            } onCancel: {
                task.cancel()
            }
        }
    }

    /// One answer as it arrives, stopped as soon as it goes over a limit. URLSession calls it from
    /// its own queue, one call at a time, all of them after `start`.
    private final class Download: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let limit: Int
        private let truncating: Bool
        /// Guards the two below: a task cancelled before `start` ends without waiting for it.
        private let lock = NSLock()
        private var continuation: CheckedContinuation<(data: Data, url: URL), Error>?
        private var ending: Result<(data: Data, url: URL), Error>?
        private var data = Data()
        private var redirects = 0
        /// How it ends when it is stopped here.
        private var stopped: Result<Void, URLError>?

        init(limit: Int, truncating: Bool) {
            self.limit = limit
            self.truncating = truncating
        }

        func start(_ task: URLSessionTask, _ continuation: CheckedContinuation<(data: Data, url: URL), Error>) {
            lock.lock()
            let ending = self.ending
            if ending == nil { self.continuation = continuation }
            lock.unlock()
            if let ending { continuation.resume(with: ending) } else { task.resume() }
        }

        private func finish(_ result: Result<(data: Data, url: URL), Error>) {
            lock.lock()
            let waiting = continuation
            continuation = nil
            if waiting == nil { ending = result }
            lock.unlock()
            waiting?.resume(with: result)
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            redirects += 1
            guard redirects <= Service.maximumRedirects, let url = request.url, SiteIcon.isAllowed(url) else {
                // Not followed: the redirect itself is then the answer, and it isn't a 200.
                return completionHandler(nil)
            }
            completionHandler(Service.request(for: url))
        }

        /// The server's certificate is checked as always. A server asking who is there (a password,
        /// a certificate of the person's) gets nobody.
        func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            answer(challenge, completionHandler)
        }

        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge, completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            answer(challenge, completionHandler)
        }

        private func answer(_ challenge: URLAuthenticationChallenge, _ completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            let trust = challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust
            completionHandler(trust ? .performDefaultHandling : .rejectProtectionSpace, nil)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            if (response as? HTTPURLResponse)?.statusCode != 200 {
                stopped = .failure(URLError(.badServerResponse))
            } else if !truncating, response.expectedContentLength > Int64(limit) {
                stopped = .failure(URLError(.dataLengthExceedsMaximum))
            }
            completionHandler(stopped == nil ? .allow : .cancel)
        }

        /// Counted after unpacking, so a small answer that unpacks into a huge one stops too.
        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            guard stopped == nil else { return }
            data.append(chunk.prefix(limit - data.count + 1))
            guard data.count > limit else { return }
            data.removeLast(data.count - limit)
            stopped = truncating ? .success(()) : .failure(URLError(.dataLengthExceedsMaximum))
            dataTask.cancel()
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let url = task.currentRequest?.url ?? task.originalRequest?.url
            switch (stopped, error, url) {
            case (.failure(let failure)?, _, _): finish(.failure(failure))
            case (nil, let error?, _): finish(.failure(error))
            case (_, _, let url?): finish(.success((data, url)))
            default: finish(.failure(URLError(.badURL)))
            }
        }
    }
}

extension URLError {
    /// Nothing answered, so asking the same site for its icon's address would only wait again.
    fileprivate var meansUnreachable: Bool {
        [.notConnectedToInternet, .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost, .networkConnectionLost, .timedOut,
         .secureConnectionFailed, .serverCertificateUntrusted, .serverCertificateHasBadDate, .serverCertificateHasUnknownRoot,
         .serverCertificateNotYetValid, .internationalRoamingOff, .dataNotAllowed].contains(code)
    }
}
