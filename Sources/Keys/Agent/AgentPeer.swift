import Darwin
import Foundation
import Security

/// Who is on the other end of a connection to the agent. The kernel's audit token, taken when
/// the program connected, names the process and the version of its pid: a pid used again by
/// another program, or the same process running another program after `exec`, no longer matches
/// it. The process tree is used only to name things for the person.
struct AgentPeer {
    /// The audit token's eight words: auid, euid, egid, ruid, rgid, pid, asid, pidversion.
    let token: audit_token_t
    let uid: uid_t

    var pid: Int32 { Int32(bitPattern: token.val.5) }
    var sessionID: UInt32 { token.val.6 }

    /// The peer of a connected local socket, or nil when the kernel won't say.
    init?(socket fd: Int32) {
        var token = audit_token_t()
        var length = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &length) == 0, length == MemoryLayout<audit_token_t>.size else { return nil }
        var credentials = xucred()
        var credentialsLength = socklen_t(MemoryLayout<xucred>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &credentials, &credentialsLength) == 0,
              credentials.cr_version == XUCRED_VERSION else { return nil }
        self.token = token
        uid = credentials.cr_uid
    }

    /// This process's own audit session.
    static let ownSessionID: UInt32? = {
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count) }
        }
        return result == KERN_SUCCESS ? token.val.6 : nil
    }()

    private var tokenData: Data {
        withUnsafeBytes(of: token) { Data($0) }
    }

    /// The running code behind the token; nil once that process is gone or runs something else.
    private func code() -> SecCode? {
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: tokenData] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess else { return nil }
        return code
    }

    /// Whether the program that connected is still the one there: the Security framework looks
    /// the code up by the whole token, pid version included, so a process that exited, or ran
    /// another program with `exec`, is not found.
    func isStillSame() -> Bool {
        code() != nil
    }

    /// The client, described for the rules, the prompt and the log.
    func client() -> AgentClient? {
        guard uid == getuid() else { return nil }
        var path = Self.path(of: pid) ?? "?"
        var signingID: String?
        var cdhash: Data?
        if let code = code() {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode {
                var url: CFURL?
                if SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let url { path = (url as URL).path }
                var info: CFDictionary?
                if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
                   let info = info as? [String: Any] {
                    signingID = info[kSecCodeInfoIdentifier as String] as? String
                    cdhash = info[kSecCodeInfoUnique as String] as? Data
                }
            }
        } else {
            return nil
        }
        let parent = Self.parent(of: pid)
        return AgentClient(
            pid: pid, path: path, name: (path as NSString).lastPathComponent, signingID: signingID, cdhash: cdhash,
            responsible: Self.responsibleApp(from: pid), parent: parent.map { "\($0.pid)@\($0.started)" } ?? "-",
            hints: Self.arguments(of: pid), sameSession: Self.ownSessionID == sessionID
        )
    }

    // MARK: The process tree

    static func path(of pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(cString: buffer)
    }

    static func parent(of pid: Int32) -> (pid: Int32, started: String)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        let parent = Int32(info.pbi_ppid)
        var parentInfo = proc_bsdinfo()
        guard parent > 1, proc_pidinfo(parent, PROC_PIDTBSDINFO, 0, &parentInfo, size) == size else { return (parent, "-") }
        return (parent, "\(parentInfo.pbi_start_tvsec).\(parentInfo.pbi_start_tvusec)")
    }

    /// The first app up the process tree: "Terminal", "Visual Studio Code".
    static func responsibleApp(from pid: Int32) -> String? {
        var current = pid
        for _ in 0 ..< 32 {
            guard current > 1 else { return nil }
            if let path = path(of: current), let range = path.range(of: ".app/Contents/MacOS/") {
                let bundlePath = String(path[..<range.lowerBound]) + ".app"
                let bundle = Bundle(path: bundlePath)
                return bundle?.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
                    ?? bundle?.object(forInfoDictionaryKey: "CFBundleName") as? String
                    ?? ((bundlePath as NSString).lastPathComponent as NSString).deletingPathExtension
            }
            guard let parent = parent(of: current) else { return nil }
            current = parent.pid
        }
        return nil
    }

    /// The words of a process's command line that could be host names: `git@github.com` gives
    /// `github.com`. Only used to name hashed `known_hosts` entries (see KnownHosts).
    static func arguments(of pid: Int32) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 4, size < 1 << 20 else { return [] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > 4 else { return [] }
        let argc = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        let strings = buffer[4 ..< size].split(separator: 0, omittingEmptySubsequences: true).map { String(decoding: $0, as: UTF8.self) }
        // The executable's path, then the arguments.
        let words = strings.dropFirst().prefix(Int(max(0, argc)))
        return words.dropFirst().filter { !$0.hasPrefix("-") }.prefix(16).map { word in
            var host = word
            if host.hasPrefix("ssh://") { host.removeFirst(6) }
            if let at = host.lastIndex(of: "@") { host = String(host[host.index(after: at)...]) }
            if let slash = host.firstIndex(of: "/") { host = String(host[..<slash]) }
            return host
        }.filter { !$0.isEmpty && $0.count < 256 }
    }
}
