// Describes the process behind an audit token for the core (design §4.7).
import Foundation
import Security

enum ProcessDescriber {
    /// A dictionary matching core/internal/platform.Process.
    static func describe(auditToken: Data?) -> [String: Any]? {
        guard let auditToken, auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { auditToken.copyBytes(to: $0) }
        let pid = audit_token_to_pid(token)
        return describe(pid: pid, guest: [kSecGuestAttributeAudit: auditToken] as CFDictionary)
    }

    /// A process by PID, for the core's walk up a flow's ancestors (the
    /// toolchain that started a program it built). Less certain than an
    /// audit token, since a PID can be reused; the core checks start times.
    static func describe(pid: pid_t) -> [String: Any]? {
        guard pid > 1, startTime(pid: pid) != 0 else { return nil }
        return describe(pid: pid, guest: [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary)
    }

    private static func describe(pid: pid_t, guest attrs: CFDictionary) -> [String: Any]? {
        var info: [String: Any] = ["pid": Int(pid), "startTime": startTime(pid: pid)]

        var code: SecCode?
        if SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode {
                var url: CFURL?
                if SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let url {
                    info["path"] = executablePath(url as URL)
                }
                var dict: CFDictionary?
                let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
                if SecCodeCopySigningInformation(staticCode, flags, &dict) == errSecSuccess, let d = dict as? [String: Any] {
                    if let id = d[kSecCodeInfoIdentifier as String] as? String { info["signingId"] = id }
                    if let team = d[kSecCodeInfoTeamIdentifier as String] as? String { info["teamId"] = team }
                    if let platform = d[kSecCodeInfoPlatformIdentifier as String] as? Int, platform != 0 {
                        info["platform"] = true
                    } else if isApple(staticCode, path: info["path"] as? String ?? "") {
                        // Apple's own code outside the OS volume, such as
                        // /Library/Apple (remotepairingd for iPhone pairing)
                        info["platform"] = true
                    }
                }
            }
        }
        if info["path"] == nil { info["path"] = path(pid: pid) }
        if let exe = info["path"] as? String, let outer = outerApp(of: exe, team: info["teamId"] as? String) {
            info["responsible"] = outer
        }
        // TODO(M0 V6): system helpers that work for an app from outside it
        // (WebKit networking → Safari) need the responsible PID instead.
        return info
    }

    /// JSON for the DNS proxy, which passes the process as a string.
    static func json(auditToken: Data?) -> String? {
        guard let info = describe(auditToken: auditToken),
              let data = try? JSONSerialization.data(withJSONObject: info) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// SecCodeCopyPath gives the bundle for an app; the core wants the
    /// executable, as proc_pidpath reports it.
    private static func executablePath(_ url: URL) -> String {
        if url.hasDirectoryPath || url.pathExtension == "app" || url.pathExtension == "xpc"
            || url.pathExtension == "appex" || url.pathExtension == "systemextension" {
            if let exe = Bundle(url: url)?.executableURL { return exe.path }
        }
        return url.path
    }

    private static let appleReq: SecRequirement? = {
        var r: SecRequirement?
        SecRequirementCreateWithString("anchor apple" as CFString, [], &r)
        return r
    }()

    private static var appleCache: [String: Bool] = [:]

    /// Signed by Apple itself (not a developer certificate Apple issued).
    /// Checked once per executable path.
    private static func isApple(_ code: SecStaticCode, path: String) -> Bool {
        guard let appleReq else { return false }
        outerLock.lock()
        if let hit = appleCache[path] { outerLock.unlock(); return hit }
        outerLock.unlock()
        let ok = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), appleReq) == errSecSuccess
        outerLock.lock(); appleCache[path] = ok; outerLock.unlock()
        return ok
    }

    private static var outerCache: [String: [String: Any]] = [:]
    private static let outerLock = NSLock()

    /// A helper inside another app (Chrome Helper, Termius Helper, an
    /// .xpc service) counts as that app: the outermost .app of its path,
    /// when it is signed by the same team. nil for the app itself.
    private static func outerApp(of exe: String, team: String?) -> [String: Any]? {
        guard let team, let r = exe.range(of: ".app/") else { return nil }
        let bundlePath = String(exe[..<r.lowerBound]) + ".app"
        outerLock.lock()
        if let hit = outerCache[bundlePath] { outerLock.unlock(); return hit.isEmpty ? nil : hit }
        outerLock.unlock()

        var result: [String: Any] = [:]
        let url = URL(fileURLWithPath: bundlePath)
        if let bundle = Bundle(url: url), let outerExe = bundle.executableURL?.path, outerExe != exe,
           let id = bundle.bundleIdentifier {
            var code: SecStaticCode?
            var dict: CFDictionary?
            if SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
               SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &dict) == errSecSuccess,
               let d = dict as? [String: Any], d[kSecCodeInfoTeamIdentifier as String] as? String == team {
                result = ["path": outerExe, "signingId": (d[kSecCodeInfoIdentifier as String] as? String) ?? id, "teamId": team]
            }
        }
        outerLock.lock(); outerCache[bundlePath] = result; outerLock.unlock()
        return result.isEmpty ? nil : result
    }

    private static func startTime(pid: pid_t) -> Int64 {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else { return 0 }
        return Int64(bsd.pbi_start_tvsec) * 1_000_000 + Int64(bsd.pbi_start_tvusec)
    }

    private static func path(pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        guard proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 else { return "" }
        return String(cString: buf)
    }
}
