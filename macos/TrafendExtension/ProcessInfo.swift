// Describes the process behind an audit token for the core (design §4.7).
// UNVERIFIED: never built (see README).
import Foundation
import Security

enum ProcessDescriber {
    /// JSON matching core/internal/platform.Process.
    static func json(auditToken: Data?) -> String? {
        guard let auditToken, auditToken.count == MemoryLayout<audit_token_t>.size else { return nil }
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { auditToken.copyBytes(to: $0) }
        let pid = audit_token_to_pid(token)
        var info: [String: Any] = ["pid": Int(pid), "startTime": startTime(pid: pid)]

        var code: SecCode?
        let attrs = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        if SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code {
            var staticCode: SecStaticCode?
            if SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode {
                var url: CFURL?
                if SecCodeCopyPath(staticCode, [], &url) == errSecSuccess, let url {
                    info["path"] = (url as URL).path
                }
                var dict: CFDictionary?
                let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
                if SecCodeCopySigningInformation(staticCode, flags, &dict) == errSecSuccess, let d = dict as? [String: Any] {
                    info["signingId"] = d[kSecCodeInfoIdentifier as String] as? String
                    info["teamId"] = d[kSecCodeInfoTeamIdentifier as String] as? String
                    if let platform = d[kSecCodeInfoPlatformIdentifier as String] as? Int, platform != 0 {
                        info["platform"] = true
                    }
                }
            }
        }
        if info["path"] == nil { info["path"] = path(pid: pid) }
        // TODO(M0 V6): responsible process for helpers (WebKit networking → Safari).
        guard let data = try? JSONSerialization.data(withJSONObject: info) else { return nil }
        return String(data: data, encoding: .utf8)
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
