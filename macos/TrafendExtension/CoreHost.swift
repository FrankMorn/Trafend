// Starts the Go core once per process and holds the flows it paused.
import Foundation
import NetworkExtension
import Security

final class CoreHost {
    static let shared = CoreHost()

    /// Where the core keeps its data and listens for the app. The extension
    /// runs as root, so an App Group container would be root's, which the
    /// app cannot reach; a fixed system folder is the same for both.
    static let home = URL(fileURLWithPath: "/Library/Application Support/Trafend", isDirectory: true)
    static var socketPath: String { home.appendingPathComponent("api.sock").path }

    /// The Team ID the extension is signed with: API clients and "our own"
    /// connections are recognised by it.
    static let teamID: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return dict[kSecCodeInfoTeamIdentifier as String] as? String
    }()

    /// Flows held with a pause verdict, by ID, for resumeFlow.
    private var paused: [UInt64: NEFilterFlow] = [:]
    /// Decisions that arrived before handleNewFlow returned its pause.
    private var early: [UInt64: Int32] = [:]
    private var ids: [UUID: UInt64] = [:]
    private var nextID: UInt64 = 0
    private var started = false
    private let lock = NSLock()
    weak var filter: FilterDataProvider?

    func start() {
        lock.lock(); defer { lock.unlock() }
        if started { return }
        started = true
        let data = CoreHost.home.appendingPathComponent("Data", isDirectory: true)
        try? FileManager.default.createDirectory(at: data, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o755])
        // The app needs the socket next to Data; Data itself is root's only
        // (engine.PrivateDir).
        try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: CoreHost.home.path)
        TrafendSetCallbacks(trafendVerdict, trafendVerify)
        TrafendSetDescribe(trafendDescribe)
        let rc = withCString(data.path) { d in withCString(CoreHost.socketPath) { TrafendStart(d, $0) } }
        NSLog("Trafend: core start rc=\(rc) pid=\(getpid()) team=\(CoreHost.teamID ?? "-")")
    }

    func id(for flow: NEFilterFlow) -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        if let id = ids[flow.identifier] { return id }
        nextID += 1
        ids[flow.identifier] = nextID
        return nextID
    }

    /// Holds a flow the core paused. If its decision is already in, it
    /// returns that instead, and the flow is not paused at all.
    func hold(_ flow: NEFilterFlow, id: UInt64) -> Int32? {
        lock.lock(); defer { lock.unlock() }
        if let d = early.removeValue(forKey: id) { return d }
        paused[id] = flow
        return nil
    }

    func forget(_ flow: NEFilterFlow) -> UInt64? {
        lock.lock(); defer { lock.unlock() }
        guard let id = ids.removeValue(forKey: flow.identifier) else { return nil }
        paused.removeValue(forKey: id)
        early.removeValue(forKey: id)
        return id
    }

    func resume(id: UInt64, decision: Int32) {
        lock.lock()
        guard let flow = paused.removeValue(forKey: id) else {
            // Answered between the core's pause and our hold.
            if ids.values.contains(id) { early[id] = decision }
            lock.unlock()
            return
        }
        lock.unlock()
        guard let filter else { return }
        filter.resumeFlow(flow, with: CoreHost.verdict(decision))
    }

    static func verdict(_ decision: Int32) -> NEFilterNewFlowVerdict {
        if decision == 1 { return .drop() }
        let v = NEFilterNewFlowVerdict.allow()
        v.statisticsReportFrequency = .medium // byte counts (M0 V4)
        return v
    }
}

/// Called by Go when a paused flow is decided.
private let trafendVerdict: trafend_verdict_fn = { id, decision in
    CoreHost.shared.resume(id: id, decision: decision)
}

/// Called by Go for a flow's ancestors: the process as JSON, malloc'ed
/// (Go frees it).
private let trafendDescribe: trafend_describe_fn = { pid in
    guard let info = ProcessDescriber.describe(pid: pid),
          let data = try? JSONSerialization.data(withJSONObject: info),
          let text = String(data: data, encoding: .utf8) else { return nil }
    return strdup(text)
}

/// Called by Go for every API client: it must be signed by our team.
private let trafendVerify: trafend_verify_fn = { tokenPtr, len in
    guard let tokenPtr, len == MemoryLayout<audit_token_t>.size, let team = CoreHost.teamID else { return 0 }
    let token = Data(bytes: tokenPtr, count: Int(len))
    var code: SecCode?
    let attrs = [kSecGuestAttributeAudit: token] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { return 0 }
    var req: SecRequirement?
    // Apple-issued certificate (Developer ID or Apple Development) of our team.
    let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
    guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { return 0 }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess ? 1 : 0
}

/// cgo exports take `char *`, not `const char *`; Go only reads them.
func withCString<R>(_ s: String?, _ body: (UnsafeMutablePointer<CChar>?) -> R) -> R {
    guard let s else { return body(nil) }
    return s.withCString { body(UnsafeMutablePointer(mutating: $0)) }
}
