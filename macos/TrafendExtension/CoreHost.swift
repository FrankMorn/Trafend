// Starts the Go core once per process and holds the flows it paused.
// UNVERIFIED: never built (see README).
import Foundation
import NetworkExtension
import Security

final class CoreHost {
    static let shared = CoreHost()

    /// Flows held with a pause verdict, by ID, for resumeFlow.
    private var paused: [UInt64: NEFilterFlow] = [:]
    private var ids: [UUID: UInt64] = [:]
    private var nextID: UInt64 = 0
    private let lock = NSLock()
    weak var filter: FilterDataProvider?

    static let appGroup = "TEAMID.trafend"

    func start() {
        lock.lock(); defer { lock.unlock() }
        guard let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: CoreHost.appGroup) else {
            NSLog("Trafend: no App Group container"); return
        }
        let data = container.appendingPathComponent("Data", isDirectory: true)
        try? FileManager.default.createDirectory(at: data, withIntermediateDirectories: true)
        let socket = container.appendingPathComponent("api.sock").path
        TrafendSetCallbacks(trafendVerdict, trafendVerify)
        let rc = TrafendStart(data.path, socket)
        if rc != 0 { NSLog("Trafend: core failed to start (\(rc)); allowing all traffic") }
    }

    func id(for flow: NEFilterFlow) -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        if let id = ids[flow.identifier] { return id }
        nextID += 1
        ids[flow.identifier] = nextID
        return nextID
    }

    func hold(_ flow: NEFilterFlow, id: UInt64) {
        lock.lock(); paused[id] = flow; lock.unlock()
    }

    func forget(_ flow: NEFilterFlow) -> UInt64? {
        lock.lock(); defer { lock.unlock() }
        guard let id = ids.removeValue(forKey: flow.identifier) else { return nil }
        paused.removeValue(forKey: id)
        return id
    }

    func resume(id: UInt64, decision: Int32) {
        lock.lock()
        let flow = paused.removeValue(forKey: id)
        lock.unlock()
        guard let flow, let filter else { return }
        let verdict: NEFilterNewFlowVerdict = decision == 1 ? .drop() : .allow()
        if decision != 1 { verdict.statisticsReportFrequency = .medium }
        filter.resumeFlow(flow, with: verdict)
    }
}

/// Called by Go when a paused flow is decided.
private let trafendVerdict: trafend_verdict_fn = { id, decision in
    CoreHost.shared.resume(id: id, decision: decision)
}

/// Called by Go for every API client: it must be signed by our team.
private let trafendVerify: trafend_verify_fn = { tokenPtr, len in
    guard let tokenPtr, len == MemoryLayout<audit_token_t>.size else { return 0 }
    let token = Data(bytes: tokenPtr, count: Int(len))
    var code: SecCode?
    let attrs = [kSecGuestAttributeAudit: token] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &code) == errSecSuccess, let code else { return 0 }
    var req: SecRequirement?
    // Same team as the extension itself.
    let text = "anchor apple generic and certificate leaf[subject.OU] = \"TEAMID\""
    guard SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess, let req else { return 0 }
    return SecCodeCheckValidity(code, [], req) == errSecSuccess ? 1 : 0
}
