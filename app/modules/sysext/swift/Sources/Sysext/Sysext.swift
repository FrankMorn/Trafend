import Foundation
import NetworkExtension
import SystemExtensions

// The macOS implementation of package sysext.

func makeManager() throws -> any Manager { NativeManager() }

final class NativeManager: Manager {
    func bundled() throws -> String {
        let dir = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions", isDirectory: true)
        let items = (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
        for url in items where url.pathExtension == "systemextension" {
            if let id = Bundle(url: url)?.bundleIdentifier { return id }
        }
        return ""
    }

    func activate(extensionID: String, onApproval: @escaping @Sendable () -> Void) async throws {
        try await submit(.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main), onApproval: onApproval, rebootIsError: true)
    }

    func deactivate(extensionID: String) async throws {
        try await submit(.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main), onApproval: {})
    }

    func configure(extensionID: String, enable: Bool) async throws {
        let filter = NEFilterManager.shared()
        try await filter.loadFromPreferences()
        if enable {
            let cfg = NEFilterProviderConfiguration()
            cfg.filterSockets = true
            cfg.filterPackets = false
            filter.providerConfiguration = cfg
            filter.localizedDescription = "Trafend"
        }
        if enable || filter.providerConfiguration != nil {
            filter.isEnabled = enable
            do {
                try await filter.saveToPreferences()
            } catch let e as NSError where e.domain == NEFilterErrorDomain
                && e.code == NEFilterManagerError.configurationPermissionDenied.rawValue {
                throw SysextError.denied
            }
        }

        let dns = NEDNSProxyManager.shared()
        try await dns.loadFromPreferences()
        if enable {
            let p = NEDNSProxyProviderProtocol()
            p.providerBundleIdentifier = extensionID
            p.serverAddress = "localhost"
            dns.providerProtocol = p
            dns.localizedDescription = "Trafend"
        }
        if enable || dns.providerProtocol != nil {
            dns.isEnabled = enable
            try await dns.saveToPreferences()
        }
    }

    func status() async throws -> Status {
        let filter = NEFilterManager.shared()
        try await filter.loadFromPreferences()
        let dns = NEDNSProxyManager.shared()
        try await dns.loadFromPreferences()
        return Status(filter: filter.isEnabled, dns: dns.isEnabled)
    }

    private func submit(_ req: OSSystemExtensionRequest, onApproval: @escaping @Sendable () -> Void, rebootIsError: Bool = false) async throws {
        let delegate = RequestDelegate(onApproval: onApproval, rebootIsError: rebootIsError)
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            delegate.done = { result in c.resume(with: result) }
            req.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(req)
        }
        _ = delegate // keep it alive until the request ends
    }
}

private final class RequestDelegate: NSObject, OSSystemExtensionRequestDelegate {
    let onApproval: @Sendable () -> Void
    // an activation that completes only after the Mac restarts is not done:
    // Go sees the error TrafendSysext 1 (macext.go errNeedsReboot)
    let rebootIsError: Bool
    var done: ((Result<Void, Error>) -> Void)?

    init(onApproval: @escaping @Sendable () -> Void, rebootIsError: Bool) {
        self.onApproval = onApproval
        self.rebootIsError = rebootIsError
    }

    private func finish(_ r: Result<Void, Error>) {
        let d = done
        done = nil
        d?(r)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { onApproval() }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if rebootIsError && result == .willCompleteAfterReboot {
            return finish(.failure(NSError(domain: "TrafendSysext", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "the system extension will be activated after a restart"])))
        }
        finish(.success(()))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let e = error as NSError
        if e.domain == OSSystemExtensionErrorDomain && e.code == OSSystemExtensionError.unsupportedParentBundleLocation.rawValue {
            return finish(.failure(SysextError.notInApplications))
        }
        finish(.failure(error))
    }
}
