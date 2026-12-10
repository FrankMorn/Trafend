// trafend-activator activate|deactivate|status
// Installs the system extension and turns the filter and DNS proxy
// configurations on or off. The MyGo app runs it (design V8 fallback:
// activation in a small Swift helper). UNVERIFIED: never built.
import Foundation
import NetworkExtension
import SystemExtensions

let extensionID = "com.example.trafend.extension"

final class Delegate: NSObject, OSSystemExtensionRequestDelegate {
    let done: (Bool) -> Void
    init(done: @escaping (Bool) -> Void) { self.done = done }
    func request(_ r: OSSystemExtensionRequest, actionForReplacingExtension e: OSSystemExtensionProperties,
                 withExtension n: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }
    func requestNeedsUserApproval(_ r: OSSystemExtensionRequest) {
        print("needs-approval") // the app shows the "系统设置 → 隐私与安全性" guide
    }
    func request(_ r: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) { done(true) }
    func request(_ r: OSSystemExtensionRequest, didFailWithError error: Error) {
        print("error: \(error.localizedDescription)"); done(false)
    }
}

func configure(enable: Bool, then: @escaping (Bool) -> Void) {
    let filter = NEFilterManager.shared()
    filter.loadFromPreferences { _ in
        if enable {
            let cfg = NEFilterProviderConfiguration()
            cfg.filterSockets = true
            cfg.filterPackets = false
            filter.providerConfiguration = cfg
            filter.localizedDescription = "Trafend"
        }
        filter.isEnabled = enable
        filter.saveToPreferences { err in
            if let err { print("filter: \(err.localizedDescription)"); return then(false) }
            let dns = NEDNSProxyManager.shared()
            dns.loadFromPreferences { _ in
                if enable {
                    let p = NEDNSProxyProviderProtocol()
                    p.providerBundleIdentifier = extensionID
                    p.serverAddress = "localhost"
                    dns.providerProtocol = p
                    dns.localizedDescription = "Trafend"
                }
                dns.isEnabled = enable
                dns.saveToPreferences { err in
                    if let err { print("dns: \(err.localizedDescription)") }
                    then(err == nil)
                }
            }
        }
    }
}

let cmd = CommandLine.arguments.dropFirst().first ?? "status"
var delegate: Delegate?
switch cmd {
case "activate":
    delegate = Delegate { ok in
        guard ok else { exit(1) }
        configure(enable: true) { exit($0 ? 0 : 1) }
    }
    let req = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
    req.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(req)
case "deactivate":
    configure(enable: false) { _ in
        delegate = Delegate { exit($0 ? 0 : 1) }
        let req = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
        req.delegate = delegate
        OSSystemExtensionManager.shared.submitRequest(req)
    }
case "status":
    NEFilterManager.shared().loadFromPreferences { _ in
        print(NEFilterManager.shared().isEnabled ? "filter-on" : "filter-off")
        NEDNSProxyManager.shared().loadFromPreferences { _ in
            print(NEDNSProxyManager.shared().isEnabled ? "dns-on" : "dns-off")
            exit(0)
        }
    }
default:
    print("usage: trafend-activator activate|deactivate|status"); exit(2)
}
dispatchMain()
