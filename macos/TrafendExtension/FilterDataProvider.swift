// Content filter: every new socket flow is judged by the Go core.
import Foundation
import Network
import NetworkExtension

final class FilterDataProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        CoreHost.shared.filter = self
        CoreHost.shared.start()
        // Filter every TCP and UDP flow, both directions.
        let any = NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0,
                                protocol: .any, direction: .any)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: any, action: .filterData)],
                                        defaultAction: .allow)
        apply(settings) { error in
            if let error { NSLog("Trafend: filter settings: \(error.localizedDescription)") }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        NSLog("Trafend: filter stopped (\(reason.rawValue))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow else { return .allow() }
        let id = CoreHost.shared.id(for: flow)
        var f: [String: Any] = [
            "id": id,
            "inbound": socket.direction == .inbound,
            "protocol": socket.socketProtocol == IPPROTO_UDP ? "udp" : "tcp",
        ]
        if let remote = socket.remoteFlowEndpoint, let s = addrPort(remote) { f["remote"] = s }
        if let local = socket.localFlowEndpoint, let s = addrPort(local) { f["local"] = s }
        if let name = socket.remoteHostname, !name.isEmpty { f["remoteHost"] = name }
        if let proc = ProcessDescriber.describe(auditToken: flow.sourceAppAuditToken) {
            f["proc"] = proc
            if let team = CoreHost.teamID, proc["teamId"] as? String == team { f["self"] = true }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: f),
              let json = String(data: data, encoding: .utf8) else { return .allow() }
        switch withCString(json, TrafendNewFlow) {
        case 1:
            _ = CoreHost.shared.forget(flow)
            return .drop()
        case 2:
            if let decided = CoreHost.shared.hold(flow, id: id) {
                if decided == 1 { _ = CoreHost.shared.forget(flow) }
                return CoreHost.verdict(decided)
            }
            return .pause()
        default:
            return CoreHost.verdict(0)
        }
    }

    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        switch report.event {
        case .statistics:
            TrafendFlowStats(CoreHost.shared.id(for: flow), Int64(report.bytesInboundCount), Int64(report.bytesOutboundCount))
        case .flowClosed:
            if let id = CoreHost.shared.forget(flow) {
                if report.bytesInboundCount > 0 || report.bytesOutboundCount > 0 {
                    TrafendFlowStats(id, Int64(report.bytesInboundCount), Int64(report.bytesOutboundCount))
                }
                TrafendFlowClosed(id)
            }
        default:
            break
        }
    }

    private func addrPort(_ e: Network.NWEndpoint) -> String? {
        guard case let .hostPort(host, port) = e else { return nil }
        switch host {
        case .ipv4(let a): return "\(a):\(port.rawValue)"
        case .ipv6(let a):
            // Go's netip wants no zone on most addresses; keep it if present.
            return "[\(a)]:\(port.rawValue)"
        case .name: return nil
        @unknown default: return nil
        }
    }
}
