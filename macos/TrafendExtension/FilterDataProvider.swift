// Content filter: every new socket flow is judged by the Go core.
// UNVERIFIED: never built (see README).
import Foundation
import NetworkExtension
import Network

final class FilterDataProvider: NEFilterDataProvider {
    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        CoreHost.shared.filter = self
        // Filter all IPv4/IPv6 TCP and UDP flows.
        let any = NENetworkRule(remoteNetwork: nil, remotePrefix: 0, localNetwork: nil, localPrefix: 0,
                                protocol: .any, direction: .any)
        let settings = NEFilterSettings(rules: [NEFilterRule(networkRule: any, action: .filterData)],
                                        defaultAction: .allow)
        apply(settings) { completionHandler($0) }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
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
        if case let .hostPort(host, port)? = socket.remoteFlowEndpoint {
            f["remote"] = addrPort(host, port)
        }
        if case let .hostPort(host, port)? = socket.localFlowEndpoint {
            f["local"] = addrPort(host, port)
        }
        if let name = socket.remoteHostname { f["remoteHost"] = name }
        if let procJSON = ProcessDescriber.json(auditToken: flow.sourceAppAuditToken),
           let proc = try? JSONSerialization.jsonObject(with: Data(procJSON.utf8)) {
            f["proc"] = proc
            if let p = proc as? [String: Any], (p["signingId"] as? String)?.hasSuffix(".trafend") == true {
                f["self"] = true
            }
        }
        guard let data = try? JSONSerialization.data(withJSONObject: f),
              let json = String(data: data, encoding: .utf8) else { return .allow() }
        switch TrafendNewFlow(json) {
        case 1:
            _ = CoreHost.shared.forget(flow)
            return .drop()
        case 2:
            CoreHost.shared.hold(flow, id: id)
            return .pause()
        default:
            let v = NEFilterNewFlowVerdict.allow()
            v.statisticsReportFrequency = .medium // M0 V4
            return v
        }
    }

    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        switch report.event {
        case .statistics:
            TrafendFlowStats(CoreHost.shared.id(for: flow), Int64(report.bytesInboundCount), Int64(report.bytesOutboundCount))
        case .flowClosed:
            if report.bytesInboundCount > 0 || report.bytesOutboundCount > 0 {
                TrafendFlowStats(CoreHost.shared.id(for: flow), Int64(report.bytesInboundCount), Int64(report.bytesOutboundCount))
            }
            if let id = CoreHost.shared.forget(flow) { TrafendFlowClosed(id) }
        default:
            break
        }
    }

    private func addrPort(_ host: NWEndpoint.Host, _ port: NWEndpoint.Port) -> String {
        switch host {
        case .ipv4(let a): return "\(a):\(port.rawValue)"
        case .ipv6(let a): return "[\(a)]:\(port.rawValue)"
        case .name(let n, _): return "\(n):\(port.rawValue)"
        @unknown default: return ""
        }
    }
}
