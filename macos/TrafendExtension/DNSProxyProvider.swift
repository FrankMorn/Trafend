// DNS proxy: every DNS query of the system is answered by the Go core.
// UNVERIFIED: never built (see README).
import Foundation
import NetworkExtension
import Network

final class DNSProxyProvider: NEDNSProxyProvider {
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        CoreHost.shared.start()
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let proc = ProcessDescriber.json(auditToken: flow.metaData.sourceAppAuditToken)
        if let udp = flow as? NEAppProxyUDPFlow {
            udp.open(withLocalFlowEndpoint: nil) { error in
                guard error == nil else { return }
                self.readUDP(udp, proc: proc)
            }
            return true
        }
        if let tcp = flow as? NEAppProxyTCPFlow {
            tcp.open(withLocalEndpoint: nil) { error in
                guard error == nil else { return }
                self.readTCP(tcp, proc: proc, buffer: Data())
            }
            return true
        }
        return false
    }

    private func answer(_ query: Data, proc: String?) -> Data? {
        var out = [UInt8](repeating: 0, count: 65535)
        let n = query.withUnsafeBytes { q -> Int32 in
            TrafendDNSQuery(q.bindMemory(to: UInt8.self).baseAddress, Int32(query.count), proc, &out, Int32(out.count))
        }
        return n > 0 ? Data(out[0..<Int(n)]) : nil
    }

    private func readUDP(_ flow: NEAppProxyUDPFlow, proc: String?) {
        flow.readDatagrams { datagrams, endpoints, error in
            guard error == nil, let datagrams, let endpoints, !datagrams.isEmpty else {
                flow.closeReadWithError(nil); flow.closeWriteWithError(nil); return
            }
            var replies: [Data] = [], to: [NWEndpoint] = []
            for (i, q) in datagrams.enumerated() {
                if let a = self.answer(q, proc: proc) { replies.append(a); to.append(endpoints[i]) }
            }
            flow.writeDatagrams(replies, sentBy: to) { _ in self.readUDP(flow, proc: proc) }
        }
    }

    /// DNS over TCP: two-byte length prefix per message.
    private func readTCP(_ flow: NEAppProxyTCPFlow, proc: String?, buffer: Data) {
        flow.readData { data, error in
            guard error == nil, let data, !data.isEmpty else {
                flow.closeReadWithError(nil); flow.closeWriteWithError(nil); return
            }
            var buf = buffer + data
            var out = Data()
            while buf.count >= 2 {
                let len = Int(buf[buf.startIndex]) << 8 | Int(buf[buf.startIndex + 1])
                guard buf.count >= 2 + len else { break }
                let q = buf.subdata(in: buf.startIndex + 2 ..< buf.startIndex + 2 + len)
                buf = buf.subdata(in: buf.startIndex + 2 + len ..< buf.endIndex)
                if let a = self.answer(q, proc: proc) {
                    out.append(UInt8(a.count >> 8)); out.append(UInt8(a.count & 0xff)); out.append(a)
                }
            }
            flow.write(out) { _ in self.readTCP(flow, proc: proc, buffer: buf) }
        }
    }
}
