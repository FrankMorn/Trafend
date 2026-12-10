// DNS proxy: every DNS query of the system is answered by the Go core.
import Foundation
import Network
import NetworkExtension

final class DNSProxyProvider: NEDNSProxyProvider {
    /// Answers are computed off the provider's queue: a slow upstream must
    /// not hold up other lookups.
    private let work = DispatchQueue(label: "trafend.dns", qos: .userInitiated, attributes: .concurrent)

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        CoreHost.shared.start()
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        NSLog("Trafend: DNS proxy stopped (\(reason.rawValue))")
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        let proc = ProcessDescriber.json(auditToken: flow.metaData.sourceAppAuditToken)
        if let udp = flow as? NEAppProxyUDPFlow {
            udp.open(withLocalFlowEndpoint: nil) { error in
                if let error { NSLog("Trafend: DNS udp open: \(error.localizedDescription)"); return }
                self.readUDP(udp, proc: proc)
            }
            return true
        }
        if let tcp = flow as? NEAppProxyTCPFlow {
            tcp.open(withLocalFlowEndpoint: nil) { error in
                if let error { NSLog("Trafend: DNS tcp open: \(error.localizedDescription)"); return }
                self.readTCP(tcp, proc: proc, buffer: Data())
            }
            return true
        }
        return false
    }

    private func answer(_ query: Data, proc: String?) -> Data? {
        var out = [UInt8](repeating: 0, count: 65535)
        let cap = Int32(out.count)
        var q = query
        let qn = Int32(q.count)
        let n = q.withUnsafeMutableBytes { qb -> Int32 in
            out.withUnsafeMutableBufferPointer { o in
                withCString(proc) { p in
                    TrafendDNSQuery(qb.bindMemory(to: UInt8.self).baseAddress, qn, p, o.baseAddress, cap)
                }
            }
        }
        return n > 0 ? Data(out[0..<Int(n)]) : nil
    }

    private func readUDP(_ flow: NEAppProxyUDPFlow, proc: String?) {
        flow.readDatagrams { pairs, error in
            guard error == nil, let pairs, !pairs.isEmpty else {
                flow.closeReadWithError(nil); flow.closeWriteWithError(nil); return
            }
            // Keep reading at once; answer each datagram on its own.
            self.readUDP(flow, proc: proc)
            for (query, endpoint) in pairs {
                self.work.async {
                    guard let a = self.answer(query, proc: proc) else { return }
                    flow.writeDatagrams([(a, endpoint)]) { error in
                        if let error { NSLog("Trafend: DNS udp write: \(error.localizedDescription)") }
                    }
                }
            }
        }
    }

    /// DNS over TCP: two-byte length prefix per message.
    private func readTCP(_ flow: NEAppProxyTCPFlow, proc: String?, buffer: Data) {
        flow.readData { data, error in
            guard error == nil, let data, !data.isEmpty else {
                flow.closeReadWithError(nil); flow.closeWriteWithError(nil); return
            }
            var buf = buffer + data
            var queries: [Data] = []
            while buf.count >= 2 {
                let len = Int(buf[buf.startIndex]) << 8 | Int(buf[buf.startIndex + 1])
                guard buf.count >= 2 + len else { break }
                queries.append(buf.subdata(in: buf.startIndex + 2 ..< buf.startIndex + 2 + len))
                buf = buf.subdata(in: buf.startIndex + 2 + len ..< buf.endIndex)
            }
            self.work.async {
                var out = Data()
                for q in queries {
                    if let a = self.answer(q, proc: proc) {
                        out.append(UInt8(a.count >> 8)); out.append(UInt8(a.count & 0xff)); out.append(a)
                    }
                }
                guard !out.isEmpty else { return self.readTCP(flow, proc: proc, buffer: buf) }
                flow.write(out) { _ in self.readTCP(flow, proc: proc, buffer: buf) }
            }
        }
    }
}
