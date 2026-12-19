package winfw

import (
	"encoding/binary"
	"net/netip"

	"trafend.local/core/internal/platform"
)

// udpSockets are the bound UDP sockets other computers can send to (not
// loopback only), IPv4 and IPv6, with their processes.
func udpSockets() []listenSock {
	le := binary.LittleEndian
	var out []listenSock
	for _, v6 := range []bool{false, true} {
		// MIB_UDPROW_OWNER_PID / MIB_UDP6ROW_OWNER_PID
		af, row, addrAt, addrLen, portAt, pidAt := uintptr(afInet), 12, 0, 4, 4, 8
		if v6 {
			af, row, addrAt, addrLen, portAt, pidAt = afInet6, 28, 0, 16, 20, 24
		}
		b, err := table(procGetExtendedUdp, af, udpTableOwnerPID)
		if err != nil || len(b) < 4 {
			continue
		}
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			r := b[4+i*row:]
			a, _ := netip.AddrFromSlice(r[addrAt : addrAt+addrLen])
			if a.Unmap().IsLoopback() {
				continue
			}
			out = append(out, listenSock{le.Uint32(r[pidAt:]), netip.AddrPortFrom(a.Unmap(), port(le.Uint32(r[portAt:])))})
		}
	}
	return out
}

// OpenPorts lists what other devices can reach on this computer: TCP
// sockets waiting for connections and bound UDP sockets, the system's
// own (file sharing, remote desktop) included. Trafend's own are left out.
func (w *WFP) OpenPorts() []platform.Listening {
	var out []platform.Listening
	add := func(socks []listenSock, proto string) {
		seen := map[netip.AddrPort]bool{}
		for _, l := range socks {
			if l.pid == 0 || l.pid == w.self || seen[l.local] {
				continue
			}
			seen[l.local] = true
			proc := w.procs.get(l.pid)
			if proc == nil || proc.Path == "" {
				continue
			}
			out = append(out, platform.Listening{Proc: proc, Local: l.local, Protocol: proto})
		}
	}
	add(listeners(), "tcp")
	add(udpSockets(), "udp")
	return out
}

// ListenerOn is the process waiting for TCP connections on port, on any
// address (loopback included), or nil.
func (w *WFP) ListenerOn(p uint16) *platform.Process {
	le := binary.LittleEndian
	for _, v6 := range []bool{false, true} {
		af, row, portAt, pidAt := uintptr(afInet), 24, 8, 20
		if v6 {
			af, row, portAt, pidAt = afInet6, 56, 20, 52
		}
		b, err := table(procGetExtendedTcp, af, tcpTableOwnerPIDListener)
		if err != nil || len(b) < 4 {
			continue
		}
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			r := b[4+i*row:]
			if port(le.Uint32(r[portAt:])) == p {
				pid := le.Uint32(r[pidAt:])
				if proc := w.procs.get(pid); proc != nil {
					return proc
				}
				return &platform.Process{PID: int(pid)} // someone listens, unnamed
			}
		}
	}
	return nil
}
