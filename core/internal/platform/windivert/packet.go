// Package windivert is the Windows interception layer, on the WinDivert
// driver (LGPLv3, loaded dynamically from WinDivert.dll next to the
// executable; docs/licenses/windivert.md).
//
// How it works:
//   - The network layer diverts the first packet of every connection (TCP
//     SYN out and in, every outbound UDP packet) and DNS queries. Packets
//     carry no process ID there.
//   - The socket layer, sniffed, reports which process bound, connected or
//     accepted on which local port; that names the process of a packet.
//   - The flow layer, sniffed, reports when connections end.
//   - A held first packet is the "pause": the app waits (TCP retransmits
//     its SYN) until the core answers; allowed, the packet is re-injected,
//     blocked, a TCP reset is sent back so the app fails at once.
//   - DNS queries (mostly from the DNS Client service) are answered by
//     the core's resolver and the answer injected back.
//
// This file parses and builds packets; it has no Windows dependency.
package windivert

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Protocol numbers.
const (
	protoTCP = 6
	protoUDP = 17
)

// TCP flags.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// packet is a parsed IPv4/IPv6 TCP or UDP packet.
type packet struct {
	v6       bool
	proto    uint8
	src, dst netip.Addr
	sport    uint16
	dport    uint16
	ipLen    int // IP header length (with IPv6 extension headers: unsupported)
	l4Len    int // TCP/UDP header length
	flags    uint8
	seq, ack uint32
	payload  []byte
}

var errShort = errors.New("short or unsupported packet")

func parse(b []byte) (packet, error) {
	var p packet
	if len(b) < 20 {
		return p, errShort
	}
	switch b[0] >> 4 {
	case 4:
		p.ipLen = int(b[0]&0x0f) * 4
		if p.ipLen < 20 || len(b) < p.ipLen {
			return p, errShort
		}
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return p, errShort // a later fragment: no ports
		}
		p.proto = b[9]
		p.src = netip.AddrFrom4([4]byte(b[12:16]))
		p.dst = netip.AddrFrom4([4]byte(b[16:20]))
	case 6:
		if len(b) < 40 {
			return p, errShort
		}
		p.v6, p.ipLen, p.proto = true, 40, b[6]
		p.src = netip.AddrFrom16([16]byte(b[8:24]))
		p.dst = netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return p, errShort
	}
	l4 := b[p.ipLen:]
	switch p.proto {
	case protoTCP:
		if len(l4) < 20 {
			return p, errShort
		}
		p.l4Len = int(l4[12]>>4) * 4
		if p.l4Len < 20 || len(l4) < p.l4Len {
			return p, errShort
		}
		p.seq = binary.BigEndian.Uint32(l4[4:8])
		p.ack = binary.BigEndian.Uint32(l4[8:12])
		p.flags = l4[13]
	case protoUDP:
		if len(l4) < 8 {
			return p, errShort
		}
		p.l4Len = 8
	default:
		return p, errShort
	}
	p.sport = binary.BigEndian.Uint16(l4[0:2])
	p.dport = binary.BigEndian.Uint16(l4[2:4])
	p.payload = l4[p.l4Len:]
	return p, nil
}

func (p packet) protoName() string {
	if p.proto == protoTCP {
		return "tcp"
	}
	return "udp"
}

// isSYN is a connection's first packet (SYN without ACK).
func (p packet) isSYN() bool {
	return p.proto == protoTCP && p.flags&tcpSYN != 0 && p.flags&tcpACK == 0
}

// tuple identifies a connection from the local side.
type tuple struct {
	proto  uint8
	local  netip.AddrPort
	remote netip.AddrPort
}

// tupleOf orients a packet: outbound packets come from the local side.
func tupleOf(p packet, outbound bool) tuple {
	src := netip.AddrPortFrom(p.src.Unmap(), p.sport)
	dst := netip.AddrPortFrom(p.dst.Unmap(), p.dport)
	if outbound {
		return tuple{p.proto, src, dst}
	}
	return tuple{p.proto, dst, src}
}

// buildIP writes the IP header for a packet from src to dst carrying l4
// (checksums are filled in later by WinDivertHelperCalcChecksums).
// It is IPv4 only when both ends are: an IPv6 packet may carry one
// IPv4-mapped address (anyone on the computer can send one), and taking
// the IPv4 form of the other end would panic.
func buildIP(src, dst netip.Addr, proto uint8, l4 []byte) []byte {
	if src.Unmap().Is4() && dst.Unmap().Is4() {
		b := make([]byte, 20+len(l4))
		b[0] = 0x45
		binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
		b[6] = 0x40 // don't fragment
		b[8] = 64
		b[9] = proto
		s, d := src.Unmap().As4(), dst.Unmap().As4()
		copy(b[12:16], s[:])
		copy(b[16:20], d[:])
		copy(b[20:], l4)
		ipv4Checksum(b[:20])
		l4Checksum(b, 20, proto, s[:], d[:])
		return b
	}
	b := make([]byte, 40+len(l4))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(l4)))
	b[6] = proto
	b[7] = 64
	s, d := src.As16(), dst.As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	copy(b[40:], l4)
	l4Checksum(b, 40, proto, s[:], d[:])
	return b
}

// resetFor builds the TCP reset that answers syn, as if from its
// destination: the connecting app fails at once ("connection refused").
func resetFor(syn packet) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], syn.dport)
	binary.BigEndian.PutUint16(tcp[2:4], syn.sport)
	binary.BigEndian.PutUint32(tcp[8:12], syn.seq+1)
	tcp[12] = 5 << 4
	tcp[13] = tcpRST | tcpACK
	return buildIP(syn.dst, syn.src, protoTCP, tcp)
}

// udpReply builds a UDP packet answering q with payload, as if from its
// destination (a DNS answer).
func udpReply(q packet, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], q.dport)
	binary.BigEndian.PutUint16(udp[2:4], q.sport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	return buildIP(q.dst, q.src, protoUDP, udp)
}

func sum16(b []byte, s uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func ipv4Checksum(h []byte) {
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:12], fold(sum16(h, 0)))
}

func l4Checksum(b []byte, off int, proto uint8, src, dst []byte) {
	l4 := b[off:]
	at := 16 // TCP checksum offset
	if proto == protoUDP {
		at = 6
	}
	l4[at], l4[at+1] = 0, 0
	var s uint32
	s = sum16(src, s)
	s = sum16(dst, s)
	s += uint32(proto)
	s += uint32(len(l4))
	c := fold(sum16(l4, s))
	if proto == protoUDP && c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(l4[at:at+2], c)
}

// addrFrom converts WinDivert's address words (host-order uint32s, least
// significant word first; IPv4 as ::ffff:a.b.c.d) to an address.
func addrFrom(w [4]uint32) netip.Addr {
	var b [16]byte
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint32(b[i*4:], w[3-i])
	}
	return netip.AddrFrom16(b).Unmap()
}
