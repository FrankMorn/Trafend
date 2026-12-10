package windivert

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func syn(src, dst string, sport, dport uint16, seq uint32) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	tcp[12] = 5 << 4
	tcp[13] = tcpSYN
	return buildIP(netip.MustParseAddr(src), netip.MustParseAddr(dst), protoTCP, tcp)
}

func TestParseAndReset(t *testing.T) {
	for _, c := range []struct{ src, dst string }{{"192.168.1.20", "93.184.216.34"}, {"2001:db8::1", "2606:4700::1111"}} {
		b := syn(c.src, c.dst, 50000, 443, 1000)
		p, err := parse(b)
		if err != nil {
			t.Fatal(err)
		}
		if !p.isSYN() || p.sport != 50000 || p.dport != 443 || p.src != netip.MustParseAddr(c.src) || p.seq != 1000 {
			t.Fatalf("parsed %+v", p)
		}
		tp := tupleOf(p, true)
		if tp.local.Port() != 50000 || tp.remote.Addr() != netip.MustParseAddr(c.dst) {
			t.Fatalf("tuple %+v", tp)
		}
		r, err := parse(resetFor(p))
		if err != nil {
			t.Fatal(err)
		}
		if r.flags != tcpRST|tcpACK || r.ack != 1001 || r.src != p.dst || r.dport != 50000 {
			t.Fatalf("reset %+v", r)
		}
		if !checksumsOK(resetFor(p)) || !checksumsOK(b) {
			t.Fatal("bad checksum")
		}
	}
}

func TestUDPReply(t *testing.T) {
	udp := make([]byte, 8+3)
	binary.BigEndian.PutUint16(udp[0:2], 53000)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], "abc")
	q, err := parse(buildIP(netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1"), protoUDP, udp))
	if err != nil || string(q.payload) != "abc" {
		t.Fatalf("%v %q", err, q.payload)
	}
	rb := udpReply(q, []byte("answer"))
	r, err := parse(rb)
	if err != nil || string(r.payload) != "answer" || r.dport != 53000 || r.sport != 53 || r.dst.String() != "10.0.0.2" {
		t.Fatalf("%v %+v", err, r)
	}
	if !checksumsOK(rb) {
		t.Fatal("bad checksum")
	}
}

func TestAddrFrom(t *testing.T) {
	// ::ffff:1.2.3.4 as WinDivert stores it: least significant word first
	if a := addrFrom([4]uint32{0x01020304, 0x0000ffff, 0, 0}); a.String() != "1.2.3.4" {
		t.Fatal(a)
	}
	if a := addrFrom([4]uint32{1, 0, 0, 0x20010db8}); a.String() != "2001:db8::1" {
		t.Fatal(a)
	}
}

func TestParseRejects(t *testing.T) {
	for _, b := range [][]byte{nil, make([]byte, 10), append([]byte{0x45}, make([]byte, 30)...)} {
		if _, err := parse(b); err == nil {
			t.Errorf("parsed %x", b)
		}
	}
}

// checksumsOK verifies the IP (v4) and TCP/UDP checksums.
func checksumsOK(b []byte) bool {
	p, err := parse(b)
	if err != nil {
		return false
	}
	var src, dst []byte
	if p.v6 {
		s, d := p.src.As16(), p.dst.As16()
		src, dst = s[:], d[:]
	} else {
		if fold(sum16(b[:20], 0)) != 0 {
			return false
		}
		s, d := p.src.As4(), p.dst.As4()
		src, dst = s[:], d[:]
	}
	l4 := b[p.ipLen:]
	var s uint32
	s = sum16(src, s)
	s = sum16(dst, s)
	s += uint32(p.proto)
	s += uint32(len(l4))
	return fold(sum16(l4, s)) == 0
}
