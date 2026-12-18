package netenv

import (
	"net/netip"
	"strings"
)

// Snapshot is the network the default route goes through, read from the
// system as it is now. Only what the system already knows is read: the
// route, the adapter, the neighbour (ARP) table. Nothing is sent.
type Snapshot struct {
	Interface  string // the adapter's name: WLAN, 以太网
	Wireless   bool
	SSID       string
	Local      netip.Prefix // this computer's address and its subnet
	Gateway    netip.Addr
	GatewayMAC string       // "" while the neighbour table has no entry for it
	DNS        []netip.Addr // the DNS servers the adapter uses (DHCP's, or set by hand)
	Category   string       // Windows' network category: "public", "private", "domain"; "" unknown
	Name       string       // Windows' name for the network
	Neighbors  []Neighbor
}

// Neighbor is a device in the neighbour table: this computer talked to
// it, or it announced itself, lately.
type Neighbor struct {
	IP        netip.Addr
	MAC       string
	Reachable bool // confirmed reachable just now; else only remembered (stale)
}

// Online reports a snapshot of a network with a gateway.
func (s Snapshot) Online() bool { return s.Gateway.IsValid() }

// FormatMAC writes a hardware address as aa:bb:cc:dd:ee:ff; "" for one
// that is not a single device's (empty, broadcast, multicast).
func FormatMAC(b []byte) string {
	if len(b) != 6 || b[0]&1 != 0 { // group addresses: broadcast, multicast
		return ""
	}
	zero := true
	for _, x := range b {
		if x != 0 {
			zero = false
		}
	}
	if zero {
		return ""
	}
	const hex = "0123456789abcdef"
	var sb strings.Builder
	for i, x := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(hex[x>>4])
		sb.WriteByte(hex[x&15])
	}
	return sb.String()
}

// RandomMAC reports a locally administered address: phones and laptops
// make one up per network for privacy, so it says nothing of the maker.
func RandomMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	var b byte
	for _, ch := range mac[:2] {
		b <<= 4
		switch {
		case ch >= '0' && ch <= '9':
			b |= byte(ch - '0')
		case ch >= 'a' && ch <= 'f':
			b |= byte(ch-'a') + 10
		case ch >= 'A' && ch <= 'F':
			b |= byte(ch-'A') + 10
		}
	}
	return b&2 != 0
}
