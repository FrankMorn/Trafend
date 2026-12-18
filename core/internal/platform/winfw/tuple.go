package winfw

import "net/netip"

// IP protocol numbers.
const (
	protoTCP = 6
	protoUDP = 17
)

// tuple names one connection from this computer's side.
type tuple struct {
	proto  uint8
	local  netip.AddrPort
	remote netip.AddrPort
}
