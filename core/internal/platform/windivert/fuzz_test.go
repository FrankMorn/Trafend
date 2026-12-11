package windivert

import (
	"testing"
)

// FuzzParse: packets come from anyone on the network. Parsing never
// panics, and a reset or reply built from what it accepts parses again.
func FuzzParse(f *testing.F) {
	f.Add(syn("192.168.1.20", "93.184.216.34", 50000, 443, 1000))
	f.Add(syn("2001:db8::1", "2606:4700::1111", 50000, 443, 1))
	f.Add([]byte{0x45, 0, 0, 20, 0, 0, 0x20, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := parse(b)
		if err != nil {
			return
		}
		tupleOf(p, true)
		p.protoName()
		if p.proto == protoTCP {
			if _, err := parse(resetFor(p)); err != nil {
				t.Fatalf("reset does not parse: %v", err)
			}
		}
		if p.proto == protoUDP {
			if _, err := parse(udpReply(p, []byte("x"))); err != nil {
				t.Fatalf("reply does not parse: %v", err)
			}
		}
	})
}
