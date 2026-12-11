package dns

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"

	"trafend.local/core/pkg/apitypes"
)

// FuzzResolveRaw: queries arrive as raw bytes from any program on the
// computer. A malformed one is dropped, never a panic, and every answer
// is a well-formed DNS message.
func FuzzResolveRaw(f *testing.F) {
	for _, t := range []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeTXT, mdns.TypeANY} {
		m := new(mdns.Msg)
		m.SetQuestion("www.example.com.", t)
		m.SetEdns0(1232, true)
		b, _ := m.Pack()
		f.Add(b)
	}
	f.Add([]byte{0, 1, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0})
	r := newTestResolver(&countingUp{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		out := r.ResolveRaw(context.Background(), raw, apitypes.App{ID: "fuzz"})
		if out == nil {
			return
		}
		if err := new(mdns.Msg).Unpack(out); err != nil {
			t.Fatalf("answer does not unpack: %v", err)
		}
	})
}
