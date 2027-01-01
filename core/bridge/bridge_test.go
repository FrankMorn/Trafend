//go:build darwin && cgo

package main

import (
	"net/netip"
	"testing"

	"trafend.local/core/internal/platform"
)

func TestSystemLookup(t *testing.T) {
	server := netip.MustParseAddrPort("192.168.10.1:53")
	for name, c := range map[string]struct {
		f    platform.Flow
		want bool
	}{
		"the system asks about a domain":    {platform.Flow{Protocol: "udp", RemoteHost: "ads.example", Remote: server}, true},
		"again over TCP":                    {platform.Flow{Protocol: "tcp", RemoteHost: "ads.example", Remote: server}, true},
		"over IPv6":                         {platform.Flow{Protocol: "udp", RemoteHost: "ads.example", Remote: netip.MustParseAddrPort("[fd7a:115c:a1e0::53]:53")}, true},
		"an app with a resolver of its own": {platform.Flow{Protocol: "udp", Remote: netip.MustParseAddrPort("8.8.8.8:53")}, false},
		"a connection to the domain":        {platform.Flow{Protocol: "tcp", RemoteHost: "ads.example", Remote: netip.MustParseAddrPort("203.0.113.5:443")}, false},
		"inbound":                           {platform.Flow{Protocol: "udp", Inbound: true, RemoteHost: "ads.example", Remote: server}, false},
	} {
		if got := systemLookup(c.f); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
