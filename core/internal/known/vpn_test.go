package known

import (
	"net/netip"
	"testing"
)

func TestVPN(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Program Files\Clash Verge\verge-mihomo.exe`:                    true,
		`C:\Program Files\Sangfor\SSL\SangforCSClient\SangforCSClient.exe`: true,
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale":             true,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:            false,
		"": false,
	} {
		if VPN(p) != want {
			t.Errorf("VPN(%q) = %v", p, !want)
		}
	}
	if Trusted(`C:\Users\a\Downloads\clash.exe`) || !Trusted(`C:\Program Files\Clash Verge\clash.exe`) {
		t.Error("Trusted")
	}
	for s, want := range map[string]bool{"100.100.100.100": true, "100.101.2.3": true, "198.18.0.2": true, "8.8.8.8": false} {
		if Overlay(netip.MustParseAddr(s)) != want {
			t.Errorf("Overlay(%s)", s)
		}
	}
}
