// Package known recognizes software by kind: VPN and proxy clients, whose
// network habits (their own DNS, tunnels) Trafend must leave alone.
package known

import (
	"net/netip"
	"path/filepath"
	"strings"
)

// vpnExes are executables of VPN and proxy clients, by lower-case file
// name (Windows) or binary name (macOS).

// VPN reports whether path is a known VPN or proxy client.
func VPN(path string) bool {
	if path == "" {
		return false
	}
	name := strings.ToLower(filepath.Base(filepath.FromSlash(strings.ReplaceAll(path, "\\", "/"))))
	name = strings.TrimSuffix(name, ".exe")
	return ac().vpn[name]
}

// Trusted says path is where installed software lives, not a temporary
// or download folder an impostor named like a VPN client would run from.
func Trusted(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, bad := range []string{"/temp/", "/tmp/", "/downloads/", "/desktop/", "/appdata/local/temp", "/private/var/folders/"} {
		if strings.Contains(p, bad) {
			return false
		}
	}
	return true
}

var (
	cgnat  = netip.MustParsePrefix("100.64.0.0/10") // Tailscale and other overlay networks
	fakeIP = netip.MustParsePrefix("198.18.0.0/15") // Clash/sing-box fake-ip and TUN DNS
	magic  = netip.MustParseAddr("100.100.100.100") // Tailscale MagicDNS
)

// Overlay reports addresses of VPN overlays: they count as the local
// network, and DNS sent to them belongs to the VPN.
func Overlay(a netip.Addr) bool {
	a = a.Unmap()
	return a == magic || cgnat.Contains(a) || fakeIP.Contains(a)
}
