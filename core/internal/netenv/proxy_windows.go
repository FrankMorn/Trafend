//go:build windows

package netenv

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const inetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// ReadProxy reads the system proxy of each signed-in user (HKEY_USERS:
// the service runs as SYSTEM, whose own settings are not the user's).
// Read only.
func ReadProxy() []Proxy {
	users, err := registry.USERS.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var out []Proxy
	seen := map[Proxy]bool{}
	for _, sid := range users {
		if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
			continue // people's accounts only
		}
		k, err := registry.OpenKey(registry.USERS, sid+`\`+inetSettings, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		var p Proxy
		if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil && v != 0 {
			p.Server, _, _ = k.GetStringValue("ProxyServer")
			p.Server = strings.TrimSpace(p.Server)
		}
		p.PAC, _, _ = k.GetStringValue("AutoConfigURL")
		p.PAC = strings.TrimSpace(p.PAC)
		k.Close()
		if p != (Proxy{}) && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// HostsPath is the hosts file.
func HostsPath() string {
	root := `C:\Windows`
	if v, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		if s, _, err := v.GetStringValue("SystemRoot"); err == nil && s != "" {
			root = s
		}
		v.Close()
	}
	return root + `\System32\drivers\etc\hosts`
}
