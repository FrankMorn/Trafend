package netenv

import (
	"bufio"
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Read reads the network behind the IPv4 default route, from the tools
// macOS ships: the route (netstat), the adapter's address, the neighbour
// table (arp), the DNS servers (scutil --dns), whether it is Wi-Fi and
// its name (ipconfig getsummary). macOS has no network category: it is
// left "" (the network counts as 家庭 until the user says otherwise:
// UnknownType). A part that cannot be read is left empty.
func Read() (Snapshot, error) {
	out, err := run("/usr/sbin/netstat", "-rnf", "inet")
	if err != nil {
		return Snapshot{}, err
	}
	iface, gw := parseDefaultRoute(out)
	if iface == "" {
		return Snapshot{}, nil // offline
	}
	s := Snapshot{Interface: iface, Gateway: gw}
	if i, err := net.InterfaceByName(iface); err == nil {
		s.Local = ifPrefix(i)
	}
	if out, err := run("/usr/sbin/arp", "-anl"); err == nil {
		s.Neighbors = parseARP(out, iface, s.Local.Addr())
		for _, n := range s.Neighbors {
			if n.IP == gw {
				s.GatewayMAC = n.MAC
			}
		}
	}
	if out, err := run("/usr/sbin/scutil", "--dns"); err == nil {
		s.DNS = parseDNS(out, iface)
	}
	port := hardwarePort(iface)
	if out, err := run("/usr/sbin/ipconfig", "getsummary", iface); err == nil {
		s.Wireless, s.SSID = parseSummary(out)
	}
	if port == "Wi-Fi" {
		s.Wireless = true
	}
	switch {
	case port != "":
		s.Interface = port
	case s.Wireless:
		s.Interface = "Wi-Fi"
	}
	return s, nil
}

// ReadProxy reads the system proxy (scutil --proxy: the settings of the
// network in use, the same for every user). Read only.
func ReadProxy() []Proxy {
	out, err := run("/usr/sbin/scutil", "--proxy")
	if err != nil {
		return nil
	}
	if p := parseProxy(out); p != (Proxy{}) {
		return []Proxy{p}
	}
	return nil
}

// HostsPath is the hosts file.
func HostsPath() string { return "/etc/hosts" }

// run runs a system tool briefly and returns what it printed.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return string(b), err
}

// ifPrefix is the interface's first IPv4 address with its subnet.
func ifPrefix(i *net.Interface) netip.Prefix {
	addrs, err := i.Addrs()
	if err != nil {
		return netip.Prefix{}
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || !ip.Unmap().Is4() {
			continue
		}
		bits, _ := n.Mask.Size()
		if len(n.Mask) == 16 {
			bits -= 96
		}
		return netip.PrefixFrom(ip.Unmap(), bits)
	}
	return netip.Prefix{}
}

// tunnel reports an interface that is a VPN or a virtual link, not the
// network this computer is physically on.
func tunnel(iface string) bool {
	for _, p := range []string{"utun", "ipsec", "ppp", "gif", "stf", "tun", "tap", "wg", "awdl", "llw", "lo"} {
		if strings.HasPrefix(iface, p) {
			return true
		}
	}
	return false
}

// parseDefaultRoute is the interface and gateway of the IPv4 default
// route in `netstat -rnf inet`, leaving out VPNs and tunnels: the
// primary one first, else one scoped to an interface (the physical
// network's own while a VPN holds the primary route).
func parseDefaultRoute(out string) (string, netip.Addr) {
	var scopedIf string
	var scopedGW netip.Addr
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[0] != "default" {
			continue
		}
		gw, err := netip.ParseAddr(f[1])
		if err != nil || !gw.Is4() || gw.IsUnspecified() || tunnel(f[3]) {
			continue // link#N: a point-to-point link
		}
		if !strings.Contains(f[2], "I") {
			return f[3], gw
		}
		if scopedIf == "" {
			scopedIf, scopedGW = f[3], gw
		}
	}
	return scopedIf, scopedGW
}

// parseMAC reads a hardware address as arp prints it (8:10:86:b:1c:c8).
func parseMAC(s string) string {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return ""
	}
	b := make([]byte, 6)
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil || p == "" {
			return ""
		}
		b[i] = byte(v)
	}
	return FormatMAC(b)
}

// parseARP reads `arp -anl` for one interface: devices with a hardware
// address, without this computer itself; reachable when the entry has
// not expired.
//
//	Neighbor                Linklayer Address Expire(O) Expire(I)          Netif Refs Prbs
//	192.168.10.1            8:10:86:b:1c:c8   2m55s     2m55s          en0    1
//	192.168.10.102          (incomplete)      (none)    (none)         en0
func parseARP(out, iface string, self netip.Addr) []Neighbor {
	var res []Neighbor
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[4] != iface {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || ip == self || ip.IsMulticast() || ip.Is4() && ip.As4()[3] == 255 {
			continue
		}
		mac := parseMAC(f[1])
		if mac == "" {
			continue // (incomplete): no answer, not a neighbour
		}
		reach := f[2] != "expired" && f[2] != "(none)"
		res = append(res, Neighbor{IP: ip, MAC: mac, Reachable: reach})
	}
	return res
}

type resolver struct {
	servers []netip.Addr
	iface   string
	domain  string
	mdns    bool
}

// parseDNS is the DNS servers of the network on iface, from `scutil
// --dns`: the resolver scoped to that interface (a VPN's own takes the
// default resolver), else the default resolver. Resolvers for one
// domain or for mDNS are left out.
func parseDNS(out, iface string) []netip.Addr {
	var main, scoped []resolver
	sect := &main
	var cur *resolver
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "DNS configuration"):
			sect, cur = &main, nil
			if strings.Contains(line, "scoped") {
				sect = &scoped
			}
			continue
		case strings.HasPrefix(t, "resolver #"):
			*sect = append(*sect, resolver{})
			cur = &(*sect)[len(*sect)-1]
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if cur == nil || !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case strings.HasPrefix(k, "nameserver["):
			if a, err := netip.ParseAddr(v); err == nil {
				cur.servers = append(cur.servers, a.WithZone(""))
			}
		case k == "if_index":
			if i, j := strings.Index(v, "("), strings.Index(v, ")"); i >= 0 && j > i {
				cur.iface = v[i+1 : j]
			}
		case k == "domain":
			cur.domain = v
		case k == "options":
			cur.mdns = strings.Contains(v, "mdns")
		}
	}
	usable := func(r resolver) bool { return len(r.servers) > 0 && r.domain == "" && !r.mdns }
	for _, r := range scoped {
		if usable(r) && r.iface == iface {
			return r.servers
		}
	}
	for _, r := range main {
		if usable(r) && (r.iface == "" || r.iface == iface) {
			return r.servers
		}
	}
	return nil
}

// topLevel are the keys of a property list as scutil and ipconfig print
// it, at the outermost level only.
func topLevel(out string) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimSpace(line), " : ")
		if ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// parseSummary reads `ipconfig getsummary <if>`: whether it is Wi-Fi and
// its name. Recent macOS hides the name ("<redacted>") from a program
// without location access: unknown.
func parseSummary(out string) (wifi bool, ssid string) {
	m := topLevel(out)
	ssid = m["SSID"]
	if ssid == "<redacted>" || strings.HasPrefix(ssid, "<") {
		ssid = ""
	}
	return m["InterfaceType"] == "WiFi", ssid
}

// parseProxy reads `scutil --proxy`: the proxy servers turned on and the
// automatic configuration script.
func parseProxy(out string) Proxy {
	m := topLevel(out)
	var parts []string
	seen := map[string]bool{}
	for _, k := range []struct{ key, scheme string }{{"HTTP", "http"}, {"HTTPS", "https"}, {"SOCKS", "socks"}} {
		if m[k.key+"Enable"] != "1" || m[k.key+"Proxy"] == "" {
			continue
		}
		hp := net.JoinHostPort(m[k.key+"Proxy"], m[k.key+"Port"])
		if m[k.key+"Port"] == "" {
			hp = m[k.key+"Proxy"]
		}
		parts = append(parts, k.scheme+"="+hp)
		seen[hp] = true
	}
	var p Proxy
	switch {
	case len(seen) == 1:
		_, p.Server, _ = strings.Cut(parts[0], "=") // one server for all
	case len(parts) > 0:
		p.Server = strings.Join(parts, ";")
	}
	if m["ProxyAutoConfigEnable"] == "1" {
		p.PAC = m["ProxyAutoConfigURLString"]
	}
	return p
}

var ports struct {
	mu   sync.Mutex
	at   time.Time
	byIf map[string]string
}

// hardwarePort is the name macOS gives the interface's hardware (Wi-Fi,
// Ethernet, Thunderbolt Bridge), read now and then.
func hardwarePort(iface string) string {
	ports.mu.Lock()
	defer ports.mu.Unlock()
	if ports.byIf == nil || time.Since(ports.at) > 10*time.Minute || ports.byIf[iface] == "" && time.Since(ports.at) > time.Minute {
		if out, err := run("/usr/sbin/networksetup", "-listallhardwareports"); err == nil {
			ports.byIf, ports.at = parseHardwarePorts(out), time.Now()
		} else if ports.byIf == nil {
			ports.byIf, ports.at = map[string]string{}, time.Now()
		}
	}
	return ports.byIf[iface]
}

// parseHardwarePorts reads `networksetup -listallhardwareports`: each
// device's hardware port name.
func parseHardwarePorts(out string) map[string]string {
	m := map[string]string{}
	port := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		t := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(t, "Hardware Port:"); ok {
			port = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(t, "Device:"); ok && port != "" {
			m[strings.TrimSpace(v)] = port
			port = ""
		}
	}
	return m
}
