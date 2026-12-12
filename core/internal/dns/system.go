package dns

import (
	"bufio"
	"cmp"
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"trafend.local/core/pkg/l10n"
)

// SystemDNS holds the system's own resolvers, read from the OS, including
// per-domain resolvers (corporate VPNs) and search domains.
type SystemDNS struct {
	mu        sync.RWMutex
	servers   []string            // default resolvers
	perDomain map[string][]string // "corp.example." → resolvers
	search    []string            // search domains, fqdn
	// Exclude are our own listen addresses, never used as upstreams.
	Exclude map[netip.Addr]bool
	// Port is the resolvers' port: 53 unless set (tests).
	Port string
}

// local zones that never go to the internet.
var localZones = []string{"local.", "lan.", "home.arpa.", "internal.", "localhost.",
	"10.in-addr.arpa.", "168.192.in-addr.arpa.", "254.169.in-addr.arpa.",
	"16.172.in-addr.arpa.", "17.172.in-addr.arpa.", "18.172.in-addr.arpa.", "19.172.in-addr.arpa.",
	"20.172.in-addr.arpa.", "21.172.in-addr.arpa.", "22.172.in-addr.arpa.", "23.172.in-addr.arpa.",
	"24.172.in-addr.arpa.", "25.172.in-addr.arpa.", "26.172.in-addr.arpa.", "27.172.in-addr.arpa.",
	"28.172.in-addr.arpa.", "29.172.in-addr.arpa.", "30.172.in-addr.arpa.", "31.172.in-addr.arpa.",
	"d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.", "a.e.f.ip6.arpa.", "b.e.f.ip6.arpa."}

// IsLocal reports whether name belongs on the local network.
func (s *SystemDNS) IsLocal(name string) bool {
	name = strings.ToLower(name)
	for _, z := range localZones {
		if name == z || strings.HasSuffix(name, "."+z) {
			return true
		}
	}
	if !strings.Contains(strings.TrimSuffix(name, "."), ".") {
		return true // single label
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for d := range s.perDomain {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	for _, d := range s.search {
		if name == d || strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

// GroupFor returns the resolvers responsible for name: a per-domain
// resolver when one matches, else the defaults.
func (s *SystemDNS) GroupFor(name string) *Group {
	name = strings.ToLower(name)
	s.mu.RLock()
	defer s.mu.RUnlock()
	best := ""
	for d := range s.perDomain {
		if (name == d || strings.HasSuffix(name, "."+d)) && len(d) > len(best) {
			best = d
		}
	}
	servers := s.servers
	if best != "" {
		servers = s.perDomain[best]
	}
	var ups []Upstream
	for _, srv := range servers {
		ups = append(ups, &plain{name: l10n.Tf("系统 DNS %s", srv), addr: net.JoinHostPort(srv, cmp.Or(s.Port, "53"))})
	}
	if len(ups) == 0 {
		return nil
	}
	return NewGroup(ups)
}

// Servers returns the default resolvers.
func (s *SystemDNS) Servers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.servers...)
}

// Reload reads the system configuration again.
func (s *SystemDNS) Reload() error {
	servers, per, search, err := readSystem()
	if err != nil {
		return err
	}
	var keep []string
	for _, srv := range servers {
		ip, err := netip.ParseAddr(strings.Split(srv, "%")[0])
		if err != nil || ip.IsLoopback() || s.Exclude[ip] || ip.IsUnspecified() {
			continue
		}
		keep = append(keep, ip.String())
	}
	s.mu.Lock()
	s.servers, s.perDomain, s.search = dedupe(keep), per, search
	s.mu.Unlock()
	return nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func readSystem() (servers []string, per map[string][]string, search []string, err error) {
	per = map[string][]string{}
	switch goruntime.GOOS {
	case "darwin":
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "scutil", "--dns").Output()
		if err != nil {
			return nil, nil, nil, err
		}
		servers, per, search = parseScutil(string(out))
		return servers, per, search, nil
	case "windows":
		servers, search = windowsDNS()
		return servers, per, search, nil
	default:
		f, err := os.Open("/etc/resolv.conf")
		if err != nil {
			return nil, per, nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) < 2 {
				continue
			}
			switch fs[0] {
			case "nameserver":
				servers = append(servers, fs[1])
			case "search", "domain":
				for _, d := range fs[1:] {
					search = append(search, strings.ToLower(strings.TrimSuffix(d, "."))+".")
				}
			}
		}
		return servers, per, search, sc.Err()
	}
}

// parseScutil reads `scutil --dns`: resolvers with a "domain" line apply to
// that domain only (except mDNS ones); those without are the defaults.
func parseScutil(out string) (servers []string, per map[string][]string, search []string) {
	per = map[string][]string{}
	type res struct {
		domain  string
		servers []string
		search  []string
		mdns    bool
	}
	var all []res
	var cur *res
	inScoped := false
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "DNS configuration (for scoped queries)"):
			inScoped = true
		case strings.HasPrefix(t, "resolver #"):
			if inScoped {
				cur = nil
				continue
			}
			all = append(all, res{})
			cur = &all[len(all)-1]
		case cur == nil:
		case strings.HasPrefix(t, "domain"):
			cur.domain = strings.ToLower(strings.TrimSpace(after(t))) + "."
		case strings.HasPrefix(t, "nameserver["):
			cur.servers = append(cur.servers, strings.TrimSpace(after(t)))
		case strings.HasPrefix(t, "search domain["):
			cur.search = append(cur.search, strings.ToLower(strings.TrimSpace(after(t)))+".")
		case strings.HasPrefix(t, "options") && strings.Contains(t, "mdns"):
			cur.mdns = true
		}
	}
	for _, r := range all {
		if r.mdns || len(r.servers) == 0 {
			continue
		}
		if r.domain == "" || r.domain == "." {
			servers = append(servers, r.servers...)
			search = append(search, r.search...)
			continue
		}
		per[r.domain] = append(per[r.domain], r.servers...)
	}
	return servers, per, search
}

func after(s string) string {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return s[i+1:]
	}
	return ""
}
