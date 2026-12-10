package verdict

import (
	"net/netip"
	"path/filepath"
	"testing"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
)

func TestScope(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	app := apitypes.App{ID: "a", State: apitypes.Allowed}
	lan := netip.MustParseAddr("192.168.1.10")
	pub := netip.MustParseAddr("93.184.216.34")
	decide := func(s Subject) apitypes.Verdict { return p.Decide(&s).Verdict }

	// nothing restricted by default
	if decide(Subject{App: app, Kind: "flow", IP: pub, Port: 443}) != apitypes.Allow ||
		decide(Subject{App: app, Kind: "flow", Inbound: true, IP: lan, Port: 22}) != apitypes.Allow {
		t.Fatal("default must allow")
	}
	ov := func(k string) apitypes.App { a := app; a.Overrides = map[string]any{k: true}; return a }

	if decide(Subject{App: ov(config.BlockLAN), Kind: "flow", IP: lan, Port: 445}) != apitypes.Block {
		t.Error("LAN not blocked")
	}
	if decide(Subject{App: ov(config.BlockLAN), Kind: "flow", IP: pub, Domain: "example.com", Port: 443}) != apitypes.Allow {
		t.Error("LAN block hit the internet")
	}
	if decide(Subject{App: ov(config.BlockLAN), Kind: "dns", Domain: "nas.local"}) != apitypes.Block {
		t.Error(".local lookup not blocked")
	}
	if decide(Subject{App: ov(config.BlockInternet), Kind: "flow", IP: pub, Domain: "example.com", Port: 443}) != apitypes.Block {
		t.Error("internet not blocked")
	}
	if decide(Subject{App: ov(config.BlockInternet), Kind: "flow", IP: lan, Port: 80}) != apitypes.Allow {
		t.Error("internet block hit the LAN")
	}
	if decide(Subject{App: ov(config.BlockInternet), Kind: "dns", Domain: "example.com"}) != apitypes.Allow {
		t.Error("DNS lookups are judged by the connection, not blocked")
	}
	if decide(Subject{App: ov(config.BlockDirectIP), Kind: "flow", IP: pub, Port: 6881}) != apitypes.Block {
		t.Error("direct IP not blocked")
	}
	if decide(Subject{App: ov(config.BlockDirectIP), Kind: "flow", IP: pub, Domain: "example.com", Port: 443}) != apitypes.Allow {
		t.Error("looked-up connection blocked as direct IP")
	}
	if decide(Subject{App: ov(config.BlockInbound), Kind: "flow", Inbound: true, IP: lan, Port: 22}) != apitypes.Block {
		t.Error("inbound not blocked")
	}
	sys := ov(config.BlockInbound)
	sys.System = true
	if decide(Subject{App: sys, Kind: "flow", Inbound: true, IP: lan, Port: 22}) != apitypes.Allow {
		t.Error("system components must be exempt")
	}
}

func TestUnknownNeverAsks(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	unknown := apitypes.App{ID: "unknown", State: apitypes.Undecided}
	s := Subject{App: unknown, Kind: "flow", IP: netip.MustParseAddr("93.184.216.34"), Port: 443}
	if r := p.Decide(&s); r.Verdict != apitypes.Allow || r.Reason.Decider != apitypes.DeciderUnknown {
		t.Fatalf("standard: %+v", r)
	}
	cfg.Set(config.Preset, config.Strict)
	s = Subject{App: unknown, Kind: "flow", IP: netip.MustParseAddr("93.184.216.34"), Port: 443}
	if r := p.Decide(&s); r.Verdict != apitypes.Block {
		t.Fatalf("strict: %+v", r)
	}
	// switched off by the user: blocked whatever the setting
	cfg.Set(config.Preset, config.Standard)
	off := unknown
	off.State = apitypes.Denied
	s = Subject{App: off, Kind: "flow", IP: netip.MustParseAddr("93.184.216.34"), Port: 443}
	if r := p.Decide(&s); r.Verdict != apitypes.Block {
		t.Fatalf("switched off: %+v", r)
	}
}

func TestBlockedSites(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	browser := apitypes.App{ID: "chrome", State: apitypes.Allowed, BlockedSites: []string{"games.example.com"}}
	for _, c := range []struct {
		domain string
		block  bool
	}{{"games.example.com", true}, {"www.games.example.com", true}, {"example.com", false}, {"notgames.example.com", false}} {
		s := Subject{App: browser, Kind: "dns", Domain: c.domain}
		if r := p.Decide(&s); (r.Verdict == apitypes.Block) != c.block {
			t.Errorf("%s: %v", c.domain, r)
		}
	}
	s := Subject{App: browser, Kind: "dns", Domain: "cdn.other.net", CNAMEs: []string{"x.games.example.com"}}
	if r := p.Decide(&s); r.Verdict != apitypes.Block {
		t.Error("CNAME to a blocked site passed")
	}
}

func TestBypassSparesVPNs(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	doh := netip.MustParseAddr("1.1.1.1")
	app := apitypes.App{ID: "a", State: apitypes.Allowed}
	if r := p.Decide(&Subject{App: app, Kind: "flow", IP: doh, Port: 853}); r.Reason.Decider != apitypes.DeciderBypass {
		t.Fatalf("an ordinary app's own DoT: %+v", r)
	}
	app.Kind = "vpn"
	if r := p.Decide(&Subject{App: app, Kind: "flow", IP: doh, Port: 853}); r.Verdict != apitypes.Allow {
		t.Fatalf("a VPN client's own DoT: %+v", r)
	}
	app.Kind = ""
	if r := p.Decide(&Subject{App: app, Kind: "flow", IP: netip.MustParseAddr("100.100.100.100"), Port: 53}); r.Verdict != apitypes.Allow {
		t.Fatalf("Tailscale MagicDNS: %+v", r)
	}
}

func TestDevMode(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	goApp := apitypes.App{ID: "dev:go", Kind: "dev", State: apitypes.Undecided}
	ip := netip.MustParseAddr("142.250.1.1")
	if r := p.Decide(&Subject{App: goApp, Kind: "flow", Domain: "proxy.golang.org", IP: ip, Port: 443}); r.Verdict != apitypes.Ask {
		t.Fatalf("dev mode off: should ask: %+v", r)
	}
	if err := cfg.Set(config.DevMode, true); err != nil {
		t.Fatal(err)
	}
	if r := p.Decide(&Subject{App: goApp, Kind: "flow", Domain: "proxy.golang.org", IP: ip, Port: 443}); r.Verdict != apitypes.Allow || r.Reason.Decider != apitypes.DeciderDev {
		t.Fatalf("registry: %+v", r)
	}
	if r := p.Decide(&Subject{App: goApp, Kind: "flow", Domain: "evil.example", CNAMEs: []string{"github.com"}, IP: ip, Port: 443}); r.Verdict != apitypes.Ask {
		t.Fatalf("elsewhere, even via a CNAME: should ask: %+v", r)
	}
	other := apitypes.App{ID: "path:x", State: apitypes.Undecided}
	if r := p.Decide(&Subject{App: other, Kind: "flow", Domain: "pypi.org", IP: ip, Port: 443}); r.Verdict != apitypes.Ask {
		t.Fatalf("not a toolchain: should ask: %+v", r)
	}
	goApp.State = apitypes.Denied
	if r := p.Decide(&Subject{App: goApp, Kind: "flow", Domain: "proxy.golang.org", IP: ip, Port: 443}); r.Verdict != apitypes.Block {
		t.Fatalf("denied stays denied: %+v", r)
	}
}
