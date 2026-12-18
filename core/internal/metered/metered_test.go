package metered

import (
	"net/netip"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func TestCombine(t *testing.T) {
	home := Adapter{Wireless: true, Gateways: ips("192.168.1.1", "fe80::1")}
	cases := []struct {
		name     string
		cost     uint32
		costOK   bool
		adapters []Adapter
		want     State
	}{
		{"home Wi‑Fi", CostUnrestricted, true, []Adapter{home}, State{}},
		{"set as metered in Settings", CostFixed, true, []Adapter{home}, State{true, WhyWindows}},
		{"paid by the byte", CostVariable, true, nil, State{true, WhyWindows}},
		{"roaming", CostUnrestricted | CostRoaming, true, nil, State{true, WhyWindows}},
		{"iPhone hotspot", CostUnrestricted, true, []Adapter{{Wireless: true, Gateways: ips("172.20.10.1")}}, State{true, WhyHotspot}},
		{"Android hotspot", CostUnrestricted, true, []Adapter{{Wireless: true, Gateways: ips("192.168.43.1")}}, State{true, WhyHotspot}},
		{"Android hotspot, cost unreadable", 0, false, []Adapter{{Wireless: true, Gateways: ips("192.168.43.1")}}, State{true, WhyHotspot}},
		{"a router that happens to be on .43, not at .1", CostUnrestricted, true, []Adapter{{Wireless: true, Gateways: ips("192.168.43.254")}}, State{}},
		{"hotspot addresses on a cable are someone's LAN", CostUnrestricted, true, []Adapter{{Gateways: ips("172.20.10.1")}}, State{}},
		{"mobile broadband", CostUnrestricted, true, []Adapter{{Mobile: true, Gateways: ips("10.64.12.1")}}, State{true, WhyMobile}},
		{"mobile adapter up without a route", CostUnrestricted, true, []Adapter{{Mobile: true}, home}, State{}},
		{"Ethernet and nothing known", 0, false, []Adapter{{Gateways: ips("10.0.0.1")}}, State{}},
	}
	for _, c := range cases {
		if got := Combine(c.cost, c.costOK, c.adapters); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestSuggested(t *testing.T) {
	for _, c := range []struct {
		app  apitypes.App
		want bool
	}{
		{apitypes.App{Name: "OneDrive", Path: `C:\Users\a\AppData\Local\Microsoft\OneDrive\OneDrive.exe`}, true},
		{apitypes.App{Name: "百度网盘", Path: `C:\Program Files\BaiduNetdisk\BaiduNetdisk.exe`}, true},
		{apitypes.App{Name: "Steam", Path: `C:\Program Files (x86)\Steam\steam.exe`}, true},
		{apitypes.App{Name: "Epic", Path: `C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe`}, true},
		{apitypes.App{Name: "Chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`}, false},
		{apitypes.App{Name: "svchost", Path: `C:\Windows\System32\svchost.exe`, System: true}, false},
		{apitypes.App{Name: "OneDrive"}, false}, // no path: not recognised
	} {
		if got := Suggested(c.app); got != c.want {
			t.Errorf("%s: %v", c.app.Path, got)
		}
	}
}

func TestUsage(t *testing.T) {
	const mb = 1 << 20
	u := Usage{Window: 30 * time.Minute, Limit: 200 * mb}
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)
	at := func(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }
	if h := u.Add(at(0), map[string]int64{"sync": 1000 * mb, "chat": 5 * mb}); len(h) != 0 {
		t.Fatalf("first sample is the base, not use: %v", h)
	}
	// 10 MB a minute for 15 minutes: 150 MB, under the limit
	for m := 1; m <= 15; m++ {
		if h := u.Add(at(m), map[string]int64{"sync": 1000*mb + int64(m)*10*mb, "chat": 5 * mb}); len(h) != 0 {
			t.Fatalf("minute %d: %v", m, h)
		}
	}
	if got := u.Recent("sync"); got != 150*mb {
		t.Fatalf("recent %d MB", got/mb)
	}
	// minute 21: 210 MB within 21 minutes
	h := u.Add(at(21), map[string]int64{"sync": 1210 * mb, "chat": 6 * mb})
	if len(h) != 1 || h[0].AppID != "sync" || h[0].Bytes != 210*mb {
		t.Fatalf("heavy: %v", h)
	}
	// named once only
	if h := u.Add(at(22), map[string]int64{"sync": 1300 * mb, "chat": 6 * mb}); len(h) != 0 {
		t.Fatalf("named again: %v", h)
	}
	// the window slides: an hour later, a slow trickle is not counted with the old burst
	u.Reset()
	u.Add(at(60), map[string]int64{"sync": 1300 * mb})
	for m := 61; m <= 150; m++ {
		if h := u.Add(at(m), map[string]int64{"sync": 1300*mb + int64(m-60)*4*mb}); len(h) != 0 {
			t.Fatalf("4 MB a minute flagged at %d: %v", m, h)
		}
	}
	if got := u.Recent("sync"); got != 120*mb {
		t.Fatalf("window not sliding: %d MB", got/mb)
	}
	// totals that start over drop the history instead of going negative
	if h := u.Add(at(151), map[string]int64{"sync": 2 * mb}); len(h) != 0 || u.Recent("sync") != 0 {
		t.Fatalf("restart: %v %d", h, u.Recent("sync"))
	}
}
