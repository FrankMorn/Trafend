package netenv

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

const (
	routerMAC = "a0:11:22:33:44:55"
	laptopMAC = "b4:11:22:33:44:01"
	tvMAC     = "c8:11:22:33:44:02"
	phoneMAC  = "da:11:22:33:44:03" // locally administered: random
	phone2MAC = "6e:11:22:33:44:04" // random too
	evilMAC   = "00:0c:29:aa:bb:cc"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// home is a fixture: a home Wi-Fi with a router and two devices.
func home() Snapshot {
	return Snapshot{Interface: "WLAN", Wireless: true, SSID: "Home-5G", Local: netip.MustParsePrefix("192.168.1.20/24"),
		Gateway: ip("192.168.1.1"), GatewayMAC: routerMAC, DNS: []netip.Addr{ip("192.168.1.1")}, Category: "private",
		Neighbors: []Neighbor{
			{IP: ip("192.168.1.1"), MAC: routerMAC, Reachable: true},
			{IP: ip("192.168.1.30"), MAC: laptopMAC, Reachable: true},
			{IP: ip("192.168.1.31"), MAC: tvMAC},
		}}
}

func with(s Snapshot, n ...Neighbor) Snapshot {
	s.Neighbors = append(append([]Neighbor(nil), s.Neighbors...), n...)
	return s
}

func kinds(fs []apitypes.RiskFinding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind+"|"+f.ID)
	}
	return out
}

// learn makes the current network's usual set learnt.
func learn(b *Book, now time.Time) {
	p := b.Current()
	p.First = now.Add(-2 * learnDays)
	p.Seen = int64(2 * learnSeen / time.Second)
}

func TestBaselineThenNewDevice(t *testing.T) {
	b := NewBook()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)
	save, alert := b.Observe(home(), now)
	if !save || alert {
		t.Fatalf("first time: save=%v alert=%v", save, alert)
	}
	p := b.Current()
	if p == nil || p.Key != routerMAC+"|Home-5G" || p.EffectiveType() != Home || len(p.Devices) != 3 {
		t.Fatalf("profile: %+v", p)
	}
	// still learning: a device turning up is part of the usual set
	now = now.Add(time.Hour)
	if _, alert := b.Observe(with(home(), Neighbor{IP: ip("192.168.1.40"), MAC: "c8:11:22:33:44:09"}), now); alert {
		t.Fatal("alert while learning")
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
		t.Fatalf("findings while learning: %v", kinds(fs))
	}

	learn(b, now)
	now = now.Add(time.Minute)
	s := with(home(), Neighbor{IP: ip("192.168.1.50"), MAC: evilMAC, Reachable: true})
	if _, alert := b.Observe(s, now); !alert {
		t.Fatal("a new device after learning should be told")
	}
	fs := b.Findings(now, true, "normal")
	if len(fs) != 1 || fs[0].Kind != "landevice" || fs[0].Level != "info" ||
		fs[0].Title != "局域网新设备：192.168.1.50 "+evilMAC {
		t.Fatalf("findings: %+v", fs)
	}
	// seen again: same finding, no new alert
	if _, alert := b.Observe(s, now.Add(netPollGap)); alert {
		t.Fatal("told twice")
	}
	// "few" leaves out what is only for reference
	if fs := b.Findings(now, true, "few"); len(fs) != 0 {
		t.Fatalf("few: %v", kinds(fs))
	}
	// a day later the finding is gone, the device is usual
	if fs := b.Findings(now.Add(keep+time.Minute), true, "normal"); len(fs) != 0 {
		t.Fatalf("after a day: %v", kinds(fs))
	}
}

const netPollGap = 20 * time.Second

func TestRandomDevicesShareOneFinding(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	learn(b, now)
	b.Observe(with(home(), Neighbor{IP: ip("192.168.1.60"), MAC: phoneMAC}), now.Add(netPollGap))
	b.Observe(with(home(), Neighbor{IP: ip("192.168.1.61"), MAC: phone2MAC}), now.Add(2*netPollGap))
	fs := b.Findings(now.Add(time.Minute), true, "normal")
	if len(fs) != 1 || !strings.HasSuffix(fs[0].ID, ":random") || !strings.Contains(fs[0].Title, "随机地址") ||
		!strings.Contains(fs[0].Detail, "共 2 台") {
		t.Fatalf("random: %+v", fs)
	}
	env := b.Env(now, false)
	random := 0
	for _, d := range env.Devices {
		if d.Random {
			random++
		}
	}
	if random != 2 || !env.Devices[0].Gateway {
		t.Fatalf("env devices: %+v", env.Devices)
	}
}

func TestPublicNetworkMutesDevices(t *testing.T) {
	b := NewBook()
	now := time.Now()
	s := home()
	s.SSID, s.Category = "Starbucks", "public"
	b.Observe(s, now)
	learn(b, now)
	if b.Current().EffectiveType() != Public {
		t.Fatal("public category should be 公共")
	}
	if _, alert := b.Observe(with(s, Neighbor{IP: ip("192.168.1.50"), MAC: evilMAC}), now.Add(netPollGap)); alert {
		t.Fatal("strangers are normal on a public network")
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
		t.Fatalf("public: %v", kinds(fs))
	}
	// the user calls it home: devices count again
	if err := b.SetType(b.Current().Key, Home); err != nil {
		t.Fatal(err)
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 1 {
		t.Fatalf("home: %v", kinds(fs))
	}
	if b.SetType(b.Current().Key, "cafe") == nil || b.SetType("nope", Home) == nil {
		t.Fatal("bad type or network accepted")
	}
}

func TestGatewayMACChange(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	key := b.Current().Key
	// the attacker's machine answers for the gateway's address
	spoof := home()
	spoof.GatewayMAC = evilMAC
	spoof.Neighbors = []Neighbor{{IP: ip("192.168.1.1"), MAC: evilMAC, Reachable: true}, {IP: ip("192.168.1.66"), MAC: evilMAC}}
	if _, alert := b.Observe(spoof, now.Add(netPollGap)); alert {
		t.Fatal("one read is not enough")
	}
	_, alert := b.Observe(spoof, now.Add(2*netPollGap))
	if !alert {
		t.Fatal("a confirmed change should be told")
	}
	if b.Current().Key != key {
		t.Fatal("the network stays the same profile")
	}
	fs := b.Findings(now.Add(time.Minute), true, "normal")
	if len(fs) != 1 || fs[0].Kind != "arp" || fs[0].Level != "notice" || fs[0].Title != "网关的硬件地址发生变化" {
		t.Fatalf("arp: %+v", fs)
	}
	if !strings.Contains(strings.Join(fs[0].Evidence, "\n"), "192.168.1.66") {
		t.Fatalf("evidence should name the device that has the new address: %v", fs[0].Evidence)
	}
	// back to the real router: not another change worth telling
	b.Observe(home(), now.Add(3*netPollGap))
	if _, alert := b.Observe(home(), now.Add(4*netPollGap)); alert {
		t.Fatal("back to the usual MAC told")
	}
	if fs := b.Findings(now.Add(time.Minute), true, "normal"); len(fs) != 1 {
		t.Fatalf("after return: %v", kinds(fs))
	}
	// kept a day
	if fs := b.Findings(now.Add(keep+time.Hour), true, "normal"); len(fs) != 0 {
		t.Fatalf("after a day: %v", kinds(fs))
	}
}

func TestJoiningAnotherNetworkIsNotARP(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	// same SSID elsewhere (a chain's hotspot): another router, reconnected
	other := home()
	other.GatewayMAC, other.Gateway = evilMAC, ip("192.168.1.254")
	other.Neighbors = []Neighbor{{IP: ip("192.168.1.254"), MAC: evilMAC}}
	b.Observe(other, now.Add(time.Hour))
	b.Observe(other, now.Add(time.Hour+netPollGap))
	if fs := b.Findings(now.Add(time.Hour), true, "normal"); len(fs) != 0 {
		t.Fatalf("another network: %v", kinds(fs))
	}
	if len(b.Profiles) != 2 {
		t.Fatalf("profiles: %d", len(b.Profiles))
	}
	// offline, then without the gateway in the neighbour table: waits
	b.Observe(Snapshot{}, now.Add(2*time.Hour))
	if b.Current() != nil {
		t.Fatal("offline has no current network")
	}
	s := home()
	s.GatewayMAC = ""
	b.Observe(s, now.Add(3*time.Hour))
	if b.Current() != nil {
		t.Fatal("no gateway MAC yet: no profile")
	}
	b.Observe(home(), now.Add(3*time.Hour+netPollGap))
	if b.Current() == nil || b.Current().GatewayMAC != routerMAC {
		t.Fatal("back home")
	}
}

func TestDNSChange(t *testing.T) {
	cases := []struct {
		name  string
		dns   []string
		kind  string // "" none, else the level
		lan   bool
		known bool // added to the usual set
	}{
		{"router", []string{"192.168.1.1"}, "", false, false},
		{"well-known", []string{"8.8.8.8", "223.5.5.5"}, "", false, true},
		{"loopback ignored", []string{"127.0.0.1"}, "", false, false},
		{"odd public", []string{"203.0.113.53"}, "notice", false, false},
		{"lan, not the router", []string{"192.168.1.77"}, "notice", true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := NewBook()
			now := time.Now()
			b.Observe(home(), now)
			s := home()
			s.DNS = nil
			for _, d := range c.dns {
				s.DNS = append(s.DNS, ip(d))
			}
			_, alert := b.Observe(s, now.Add(netPollGap))
			fs := b.Findings(now, true, "normal")
			if c.kind == "" {
				if alert || len(fs) != 0 {
					t.Fatalf("alert=%v findings=%v", alert, kinds(fs))
				}
				if c.known && len(b.Current().DNS) != 1+len(c.dns) {
					t.Fatalf("usual: %v", b.Current().DNS)
				}
				return
			}
			if !alert || len(fs) != 1 || fs[0].Kind != "dnschange" || fs[0].Level != c.kind {
				t.Fatalf("alert=%v findings=%+v", alert, fs)
			}
			ev := strings.Join(fs[0].Evidence, "\n")
			if c.lan != strings.Contains(ev, "局域网中的另一台设备") || !strings.Contains(fs[0].Advice, "加密 DNS") {
				t.Fatalf("evidence/advice: %v / %s", fs[0].Evidence, fs[0].Advice)
			}
			// fixed: the finding goes
			b.Observe(home(), now.Add(2*netPollGap))
			if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
				t.Fatalf("after the fix: %v", kinds(fs))
			}
		})
	}
}

func TestDNSNeighbourOfUsualIsUsual(t *testing.T) {
	b := NewBook()
	now := time.Now()
	s := home()
	s.DNS = []netip.Addr{ip("202.96.128.86")} // an ISP's
	b.Observe(s, now)
	s.DNS = []netip.Addr{ip("202.96.134.133")} // its other server
	if _, alert := b.Observe(s, now.Add(netPollGap)); alert {
		t.Fatal("the provider's other server is usual")
	}
	// on a public network an odd one is for reference only
	b2 := NewBook()
	s = home()
	s.Category = "public"
	b2.Observe(s, now)
	s.DNS = []netip.Addr{ip("203.0.113.53")}
	b2.Observe(s, now.Add(netPollGap))
	if fs := b2.Findings(now, false, "normal"); len(fs) != 1 || fs[0].Level != "info" || strings.Contains(fs[0].Advice, "加密 DNS") {
		t.Fatalf("public: %+v", fs)
	}
}

func TestSaveLoad(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	b.SetType(b.Current().Key, Work)
	b2 := LoadBook(b.Save())
	p := b2.Profiles[routerMAC+"|Home-5G"]
	if p == nil || p.EffectiveType() != Work || len(p.Devices) != 3 || p.DNS[0] != "192.168.1.1" {
		t.Fatalf("loaded: %+v", p)
	}
	if LoadBook([]byte("{bad")).Profiles == nil {
		t.Fatal("bad data should start empty")
	}
	if NewBook().Env(now, false).Network != nil {
		t.Fatal("no network")
	}
}

func TestEffectiveType(t *testing.T) {
	for cat, want := range map[string]string{"public": Public, "private": Home, "domain": Work, "": Public} {
		if got := (&Profile{Category: cat}).EffectiveType(); got != want {
			t.Errorf("%q: %s, want %s", cat, got, want)
		}
	}
}

func TestMAC(t *testing.T) {
	if FormatMAC([]byte{0xa0, 1, 2, 3, 4, 5}) != "a0:01:02:03:04:05" {
		t.Fatal("format")
	}
	for _, b := range [][]byte{{0, 0, 0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, {0x01, 0, 0x5e, 1, 2, 3}, {1, 2, 3}} {
		if FormatMAC(b) != "" {
			t.Fatalf("%x should not be a device", b)
		}
	}
	if !RandomMAC(phoneMAC) || !RandomMAC(phone2MAC) || RandomMAC(routerMAC) || RandomMAC(evilMAC) {
		t.Fatal("random bit")
	}
}

// The tests model Windows, where a network without a category is public.
func TestMain(m *testing.M) {
	UnknownType = Public
	os.Exit(m.Run())
}

// devs makes n new neighbours on the home network, from 192.168.1.100.
func devs(n int) []Neighbor {
	var out []Neighbor
	for i := range n {
		out = append(out, Neighbor{IP: netip.AddrFrom4([4]byte{192, 168, 1, byte(100 + i)}),
			MAC: "c8:22:00:00:00:" + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16]), Reachable: true})
	}
	return out
}

func TestManyNewDevicesShareOneFinding(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	learn(b, now)
	ns := devs(5)
	// four over the afternoon, then the fifth after the answer
	for i := range 4 {
		now = now.Add(20 * time.Minute)
		b.Observe(with(home(), ns[:i+1]...), now)
	}
	fs := b.Findings(now, true, "normal")
	if len(fs) != 1 || !strings.Contains(fs[0].ID, ":batch:") || fs[0].Title != "局域网新增 4 台设备" ||
		len(fs[0].Evidence) != 5 {
		t.Fatalf("batch: %+v", fs)
	}
	if !b.Known(fs[0].ID) {
		t.Fatal("the answer to the batch should be taken")
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
		t.Fatalf("after the answer: %v", kinds(fs))
	}
	now = now.Add(20 * time.Minute)
	b.Observe(with(home(), ns...), now)
	fs = b.Findings(now, true, "normal")
	if len(fs) != 1 || fs[0].Domain != "192.168.1.104" || strings.Contains(fs[0].ID, ":batch:") {
		t.Fatalf("one more: %+v", fs)
	}
	if !b.Known(fs[0].ID) || b.Known(fs[0].ID) || b.Known("landevice:nope:"+evilMAC) {
		t.Fatal("known: a single device once, an unknown network never")
	}
}

func TestBurstRelearns(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	learn(b, now)
	ns := devs(burstDevices)
	for i := range ns {
		now = now.Add(netPollGap)
		if _, alert := b.Observe(with(home(), ns[:i+1]...), now); alert != (i+1 < burstDevices) {
			t.Fatalf("device %d: alert=%v", i+1, alert)
		}
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
		t.Fatalf("a burst is the network changing: %v", kinds(fs))
	}
	if !b.Env(now, false).Learning {
		t.Fatal("learning again after a burst")
	}
	now = now.Add(learnDays + time.Minute)
	b.Observe(with(with(home(), ns...), Neighbor{IP: ip("192.168.1.50"), MAC: evilMAC}), now)
	if fs := b.Findings(now, true, "normal"); len(fs) != 1 || fs[0].Domain != "192.168.1.50" {
		t.Fatalf("after learning again: %v", kinds(fs))
	}
}

func TestWorkNetworkMutesDevices(t *testing.T) {
	b := NewBook()
	now := time.Now()
	b.Observe(home(), now)
	learn(b, now)
	b.SetType(b.Current().Key, Work)
	if _, alert := b.Observe(with(home(), Neighbor{IP: ip("192.168.1.50"), MAC: evilMAC}), now.Add(netPollGap)); alert {
		t.Fatal("an office's devices come and go")
	}
	if fs := b.Findings(now, true, "normal"); len(fs) != 0 {
		t.Fatalf("work: %v", kinds(fs))
	}
}

func TestNameWithoutSSID(t *testing.T) {
	b := NewBook()
	s := home()
	s.SSID, s.Interface = "", "Wi-Fi" // macOS hides it from the extension
	b.Observe(s, time.Now())
	if n := b.Current().Name; n != "Wi-Fi（192.168.1.1）" {
		t.Fatalf("name %q", n)
	}
}
