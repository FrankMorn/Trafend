package risk

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
)

var moreApps = map[string]apitypes.App{
	"ps":      {ID: "ps", Name: "Windows PowerShell", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, System: true},
	"ps2":     {ID: "ps2", Name: "PowerShell", Path: `C:\Windows\System32\WindowsPowerShell\v1.0\pwsh.exe`, System: true},
	"stealer": {ID: "stealer", Name: "update", Path: `C:\Users\a\AppData\Local\Temp\update.exe`},
	"tg":      {ID: "tg", Name: "Telegram", Path: `C:\Users\a\AppData\Roaming\Telegram Desktop\Telegram.exe`, TeamID: "Telegram FZ-LLC"},
	"signed":  {ID: "signed", Name: "Signed", Path: `C:\Program Files\S\s.exe`, TeamID: "Signed Co"},
	"miner":   {ID: "miner", Name: "svc", Path: `C:\Users\a\Downloads\svc.exe`},
	"outlook": {ID: "outlook", Name: "Outlook", Path: `C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`, TeamID: "Microsoft Corporation"},
	"chrome":  {ID: "chrome", Name: "Chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, TeamID: "Google"},
	"sys":     {ID: "sys", Name: "系统服务", System: true},
}

func sum(app, dest, ip string, port, conns int) netlog.Summary {
	return netlog.Summary{App: app, Dest: dest, IP: ip, Port: port, Protocol: "tcp", Conns: conns, Out: 1000}
}

func TestScriptTool(t *testing.T) {
	ps := sum("ps", "evil.example", "203.0.113.5", 443, 3)
	ps.StartedBy, ps.Cmdline = "WINWORD", "powershell -w hidden -enc SQBFAFgA"
	ps2 := sum("ps2", "raw.example.net", "203.0.113.6", 443, 2)
	o := Analyze(Inputs{Now: now, Apps: moreApps, Conns: []netlog.Summary{
		ps, sum("ps", "ocsp.digicert.com", "203.0.113.7", 80, 9), sum("ps", "www.microsoft.com", "203.0.113.8", 443, 9),
		ps2, sum("ps2", "printer.lan", "192.168.1.20", 443, 5),
	}})
	f, ok := find(o, "script:ps")
	if !ok || f.Level != "notice" || !strings.Contains(f.Title, "WINWORD") || strings.Contains(f.Detail, "microsoft") {
		t.Fatalf("lured: %+v", f)
	}
	if f, ok := find(o, "script:ps2"); !ok || f.Level != "info" || strings.Contains(f.Detail, "printer") {
		t.Fatalf("plain: %+v", f)
	}
}

func TestServices(t *testing.T) {
	o := Analyze(Inputs{Now: now, Apps: moreApps, Conns: []netlog.Summary{
		sum("stealer", "api.telegram.org", "149.154.167.220", 443, 2),
		sum("stealer", "api.ipify.org", "104.26.12.205", 443, 1),
		sum("tg", "api.telegram.org", "149.154.167.220", 443, 50),
		sum("signed", "api.ipify.org", "104.26.12.205", 443, 1),
		sum("signed", "x.duckdns.org", "203.0.113.9", 443, 1),
		sum("chrome", "pastebin.com", "104.20.67.143", 443, 3),
	}})
	if f, ok := find(o, "service:bot:stealer"); !ok || f.Level != "notice" {
		t.Fatalf("bot: %+v", f)
	}
	if f, ok := find(o, "service:ipcheck:stealer"); !ok || f.Level != "info" {
		t.Fatalf("ipcheck: %+v", f)
	}
	for _, id := range []string{"service:bot:tg", "service:ipcheck:signed", "service:paste:chrome"} {
		if _, ok := find(o, id); ok {
			t.Fatalf("%s found", id)
		}
	}
	if f, ok := find(o, "service:ddns:signed"); !ok || f.Level != "info" {
		t.Fatalf("ddns: %+v", f)
	}
}

func TestLocationAndPorts(t *testing.T) {
	o := Analyze(Inputs{Now: now, Apps: moreApps, Conns: []netlog.Summary{
		sum("miner", "pool.example", "203.0.113.10", 3333, 4),
		sum("stealer", "a.example", "203.0.113.11", 443, 1),
		sum("signed", "irc.example", "203.0.113.12", 6667, 1),
		sum("outlook", "smtp.example", "203.0.113.13", 25, 1),
		sum("signed", "mail.example", "203.0.113.14", 465, 1),
	}})
	if f, ok := find(o, "location:miner"); !ok || f.Level != "notice" || !strings.Contains(f.Title, "下载文件夹") {
		t.Fatalf("downloads: %+v", f)
	}
	if f, ok := find(o, "location:stealer"); !ok || !strings.Contains(f.Title, "临时文件夹") {
		t.Fatalf("temp: %+v", f)
	}
	if f, ok := find(o, "port:mining:miner"); !ok || f.Level != "notice" || !strings.Contains(f.Title, "3333") {
		t.Fatalf("mining: %+v", f)
	}
	if f, ok := find(o, "port:irc:signed"); !ok || f.Level != "info" {
		t.Fatalf("irc: %+v", f)
	}
	if _, ok := find(o, "port:smtp:outlook"); ok {
		t.Fatal("a mail app sending mail")
	}
	if _, ok := find(o, "port:smtp:signed"); !ok {
		t.Fatal("smtp from another app")
	}
}

func TestLANScan(t *testing.T) {
	var cs []netlog.Summary
	for i := 1; i <= 40; i++ {
		cs = append(cs, sum("stealer", fmt.Sprintf("192.168.1.%d", i), fmt.Sprintf("192.168.1.%d", i), 445, 1))
		cs = append(cs, sum("signed", "192.168.1.9", "192.168.1.9", 1000+i, 1))
	}
	cs = append(cs, sum("chrome", "192.168.1.255", "192.168.1.255", 8009, 1))
	for i := 1; i <= 40; i++ { // Delivery Optimization's peers are no scan
		cs = append(cs, sum("sys", fmt.Sprintf("192.168.1.%d", i), fmt.Sprintf("192.168.1.%d", i), 7680, 1))
	}
	o := Analyze(Inputs{Now: now, Apps: moreApps, Conns: cs})
	if f, ok := find(o, "lanscan:stealer"); !ok || f.Level != "notice" || !strings.Contains(f.Title, "40 台设备") {
		t.Fatalf("hosts: %+v", f)
	}
	if _, ok := find(o, "lanscan:sys"); ok {
		t.Fatal("Delivery Optimization taken for a scan")
	}
	if f, ok := find(o, "lanscan:signed"); !ok || f.Level != "info" || !strings.Contains(f.Title, "40 个端口") {
		t.Fatalf("ports: %+v", f)
	}
}

func TestListenRegionFails(t *testing.T) {
	o := Analyze(Inputs{Now: now, Apps: moreApps,
		Listeners: []Listener{{App: "stealer", Port: 4444, First: now.Add(-time.Hour)}, {App: "signed", Port: 8080, First: now.Add(-48 * time.Hour)},
			{App: "sys", Port: 445, First: now}},
		Regions: map[string]Regions{
			"signed": {Days: 5, Known: map[string]bool{"美国": true}, Today: map[string][]string{"美国": {"a.example"}, "俄罗斯": {"b.example"}}},
			"tg":     {Days: 1, Known: map[string]bool{"美国": true}, Today: map[string][]string{"荷兰": {"c.example"}}},
		},
		Fails: []FailBurst{{AppID: "stealer", AppName: "update", Sites: 40, Examples: []string{"qwkjhe.com"}}},
	})
	if f, ok := find(o, "listen:stealer:4444"); !ok || f.Level != "notice" {
		t.Fatalf("listen: %+v", f)
	}
	for _, id := range []string{"listen:signed:8080", "listen:sys:445", "region:tg"} {
		if _, ok := find(o, id); ok {
			t.Fatalf("%s found", id)
		}
	}
	if f, ok := find(o, "region:signed"); !ok || f.Title != "今日首次连接到俄罗斯" {
		t.Fatalf("region: %+v", f)
	}
	if _, ok := find(o, "dnsfail:stealer"); !ok {
		t.Fatal("no dnsfail")
	}
}

func TestInboundWatch(t *testing.T) {
	clock := now
	w := NewInboundWatch(nil)
	w.now = func() time.Time { return clock }
	var told []Attack
	w.OnAttack = func(a Attack) { told = append(told, a) }
	me := netip.MustParseAddr("192.168.1.2")
	at := func(p int) netip.AddrPort { return netip.AddrPortFrom(me, uint16(p)) }
	lan := netip.MustParseAddrPort("192.168.1.50:51000")
	for p := 1; p <= 20; p++ {
		w.Observe(lan, at(1000+p), "tcp", "", true)
	}
	for range 3 { // discovery noise is not counted
		w.Observe(lan, at(5353), "udp", "", true)
		w.Observe(lan, netip.MustParseAddrPort("239.255.255.250:1900"), "udp", "", true)
	}
	for p := range 30 { // a server answering late to closed ports is no scan
		w.Observe(netip.MustParseAddrPort("9.9.9.9:853"), at(9000+p), "tcp", "", true)
	}
	for p := range 50 { // the router answering port mapping and UPnP late
		w.Observe(netip.MustParseAddrPort("192.168.1.1:5351"), at(49300+p), "udp", "", true)
		w.Observe(netip.MustParseAddrPort("192.168.1.1:1900"), at(53300+p), "udp", "", true)
	}
	wan := netip.MustParseAddrPort("203.0.113.66:40000")
	for range 25 {
		w.Observe(wan, at(3389), "tcp", "", false)
		clock = clock.Add(time.Second)
	}
	as := w.Attacks()
	if len(as) != 2 || len(told) != 2 {
		t.Fatalf("attacks %+v told %d", as, len(told))
	}
	o := Analyze(Inputs{Now: clock, Apps: moreApps, Attacks: as, Country: func(string) string { return "荷兰" }})
	s, ok := findPrefix(o, "scan:192.168.1.50:")
	if !ok || !strings.Contains(s.Detail, "局域网设备") || s.Level != "notice" {
		t.Fatalf("scan: %+v", s)
	}
	b, ok := findPrefix(o, "brute:203.0.113.66:3389:")
	if !ok || !strings.Contains(b.Title, "远程桌面") || !strings.Contains(b.Detail, "荷兰") || !strings.Contains(b.Advice, "端口转发") {
		t.Fatalf("brute: %+v", b)
	}
	// it doubles before it is told again
	for range 30 {
		w.Observe(wan, at(3389), "tcp", "", false)
	}
	if len(told) != 3 {
		t.Fatalf("told %d", len(told))
	}
	clock = clock.Add(25 * time.Hour)
	if len(w.Attacks()) != 0 {
		t.Fatal("kept past a day")
	}
}

func findPrefix(o Output, p string) (apitypes.RiskFinding, bool) {
	for _, f := range o.Findings {
		if strings.HasPrefix(f.ID, p) {
			return f, true
		}
	}
	return apitypes.RiskFinding{}, false
}

// A VPN asking for the router's UPnP every few seconds from a new port:
// the NAS and the TV answer each time, from ports of their own.
func TestDiscoveryAnswersAreNoScan(t *testing.T) {
	clock := now
	w := NewInboundWatch(nil)
	w.now = func() time.Time { return clock }
	me := netip.MustParseAddr("192.168.0.20")
	nas := netip.MustParseAddr("192.168.0.212")
	for i := range 30 {
		w.Discovery("tailscale")
		port := netip.AddrPortFrom(me, uint16(50000+i))
		w.Observe(netip.AddrPortFrom(nas, uint16(40000+i)), port, "udp", "tailscale", false)
		clock = clock.Add(20 * time.Second)
	}
	if as := w.Attacks(); len(as) != 0 {
		t.Fatalf("answers taken for a scan: %+v", as)
	}
	// long after the last broadcast, or to ports no program uses: counted
	clock = clock.Add(discoveryWindow + time.Second)
	for p := range 15 {
		w.Observe(netip.AddrPortFrom(nas, 40000), netip.AddrPortFrom(me, uint16(1000+p)), "udp", "tailscale", false)
	}
	w.Discovery("tailscale")
	for p := range 15 {
		w.Observe(netip.AddrPortFrom(nas, 40000), netip.AddrPortFrom(me, uint16(2000+p)), "udp", "", false)
	}
	if as := w.Attacks(); len(as) != 1 || as[0].NPorts != 30 {
		t.Fatalf("scan after the window: %+v", as)
	}
}

// Universal Control from the user's iPad over AWDL opens a port per
// channel; the same from an app of someone else's, or over Wi-Fi, counts.
func TestAppleLinkIsNoScan(t *testing.T) {
	w := NewInboundWatch(nil)
	w.now = func() time.Time { return now }
	me := netip.MustParseAddr("fe80::1%awdl0")
	ipad := netip.MustParseAddr("fe80::e8f3:fdff:fe07:cd26%awdl0")
	for p := range 30 {
		w.Observe(netip.AddrPortFrom(ipad, 50000), netip.AddrPortFrom(me, uint16(60000+p)), "tcp", "platform:com.apple.universalcontrol", false)
	}
	if as := w.Attacks(); len(as) != 0 {
		t.Fatalf("Universal Control taken for a scan: %+v", as)
	}
	for p := range 15 {
		w.Observe(netip.AddrPortFrom(ipad, 50000), netip.AddrPortFrom(me, uint16(1000+p)), "tcp", "sig:TEAM:com.example.app", false)
	}
	wifi := netip.MustParseAddr("fe80::e8f3:fdff:fe07:cd26%en0")
	for p := range 15 {
		w.Observe(netip.AddrPortFrom(wifi, 50000), netip.AddrPortFrom(me, uint16(2000+p)), "tcp", "platform:com.apple.rapportd", false)
	}
	if as := w.Attacks(); len(as) != 2 {
		t.Fatalf("other apps or links: %+v", as)
	}
}
