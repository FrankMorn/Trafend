package risk

import (
	"encoding/base32"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
)

var now = time.Date(2026, 12, 11, 15, 0, 0, 0, time.Local)

var apps = map[string]apitypes.App{
	"tool":   {ID: "tool", Name: "Tool", Path: `C:\Users\a\Downloads\tool.exe`},
	"signed": {ID: "signed", Name: "Signed", Path: `C:\Program Files\S\s.exe`, TeamID: "Signed Co"},
	"chrome": {ID: "chrome", Name: "Chrome", Path: `C:\Program Files\Google\Chrome\chrome.exe`, TeamID: "Google"},
	"sync":   {ID: "sync", Name: "OneDrive", Path: `C:\OneDrive\onedrive.exe`, TeamID: "Microsoft"},
	"sys":    {ID: "sys", Name: "系统服务", System: true},
}

func find(o Output, id string) (apitypes.RiskFinding, bool) {
	for _, f := range o.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return apitypes.RiskFinding{}, false
}

func TestBeacon(t *testing.T) {
	h := func(id string) netlog.Habit {
		return netlog.Habit{App: apps[id], Out: 5 * mb, In: mb, Beacon: "report.example", BeaconGap: 5 * time.Minute, BeaconN: 30,
			BeaconOut: 5 * mb, BeaconIn: mb, BeaconHours: [24]int{23: 12}}
	}
	o := Analyze(Inputs{Now: now, Apps: apps, Habits: []netlog.Habit{h("tool"), h("signed"), h("sync"), h("sys")}})
	f, ok := find(o, "beacon:tool")
	if !ok || f.Level != "notice" || !strings.Contains(f.Title, "每 5 分钟") || f.Chart != "hours" || len(f.Series) != 24 || f.Series[23] != 12 {
		t.Fatalf("unsigned beacon: %+v %v", f, ok)
	}
	if f, ok := find(o, "beacon:signed"); !ok || f.Level != "info" {
		t.Errorf("signed beacon: %+v %v", f, ok)
	}
	for _, id := range []string{"beacon:sync", "beacon:sys"} {
		if _, ok := find(o, id); ok {
			t.Errorf("%s reported", id)
		}
	}
	if b := o.Behavior["tool"]; b.BeatGap != 5*time.Minute || b.BeatDest != "report.example" || len(b.Findings) == 0 {
		t.Errorf("behavior: %+v", b)
	}
	if len(o.Flags) == 0 || o.Flags[0].Flag != apitypes.FlagBeat {
		t.Errorf("flags: %+v", o.Flags)
	}
	// a busy app whose beat itself sends little: not an upload on a beat
	busy := h("tool")
	busy.Out, busy.BeaconOut, busy.BeaconIn = 500*mb, 30<<10, 10<<10
	if _, ok := find(Analyze(Inputs{Now: now, Apps: apps, Habits: []netlog.Habit{busy}}), "beacon:tool"); ok {
		t.Error("beat bytes taken from the whole app")
	}
	// a coding agent calling its model API: how it works
	agent := h("tool")
	agent.Beacon, agent.BeaconAgent = "api.anthropic.com", "claude"
	if _, ok := find(Analyze(Inputs{Now: now, Apps: apps, Habits: []netlog.Habit{agent}}), "beacon:tool"); ok {
		t.Error("agent's model API reported")
	}
	claude := apitypes.App{ID: "claude", Name: "claude", Path: "/Users/a/.local/share/claude/versions/2.1.341"}
	own := h("tool")
	own.App, own.Beacon = claude, "api.anthropic.com"
	withClaude := map[string]apitypes.App{"claude": claude}
	if _, ok := find(Analyze(Inputs{Now: now, Apps: withClaude, Habits: []netlog.Habit{own}}), "beacon:claude"); ok {
		t.Error("agent app (no session) calling its model API reported")
	}
	agent.Beacon = "report.example" // elsewhere: still told
	if _, ok := find(Analyze(Inputs{Now: now, Apps: apps, Habits: []netlog.Habit{agent}}), "beacon:tool"); !ok {
		t.Error("agent's beat elsewhere not reported")
	}
	// "few" drops what is only for reference
	if _, ok := find(Analyze(Inputs{Now: now, Apps: apps, Alerts: "few", Habits: []netlog.Habit{h("signed")}}), "beacon:signed"); ok {
		t.Error("few still shows info")
	}
}

func daily(usual int64, today int64) []int64 {
	d := make([]int64, HistoryDays+1)
	for i := 8; i < HistoryDays; i++ {
		d[i] = usual
	}
	d[HistoryDays] = today
	return d
}

func TestUpload(t *testing.T) {
	o := Analyze(Inputs{Now: now, Apps: apps, DailyOut: map[string][]int64{
		"signed": daily(20*mb, 1200*mb), // 60× usual
		"tool":   daily(20*mb, 30*mb),   // normal day
		"sync":   daily(100*mb, 5000*mb),
	}})
	f, ok := find(o, "upload:signed")
	if !ok || f.Level != "notice" || f.Title != "今天上传了 1.2 GB" || f.Detail != "平时一天约 20 MB" || len(f.Series) != 7 {
		t.Fatalf("spike: %+v %v", f, ok)
	}
	if _, ok := find(o, "upload:tool"); ok {
		t.Error("a normal day reported")
	}
	if f, ok := find(o, "upload:sync"); !ok || f.Level != "info" {
		t.Errorf("a sync app's spike is only for reference: %+v %v", f, ok)
	}
	if b := o.Behavior["signed"]; b.TypicalOut != 20*mb || b.Days != 7 || len(b.DailyOut) != 7 {
		t.Errorf("behavior: %+v", b)
	}
	// without a usual yet, nothing (signed) or only a lopsided unknown program
	o = Analyze(Inputs{Now: now, Apps: apps, DailyOut: map[string][]int64{"tool": daily(0, 300*mb), "signed": daily(0, 300*mb)},
		Habits: []netlog.Habit{{App: apps["tool"], Out: 300 * mb, In: mb}, {App: apps["signed"], Out: 300 * mb, In: mb}}})
	if f, ok := find(o, "upload:tool"); !ok || f.Level != "info" {
		t.Errorf("unknown program, no usual: %+v %v", f, ok)
	}
	if _, ok := find(o, "upload:signed"); ok {
		t.Error("signed app without a usual reported")
	}
}

func TestNewPlaces(t *testing.T) {
	var ps []netlog.Place
	for _, id := range []string{"signed", "chrome"} {
		for day := 8; day < HistoryDays; day++ {
			for i := range 4 {
				ps = append(ps, netlog.Place{App: id, Dest: fmt.Sprintf("api%d.usual%d.com", day, i), Day: day})
			}
		}
		for i := range 12 {
			ps = append(ps, netlog.Place{App: id, Dest: fmt.Sprintf("x.new%d.net", i), Day: HistoryDays})
		}
		ps = append(ps, netlog.Place{App: id, Dest: "api9.usual1.com", Day: HistoryDays}) // usual site, new host
	}
	o := Analyze(Inputs{Now: now, Apps: apps, Places: ps})
	f, ok := find(o, "newplaces:signed")
	if !ok || f.Title != "今天连了 12 个以前没去过的地方" || f.Detail != "平时一天连 4 个地方" {
		t.Fatalf("%+v %v", f, ok)
	}
	if _, ok := find(o, "newplaces:chrome"); ok {
		t.Error("a browser always goes somewhere new")
	}
	var fl Flag
	for _, x := range o.Flags {
		if x.Flag == apitypes.FlagNew {
			fl = x
		}
	}
	if len(fl.Dests) != 12 || fl.App != "signed" {
		t.Errorf("flag: %+v", fl)
	}
}

func TestNoDNSAndBrowserLike(t *testing.T) {
	o := Analyze(Inputs{Now: now, Apps: apps,
		NoDNS: map[string]int{"tool": 6, "signed": 2}, NoDNSNames: map[string][]string{"tool": {"c2.example"}},
		JA4:      map[string]map[string]int{"chrome": {"t13d1516h2_a_b": 100}, "tool": {"t13d1516h2_a_b": 5}, "signed": {"t13d1516h2_a_b": 5}},
		Embedded: func(p string) bool { return strings.HasPrefix(p, `C:\Program Files\S`) }})
	if f, ok := find(o, "nodns:tool"); !ok || f.Level != "info" {
		t.Errorf("nodns: %+v %v", f, ok)
	}
	if _, ok := find(o, "nodns:signed"); ok {
		t.Error("2 is not many")
	}
	if f, ok := find(o, "browserlike:tool"); !ok || !o.Behavior["tool"].BrowserLike {
		t.Errorf("browserlike: %+v %v", f, ok)
	}
	if _, ok := find(o, "browserlike:signed"); ok {
		t.Error("an app with a browser engine inside reported")
	}
	if _, ok := find(o, "browserlike:chrome"); ok {
		t.Error("the browser itself reported")
	}
	// signed apps (Electron editors, CLIs on the same TLS stack) and a
	// browser's own secure DNS are ordinary
	o = Analyze(Inputs{Now: now, Apps: apps, NoDNS: map[string]int{"chrome": 50},
		JA4: map[string]map[string]int{"chrome": {"t13d1516h2_a_b": 100}, "sync": {"t13d1516h2_a_b": 50}}})
	for _, id := range []string{"nodns:chrome", "browserlike:sync"} {
		if _, ok := find(o, id); ok {
			t.Errorf("%s reported", id)
		}
	}
}

// names is seeded: a run of random names now and then holds one too
// regular to count as odd, which made the burst count flaky.
var names = rand.New(rand.NewPCG(1, 2))

func randomName() string {
	b := make([]byte, 20)
	for i := range b {
		b[i] = byte(names.UintN(256))
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

func TestDNSWatch(t *testing.T) {
	w := NewDNSWatch()
	clock := now
	w.now = func() time.Time { return clock }
	tool := apps["tool"]
	for range BurstMin + 5 {
		w.Observe(tool, randomName()+".tunnel.example")
	}
	for range 100 { // ordinary names, and a popular site's long ones
		w.Observe(tool, "www.ordinary.example")
		w.Observe(tool, randomName()+".google.com")
	}
	bs := w.Bursts()
	if len(bs) != 1 || bs[0].Domain != "tunnel.example" || bs[0].Count != BurstMin+5 || len(bs[0].Examples) != 3 {
		t.Fatalf("bursts: %+v", bs)
	}
	clock = clock.Add(61 * time.Minute) // kept for the next hour
	if bs := w.Bursts(); len(bs) != 1 {
		t.Errorf("after an hour: %+v", bs)
	}
	clock = clock.Add(61 * time.Minute) // and gone after two
	if bs := w.Bursts(); len(bs) != 0 {
		t.Errorf("after two hours: %+v", bs)
	}
	o := Analyze(Inputs{Now: now, Apps: apps, DNS: []DNSBurst{{AppID: "tool", Domain: "tunnel.example", Count: 45}}})
	if f, ok := find(o, "dnsdata:tool:tunnel.example"); !ok || f.Level != "notice" {
		t.Errorf("dnsdata: %+v %v", f, ok)
	}
}

func TestOdd(t *testing.T) {
	for s, want := range map[string]bool{
		randomName():                  true,
		"www":                         false,
		"d1a2b3c4d5e6f7":              false, // a CDN's short hash
		"thisisaverylongbutplainname": false, // no digits
		"rr3---sn-a5mekn6r":           false,
	} {
		if odd(s) != want {
			t.Errorf("odd(%q) = %v", s, !want)
		}
	}
}

func TestEvery(t *testing.T) {
	for d, want := range map[time.Duration]string{5 * time.Minute: "5 分钟", 59 * time.Second: "59 秒", 90 * time.Minute: "1 小时 30 分钟", 2 * time.Hour: "2 小时"} {
		if got := Every(d); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
}
