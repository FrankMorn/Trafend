package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/client"
)

// fakeUp answers every A query with a public IP; cname.example.com is a
// CNAME to ads.example.com; private.example.com resolves to 192.168.1.1.
type fakeUp struct{}

func (fakeUp) Name() string       { return "fake" }
func (fakeUp) ZeroIPBlocks() bool { return true }
func (fakeUp) Exchange(_ context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	r := new(mdns.Msg)
	r.SetReply(m)
	q := m.Question[0]
	name := strings.ToLower(q.Name)
	if q.Qtype != mdns.TypeA {
		return r, nil
	}
	hdr := mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}
	switch name {
	case "cname.example.com.":
		r.Answer = append(r.Answer, &mdns.CNAME{Hdr: mdns.RR_Header{Name: q.Name, Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET, Ttl: 300}, Target: "ads.example.com."})
		hdr.Name = "ads.example.com."
		r.Answer = append(r.Answer, &mdns.A{Hdr: hdr, A: net.IPv4(93, 184, 216, 40)})
	case "private.example.com.":
		r.Answer = append(r.Answer, &mdns.A{Hdr: hdr, A: net.IPv4(192, 168, 1, 1)})
	case "upstreamblocked.example.com.":
		r.Answer = append(r.Answer, &mdns.A{Hdr: hdr, A: net.IPv4zero})
	default:
		r.Answer = append(r.Answer, &mdns.A{Hdr: hdr, A: net.IPv4(93, 184, 216, byte(len(name)))})
	}
	return r, nil
}

// fakePlatform records resumes and updates.
type fakePlatform struct {
	mu      sync.Mutex
	resumed map[uint64]platform.Decision
	updated map[uint64]platform.Decision
}

func (f *fakePlatform) Capabilities() platform.Capabilities {
	return platform.Capabilities{Name: "fake", CanPause: true, CanRetroDrop: true}
}
func (f *fakePlatform) Start(context.Context, platform.Handler) error { return nil }
func (f *fakePlatform) Stop() error                                   { return nil }
func (f *fakePlatform) Resume(id uint64, d platform.Decision) {
	f.mu.Lock()
	f.resumed[id] = d
	f.mu.Unlock()
}
func (f *fakePlatform) Update(id uint64, d platform.Decision) {
	f.mu.Lock()
	f.updated[id] = d
	f.mu.Unlock()
}
func (f *fakePlatform) get(m map[uint64]platform.Decision, id uint64) (platform.Decision, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := m[id]
	return d, ok
}

func start(t *testing.T) (*Engine, *fakePlatform, *client.Client) {
	t.Helper()
	fp := &fakePlatform{resumed: map[uint64]platform.Decision{}, updated: map[uint64]platform.Decision{}}
	dir := t.TempDir()
	e, err := New(Options{DataDir: dir, Interceptor: fp, NoDownload: true, NoNetwork: true,
		Upstreams: []dnsUpstream{fakeUp{}}, Sources: []lists.Source{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	e.cfg.Set(config.NewApps, "ask") // the tests are about questions; TestAutoAllowVerified sets its own
	e.lists.Load(map[string]ioReader{
		apitypes.ListAds:     strings.NewReader("ads.example.com\n"),
		apitypes.ListMalware: strings.NewReader("evil.example.org\n"),
	})
	ep, closeAPI, err := e.ServeDev(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.Dial(ctx, ep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		closeAPI()
		if err := e.Stop(); err != nil {
			t.Error(err)
		}
	})
	return e, fp, c
}

func query(e *Engine, proc *platform.Process, name string) *mdns.Msg {
	q := new(mdns.Msg)
	q.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
	raw, _ := q.Pack()
	out := e.Handler().DNSQuery(raw, proc)
	m := new(mdns.Msg)
	m.Unpack(out)
	return m
}

func firstA(m *mdns.Msg) netip.Addr {
	for _, rr := range m.Answer {
		if a, ok := rr.(*mdns.A); ok {
			ip, _ := netip.AddrFromSlice(a.A)
			return ip.Unmap()
		}
	}
	return netip.Addr{}
}

var zoom = &platform.Process{PID: 42, StartTime: 1, Path: "/Applications/zoom.us.app/Contents/MacOS/zoom.us", SigningID: "us.zoom.xos", TeamID: "BJ4HAAB9B3"}
var safari = &platform.Process{PID: 43, StartTime: 1, Path: "/Applications/Safari.app/Contents/MacOS/Safari", SigningID: "com.apple.Safari", Platform: true}

func TestEndToEnd(t *testing.T) {
	e, fp, c := start(t)
	ctx := context.Background()
	var prompts []apitypes.Prompt
	var pmu sync.Mutex
	if err := c.Subscribe(ctx, apitypes.TPrompts, func(ev string, data json.RawMessage) {
		var p apitypes.Prompt
		json.Unmarshal(data, &p)
		pmu.Lock()
		if ev == "added" {
			prompts = append(prompts, p)
		}
		pmu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}

	// DNS: ads blocked with 0.0.0.0, CNAME to ads blocked, private blocked, normal resolved
	if ip := firstA(query(e, safari, "ads.example.com")); !ip.IsUnspecified() {
		t.Fatalf("ads not blocked: %v", ip)
	}
	if ip := firstA(query(e, safari, "cname.example.com")); !ip.IsUnspecified() {
		t.Fatalf("CNAME to ads not blocked: %v", ip)
	}
	if ip := firstA(query(e, safari, "private.example.com")); !ip.IsUnspecified() {
		t.Fatalf("rebinding not blocked: %v", ip)
	}
	if m := query(e, safari, "use-application-dns.net"); m.Rcode != mdns.RcodeNameError {
		t.Fatal("canary")
	}
	ip := firstA(query(e, zoom, "zoom.us"))
	if !ip.IsValid() || ip.IsUnspecified() {
		t.Fatalf("zoom.us: %v", ip)
	}
	if ttl := query(e, zoom, "zoom.us").Answer[0].Header().Ttl; ttl > 15 {
		t.Fatalf("TTL not clamped: %d", ttl)
	}

	// A new app connects: it is asked about and held.
	f := platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}
	if d := e.Handler().NewFlow(f); d != platform.Pause {
		t.Fatalf("new app flow: %v", d)
	}
	// A second connection joins the same prompt.
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Pause {
		t.Fatalf("second flow: %v", d)
	}
	var open []apitypes.Prompt
	if err := c.Call(ctx, apitypes.MPrompts, nil, &open); err != nil || len(open) != 1 || open[0].Waiting != 2 || open[0].Domain != "zoom.us" {
		t.Fatalf("prompts: %+v %v", open, err)
	}
	if err := c.Call(ctx, apitypes.MPromptAnswer, map[string]string{"id": open[0].ID, "decision": "allow"}, nil); err != nil {
		t.Fatal(err)
	}
	if d, ok := fp.get(fp.resumed, 1); !ok || d != platform.Allow {
		t.Fatalf("flow 1 not resumed: %v %v", d, ok)
	}
	if d, ok := fp.get(fp.resumed, 2); !ok || d != platform.Allow {
		t.Fatal("flow 2 not resumed")
	}
	e.Handler().FlowStats(1, 1000, 200)
	e.Handler().FlowStats(1, 5000, 300)

	// Apple apps are allowed without asking.
	if d := e.Handler().NewFlow(platform.Flow{ID: 3, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: safari}); d != platform.Allow {
		t.Fatalf("safari: %v", d)
	}
	// Bypass: hard-coded DNS.
	if d := e.Handler().NewFlow(platform.Flow{ID: 4, Protocol: "udp", Remote: netip.MustParseAddrPort("8.8.8.8:53"), Proc: zoom}); d != platform.Drop {
		t.Fatalf("bypass: %v", d)
	}

	// Turning Zoom off cuts its live connection.
	var apps []apitypes.AppStats
	if err := c.Call(ctx, apitypes.MApps, nil, &apps); err != nil {
		t.Fatal(err)
	}
	var zoomID string
	for _, a := range apps {
		if a.Name == "zoom.us" {
			zoomID = a.ID
		}
	}
	if zoomID == "" || !strings.HasPrefix(zoomID, "sig:BJ4HAAB9B3:") {
		t.Fatalf("zoom app: %+v", apps)
	}
	if err := c.Call(ctx, apitypes.MAppSetState, map[string]string{"id": zoomID, "state": "deny"}, nil); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if d, ok := fp.get(fp.updated, 1); ok && d == platform.Drop {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("live flow not cut after switching the app off")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 5, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Drop {
		t.Fatalf("denied app: %v", d)
	}
	// Same blocked target within the minute: logged once.
	e.Handler().NewFlow(platform.Flow{ID: 6, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom})

	// Summary and log agree.
	var sum apitypes.Summary
	if err := c.Call(ctx, apitypes.MSummary, nil, &sum); err != nil {
		t.Fatal(err)
	}
	var blocked apitypes.LogPage
	if err := c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Filter: "blocked"}, &blocked); err != nil {
		t.Fatal(err)
	}
	if sum.BlockedToday != blocked.Total || sum.BlockedToday != 7 {
		// ads, cname, rebind (DNS) + bypass + flows 1 and 2 cut + flow 5 (flow 6 deduped)
		t.Fatalf("blocked today %d, log %d: %+v", sum.BlockedToday, blocked.Total, blocked.Items)
	}
	var all apitypes.LogPage
	c.Call(ctx, apitypes.MLog, apitypes.LogQuery{}, &all)
	if sum.ConnsToday != all.Total {
		t.Fatalf("conns today %d, log %d", sum.ConnsToday, all.Total)
	}
	reasons := 0
	for _, r := range sum.Reasons {
		reasons += r.Count
	}
	if reasons != sum.BlockedToday {
		t.Fatalf("reasons %d != blocked %d", reasons, sum.BlockedToday)
	}
	var byReason apitypes.LogPage
	c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Filter: "blocked", Reason: apitypes.ListAds}, &byReason)
	if byReason.Total != 2 {
		t.Fatalf("ads reason: %d", byReason.Total)
	}
	var detail apitypes.AppDetail
	if err := c.Call(ctx, apitypes.MAppDetail, map[string]string{"id": zoomID}, &detail); err != nil {
		t.Fatal(err)
	}
	if detail.BytesIn != 5000 || detail.Blocked != 4 || len(detail.Domains) == 0 || detail.Domains[0].Domain != "zoom.us" {
		t.Fatalf("detail: in=%d blocked=%d domains=%+v", detail.BytesIn, detail.Blocked, detail.Domains)
	}
	// paging
	var p1, p2 apitypes.LogPage
	c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Limit: 3}, &p1)
	c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Limit: 3, Cursor: p1.Next}, &p2)
	if len(p1.Items) != 3 || p1.Next == "" || len(p2.Items) == 0 || p2.Items[0].ID >= p1.Items[2].ID {
		t.Fatalf("paging: %+v / %+v", p1, p2)
	}

	// Pause allows everything, resume restores.
	var st apitypes.Status
	c.Call(ctx, apitypes.MPause, map[string]int{"minutes": 15}, &st)
	if !st.Paused || st.Level != apitypes.Yellow {
		t.Fatalf("pause: %+v", st)
	}
	if ip := firstA(query(e, safari, "ads.example.com")); ip.IsUnspecified() {
		t.Fatal("blocked while paused")
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 7, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Allow {
		t.Fatal("denied app blocked while paused")
	}
	c.Call(ctx, apitypes.MResume, nil, &st)
	if st.Paused {
		t.Fatal("resume")
	}

	// Settings via the API, and the preset.
	if err := c.Call(ctx, apitypes.MSettingSet, apitypes.SetSetting{Key: "lists.ads", Value: false}, nil); err != nil {
		t.Fatal(err)
	}
	if ip := firstA(query(e, safari, "ads.example.com")); ip.IsUnspecified() {
		t.Fatal("ads still blocked after turning the list off")
	}
	if err := c.Call(ctx, apitypes.MSettingSet, apitypes.SetSetting{Key: "history.retentionDays", Value: 7}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, apitypes.MPreset, map[string]string{"preset": "relaxed"}, nil); err != nil {
		t.Fatal(err)
	}
	other := &platform.Process{PID: 50, StartTime: 1, Path: "/usr/local/bin/tool"}
	if d := e.Handler().NewFlow(platform.Flow{ID: 8, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: other}); d != platform.Allow {
		t.Fatalf("relaxed preset still asks: %v", d)
	}
	// User allow list.
	c.Call(ctx, apitypes.MPreset, map[string]string{"preset": "standard"}, nil)
	c.Call(ctx, apitypes.MAllowDomain, map[string]any{"domain": "example.com", "allow": true}, nil)
	if ip := firstA(query(e, safari, "ads.example.com")); ip.IsUnspecified() {
		t.Fatal("user-allowed domain blocked")
	}
	var diag string
	if err := c.Call(ctx, apitypes.MDiagnostics, nil, &diag); err != nil || !strings.Contains(diag, "Trafend core") {
		t.Fatal("diagnostics", err)
	}
	var usage apitypes.HistoryUsage
	if err := c.Call(ctx, apitypes.MHistoryUsage, nil, &usage); err != nil || usage.Rows == 0 || usage.RetentionDays != 7 {
		t.Fatalf("usage %+v %v", usage, err)
	}
	if err := c.Call(ctx, apitypes.MLogClear, nil, nil); err != nil {
		t.Fatal(err)
	}
	c.Call(ctx, apitypes.MSummary, nil, &sum)
	if sum.ConnsToday != 0 {
		t.Fatalf("clear: %d", sum.ConnsToday)
	}
	var unknown any
	if err := c.Call(ctx, "nope", nil, &unknown); err == nil {
		t.Fatal("unknown method accepted")
	}
	pmu.Lock()
	n := len(prompts)
	pmu.Unlock()
	if n < 1 {
		t.Fatal("no prompt event pushed")
	}
}

func TestPromptTimeoutWithoutUI(t *testing.T) {
	e, _, _ := start(t)
	// nobody subscribed to prompts: the timeout action applies at once
	d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: zoom})
	if d != platform.Drop {
		t.Fatalf("no UI: %v", d)
	}
	if len(e.prompts.List()) != 1 || !e.prompts.List()[0].Expired {
		t.Fatal("prompt should wait in 待处理")
	}
	// a second connection does not pop another prompt
	e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: zoom})
	if len(e.prompts.List()) != 1 {
		t.Fatal("duplicate prompt")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	run := func(fn func(e *Engine)) {
		e, err := New(Options{DataDir: dir, NoDownload: true, NoNetwork: true, Upstreams: []dnsUpstream{fakeUp{}}, Sources: []lists.Source{}})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		fn(e)
		if err := e.Stop(); err != nil {
			t.Fatal(err)
		}
	}
	var id string
	run(func(e *Engine) {
		a, _ := e.apps.Resolve(zoom)
		id = a.ID
		e.apps.SetState(id, apitypes.Denied)
		e.cfg.Set("lists.adult", true)
		e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: zoom})
	})
	run(func(e *Engine) {
		a, ok := e.apps.Get(id)
		if !ok || a.State != apitypes.Denied {
			t.Fatalf("app state lost: %+v", a)
		}
		if !e.cfg.Bool("lists.adult", nil) {
			t.Fatal("setting lost")
		}
		s, err := e.netlog.Summary(e.apps.List())
		if err != nil || s.BlockedToday != 1 {
			t.Fatalf("history lost: %+v %v", s.BlockedToday, err)
		}
	})
}

func TestSimulateScenarios(t *testing.T) {
	e, err := New(Options{DataDir: t.TempDir(), NoDownload: true, NoNetwork: true, Upstreams: []dnsUpstream{fakeUp{}},
		Sources: []lists.Source{}, Interceptor: SimulatorN(time.Hour, 0)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	e.cfg.Set(config.NewApps, "ask") // Telegram is signed by a known publisher
	sc, err := e.Handle(ctx, apitypes.MSimScenarios, nil)
	if err != nil || len(sc.([]apitypes.SimScenario)) == 0 {
		t.Fatalf("scenarios: %v %v", sc, err)
	}
	for _, key := range []string{"new-app", "new-app", "telegram"} {
		if _, err := e.Handle(ctx, apitypes.MSimulate, json.RawMessage(`{"key":"`+key+`"}`)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(e.prompts.List()) < 3 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(e.prompts.List()); n != 3 {
		t.Fatalf("want 3 prompts (two distinct new apps + Telegram), got %d", n)
	}
	if _, err := e.Handle(ctx, apitypes.MSimulate, json.RawMessage(`{"key":"nope"}`)); err == nil {
		t.Fatal("unknown scenario accepted")
	}
}

// TestLauncherKeepsHelpersWorking: git-lfs, started by an allowed git and
// installed with it, is not cut off while its question waits; the same
// program elsewhere, or under a git the user has not allowed, is.
func TestLauncherKeepsHelpersWorking(t *testing.T) {
	e, _, _ := start(t)
	git := &platform.Process{PID: 50, Path: `C:\Program Files\Git\mingw64\bin\git.exe`, TeamID: "Johannes Schindelin", SigningID: `dir:c:\program files\git`}
	lfs := func(id uint64, path string) platform.Decision {
		return e.Handler().NewFlow(platform.Flow{ID: id, Protocol: "tcp", Remote: netip.MustParseAddrPort("140.82.112.3:443"),
			Proc: &platform.Process{PID: 51, Path: path, TeamID: "GitHub, Inc.", SigningID: "dir:" + path, Launcher: git}})
	}
	inGit := `C:\Program Files\Git\mingw64\bin\git-lfs.exe`
	if d := lfs(1, inGit); d != platform.Drop {
		t.Fatalf("git not allowed yet: %v", d)
	}
	g, _ := e.apps.Resolve(git)
	e.apps.SetState(g.ID, apitypes.Allowed)
	if d := lfs(2, inGit); d != platform.Allow {
		t.Fatalf("git allowed: %v", d)
	}
	if len(e.prompts.List()) == 0 {
		t.Fatal("the question should stay open")
	}
	if d := lfs(3, `C:\Users\a\Downloads\git-lfs.exe`); d != platform.Drop {
		t.Fatalf("not installed with git: %v", d)
	}
	if d := lfs(4, `C:\Tools\git-lfs.exe`); d != platform.Drop {
		t.Fatalf("elsewhere: %v", d)
	}
}

func TestInstallRoot(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Program Files\Git\mingw64\bin\git.exe`:       `c:/program files/git/`,
		`C:\Program Files\Git\cmd\git.exe`:               `c:/program files/git/`,
		`C:\Program Files\Go\bin\go.exe`:                 `c:/program files/go/`,
		`C:\Program Files\notepad.exe`:                   "",
		`C:\Users\a\AppData\Local\Programs\x\x.exe`:      `c:/users/a/appdata/local/programs/x/`,
		`C:\Users\a\AppData\Local\Programs\bin\tool.exe`: "",
		`C:\tool.exe`: "",
	} {
		if got := installRoot(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
