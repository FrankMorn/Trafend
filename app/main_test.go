package main

import (
	"context"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/engine"
)

// harness runs the app's state against a real core (embedded, offline,
// with the simulated interception layer) in a headless tester.
type harness struct {
	t     *testing.T
	st    *state
	tt    *ui.Tester
	queue chan func()
	e     *engine.Engine
}

func newHarness(t *testing.T, onboarded bool) *harness {
	t.Helper()
	dir := t.TempDir()
	e, err := engine.New(engine.Options{DataDir: dir, NoDownload: true, NoNetwork: true, NoUpstream: true,
		Interceptor: engine.SimulatorN(2*time.Millisecond, 400)})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ep, closeAPI, err := e.ServeDev(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, e: e, queue: make(chan func(), 10000)}
	st := newState()
	st.prefs.Onboarded = onboarded
	st.r.privacyAsked = true // no real privacy check of this computer in tests
	st.post = func(fn func()) { h.queue <- fn }
	h.st = st
	c, err := client.Dial(context.Background(), ep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		closeAPI()
		e.Stop()
	})
	// subscribe first, so the core sees a UI and keeps prompts open, then
	// let the simulator produce traffic
	st.attach(c)
	time.Sleep(1500 * time.Millisecond)
	h.tt = ui.NewTester(st.view, 1120, 760)
	h.settle()
	return h
}

// until refreshes from the core until ok holds or the time is up.
func (h *harness) until(limit time.Duration, ok func() bool) {
	for end := time.Now().Add(limit); !ok() && time.Now().Before(end); {
		h.st.refreshAll()
		h.settle()
	}
}

// settle runs queued UI updates until things are quiet, with frames between.
func (h *harness) settle() {
	quiet := time.Now()
	for time.Since(quiet) < 300*time.Millisecond {
		select {
		case fn := <-h.queue:
			fn()
			h.tt.Frame()
			quiet = time.Now()
		case <-time.After(20 * time.Millisecond):
			h.tt.Advance(16 * time.Millisecond)
		}
	}
	h.tt.Frame()
	h.tt.Advance(400 * time.Millisecond)
	h.tt.Frame()
}

func (h *harness) click(label string) {
	h.t.Helper()
	if err := h.tt.Click(label); err != nil {
		h.t.Fatalf("click %q on page %q: %v; texts: %s", label, h.st.route.page, err, strings.Join(h.tt.Texts(), " | "))
	}
	h.settle()
}

func (h *harness) has(s string) bool {
	for _, t := range h.tt.Texts() {
		if strings.Contains(t, s) {
			return true
		}
	}
	return false
}

func (h *harness) must(s string) {
	h.t.Helper()
	if !h.has(s) {
		h.t.Fatalf("page %q has no %q; texts: %s", h.st.route.page, s, strings.Join(h.tt.Texts(), " | "))
	}
}

func TestPagesAgainstCore(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.must("今日拦截")
	// a slow machine (CI) may not have the simulator's traffic yet
	h.until(15*time.Second, func() bool { return st.r.summary.ConnsToday > 0 && len(st.r.prompts) > 0 })
	if st.r.summary.ConnsToday == 0 {
		t.Fatal("no traffic from the simulator")
	}
	// prompts from new apps are shown and can be answered
	if len(st.r.prompts) == 0 {
		t.Fatal("no prompts: simulated apps are new and the standard preset asks")
	}
	first := st.r.prompts[0]
	h.must(first.AppName)
	h.click("允许")
	if st.r.prompts != nil && len(st.r.prompts) > 0 && st.r.prompts[0].ID == first.ID {
		t.Fatal("prompt not answered")
	}
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	found := false
	for _, a := range apps {
		if a.ID == first.AppID {
			found = true
			if a.State != apitypes.Allowed {
				t.Fatalf("answered app state %s", a.State)
			}
		}
	}
	if !found {
		t.Fatal("answered app missing")
	}
	// answer the remaining prompts for the rest of the test
	for range 20 {
		if len(st.r.prompts) == 0 {
			break
		}
		for _, p := range st.r.prompts {
			st.answer(p, apitypes.DecideAllow)
		}
		h.settle()
	}
	if len(st.r.prompts) > 0 {
		t.Fatalf("prompts left: %d", len(st.r.prompts))
	}

	// 今日拦截 → log filtered to blocked; total equals the summary
	st.loadSummary()
	st.loadFlow()
	h.settle()
	blocked := st.r.summary.BlockedToday
	h.click("今日拦截")
	if st.route.page != "log" || st.lq.kind != 1 {
		t.Fatalf("drill-down to log: %+v %+v", st.route, st.lq)
	}
	h.settle()
	if got := st.r.logPage.Total; got < blocked {
		t.Fatalf("log total %d < summary blocked %d", got, blocked)
	}
	h.must("条")
	// a record opens its detail dialog, then the app
	if len(st.r.logPage.Items) == 0 {
		t.Fatal("empty blocked log")
	}
	rec := st.r.logPage.Items[0]
	st.record = &rec
	h.settle()
	h.must("更多信息")
	h.click("更多信息")
	h.must("判定")
	h.click("查看这个应用")
	if st.route.page != "app" || st.route.appID != rec.AppID {
		t.Fatalf("record → app: %+v", st.route)
	}
	h.settle()
	h.must("连过的网站")
	h.must("今日连接")
	if path := st.r.detail.Path; path != "" {
		h.click(revealLabel() + "：" + path)
		if st.revealed != path {
			t.Fatalf("reveal from app page: %q", st.revealed)
		}
	}
	// back twice: log, home
	h.click("返回")
	h.click("返回")
	if st.route.page != "home" {
		t.Fatalf("back: %+v", st.route)
	}

	// apps page, search, switch an app off
	h.click("应用")
	h.settle()
	h.must("今天联过网的应用")
	if len(st.appRows) == 0 {
		t.Fatal("no apps listed")
	}
	target := st.appRows[0]
	label := "允许 " + target.Name + " 联网"
	h.click(label)
	h.settle()
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == target.ID && a.State == apitypes.Denied == (target.State == apitypes.Denied) {
			t.Fatalf("switch did not change %s (was %s, now %s)", a.Name, target.State, a.State)
		}
	}
	st.aq.text = "zzzz-none"
	h.settle()
	h.must("没有找到应用")
	st.aq.text = ""

	// settings: preset and a list switch reach the core
	h.click("设置")
	h.settle()
	h.must("保护强度")
	h.must("替你查网址的服务商")
	h.must("高级")
	h.click("宽松")
	h.settle()
	if st.settingString("preset") != "relaxed" || st.settingBool("lists.ads") {
		t.Fatalf("preset not applied: %s ads=%v", st.settingString("preset"), st.settingBool("lists.ads"))
	}
	h.click("拦截成人内容")
	h.settle()
	if !st.settingBool("lists.adult") {
		t.Fatal("adult switch not applied")
	}

	// pause and resume from home
	h.click("概览")
	h.click("暂停…")
	h.click("15 分钟")
	if !st.r.status.Paused {
		t.Fatal("not paused")
	}
	h.must("保护已暂停")
	h.click("恢复保护")
	if st.r.status.Paused {
		t.Fatal("not resumed")
	}
}

// TestPromptPanel drives the floating prompt window's content.
func TestPromptPanel(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	pt := ui.NewTester(st.panelView, panelW, panelH)
	p, ok := st.currentPrompt()
	if !ok {
		t.Fatal("no prompt to ask")
	}
	if total := p.Expires.Sub(p.Created); total != 15*time.Second {
		t.Fatalf("countdown %v, want 15 s", total)
	}
	pt.Frame()
	texts := strings.Join(pt.Texts(), " | ")
	if !strings.Contains(texts, p.AppName) || !strings.Contains(texts, "秒内不选，就先拒绝这一次") {
		t.Fatalf("panel texts: %s", texts)
	}
	if p.AppPath == "" || !strings.Contains(texts, bundlePath(p.AppPath)) {
		t.Fatalf("panel shows no program location (%q): %s", p.AppPath, texts)
	}
	if err := pt.Click(revealLabel() + "：" + p.AppPath); err != nil || st.revealed != p.AppPath {
		t.Fatalf("reveal from panel: %v %q", err, st.revealed)
	}
	// 稍后决定 moves on to the next app
	if err := pt.Click("稍后决定"); err != nil {
		t.Fatal(err)
	}
	if q, ok := st.currentPrompt(); ok && q.ID == p.ID {
		t.Fatal("put-off prompt still asked")
	}
	// unticked 记住我的选择: 拒绝 denies only this time, the app stays undecided
	if err := pt.Click("记住我的选择"); err != nil || st.onceFor == "" {
		t.Fatalf("uncheck remember: %v", err)
	}
	r, ok := st.currentPrompt()
	if !ok {
		t.Skip("only one prompt")
	}
	pt.Frame()
	if err := pt.Click("拒绝"); err != nil {
		t.Fatal(err)
	}
	h.settle()
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == r.AppID && a.State != apitypes.Undecided {
			t.Fatalf("deny-once remembered: %s is %s", a.Name, a.State)
		}
	}
	// the next question has it ticked again
	if q, ok := st.currentPrompt(); ok && st.onceFor == q.ID {
		t.Fatal("unticked remember stuck to the next question")
	}
	// 允许 answers the shown prompt and remembers it
	q, ok := st.currentPrompt()
	if !ok {
		t.Skip("only one prompt")
	}
	pt.Frame()
	if err := pt.Click("允许"); err != nil {
		t.Fatal(err)
	}
	h.settle()
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == q.AppID && a.State != apitypes.Allowed {
			t.Fatalf("%s is %s after 允许", a.Name, a.State)
		}
	}
	// an expired prompt is not asked any more
	st.r.prompts = []apitypes.Prompt{{ID: "x", AppName: "Old", Created: time.Now().Add(-time.Minute), Expires: time.Now().Add(-time.Second)}}
	if _, ok := st.currentPrompt(); ok {
		t.Fatal("expired prompt asked")
	}
}

// TestSimulateFromSettings: the dev-mode buttons make a new app ask.
func TestSimulateFromSettings(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	before := len(st.r.prompts)
	h.click("设置")
	h.must("模拟联网（开发模式）")
	st.simulate("new-app")
	time.Sleep(300 * time.Millisecond)
	h.settle()
	st.loadPrompts()
	h.settle()
	if len(st.r.prompts) != before+1 {
		t.Fatalf("prompts %d → %d", before, len(st.r.prompts))
	}
	p := st.r.prompts[len(st.r.prompts)-1]
	if !strings.HasPrefix(p.AppName, "Test App") || p.AppPath == "" {
		t.Fatalf("new prompt %+v", p)
	}
}

// TestAdvancedSettings: ranges, reset, custom DNS, per-app scope switches.
func TestAdvancedSettings(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.tt = ui.NewTester(st.view, 1120, 4000) // the whole settings page fits
	h.click("设置")
	for _, s := range []string{"阻止外部设备主动连进来", "阻止不查网址直接连 IP", "阻止访问局域网", "阻止访问互联网", "5–120 秒"} {
		h.must(s)
	}
	if h.has("自定义 DNS 地址") {
		t.Fatal("custom DNS shown while the provider is not custom")
	}
	// out of range: refused before sending, value unchanged
	st.edits["prompt.timeout"] = "3"
	h.settle()
	h.click("保存")
	if got := normalize(mustSetting(t, st, "prompt.timeout").Value); got != 15 {
		t.Fatalf("timeout changed to %v", got)
	}
	st.edits["prompt.timeout"] = "40"
	h.settle()
	h.click("保存")
	h.settle()
	if s := mustSetting(t, st, "prompt.timeout"); normalize(s.Value) != 40 || !s.Changed {
		t.Fatalf("timeout not saved: %+v", s)
	}
	h.must("恢复默认")
	h.click("恢复默认")
	h.settle()
	if s := mustSetting(t, st, "prompt.timeout"); normalize(s.Value) != 15 || s.Changed {
		t.Fatalf("not reset: %+v", s)
	}
	// custom DNS: shown for "custom", a bad address is refused by the core
	st.setSetting("dns.provider", "custom")
	h.settle()
	h.must("自定义 DNS 地址")
	st.setSetting("dns.custom", "http://nope")
	h.settle()
	if v := mustSetting(t, st, "dns.custom").Value; v != "" {
		t.Fatalf("bad DNS address kept: %v", v)
	}
	st.setSetting("dns.custom", "dot://dns.example.com?bootstrap=1.2.3.4")
	h.settle()
	if v := mustSetting(t, st, "dns.custom").Value; v != "dot://dns.example.com?bootstrap=1.2.3.4" {
		t.Fatalf("good DNS address refused: %v", v)
	}
	st.setSetting("dns.provider", "cloudflare")
	h.settle()
	// the scope switches are offered per app
	if len(st.r.apps) == 0 {
		t.Fatal("no apps")
	}
	st.openApp(st.r.apps[0].ID)
	h.settle()
	h.must("只对这个应用")
	h.must("阻止访问局域网")
}

func mustSetting(t *testing.T, st *state, key string) apitypes.Setting {
	t.Helper()
	s, ok := st.setting(key)
	if !ok {
		t.Fatalf("no setting %s", key)
	}
	return s
}

func TestWelcome(t *testing.T) {
	h := newHarness(t, false)
	h.must("欢迎使用 Trafend")
	h.must("标准（推荐）")
	h.click("严格")
	if h.st.settingString("preset") != "strict" {
		t.Fatal("preset from welcome")
	}
	h.click("开启保护")
	if !h.st.prefs.Onboarded || h.st.route.page != "home" {
		t.Fatal("welcome did not finish")
	}
	h.settle()
	h.must("今日拦截")
}

// TestSnapshots writes PNGs of every page to $SNAP (skipped without it).
func TestSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("set SNAP=<dir>")
	}
	h := newHarness(t, true)
	st := h.st
	shot := func(name string) {
		h.settle()
		f, err := os.Create(filepath.Join(dir, "app-"+name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		png.Encode(f, h.tt.Image())
		f.Close()
	}
	for _, dark := range []bool{false, true} {
		h.tt.SetDark(dark)
		mode := map[bool]string{false: "light", true: "dark"}[dark]
		st.goTo(route{page: "home"})
		shot(mode + "-home")
		st.r.intercept, st.r.interceptWhy = "simulator", "admin"
		shot(mode + "-home-simulator")
		st.r.interceptWhy = "av:WinDivert 文件不见了：WinDivert64.sys"
		shot(mode + "-home-av")
		st.r.interceptWhy = "admin"
		st.r.status.LearningUntil = time.Now().Add(12 * time.Minute)
		st.r.intercept = "service"
		shot(mode + "-home-learning")
		st.r.status.LearningUntil = time.Time{}
		saved := st.r.apps
		st.r.apps = append([]apitypes.AppStats(nil), saved...)
		for i := range min(3, len(st.r.apps)) {
			st.r.apps[i].Learned, st.r.apps[i].State = true, apitypes.Allowed
		}
		shot(mode + "-home-learned")
		savedDNS := st.r.summary.DNS
		st.r.summary.DNS = apitypes.DNSSummary{Provider: "Cloudflare", Encrypted: true, Healthy: true, SelfCheck: "ok", Queries: 18342, Blocked: 2107}
		st.r.apps = nil
		savedPrompts := st.r.prompts
		st.r.prompts = nil
		for i := range st.r.flow.Dests {
			code := []string{"US", "JP", "CN", "SG", "DE", "HK", "IE", "NL"}[i%8]
			st.r.flow.Dests[i].CountryCode, st.r.flow.Dests[i].Country = code, code
		}
		shot(mode + "-home-dns")
		st.fl.hover = "a:" + firstFlowApp(st)
		shot(mode + "-home-flow-hover")
		st.fl.rng, st.fl.born = 1, nil
		st.loadFlow()
		shot(mode + "-home-flow-today")
		st.fl.t = 14.5
		shot(mode + "-home-flow-hour")
		st.fl.rng, st.fl.t, st.fl.born = 0, 24, nil
		st.loadFlow()
		st.fl.hover = ""
		st.r.summary.DNS.Encrypted, st.r.summary.DNS.Fallback = false, true
		shot(mode + "-home-dns-fallback")
		st.r.summary.DNS.Fallback = false
		shot(mode + "-home-dns-plain")
		st.r.summary.DNS = savedDNS
		savedPriv := st.r.privacy
		st.goTo(route{page: "privacy"})
		h.settle()
		time.Sleep(time.Second) // the real report arrives, then the sample replaces it
		h.settle()
		st.r.privacy = samplePrivacy()
		st.r.risk = sampleRisk()
		shot(mode + "-privacy")
		st.privOpen = map[string]bool{"beacon:x": true}
		h.tt.SetSize(1120, 2400)
		shot(mode + "-privacy-risk")
		h.tt.SetSize(1120, 760)
		st.privOpen = nil
		scanning := samplePrivacy()
		scanning.Running = true
		st.r.privacy, st.privScanAt = scanning, time.Now().Add(-2*time.Second)
		shot(mode + "-privacy-scanning")
		st.r.privacy, st.privScanAt = samplePrivacy(), time.Time{}
		st.privOpen = map[string]bool{"sw:x": true}
		shot(mode + "-privacy-evidence")
		st.privOpen = nil
		acked := samplePrivacy()
		acked.Findings[2].Acked = true
		st.r.privacy = acked
		shot(mode + "-privacy-acked")
		st.r.privacy = apitypes.PrivacyReport{At: time.Now().Add(-3 * time.Hour)}
		shot(mode + "-privacy-clean")
		st.r.privacy = samplePrivacy()
		st.goTo(route{page: "home"})
		h.settle()
		st.r.risk = sampleRisk()
		shot(mode + "-home-privacy")
		h.tt.SetSize(1120, 1400)
		shot(mode + "-home-risk")
		h.tt.SetSize(1120, 760)
		if len(st.r.apps) > 0 {
			id := st.r.apps[0].ID
			st.goTo(route{page: "app", appID: id})
			h.settle()
			st.r.behavior = sampleBehavior(id)
			h.tt.SetSize(1120, 1600)
			shot(mode + "-app-behavior")
			h.tt.SetSize(1120, 760)
		}
		st.openLog(allLogs())
		h.settle()
		for i := range st.r.logPage.Items {
			switch i {
			case 0:
				st.r.logPage.Items[i].Flags = []string{apitypes.FlagBeat, apitypes.FlagNew}
			case 2:
				st.r.logPage.Items[i].Flags = []string{apitypes.FlagUpload}
			case 3:
				st.r.logPage.Items[i].Flags = []string{apitypes.FlagNoDNS}
			}
		}
		if s := st.r.logPage.Stats; s != nil {
			s.Notable = 3
		}
		shot(mode + "-log-flags")
		st.simulate("agent")
		h.until(15*time.Second, func() bool { st.checkAgents(); h.settle(); return st.r.agentsSeen })
		st.goTo(route{page: "agents"})
		h.until(10*time.Second, func() bool { return len(st.r.agents) > 0 && len(st.r.agents[0].Places) >= 5 })
		h.tt.SetSize(1120, 1000)
		shot(mode + "-agents")
		h.tt.SetSize(1120, 760)
		st.r.risk = apitypes.RiskReport{}
		st.goTo(route{page: "home"})
		st.r.privacy = savedPriv
		st.r.prompts = savedPrompts
		st.r.apps = saved
		st.r.apps = saved
		st.r.status.Platform = "windivert"
		st.pauseOpen = true
		shot(mode + "-pause-gamemode")
		st.pauseOpen = false
		st.r.intercept = "simulator"
		st.navOpen = false
		shot(mode + "-home-rail")
		st.navOpen = true
		st.r.intercept, st.r.interceptWhy = "", ""
		pt := ui.NewTester(st.panelView, panelW, panelH)
		pt.SetDark(dark)
		pt.Advance(400 * time.Millisecond)
		pf, _ := os.Create(filepath.Join(dir, "app-"+mode+"-panel.png"))
		png.Encode(pf, pt.Image())
		pf.Close()
		// a developer tool's question carries a hint: the panel grows
		prompts := st.r.prompts
		now := time.Now()
		st.r.prompts = append([]apitypes.Prompt{{ID: "dev-snap", AppID: "dev:go", AppName: "Go", AppPath: `C:\Program Files\Go\bin\go.exe`,
			Domain: "proxy.golang.org", Created: now, Expires: now.Add(15 * time.Second)}}, prompts...)
		dt := ui.NewTester(st.panelView, panelW, st.panelHeight(st.r.prompts[0]))
		dt.SetDark(dark)
		dt.Advance(400 * time.Millisecond)
		if !slices.ContainsFunc(dt.Texts(), func(s string) bool { return strings.Contains(s, "打开开发者模式") }) {
			t.Errorf("dev panel has no dev-mode hint: %v", dt.Texts())
		}
		df, _ := os.Create(filepath.Join(dir, "app-"+mode+"-panel-dev.png"))
		png.Encode(df, dt.Image())
		df.Close()
		// an unsigned program in Downloads: a line of caution
		st.r.prompts = append([]apitypes.Prompt{{ID: "odd-snap", AppID: "odd", AppName: "setup", AppPath: `C:\Users\a\Downloads\setup.exe`,
			Caution: "没有数字签名，又是从下载或临时文件夹里运行的，不像正常安装的软件。不认识它就拒绝。",
			Created: now, Expires: now.Add(15 * time.Second)}}, prompts...)
		ct := ui.NewTester(st.panelView, panelW, st.panelHeight(st.r.prompts[0]))
		ct.SetDark(dark)
		ct.Advance(400 * time.Millisecond)
		cf, _ := os.Create(filepath.Join(dir, "app-"+mode+"-panel-caution.png"))
		png.Encode(cf, ct.Image())
		cf.Close()
		st.r.prompts = prompts
		st.goTo(route{page: "apps"})
		shot(mode + "-apps")
		if len(st.r.apps) > 0 {
			st.openApp(st.r.apps[0].ID)
			shot(mode + "-app")
		}
		q := allLogs()
		q.kind = 1
		st.openLog(q)
		shot(mode + "-log")
		if len(st.r.logPage.Items) > 0 {
			rec := st.r.logPage.Items[0]
			st.record, st.moreInfo = &rec, true
			shot(mode + "-record")
			st.record = nil
		}
		st.goTo(route{page: "settings"})
		shot(mode + "-settings")
	}
	// the whole settings page at once
	full := ui.NewTester(st.view, 1120, 3200)
	full.Advance(400 * time.Millisecond)
	ff, _ := os.Create(filepath.Join(dir, "app-settings-full.png"))
	png.Encode(ff, full.Image())
	ff.Close()
	h.st.prefs.Onboarded = false
	h.tt.SetDark(false)
	shot("light-welcome")
	fmt.Println("snapshots in", dir)
}

func TestIconMatching(t *testing.T) {
	installed := []string{"Google Chrome", "Microsoft Edge", "Word", "微信", "Calculator", "Zoom Workplace"}
	for name, want := range map[string]int{
		"Google Chrome": 0, "Microsoft Word": 2, "WeChat": 3, "zoom.us": 5,
		"Safari": -1, "curl": -1, "C": -1, "Spotify": -1,
	} {
		if got := matchApp(name, installed); got != want {
			t.Errorf("%s → %d, want %d", name, got, want)
		}
	}
	for path, want := range map[string]bool{
		"/usr/local/bin/curl": true, "/Applications/Safari.app/Contents/MacOS/Safari": false,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`: false, "/Users/me/Downloads/FreeVPNHelper": false,
	} {
		if isCommandLine(path) != want {
			t.Errorf("isCommandLine(%s) != %v", path, want)
		}
	}
}

func TestTrayApproval(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	if len(st.r.prompts) == 0 {
		t.Fatal("no prompts")
	}
	items := st.trayPrompts()
	if len(items) == 0 || len(items) > trayMaxPrompts+1 {
		t.Fatalf("%d tray items for %d prompts", len(items), len(st.r.prompts))
	}
	p := st.r.prompts[0]
	first := items[0]
	if !strings.HasPrefix(first.Label, p.AppName) || len(first.Submenu) != 5 {
		t.Fatalf("item %q with %d choices", first.Label, len(first.Submenu))
	}
	first.Submenu[1].Click(first.Submenu[1], nil) // 拒绝，以后都拒绝
	h.settle()
	for _, q := range st.r.prompts {
		if q.ID == p.ID {
			t.Fatal("prompt still pending after answering from the tray")
		}
	}
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == p.AppID && a.State != apitypes.Denied {
			t.Fatalf("%s is %s after denying from the tray", a.Name, a.State)
		}
	}
}

func TestQuietTimeHoldsThePanel(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	if _, ok := st.currentPrompt(); !ok {
		t.Fatal("no prompt")
	}
	st.quietTest = "fullscreen"
	if st.quiet() != "fullscreen" {
		t.Fatal("quiet override")
	}
	st.quietTest = ""
}

func TestBlockSiteFromAppPage(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	if len(apps) == 0 {
		t.Fatal("no apps")
	}
	a := apps[0]
	st.r.detail = apitypes.AppDetail{AppStats: a}
	st.blockSite(a.ID, "games.example.com", true)
	h.settle()
	if !slices.Contains(st.r.detail.BlockedSites, "games.example.com") {
		t.Fatalf("not blocked: %v", st.r.detail.BlockedSites)
	}
	st.blockSite(a.ID, "games.example.com", false)
	h.settle()
	if len(st.r.detail.BlockedSites) != 0 {
		t.Fatalf("not unblocked: %v", st.r.detail.BlockedSites)
	}
	if !isBrowser(apitypes.App{Name: "Google Chrome"}) || isBrowser(apitypes.App{Name: "Windows Search", Path: `C:\x\SearchHost.exe`}) {
		t.Fatal("browser detection")
	}
}

func firstFlowApp(st *state) string {
	if len(st.r.flow.Apps) == 0 {
		return ""
	}
	return st.r.flow.Apps[0].Key
}

func sampleRisk() apitypes.RiskReport {
	mb := float64(1 << 20)
	return apitypes.RiskReport{Updated: time.Now(), Days: 9, Findings: []apitypes.RiskFinding{
		{ID: "beacon:x", Kind: "beacon", Level: "notice", AppID: "x", AppName: "helper.exe", Path: `C:\Users\a\AppData\Roaming\x\helper.exe`,
			Title: "每 5 分钟往同一个地址发一次数据", Detail: "report.example-cdn.net · 过去 24 小时 288 次",
			Evidence: []string{"没有数字签名", "深夜也在上传：92 MB", "上传 310 MB，下载 2 MB"}, Chart: "beats",
			Advice: "很多软件会定时检查更新、同步状态，这本身正常。认识它就点「没问题」；不认识，可以关掉它的联网，看看有没有东西坏掉。",
			Since:  time.Now().Add(-3 * time.Hour)},
		{ID: "upload:s", Kind: "upload", Level: "notice", AppID: "s", AppName: "Snipaste", Title: "今天上传了 1.2 GB", Detail: "平时一天约 20 MB",
			Chart: "series", Series: []float64{18 * mb, 22 * mb, 0, 25 * mb, 19 * mb, 21 * mb, 1200 * mb},
			Advice: "如果你今天用它备份、同步或者传了大文件，这很正常。没有的话，看看它最近连了哪里。"},
		{ID: "newplaces:w", Kind: "newplaces", Level: "info", AppID: "w", AppName: "WeChat", Title: "今天连了 14 个以前没去过的地方",
			Detail: "平时一天连 6 个地方", Evidence: []string{"a.example.net", "b.example.org"}},
		{ID: "nodns:w", Kind: "nodns", Level: "info", AppID: "w", AppName: "WeChat", Title: "今天有 9 次绕过系统 DNS 直接联网", Acked: true},
	}}
}

func sampleBehavior(id string) apitypes.AppBehavior {
	r := sampleRisk()
	f := r.Findings[1]
	f.AppID = id
	return apitypes.AppBehavior{AppID: id, Days: 9, DailyOut: []int64{18 << 20, 22 << 20, 0, 25 << 20, 19 << 20, 21 << 20, 1200 << 20},
		TypicalOut: 20 << 20, Places: 6, PlacesToday: 9, NewPlaces: []string{"a.example.net", "b.example.org", "c.example.com", "d.example.io"},
		BeatGap: 5 * time.Minute, BeatDest: "report.example-cdn.net", Findings: []apitypes.RiskFinding{f}}
}

func samplePrivacy() apitypes.PrivacyReport {
	return apitypes.PrivacyReport{At: time.Now().Add(-5 * time.Minute), Findings: []apitypes.PrivacyFinding{
		{ID: "sw:x", Group: "monitor", Level: "alert", Kind: "终端管控", Title: "深信服 EDR / aES · 深信服 Sangfor", Running: true,
			Sees:     "运行的程序、文件、网络连接；管理员可以远程查看、安装或删除软件",
			Evidence: []string{"系统服务「Sangfor EDR Agent」正在运行", "数字签名：Sangfor Technologies Inc."},
			Path:     `C:\Program Files\Sangfor\EDR\agent\bin\edr_agent.exe`,
			Advice:   "公司电脑上可能是公司按规定装的：先问问 IT。"},
		{ID: "https", Group: "https", Level: "alert", Kind: "HTTPS 解密", Title: "你的 HTTPS 连接正在被「Sangfor AC Root CA」解密",
			Sees: "你访问的网站和其中的内容", Evidence: []string{"连 www.baidu.com 时，证书由「Sangfor AC Root CA」签发，不是公共证书机构"}},
		{ID: "sw:r", Group: "remote", Level: "warn", Kind: "远程控制", Title: "RustDesk", Running: true, Sees: "别人可以远程看到你的屏幕并操作这台电脑",
			Evidence: []string{"正在运行：RustDesk.exe"}, Advice: "你自己装来用的就没关系。"},
	}, Checks: []apitypes.PrivacyCheck{{Group: "behavior", Text: "看了 42 个应用过去 24 小时的网络行为：上传量、深夜活动、定时上报"}}}
}

func TestPrivacyPromptRedacts(t *testing.T) {
	home, _ := os.UserHomeDir()
	host, _ := os.Hostname()
	r := samplePrivacy()
	r.Findings[0].Path = filepath.Join(home, `AppData\Roaming\x\agent.exe`)
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, "已登记到 Microsoft Intune（someone@corp.example.com）",
		"每隔约 5 分钟准时连一次 203.0.113.9", "电脑名 "+host, "内网 192.168.1.20")
	s := privacyPrompt(r)
	for _, leak := range []string{home, "someone@corp.example.com", "203.0.113.9", "192.168.1.20", host} {
		if leak != "" && strings.Contains(strings.ToLower(s), strings.ToLower(leak)) {
			t.Errorf("report leaks %q:\n%s", leak, s)
		}
	}
	for _, want := range []string{"%USERPROFILE%", "<邮箱>", "203.0.x.x", "<内网IP>", "深信服"} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestWeeklyText(t *testing.T) {
	s := weeklyText(&apitypes.LogStats{Blocked: 1234, Reasons: []apitypes.LogCount{{Key: apitypes.ListAds, Count: 900}, {Key: apitypes.ListMalware, Count: 2}},
		TopApps: []apitypes.LogCount{{Key: "c", Name: "Chrome", Count: 700}}},
		&apitypes.LogStats{TopApps: []apitypes.LogCount{{Key: "w", Name: "微信", Count: 3210}}})
	want := "过去 7 天拦下 1,234 次，其中广告和追踪 900 次、恶意网站 2 次。被拦最多的是 Chrome（700 次）。最爱联网的是 微信，连了 3,210 次。"
	if s != want {
		t.Errorf("got  %s\nwant %s", s, want)
	}
	if weeklyText(nil, nil) != "" {
		t.Error("nothing to tell")
	}
}

// TestAgentsPage: an agent's odd place is an alert until the user says
// it is fine; its model API, its own reports (one click from stopped) and
// its project show; the project opens the log on what happened there.
func TestAgentsPage(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	st.simulate("agent")
	h.until(15*time.Second, func() bool { st.checkAgents(); h.settle(); return st.r.agentsSeen })
	if !st.r.agentsSeen {
		t.Fatal("no agent session")
	}
	h.must("智能体网控")
	st.goTo(route{page: "agents"})
	h.until(10*time.Second, func() bool { return len(st.r.agents) > 0 && len(st.r.agents[0].Places) >= 5 })
	h.tt.SetSize(1120, 1400)
	h.settle()
	for _, s := range []string{"有 1 件事值得看一眼", "paste.example.net", "代码和对话发去了哪", "api.anthropic.com", "官方",
		"智能体自己的上报", "http-intake.logs.us5.datadoghq.com", "在哪里用过", "shop"} {
		h.must(s)
	}
	h.click("这是正常的")
	h.settle()
	if !slices.Contains(st.prefs.AgentOK, "other|claude|paste.example.net") {
		t.Fatalf("not remembered: %v", st.prefs.AgentOK)
	}
	h.must("都正常")
	h.click("不让它发")
	h.until(5*time.Second, func() bool { h.settle(); return h.has("恢复") })
	h.must("恢复")
	h.click("shop")
	h.settle()
	if st.route.page != "log" || st.lq.agentDir == "" {
		t.Fatalf("log not opened for the project: %+v", st.lq)
	}
	h.until(5*time.Second, func() bool { return st.r.logPage.Total >= 7 })
	if st.r.logPage.Total != 7 {
		t.Errorf("project log: %d records", st.r.logPage.Total)
	}
}
