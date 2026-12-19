package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"trafend.local/core/pkg/apitypes"
)

func TestPagesAgainstCore(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.must("今日拦截地址")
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
	h.click("这次允许")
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
			if a.State != apitypes.Undecided { // 这次允许: no lasting rule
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

	// 今日拦截地址 → log filtered to blocked; the same counts as the summary
	st.loadSummary()
	st.loadFlow()
	h.settle()
	blocked := st.r.summary.BlockedToday
	h.click("今日拦截地址")
	if st.route.page != "log" || st.lq.kind != 1 {
		t.Fatalf("drill-down to log: %+v %+v", st.route, st.lq)
	}
	h.settle()
	if got := st.r.logPage.Total; got < blocked {
		t.Fatalf("log total %d < summary blocked %d", got, blocked)
	}
	if s := st.r.logPage.Stats; s == nil || s.BlockedSites < st.r.summary.BlockedSitesToday || s.BlockedSites > s.Blocked {
		t.Fatalf("blocked sites: log %+v, summary %d", s, st.r.summary.BlockedSitesToday)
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
	h.click("查看应用")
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
	h.must("全部应用")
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
	h.must("DNS 服务商")
	h.must("高级")
	h.click("宽松")
	h.settle()
	if st.settingString("preset") != "relaxed" || st.settingBool("lists.ads") {
		t.Fatalf("preset not applied: %s ads=%v", st.settingString("preset"), st.settingBool("lists.ads"))
	}
	// the switch itself: its label's text is also the field's, which does
	// not toggle it
	h.tt.SetSize(1120, 1200) // the lists are below the fold since the language row came
	h.settle()
	sw, ok := h.tt.AccessByRole(ui.RoleSwitch, "拦截成人内容")
	if !ok {
		t.Fatal("no adult switch")
	}
	h.tt.ClickAt(sw.Bounds.X+sw.Bounds.W/2, sw.Bounds.Y+sw.Bounds.H/2)
	h.settle()
	h.tt.SetSize(1120, 760)
	if !st.settingBool("lists.adult") {
		t.Fatal("adult switch not applied")
	}

	// pause and resume from home
	h.click("概览")
	h.click("保护开关") // off: asks for how long
	h.click("15 分钟")
	if !st.r.status.Paused {
		t.Fatal("not paused")
	}
	h.must("保护已暂停")
	h.click("保护开关") // on again
	if st.r.status.Paused {
		t.Fatal("not resumed")
	}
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
	h.must("今日拦截地址")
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
	want := "过去 7 天拦截 1,234 次，其中广告和追踪 900 次、恶意网站 2 次。被拦截最多：Chrome（700 次）。联网最多：微信（3,210 次）。"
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
	for _, s := range []string{"有 1 项活动需要确认", "paste.example.net", "代码和对话的去向", "api.anthropic.com", "官方",
		"智能体自身的上报", "http-intake.logs.us5.datadoghq.com", "使用位置", "shop"} {
		h.must(s)
	}
	h.click("标记为正常")
	h.settle()
	if !slices.Contains(st.prefs.AgentOK, "other|claude|paste.example.net") {
		t.Fatalf("not remembered: %v", st.prefs.AgentOK)
	}
	h.must("一切正常")
	h.click("阻止发送")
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
