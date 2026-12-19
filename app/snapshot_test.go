package main

import (
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// TestSnapshots writes PNGs of every page to $SNAP (skipped without it).
func TestSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("set SNAP=<dir>")
	}
	if lang := os.Getenv("README_LANG"); lang != "" {
		l10n.SetLang(lang)
		defer l10n.SetLang(l10n.Chinese)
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
		st.r.exposure = sampleExposure()
		h.tt.SetSize(1120, 1700)
		shot(mode + "-privacy-exposure")
		st.privOpen = map[string]bool{"exposure:ports": true, "grp:exposure": true}
		shot(mode + "-privacy-exposure-all")
		st.privOpen = nil
		calm := sampleExposure()
		calm.Ports, calm.Findings = calm.Ports[3:], calm.Findings[1:]
		calm.Router = apitypes.RouterInfo{At: time.Now(), State: "noupnp"}
		st.r.exposure = calm
		shot(mode + "-privacy-exposure-noupnp")
		st.r.exposure = apitypes.ExposureReport{}
		h.tt.SetSize(1120, 760)
		st.privOpen = map[string]bool{"beacon:x": true}
		beat := &apitypes.LogPage{Total: 2780}
		for i := range 8 {
			beat.Items = append(beat.Items, apitypes.Connection{ID: int64(100 - i), AppID: "x", Domain: "t.example-metrics.net",
				Start: time.Now().Add(-time.Duration(i*300+i%2) * time.Second), BytesOut: 1840 + int64(i*7), BytesIn: 320})
		}
		st.riskConns = map[string]*apitypes.LogPage{"beacon:x": beat}
		h.tt.SetSize(1120, 2400)
		shot(mode + "-privacy-risk")
		st.r.risk, st.privOpen = samplePersist(), map[string]bool{"persist:run:x:1": true}
		shot(mode + "-privacy-persist")
		st.r.risk = sampleRisk()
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
		// 摄像头与麦克风 and 遥测: detected, then all blocked
		savedRisk := st.r.risk
		st.r.risk = apitypes.RiskReport{Updated: time.Now(), Findings: []apitypes.RiskFinding{captureFinding()}}
		st.r.capaccess, st.r.telemetry = sampleCapAccess(), sampleTelemetry(false)
		h.tt.SetSize(1120, 2600)
		shot(mode + "-privacy-extras")
		st.r.telemetry = sampleTelemetry(true)
		shot(mode + "-privacy-extras-blocked")
		h.tt.SetSize(1120, 760)
		st.r.risk = savedRisk
		st.goTo(route{page: "settings"})
		h.settle()
		st.r.telemetry, st.px.telOpen = sampleTelemetry(true), true
		h.tt.SetSize(1120, 1400)
		shot(mode + "-settings-telemetry")
		h.tt.SetSize(1120, 760)
		st.px.telOpen = false
		st.goTo(route{page: "privacy"})
		h.settle()
		st.r.privacy = samplePrivacy()
		st.goTo(route{page: "home"})
		h.settle()
		st.r.risk = sampleRisk()
		shot(mode + "-home-privacy")
		h.tt.SetSize(1120, 1400)
		shot(mode + "-home-risk")
		h.tt.SetSize(1120, 760)
		st.r.netenv = sampleNetEnv()
		shot(mode + "-home-network")
		st.goTo(route{page: "privacy"})
		h.settle()
		st.r.netenv, st.r.risk = sampleHomeEnv(), sampleNetRisk()
		h.tt.SetSize(1120, 3400)
		shot(mode + "-privacy-network")
		env := sampleHomeEnv()
		env.Proxy, env.Hosts = "203.0.113.9:3128", 2
		st.r.netenv, st.r.risk = env, sampleHijack()
		h.tt.SetSize(1120, 1400)
		shot(mode + "-privacy-hijack")
		h.tt.SetSize(1120, 3400)
		st.r.netenv, st.r.risk = sampleNetEnv(), sampleRisk()
		st.privOpen = map[string]bool{"net:devices": true, "grp:lan": true, "grp:telemetry": true}
		shot(mode + "-privacy-network-public")
		st.privOpen = nil
		st.r.netenv = apitypes.NetEnv{}
		shot(mode + "-privacy-nonetwork")
		h.tt.SetSize(1120, 760)
		st.r.risk = sampleRisk()
		st.goTo(route{page: "home"})
		h.settle()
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
		// 网络诊断: all good, DNS failing, an app asked about is blocked
		st.goTo(route{page: "diagnose"})
		h.tt.SetSize(1120, 1100)
		for _, k := range []string{"good", "dns", "blocked"} {
			st.dg.busy, st.dg.open, st.dg.app = false, nil, ""
			if k == "blocked" {
				st.dg.app = "wechat"
			}
			st.dg.report = sampleDiag(k)
			shot(mode + "-diagnose-" + k)
		}
		st.dg.app = ""
		h.tt.SetSize(1120, 760)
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
		st.r.status.Platform = "wfp"
		st.pauseOpen = true
		shot(mode + "-pause-gamemode")
		st.pauseOpen = false
		st.r.intercept = "simulator"
		st.navOpen = false
		shot(mode + "-home-rail")
		st.navOpen = true
		if goruntime.GOOS == "darwin" {
			// the system extension guide, before and during
			st.r.sysextID = "app.example.extension"
			shot(mode + "-home-sysext")
			st.r.sysextStep = "approval"
			shot(mode + "-home-sysext-approval")
			st.r.sysextStep = "configuring"
			shot(mode + "-home-sysext-configuring")
			st.r.sysextID, st.r.sysextStep = "", ""
		}
		st.r.intercept, st.r.interceptWhy = "", ""
		// the harness's questions have timed out by now: ask the first again
		st.r.prompts[0].Expired, st.r.prompts[0].Created, st.r.prompts[0].Expires = false, time.Now(), time.Now().Add(15*time.Second)
		pt := ui.NewTester(st.panelView, panelWidth(), st.panelHeight(st.r.prompts[0]))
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
		dt := ui.NewTester(st.panelView, panelWidth(), st.panelHeight(st.r.prompts[0]))
		dt.SetDark(dark)
		dt.Advance(400 * time.Millisecond)
		if !slices.ContainsFunc(dt.Texts(), func(s string) bool {
			return strings.Contains(s, l10n.T("打开开发者模式，减少开发工具的询问"))
		}) {
			t.Errorf("dev panel has no dev-mode hint: %v", dt.Texts())
		}
		df, _ := os.Create(filepath.Join(dir, "app-"+mode+"-panel-dev.png"))
		png.Encode(df, dt.Image())
		df.Close()
		// a nightly job's question that ran out while nobody was there
		st.r.prompts = []apitypes.Prompt{{ID: "night-snap", AppID: "dev:python:/users/a/btlab", AppName: "Python · btlab",
			AppPath: "/Users/a/.local/share/uv/python/cpython-3.14.7-macos-aarch64-none/bin/python3.14", Domain: "fapi.binance.com",
			Cmdline: "/Users/a/btlab/.venv/bin/python /Users/a/btlab/.venv/bin/btlab watch --every 30", StartedBy: "launchd",
			Created: now.Add(-time.Hour), Expires: now.Add(-time.Hour + 15*time.Second), Expired: true}}
		st.missed = map[string]bool{"night-snap": true}
		nt := ui.NewTester(st.panelView, panelWidth(), st.panelHeight(st.r.prompts[0]))
		nt.SetDark(dark)
		nt.Advance(400 * time.Millisecond)
		nf, _ := os.Create(filepath.Join(dir, "app-"+mode+"-panel-missed.png"))
		png.Encode(nf, nt.Image())
		nf.Close()
		st.missed = nil
		// an unsigned program in Downloads: a line of caution
		st.r.prompts = append([]apitypes.Prompt{{ID: "odd-snap", AppID: "odd", AppName: "setup", AppPath: `C:\Users\a\Downloads\setup.exe`,
			Caution: "没有数字签名，又从下载或临时文件夹运行，不像正常安装的软件。不认识就拒绝。",
			Created: now, Expires: now.Add(15 * time.Second)}}, prompts...)
		ct := ui.NewTester(st.panelView, panelWidth(), st.panelHeight(st.r.prompts[0]))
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
	// macOS: the welcome page's setup screen at each step, and failed
	st.r.sysextID, st.setup.on = "app.example.extension", true
	for _, dark := range []bool{false, true} {
		h.tt.SetDark(dark)
		mode := map[bool]string{false: "light", true: "dark"}[dark]
		for _, k := range []struct{ step, err, failed string }{
			{"approval", "", ""}, {"configuring", "", ""}, {"waiting", "", ""}, {"restarting", "", ""},
			{"", "你没有允许 Trafend 过滤网络内容。再试一次，在弹出的对话框里点「允许」。", "configuring"},
			{"", "请先把 Trafend 拖进「应用程序」文件夹，从那里打开，再开启。", "approval"},
		} {
			st.r.sysextStep, st.r.sysextErr, st.setup.failed = k.step, l10n.T(k.err), k.failed
			name := k.step
			if name == "" {
				name = "failed-" + k.failed
			}
			shot(mode + "-welcome-setup-" + name)
		}
		// back at launch after a quit midway, and macOS wanting a restart
		st.r.sysextStep, st.r.sysextErr, st.setup.failed, st.setup.resumed = "configuring", "", "", true
		shot(mode + "-welcome-setup-resumed")
		st.r.sysextStep, st.setup.failed, st.setup.reboot, st.setup.resumed = "", "approval", true, false
		st.r.sysextErr = l10n.T("macOS 要在重启后才能装好 Trafend 的系统扩展。请重启 Mac，之后打开 Trafend，它会从这里继续。")
		shot(mode + "-welcome-setup-reboot")
		st.setup.reboot = false
	}
	st.r.sysextID, st.r.sysextStep, st.r.sysextErr, st.setup = "", "", "", setupUI{}
	fmt.Println("snapshots in", dir)
}
