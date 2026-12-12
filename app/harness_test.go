package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/engine"
	"trafend.local/core/pkg/l10n"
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
	return newHarnessWith(t, onboarded, nil)
}

// newHarnessWith simulates apps in place of the default ones, when given.
func newHarnessWith(t *testing.T, onboarded bool, apps []engine.SimApp) *harness {
	t.Helper()
	dir := t.TempDir()
	ic := engine.SimulatorN(2*time.Millisecond, 400)
	if apps != nil {
		ic = engine.SimulatorWith(2*time.Millisecond, 400, apps)
	}
	e, err := engine.New(engine.Options{DataDir: dir, NoDownload: true, NoNetwork: true, NoUpstream: true,
		Interceptor: ic})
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
			Title: l10n.Tf("每 %s往同一个地址发一次数据", l10n.Tn(5, "%d 分钟", 5)), Detail: l10n.Tf("%s · 过去 24 小时 %d 次", "report.example-cdn.net", 288),
			Evidence: []string{l10n.T("没有数字签名"), l10n.Tf("深夜 0–6 点还上传了 %s", "92 MB"), l10n.Tf("这些连接过去 24 小时上传 %s，下载 %s", "310 MB", "2 MB")}, Chart: "hours", Series: []float64{12, 12, 12, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 11, 12, 12, 12, 12, 12, 12},
			Advice: l10n.T("很多软件会定时检查更新、同步状态，这本身正常。认识它就点「没问题」；不认识，可以关掉它的联网，看看有没有东西坏掉。"),
			Since:  time.Now().Add(-3 * time.Hour)},
		{ID: "upload:s", Kind: "upload", Level: "notice", AppID: "s", AppName: "Snipaste", Title: l10n.Tf("今天上传了 %s", "1.2 GB"), Detail: l10n.Tf("平时一天约 %s", "20 MB"),
			Chart: "series", Series: []float64{18 * mb, 22 * mb, 0, 25 * mb, 19 * mb, 21 * mb, 1200 * mb},
			Advice: l10n.T("如果你今天用它备份、同步或者传了大文件，这很正常。没有的话，看看它最近连了哪里。")},
		{ID: "newplaces:w", Kind: "newplaces", Level: "info", AppID: "w", AppName: "WeChat", Title: l10n.Tn(14, "今天连了 %d 个以前没去过的地方", 14),
			Detail: l10n.Tn(6, "平时一天连 %d 个地方", 6), Evidence: []string{"a.example.net", "b.example.org"}},
		{ID: "nodns:w", Kind: "nodns", Level: "info", AppID: "w", AppName: "WeChat", Title: l10n.Tn(9, "今天有 %d 次绕过系统 DNS 直接联网", 9), Acked: true},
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
		{ID: "sw:x", Group: "monitor", Level: "alert", Kind: l10n.T("终端管控"), Title: l10n.T("深信服 EDR / aES") + " · " + l10n.T("深信服 Sangfor"), Running: true,
			Sees:     l10n.T("运行的程序、文件、网络连接；管理员可以远程查看、安装或删除软件"),
			Evidence: []string{l10n.Tf("系统服务「%s」正在运行", "Sangfor EDR Agent"), l10n.Tf("数字签名：%s", "Sangfor Technologies Inc.")},
			Path:     `C:\Program Files\Sangfor\EDR\agent\bin\edr_agent.exe`,
			Advice:   l10n.T("公司电脑上可能是公司按规定装的：先问问 IT。个人电脑上出现，而你不记得装过，可以在「设置 → 应用」里卸载；卸不掉，多半有管理员权限在保护它。在 Trafend 里关掉它的联网能拦住上报，但它可能会把「连不上」报告给管理员。")},
		{ID: "https", Group: "https", Level: "alert", Kind: l10n.T("HTTPS 解密"), Title: l10n.Tf("你的 HTTPS 连接正在被「%s」解密", "Sangfor AC Root CA"),
			Sees: l10n.T("你访问的网站和其中的内容：搜索、聊天、表单里填的东西，加密的网页也看得到"), Evidence: []string{l10n.Tf("连 %s 时，证书由「%s」签发，不是公共证书机构", "www.baidu.com", "Sangfor AC Root CA")}},
		{ID: "sw:r", Group: "remote", Level: "warn", Kind: l10n.T("远程控制"), Title: "RustDesk", Running: true, Sees: l10n.T("别人可以远程看到你的屏幕并操作这台电脑"),
			Evidence: []string{l10n.Tf("正在运行：%s", "RustDesk.exe")}, Advice: l10n.T("你自己装来用的就没关系。不记得装过，或者设了「无人值守 / 免密码访问」，别人就能随时连进来：卸载它，或关掉无人值守访问。")},
	}, Checks: []apitypes.PrivacyCheck{{Group: "behavior", Text: l10n.T("持续留意各个应用的联网行为：定时上报、上传突增、陌生去处、可疑的 DNS 查询（每 15 分钟看一次）")}}}
}
