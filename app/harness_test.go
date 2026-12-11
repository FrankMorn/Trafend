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
			Title: "每 5 分钟往同一个地址发一次数据", Detail: "report.example-cdn.net · 过去 24 小时 288 次",
			Evidence: []string{"没有数字签名", "深夜也在上传：92 MB", "上传 310 MB，下载 2 MB"}, Chart: "hours", Series: []float64{12, 12, 12, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 11, 12, 12, 12, 12, 12, 12},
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
