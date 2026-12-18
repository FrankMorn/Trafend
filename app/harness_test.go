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
			Title: "每 5 分钟向同一地址发送数据", Detail: "report.example-cdn.net · 24 小时内 288 次",
			Evidence: []string{"无数字签名", "深夜 0–6 点上传 92 MB", "上传 310 MB，下载 2 MB"}, Chart: "hours", Series: []float64{12, 12, 12, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 11, 12, 12, 12, 12, 12, 12},
			Advice: "常见于检查更新或同步数据。如不熟悉此应用，请先核实来源，再决定是否限制联网。",
			Since:  time.Now().Add(-3 * time.Hour)},
		{ID: "upload:s", Kind: "upload", Level: "notice", AppID: "s", AppName: "Snipaste", Title: "今日上传 1.2 GB", Detail: "平时每天约 20 MB",
			Chart: "series", Series: []float64{18 * mb, 22 * mb, 0, 25 * mb, 19 * mb, 21 * mb, 1200 * mb},
			Advice: "如今天用它备份、同步或传输大文件，属正常情况；否则请查看它最近连接的地址。"},
		{ID: "newplaces:w", Kind: "newplaces", Level: "info", AppID: "w", AppName: "WeChat", Title: "今日连接了 14 个新去向",
			Detail: "平时每天 6 个", Evidence: []string{"a.example.net", "b.example.org"}},
		{ID: "brute:203.0.113.66:3389", Kind: "brute", Level: "notice", Domain: "203.0.113.66",
			Title: "有人在反复尝试登录本机的远程桌面", Detail: "互联网地址 203.0.113.66（荷兰） · 10 分钟内 48 次",
			Evidence: []string{"来源：互联网地址 203.0.113.66（荷兰）", "时间：14:02–14:09", "端口：3389（远程桌面）"},
			Advice:   "可能是在猜密码。请确认该服务使用强密码，不用时关闭它，并在路由器中关闭不需要的端口转发（含 UPnP）。"},
		{ID: "script:ps", Kind: "script", Level: "notice", AppID: "ps", AppName: "Windows PowerShell",
			Title: "由 WINWORD 启动的 Windows PowerShell 连接了外部网站", Detail: "cdn.example-files.net · 24 小时内 2 次",
			Evidence: []string{"启动它的程序：WINWORD", "命令行：powershell -w hidden -enc SQBFAFgA…"},
			Advice:   "这类系统工具能直接下载并运行代码，常被恶意文档、网页和木马利用。如果是你或已知软件在运行脚本，可确认正常；否则建议拒绝它联网并查杀病毒。"},
		{ID: "nodns:w", Kind: "nodns", Level: "info", AppID: "w", AppName: "WeChat", Title: "今日 9 次绕过系统 DNS 联网", Acked: true},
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
			Sees:     "运行的程序、文件、网络连接；管理员可远程查看、安装或删除软件",
			Evidence: []string{"系统服务「Sangfor EDR Agent」正在运行", "数字签名：Sangfor Technologies Inc."},
			Path:     `C:\Program Files\Sangfor\EDR\agent\bin\edr_agent.exe`,
			Advice:   "公司电脑上通常属于合规安装，有疑问请咨询 IT。"},
		{ID: "https", Group: "https", Level: "alert", Kind: "HTTPS 解密", Title: "HTTPS 连接正被「Sangfor AC Root CA」解密",
			Sees: "访问的网站及内容，包括搜索、聊天和表单", Evidence: []string{"www.baidu.com 的证书由「Sangfor AC Root CA」签发，非公共证书机构"}},
		{ID: "sw:r", Group: "remote", Level: "warn", Kind: "远程控制", Title: "RustDesk", Running: true, Sees: "他人可远程查看屏幕并操作这台电脑",
			Evidence: []string{"正在运行：RustDesk.exe"}, Advice: "自行安装使用的无需处理。"},
	}, Checks: []apitypes.PrivacyCheck{{Group: "behavior", Text: "已分析 42 个应用近 24 小时的联网行为：上传量、深夜活动、定时上报"}}}
}

// sampleCapAccess: a call going on, a recorder in Downloads, a Store app.
func sampleCapAccess() apitypes.CapReport {
	now := time.Now()
	return apitypes.CapReport{At: now, Supported: true, Apps: []apitypes.CapApp{
		{Name: "腾讯会议", Path: `C:\Program Files\Tencent\WeMeet\wemeetapp.exe`, AppID: "wemeet", Last: now.Add(-20 * time.Minute),
			Uses: []apitypes.CapUse{{Cap: "webcam", Start: now.Add(-20 * time.Minute), Active: true}, {Cap: "microphone", Start: now.Add(-20 * time.Minute), Active: true}}},
		{Name: "rec", Path: `C:\Users\a\Downloads\rec.exe`, Unsigned: true, Last: now.Add(-26 * time.Hour),
			Uses: []apitypes.CapUse{{Cap: "microphone", Start: now.Add(-27 * time.Hour), Stop: now.Add(-26 * time.Hour)}}},
		{Name: "Microsoft Edge", Path: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, AppID: "edge", Last: now.Add(-3 * time.Hour),
			Uses: []apitypes.CapUse{{Cap: "microphone", Start: now.Add(-4 * time.Hour), Stop: now.Add(-3 * time.Hour)}, {Cap: "location", Start: now.Add(-5 * time.Hour), Stop: now.Add(-5 * time.Hour)}}},
		{Name: "WindowsMaps", Package: "Microsoft.WindowsMaps_8wekyb3d8bbwe", Last: now.Add(-50 * time.Hour),
			Uses: []apitypes.CapUse{{Cap: "location", Start: now.Add(-50 * time.Hour), Stop: now.Add(-50 * time.Hour)}}},
	}}
}

// captureFinding is the camera and microphone group's finding.
func captureFinding() apitypes.RiskFinding {
	return apitypes.RiskFinding{ID: "capture:origin:rec", Kind: "capture", Level: "notice", AppName: "rec", Path: `C:\Users\a\Downloads\rec.exe`,
		Title: "从下载文件夹运行的无签名程序使用过麦克风", Detail: "rec · 最近一次 12 月 17 日 10:20",
		Evidence: []string{`程序：C:\Users\a\Downloads\rec.exe`},
		Advice:   "正规软件通常带有数字签名并安装在程序目录。如不认识此程序，请在「设置 → 隐私和安全性」中关闭它的麦克风权限，拒绝它联网并查杀病毒。"}
}

// sampleTelemetry: Windows, Office and NVIDIA reporting; a guess. With
// blocked, every vendor is on.
func sampleTelemetry(blocked bool) apitypes.TelemetryReport {
	now := time.Now()
	r := apitypes.TelemetryReport{At: now, Conns: 1630, Vendors: []apitypes.TelemetryVendor{
		{ID: "microsoft", Name: "Microsoft", Note: "Windows、Office、Edge 等的诊断数据与错误报告", Domains: 6, Detected: true},
		{ID: "nvidia", Name: "NVIDIA", Note: "显卡驱动与 GeForce Experience / NVIDIA App 的使用统计", Domains: 3, Detected: true},
		{ID: "mozilla", Name: "Mozilla", Note: "Firefox 与 Thunderbird 的遥测", Domains: 1},
		{ID: "tencent", Name: "腾讯", Note: "腾讯灯塔（Beacon）统计 SDK 的上报", Domains: 1},
	}, Apps: []apitypes.TelemetryApp{
		{AppID: "svchost", AppName: "Windows 遥测服务", Path: `C:\Windows\System32\svchost.exe`, Vendor: "microsoft", VendorName: "Microsoft",
			Domains: []string{"v10.events.data.microsoft.com", "v20.events.data.microsoft.com", "umwatsonc.events.data.microsoft.com"}, Conns: 1204, Out: 38 << 20, Last: now.Add(-4 * time.Minute)},
		{AppID: "word", AppName: "Microsoft Word", Vendor: "microsoft", VendorName: "Microsoft",
			Domains: []string{"self.events.data.microsoft.com"}, Conns: 318, Out: 6 << 20, Last: now.Add(-2 * time.Hour)},
		{AppID: "nv", AppName: "NVIDIA Container", Vendor: "nvidia", VendorName: "NVIDIA",
			Domains: []string{"telemetry.gfe.nvidia.com"}, Conns: 108, Out: 900 << 10, Last: now.Add(-30 * time.Minute)},
	}, Guesses: []apitypes.TelemetryGuess{{AppID: "x", AppName: "SomeTool", Host: "metrics.sometool.example", Conns: 42, Out: 80 << 10}}}
	if blocked {
		for i := range r.Vendors[:2] {
			r.Vendors[i].On = true
		}
		for i := range r.Apps {
			r.Apps[i].Blocked = true
			r.Apps[i].BlockedToday = []int{96, 21, 9}[i]
		}
		r.BlockedToday = 126
		r.Vendors[0].BlockedToday, r.Vendors[1].BlockedToday = 117, 9
	}
	return r
}
