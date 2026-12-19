package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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
func newHarnessWith(t *testing.T, onboarded bool, apps []engine.SimApp, settings ...map[string]any) *harness {
	t.Helper()
	dir := t.TempDir()
	if len(settings) > 0 {
		data, _ := json.Marshal(settings[0])
		if err := os.WriteFile(filepath.Join(dir, "settings.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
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

// waitFor settles until ok holds, up to ten seconds: the simulated core
// answers when it answers, slower on a busy CI runner.
func (h *harness) waitFor(ok func() bool) bool {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); {
		if ok() {
			return true
		}
		h.settle()
	}
	return ok()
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
			Title: l10n.Tf("每 %s向同一地址发送数据", l10n.Tn(5, "%d 分钟", 5)), Detail: l10n.Tn(288, "%s · 24 小时内 %d 次", "report.example-cdn.net", 288),
			Evidence: []string{l10n.T("无数字签名"), l10n.Tf("深夜 0–6 点上传 %s", "92 MB"), l10n.Tf("这些连接 24 小时内上传 %s，下载 %s", "310 MB", "2 MB")}, Chart: "hours", Series: []float64{12, 12, 12, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 11, 12, 12, 12, 12, 12, 12},
			Advice: l10n.T("常见于检查更新或同步数据。如不熟悉此应用，请先核实来源，再决定是否限制联网。"),
			Since:  time.Now().Add(-3 * time.Hour)},
		{ID: "upload:s", Kind: "upload", Level: "notice", AppID: "s", AppName: "Snipaste", Title: l10n.Tf("今日上传 %s", "1.2 GB"), Detail: l10n.Tf("平时每天约 %s", "20 MB"),
			Chart: "series", Series: []float64{18 * mb, 22 * mb, 0, 25 * mb, 19 * mb, 21 * mb, 1200 * mb},
			Advice: l10n.T("如今天用它备份、同步或传输大文件，属正常情况；否则请查看它最近连接的地址。")},
		{ID: "newplaces:w", Kind: "newplaces", Level: "info", AppID: "w", AppName: "WeChat", Title: l10n.Tn(14, "今日连接了 %d 个新去向", 14),
			Detail: l10n.Tn(6, "平时每天 %d 个", 6), Evidence: []string{"a.example.net", "b.example.org"}},
		{ID: "brute:203.0.113.66:3389", Kind: "brute", Level: "notice", Domain: "203.0.113.66",
			Title: l10n.Tf("有人在反复尝试登录本机的%s", l10n.T("远程桌面")), Detail: l10n.Tn(48, "%s · 10 分钟内 %d 次", l10n.Tf("互联网地址 %s（%s）", "203.0.113.66", l10n.T("荷兰")), 48),
			Evidence: []string{l10n.Tf("来源：%s", l10n.Tf("互联网地址 %s（%s）", "203.0.113.66", l10n.T("荷兰"))), l10n.Tf("时间：%s", "14:02–14:09"), l10n.Tf("端口：%d（%s）", 3389, l10n.T("远程桌面"))},
			Advice:   l10n.T("可能是在猜密码。请确认该服务使用强密码，不用时关闭它，并在路由器中关闭不需要的端口转发（含 UPnP）。")},
		{ID: "script:ps", Kind: "script", Level: "notice", AppID: "ps", AppName: "Windows PowerShell",
			Title: l10n.Tf("由 %s 启动的 %s 连接了外部网站", "WINWORD", "Windows PowerShell"), Detail: l10n.Tn(2, "%s · 24 小时内 %d 次", "cdn.example-files.net", 2),
			Evidence: []string{l10n.Tf("启动它的程序：%s", "WINWORD"), "命令行：powershell -w hidden -enc SQBFAFgA…"},
			Advice:   l10n.T("这类系统工具能直接下载并运行代码，常被恶意文档、网页和木马利用。如果是你或已知软件在运行脚本，可确认正常；否则建议拒绝它联网并查杀病毒。")},
		{ID: "nodns:w", Kind: "nodns", Level: "info", AppID: "w", AppName: "WeChat", Title: l10n.Tn(9, "今日 %d 次绕过系统 DNS 联网", 9), Acked: true},
	}}
}

// samplePersist is the sample report with new things set to start by
// themselves.
func samplePersist() apitypes.RiskReport {
	r := sampleRisk()
	r.Findings = append(r.Findings,
		apitypes.RiskFinding{ID: "persist:run:x:1", Kind: "persist", Level: "notice", Path: `C:\Users\a\AppData\Local\Temp\svc\updater.exe`,
			Title: "新增开机启动项：WinUpdater", Detail: "a 登录时启动 · 没有数字签名",
			Evidence: []string{`命令："C:\Users\a\AppData\Local\Temp\svc\updater.exe" /background`,
				`位置：HKU\Software\Microsoft\Windows\CurrentVersion\Run`, "程序在临时文件夹", "过去 24 小时没有联网"},
			Advice: "安装软件时常会添加。认识它就点「确认正常」；不认识，可以在任务管理器的「启动应用」里停用。",
			Since:  time.Now().Add(-2 * time.Hour)},
		apitypes.RiskFinding{ID: "persist:task:t:2", Kind: "persist", Level: "notice", Title: "新增计划任务：SyncHelper",
			Path:   `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			Detail: "登录时运行的计划任务", Evidence: []string{"命令：powershell.exe -w hidden -enc SQBFAFgA", "通过 powershell 运行", "命令行含「-enc」", "任务设为隐藏"},
			Advice: "安装软件时常会添加。认识它就点「确认正常」；不认识，可以在「任务计划程序」里停用。"},
		apitypes.RiskFinding{ID: "persist:service:c:3", Kind: "persist", Level: "info", AppID: "c", AppName: "Contoso Update",
			Path:  `C:\Program Files\Contoso\upd.exe`,
			Title: "新增系统服务：Contoso Update Service", Detail: "开机自动启动的服务 · 签名：Contoso Ltd.",
			Evidence: []string{`命令："C:\Program Files\Contoso\upd.exe"`, "过去 24 小时联网，连了 3 个地方"},
			Advice:   "安装软件时常会添加。认识它就点「确认正常」；不认识，可以在「服务」里停用。"})
	return r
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
			Sees:     l10n.T("运行的程序、文件、网络连接；管理员可远程查看、安装或删除软件"),
			Evidence: []string{l10n.Tf("系统服务「%s」正在运行", "Sangfor EDR Agent"), l10n.Tf("数字签名：%s", "Sangfor Technologies Inc.")},
			Path:     `C:\Program Files\Sangfor\EDR\agent\bin\edr_agent.exe`,
			Advice:   l10n.T("公司电脑上通常属于合规安装，有疑问请咨询 IT。个人电脑上出现且不记得安装过，可在「设置 → 应用」中卸载；无法卸载通常说明受管理员权限保护。在 Trafend 中拒绝其联网可阻止上报，但它可能向管理员报告连接失败。")},
		{ID: "https", Group: "https", Level: "alert", Kind: l10n.T("HTTPS 解密"), Title: l10n.Tf("HTTPS 连接正被「%s」解密", "Sangfor AC Root CA"),
			Sees: l10n.T("访问的网站及内容，包括搜索、聊天和表单"), Evidence: []string{l10n.Tf("%s 的证书由「%s」签发，非公共证书机构", "www.baidu.com", "Sangfor AC Root CA")}},
		{ID: "sw:r", Group: "remote", Level: "warn", Kind: l10n.T("远程控制"), Title: "RustDesk", Running: true, Sees: l10n.T("他人可远程查看屏幕并操作这台电脑"),
			Evidence: []string{l10n.Tf("正在运行：%s", "RustDesk.exe")}, Advice: l10n.T("自行安装的无需处理。")},
	}, Checks: []apitypes.PrivacyCheck{{Group: "behavior", Text: l10n.T("每 15 分钟分析各应用的定时上报、上传突增、可疑服务与端口和 DNS 异常")}}}
}

// sampleExposure: the router forwards remote desktop to this computer;
// file sharing is open to the network; more ports than fit.
func sampleExposure() apitypes.ExposureReport {
	sys := func(port int, proto, svc string, quiet bool) apitypes.OpenPort {
		return apitypes.OpenPort{AppID: "system", AppName: "系统服务", Port: port, Protocol: proto, Service: svc, System: true, Quiet: quiet}
	}
	ports := []apitypes.OpenPort{
		{AppID: "rdp", AppName: "远程桌面助手", Path: `C:\Tools\RDPHelper.exe`, Port: 3389, Protocol: "tcp", Service: "远程桌面", Forwarded: true},
		{AppID: "nas", AppName: "Plex Media Server", Port: 32400, Protocol: "tcp"},
		{AppID: "dev", AppName: "node", Port: 5173, Protocol: "tcp", Addr: "192.168.1.23"},
		sys(445, "tcp", "文件共享（SMB）", false), sys(139, "tcp", "文件共享（SMB）", false), sys(135, "tcp", "远程过程调用（RPC）", false),
		{AppID: "game", AppName: "Steam", Port: 27036, Protocol: "tcp", Service: "Steam 局域网传输", Blocked: true},
		sys(5040, "tcp", "连接设备平台", false), {AppID: "system:delivery", AppName: "传递优化", Port: 7680, Protocol: "tcp", Service: "传递优化", System: true},
		sys(49664, "tcp", "", false), sys(5353, "udp", "设备发现（mDNS）", true), sys(1900, "udp", "设备发现（SSDP）", true),
	}
	return apitypes.ExposureReport{At: time.Now(), Supported: true, Ports: ports,
		Router: apitypes.RouterInfo{At: time.Now().Add(-2 * time.Minute), State: "upnp", Name: "TP-LINK Wireless Router WR842N",
			ExternalIP: "198.51.100.7", Others: 2, Mappings: []apitypes.PortMapping{{Protocol: "tcp", ExternalPort: 13389, InternalPort: 3389,
				Client: "192.168.1.23", Enabled: true, Description: "RDPHelper", AppID: "rdp", AppName: "远程桌面助手", Service: "远程桌面"}}},
		Findings: []apitypes.ExposureFinding{
			{ID: "upnp:tcp:13389:3389", Level: "notice", AppID: "rdp", AppName: "远程桌面助手", Port: 3389,
				Title:  "路由器把本机的 3389（远程桌面）开放到了互联网",
				Detail: "198.51.100.7:13389（TCP）转到本机 192.168.1.23:3389 · 使用者：远程桌面助手 · 映射说明：RDPHelper",
				Advice: "互联网上的任何人都能连接这个端口。如不需要，请在路由器管理页面删除这条端口映射，或关闭路由器的 UPnP；添加它的应用再次运行时可能重新添加。"},
			{ID: "login:system:445", Level: "info", AppID: "system", AppName: "系统服务", Port: 445, Title: "端口 445 的文件共享（SMB）对局域网开放",
				Detail: "同一网络中的其他设备可以连接并尝试登录", Advice: "这是系统服务，「阻止入站连接」不作用于它。"},
		}}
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
