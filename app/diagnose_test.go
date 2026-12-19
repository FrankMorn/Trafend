package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// sampleDiag is a finished diagnosis: "good", "dns" (DNS failing) or
// "blocked" (an app asked about is blocked by Trafend).
func sampleDiag(kind string) apitypes.DiagnoseReport {
	ok := apitypes.DiagOK
	r := apitypes.DiagnoseReport{ID: "snap-" + kind, Started: time.Now(), Done: true, State: ok, Title: "网络正常",
		Detail: "如果某个应用还是连不上，在它的详情页点「诊断联网」。"}
	network := apitypes.DiagnoseStep{Key: "network", Title: "网络连接", State: ok, Line: "Wi‑Fi「WLAN」已连接，路由器 192.168.1.1 有回应（3 毫秒）"}
	dns := apitypes.DiagnoseStep{Key: "dns", Title: "DNS 解析", State: ok, Line: "解析正常 · Cloudflare，已加密，回应用时 24 毫秒",
		Items: []apitypes.DiagnoseItem{{State: ok, Text: "www.baidu.com", Detail: "1 毫秒"}, {State: ok, Text: "www.microsoft.com", Detail: "1 毫秒"},
			{State: ok, Text: "www.apple.com", Detail: "2 毫秒"}, {State: ok, Text: "DNS 服务商：Cloudflare", Detail: "24 毫秒"}}}
	web := apitypes.DiagnoseStep{Key: "internet", Title: "互联网", State: ok, Line: "可以访问互联网，打开测试网站平均 182 毫秒",
		Items: []apitypes.DiagnoseItem{{State: ok, Text: "www.msftconnecttest.com", Detail: "210 毫秒"},
			{State: ok, Text: "www.apple.com", Detail: "260 毫秒"}, {State: ok, Text: "www.baidu.com", Detail: "76 毫秒"}}}
	tf := apitypes.DiagnoseStep{Key: "trafend", Title: "Trafend 自身", State: ok, Line: "最近 2 分钟拦下 14 次广告和恶意网站，不影响正常使用。",
		Items: []apitypes.DiagnoseItem{{State: ok, Text: "Chrome · 被拦截：广告与追踪列表", Detail: "11 次 · ads.example.net、t.example.com 等 4 个地址", AppID: "chrome"},
			{State: ok, Text: "WeChat · 被拦截：广告与追踪列表", Detail: "3 次 · log.example.qq.com", AppID: "wechat",
				Action: &apitypes.DiagnoseAction{Kind: "allowSite", Label: "始终放行此网站", Domain: "log.example.qq.com"}}}}
	bw := apitypes.DiagnoseStep{Key: "bandwidth", Title: "带宽占用", State: ok, Line: "共 ↓ 2.4 MB/s  ↑ 120 KB/s，Steam 用得最多。",
		Items: []apitypes.DiagnoseItem{{State: ok, Text: "Steam", Detail: "↓ 1.9 MB/s  ↑ 12 KB/s", Action: &apitypes.DiagnoseAction{Kind: "openApp", Label: "查看", AppID: "steam"}},
			{State: ok, Text: "Chrome", Detail: "↓ 480 KB/s  ↑ 96 KB/s", Action: &apitypes.DiagnoseAction{Kind: "openApp", Label: "查看", AppID: "chrome"}}}}
	switch kind {
	case "dns":
		r.State, r.Title, r.Detail = apitypes.DiagFail, "DNS 解析出了问题", "连不上 DNS 服务商 Cloudflare，域名解析不出来，网页会打不开。"
		fail := apitypes.DiagFail
		dns.State, dns.Line = fail, r.Detail
		dns.Actions = []apitypes.DiagnoseAction{{Kind: "settings", Label: "换一个 DNS 服务商"}}
		for i := range dns.Items {
			dns.Items[i].State, dns.Items[i].Detail = fail, "超时"
		}
		web.State, web.Line = fail, "打不开任何测试网站。"
		for i := range web.Items {
			web.Items[i].State, web.Items[i].Detail = fail, "找不到这个域名"
		}
		bw.Line, bw.Items = "现在几乎没有应用在占用网络。", nil
	case "blocked":
		r.Query = "WeChat"
		r.State, r.Title, r.Detail = apitypes.DiagWarn, "「WeChat」被 Trafend 挡住了", "「WeChat」的联网被你关掉了，最近 30 分钟拦下了它的连接。可以在下面处理。"
		tf.State, tf.Line = apitypes.DiagWarn, "「WeChat」的联网被你关掉了，最近 30 分钟拦下了它的连接。"
		tf.Items = []apitypes.DiagnoseItem{
			{State: apitypes.DiagWarn, Text: "WeChat · 被拦截：应用已拒绝联网", Detail: "23 次 · short.weixin.qq.com、dns.weixin.qq.com 等 3 个地址",
				Action: &apitypes.DiagnoseAction{Kind: "allowApp", Label: "始终允许", AppID: "wechat"}},
			{State: apitypes.DiagWarn, Text: "WeChat · 被拦截：广告与追踪列表", Detail: "2 次 · mp.weixin-ads.example.com",
				Action: &apitypes.DiagnoseAction{Kind: "allowSite", Label: "始终放行此网站", Domain: "mp.weixin-ads.example.com"}},
		}
	}
	r.Steps = []apitypes.DiagnoseStep{network, dns, web, tf, bw}
	return r
}

func TestDiagnosePage(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	st.openLog(allLogs())
	h.settle()
	h.click("网络诊断")
	if st.route.page != "diagnose" {
		t.Fatalf("page %q", st.route.page)
	}
	h.must("网络连接")
	// the core answers (offline in tests: no network, but every step ends)
	h.until(15*time.Second, func() bool { return !st.dg.busy })
	r := st.dg.report
	if !r.Done || len(r.Steps) != 5 {
		t.Fatalf("report %+v", r)
	}
	for _, s := range r.Steps {
		if s.State == apitypes.DiagRunning {
			t.Fatalf("step %s still running", s.Key)
		}
	}
	h.must(r.Title)
	h.must("Trafend 自身")
	// a fixed report: an app asked about is blocked, with a way out
	st.dg.report = sampleDiag("blocked")
	h.settle()
	h.must("被 Trafend 挡住了")
	h.must("始终允许")
	// 查看原因 on an item: the diagnosis about that app
	st.dg.report = sampleDiag("good")
	h.settle()
	h.click("查看原因")
	if st.dg.app == "" {
		t.Fatal("查看原因 did not narrow to the app")
	}
	h.until(15*time.Second, func() bool { return !st.dg.busy })
	h.must("诊断全部")
	h.click("诊断全部")
	if st.dg.app != "" {
		t.Fatal("诊断全部 kept the app")
	}
	h.until(15*time.Second, func() bool { return !st.dg.busy })
	h.click(navLabel("log")) // the breadcrumb goes back to the log
	if st.route.page != "log" {
		t.Fatalf("breadcrumb: %q", st.route.page)
	}
}

func TestReportMarkdown(t *testing.T) {
	home, _ := os.UserHomeDir()
	at := time.Date(2026, 12, 18, 18, 30, 0, 0, time.Local)
	it := riskItem(sampleRisk().Findings[0])
	it.path = filepath.Join(home, `AppData\Roaming\x\helper.exe`)
	it.evidence = append(it.evidence, "上报给 someone@example.com")
	it.appState = apitypes.Allowed
	it.conns = &apitypes.LogPage{Total: 120, Stats: &apitypes.LogStats{Allowed: 118, Blocked: 2}, Items: []apitypes.Connection{
		{AppName: "helper.exe", Domain: "report.example-cdn.net", RemotePort: 443, Direction: "out", Verdict: apitypes.Allow,
			Reason: apitypes.Reason{Text: "已放行"}, Start: at.Add(-time.Minute), BytesOut: 1840, BytesIn: 320},
		{AppName: "helper.exe", RemoteIP: "192.168.1.20", RemotePort: 8080, Direction: "out", Verdict: apitypes.Block,
			Reason: apitypes.Reason{Text: "超出允许的范围 | 局域网"}, Start: at.Add(-2 * time.Minute)},
		{AppName: "helper.exe", RemoteIP: "203.0.113.9", RemotePort: 443, Verdict: apitypes.Allow, Start: at.Add(-3 * time.Minute)},
	}}
	md := reportMarkdown(reportData{at: at, os: "Windows 11（版本 26300）", version: "0.1.1", items: []reportItem{it, privacyItem(samplePrivacy().Findings[0])}}, newRedactor())
	for _, want := range []string{
		"# Trafend 安全报告", "时间范围：2026-12-12 00:00 至 2026-12-18 18:30", "Windows 11（版本 26300）", "Trafend 版本：0.1.1",
		"## 1. 每 5 分钟向同一地址发送数据", "连接风险 · 建议看看", "%USERPROFILE%", "<邮箱>",
		"这个应用现在：允许联网", "最近 7 天相关的连接 120 次：放行 118 次，拦截 2 次", "最新 3 条",
		"report.example-cdn.net:443", "<内网IP>:8080", "203.0.113.9:443", `超出允许的范围 \| 局域网`,
		"## 2. 深信服 EDR", "隐私体检 · 终端管控", "能看到：运行的程序", "没有自动拦截",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if home != "" && strings.Contains(md, home) {
		t.Error("home folder in the report")
	}
	if strings.Contains(md, "someone@example.com") {
		t.Error("email in the report")
	}
}

func TestExportReport(t *testing.T) {
	dir := t.TempDir()
	saved := downloadsDir
	downloadsDir = func() string { return dir }
	defer func() { downloadsDir = saved }()
	h := newHarness(t, true)
	st := h.st
	st.goTo(route{page: "privacy"})
	h.settle()
	st.r.privacy, st.r.risk = samplePrivacy(), sampleRisk()
	st.privOpen = map[string]bool{}
	h.settle()
	h.click("导出报告") // the page's own: every open finding
	h.until(5*time.Second, func() bool { m, _ := filepath.Glob(filepath.Join(dir, "*.md")); return len(m) > 0 })
	files, _ := filepath.Glob(filepath.Join(dir, "Trafend-安全报告-*.md"))
	if len(files) != 1 {
		t.Fatalf("files %v", files)
	}
	data, _ := os.ReadFile(files[0])
	md := string(data)
	if !strings.Contains(md, "深信服 EDR") || !strings.Contains(md, "每 5 分钟") || strings.Contains(md, "你已确认") {
		t.Fatalf("report:\n%s", md)
	}
	// a second export in the same minute does not overwrite the first
	st.exportReport([]reportItem{riskItem(sampleRisk().Findings[1])})
	h.settle()
	h.until(5*time.Second, func() bool { m, _ := filepath.Glob(filepath.Join(dir, "*.md")); return len(m) > 1 })
	if m, _ := filepath.Glob(filepath.Join(dir, "*.md")); len(m) != 2 {
		t.Fatalf("second export: %v", m)
	}
}
