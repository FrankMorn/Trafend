package diagnose

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// good is a healthy computer: Wi‑Fi, a router that answers, fast DNS and
// sites, nothing blocked.
func good() Facts {
	return Facts{
		LinksDone: true, LinksKnown: true, Links: []Link{{Name: "WLAN", Kind: "wifi", Gateway: "192.168.1.1"}},
		GatewayDone: true, Gateway: Probe{Name: "192.168.1.1", Latency: 3 * time.Millisecond},
		DNSDone:     true,
		Resolve:     []Probe{{Name: "www.baidu.com", Latency: 20 * time.Millisecond}, {Name: "www.apple.com", Latency: 30 * time.Millisecond}},
		Upstream:    Probe{Name: "Cloudflare", Latency: 25 * time.Millisecond},
		DNS:         DNSState{Provider: "Cloudflare", Encrypted: true, SelfCheck: "ok"},
		WebDone:     true,
		Web:         []Probe{{Name: "www.microsoft.com", Latency: 80 * time.Millisecond}, {Name: "www.baidu.com", Latency: 40 * time.Millisecond}},
		TrafendDone: true, Trafend: TrafendState{Status: apitypes.Status{Level: apitypes.Green}, Window: 2 * time.Minute},
		RatesDone: true, Rates: []AppRate{{AppID: "c", Name: "Chrome", In: 10 << 10, Out: 1 << 10}},
	}
}

func stepOf(t *testing.T, r apitypes.DiagnoseReport, key string) apitypes.DiagnoseStep {
	t.Helper()
	for _, s := range r.Steps {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("no step %q", key)
	return apitypes.DiagnoseStep{}
}

func TestAllGood(t *testing.T) {
	r := Compose(good(), "")
	if r.State != apitypes.DiagOK || r.Title != "网络正常" {
		t.Fatalf("verdict %s %q %q", r.State, r.Title, r.Detail)
	}
	for _, s := range r.Steps {
		if s.State != apitypes.DiagOK {
			t.Errorf("step %s: %s %q", s.Key, s.State, s.Line)
		}
	}
	if l := stepOf(t, r, "network").Line; !strings.Contains(l, "Wi‑Fi「WLAN」") || !strings.Contains(l, "192.168.1.1") {
		t.Errorf("network line %q", l)
	}
	if l := stepOf(t, r, "dns").Line; !strings.Contains(l, "已加密") || !strings.Contains(l, "25 毫秒") {
		t.Errorf("dns line %q", l)
	}
}

func TestDNSFailing(t *testing.T) {
	f := good()
	f.Resolve = []Probe{{Name: "www.baidu.com", Err: "超时"}, {Name: "www.apple.com", Err: "超时"}}
	f.Upstream = Probe{Name: "Cloudflare", Err: "超时"}
	f.Web = []Probe{{Name: "www.baidu.com", Err: "找不到这个域名"}}
	r := Compose(f, "")
	if r.State != apitypes.DiagFail || r.Title != "DNS 解析出了问题" {
		t.Fatalf("verdict %s %q", r.State, r.Title)
	}
	d := stepOf(t, r, "dns")
	if len(d.Actions) != 1 || d.Actions[0].Kind != "settings" || !strings.Contains(d.Line, "Cloudflare") {
		t.Fatalf("dns step %+v", d)
	}
	// the network itself is fine: the router answered
	if stepOf(t, r, "network").State != apitypes.DiagOK {
		t.Error("network blamed for DNS")
	}
}

func TestDNSSlowAndFallback(t *testing.T) {
	f := good()
	f.Upstream.Latency = 550 * time.Millisecond
	if s := stepOf(t, Compose(f, ""), "dns"); s.State != apitypes.DiagWarn || !strings.Contains(s.Line, "偏慢") {
		t.Fatalf("slow dns: %+v", s)
	}
	f = good()
	f.DNS.Fallback, f.Upstream.Err = true, "超时"
	r := Compose(f, "")
	if s := stepOf(t, r, "dns"); s.State != apitypes.DiagWarn || !strings.Contains(s.Line, "自带的 DNS") {
		t.Fatalf("fallback: %+v", s)
	}
	if r.State != apitypes.DiagWarn || !strings.Contains(r.Title, "1 处") {
		t.Fatalf("verdict %q", r.Title)
	}
}

func TestNoNetwork(t *testing.T) {
	f := good()
	f.Links = nil
	f.Gateway = Probe{Err: "没有默认网关"}
	f.Resolve = []Probe{{Name: "a", Err: "超时"}}
	f.Upstream.Err = "超时"
	f.Web = []Probe{{Name: "www.baidu.com", Err: "超时"}}
	r := Compose(f, "")
	if r.Title != "没有连上网络" || !strings.Contains(r.Detail, "Wi‑Fi 和网线") {
		t.Fatalf("verdict %q %q", r.Title, r.Detail)
	}
	// a router that does not answer while sites do: fine
	f = good()
	f.Gateway.Err = "超时"
	if s := stepOf(t, Compose(f, ""), "network"); s.State != apitypes.DiagOK {
		t.Fatalf("silent router blamed: %+v", s)
	}
	// it does not answer and nothing opens: the router
	f.Web = []Probe{{Name: "www.baidu.com", Err: "超时"}}
	if r := Compose(f, ""); r.Title != "没有连上网络" || !strings.Contains(r.Detail, "路由器 192.168.1.1") {
		t.Fatalf("router: %q %q", r.Title, r.Detail)
	}
}

func TestCaptivePortal(t *testing.T) {
	f := good()
	f.Web = []Probe{{Name: "www.microsoft.com", Err: errRedirected.Error()}, {Name: "www.apple.com", Err: errRewritten.Error()}}
	f.Captive, f.PortalURL = true, "http://login.hotel.example/"
	r := Compose(f, "")
	if r.Title != "需要先登录这个网络" {
		t.Fatalf("verdict %q", r.Title)
	}
	s := stepOf(t, r, "internet")
	if len(s.Actions) != 1 || s.Actions[0].URL != f.PortalURL {
		t.Fatalf("portal action %+v", s.Actions)
	}
	// every site rewritten is a portal too, even when the check missed it
	f.Captive, f.PortalURL = false, ""
	if r := Compose(f, ""); r.Title != "需要先登录这个网络" {
		t.Fatalf("rewritten: %q", r.Title)
	}
}

func TestSomeSitesDown(t *testing.T) {
	f := good()
	f.Web = append(f.Web, Probe{Name: "www.apple.com", Err: "超时"})
	s := stepOf(t, Compose(f, ""), "internet")
	if s.State != apitypes.DiagWarn || !strings.Contains(s.Line, "www.apple.com") {
		t.Fatalf("%+v", s)
	}
}

func blocked(app, name, domain, list, decider string, ago time.Duration) apitypes.Connection {
	return apitypes.Connection{AppID: app, AppName: name, Domain: domain, Verdict: apitypes.Block,
		Reason: apitypes.Reason{List: list, Decider: decider}, Start: time.Now().Add(-ago)}
}

func TestAppBlocked(t *testing.T) {
	f := good()
	f.Trafend.Blocks = []apitypes.Connection{
		blocked("wx", "WeChat", "short.weixin.qq.com", "", apitypes.DeciderAppOff, 10*time.Second),
		blocked("wx", "WeChat", "dns.weixin.qq.com", "", apitypes.DeciderAppOff, 20*time.Second),
		blocked("c", "Chrome", "ads.example.net", apitypes.ListAds, apitypes.DeciderList, 30*time.Second),
	}
	f.Trafend.Apps = []apitypes.App{{ID: "wx", Name: "WeChat", State: apitypes.Denied}}
	r := Compose(f, "wx") // by its ID: the title has its name
	if r.State != apitypes.DiagWarn || r.Title != "「WeChat」被 Trafend 挡住了" || r.Query != "WeChat" {
		t.Fatalf("verdict %s %q", r.State, r.Title)
	}
	s := stepOf(t, r, "trafend")
	var allow, ads int
	for _, it := range s.Items {
		if it.Action != nil && it.Action.Kind == "allowApp" && it.Action.AppID == "wx" {
			allow++
		}
		if strings.Contains(it.Text, "Chrome") {
			ads++
		}
	}
	if allow != 1 || ads != 0 { // the switched-off app's blocks (said once); Chrome filtered out
		t.Fatalf("items %+v", s.Items)
	}
	if !strings.Contains(s.Items[0].Text, "被拦截：应用已拒绝联网") || !strings.Contains(s.Items[0].Detail, "2 次") {
		t.Fatalf("block item %+v", s.Items[0])
	}
	if !strings.Contains(s.Line, "被你关掉了") {
		t.Fatalf("line %q", s.Line)
	}
	// switched off, but nothing tried lately: still said
	quiet := f
	quiet.Trafend.Blocks = nil
	if s := stepOf(t, Compose(quiet, "wx"), "trafend"); len(s.Items) != 1 || s.Items[0].Action.Kind != "allowApp" {
		t.Fatalf("denied only: %+v", s.Items)
	}
	// without a question: ads are routine, the switched-off app is not
	r = Compose(f, "")
	s = stepOf(t, r, "trafend")
	if s.State != apitypes.DiagWarn || !strings.Contains(s.Line, "1 类") {
		t.Fatalf("no query: %+v", s)
	}
	last := s.Items[len(s.Items)-1]
	if last.State != apitypes.DiagOK || last.Action == nil || last.Action.Kind != "allowSite" || last.Action.Domain != "ads.example.net" {
		t.Fatalf("ad block item %+v", last)
	}
	// on the whole diagnosis each app can be looked into; on one app's, not again
	if s.Items[0].AppID != "wx" || last.AppID != "c" {
		t.Fatalf("查看原因: %+v", s.Items)
	}
	for _, it := range stepOf(t, Compose(f, "wx"), "trafend").Items {
		if it.AppID != "" {
			t.Fatalf("查看原因 inside an app's diagnosis: %+v", it)
		}
	}
}

func TestOnlyRoutineBlocks(t *testing.T) {
	f := good()
	f.Trafend.Blocks = []apitypes.Connection{blocked("c", "Chrome", "ads.example.net", apitypes.ListAds, apitypes.DeciderList, time.Second)}
	s := stepOf(t, Compose(f, ""), "trafend")
	if s.State != apitypes.DiagOK || !strings.Contains(s.Line, "广告") {
		t.Fatalf("%+v", s)
	}
}

func TestQueryNotBlocked(t *testing.T) {
	f := good()
	f.Trafend.Apps = []apitypes.App{{ID: "steam", Name: "Steam", State: apitypes.Allowed}}
	r := Compose(f, "steam")
	if r.State != apitypes.DiagOK || r.Title != "没有找到「Steam」连不上的原因" {
		t.Fatalf("%s %q", r.State, r.Title)
	}
	if l := stepOf(t, r, "trafend").Line; !strings.Contains(l, "没有拦截「Steam」的连接") {
		t.Fatalf("%q", l)
	}
}

func TestPendingAndPaused(t *testing.T) {
	f := good()
	f.Trafend.Prompts = []apitypes.Prompt{{ID: "p1", AppID: "z", AppName: "Zoom", Domain: "zoom.us"},
		{ID: "p2", AppID: "old", AppName: "Old", Expired: true}}
	s := stepOf(t, Compose(f, ""), "trafend")
	if s.State != apitypes.DiagWarn || len(s.Items) != 1 || s.Items[0].Action.Kind != "answer" || s.Items[0].Action.PromptID != "p1" {
		t.Fatalf("pending %+v", s)
	}
	f.Trafend.Status.Paused = true
	s = stepOf(t, Compose(f, ""), "trafend")
	if !strings.Contains(s.Line, "暂停") || s.Items[0].Action.Kind != "resume" {
		t.Fatalf("paused %+v", s)
	}
	f.Trafend.Status.Modules = []apitypes.ModuleStatus{{Name: "firewall", Level: apitypes.Red, Text: "拦截层停止响应"}}
	if r := Compose(f, ""); r.State != apitypes.DiagFail || r.Title != "Trafend 的拦截出了问题" {
		t.Fatalf("broken %q", r.Title)
	}
}

func TestBandwidth(t *testing.T) {
	f := good()
	f.Rates = []AppRate{{AppID: "s", Name: "Steam", In: 8 << 20, Out: 50 << 10}, {AppID: "c", Name: "Chrome", In: 300 << 10}}
	s := stepOf(t, Compose(f, ""), "bandwidth")
	if s.State != apitypes.DiagWarn || !strings.HasPrefix(s.Line, "Steam 正在占用") || s.Items[0].State != apitypes.DiagWarn {
		t.Fatalf("%+v", s)
	}
	f.Rates = []AppRate{{AppID: "s", Name: "Steam", In: 600 << 10}, {AppID: "c", Name: "Chrome", In: 500 << 10}}
	if s := stepOf(t, Compose(f, ""), "bandwidth"); s.State != apitypes.DiagOK || !strings.Contains(s.Line, "Steam 用得最多") {
		t.Fatalf("%+v", s)
	}
	f.Rates = nil
	if s := stepOf(t, Compose(f, ""), "bandwidth"); !strings.Contains(s.Line, "几乎没有") {
		t.Fatalf("%+v", s)
	}
}

func TestRunning(t *testing.T) {
	f := good()
	f.WebDone, f.RatesDone = false, false
	r := Compose(f, "")
	if r.State != apitypes.DiagRunning || stepOf(t, r, "internet").State != apitypes.DiagRunning {
		t.Fatalf("%s", r.State)
	}
	if stepOf(t, r, "dns").State != apitypes.DiagOK {
		t.Fatal("finished step not shown while others run")
	}
}

// fakeConn is enough of a net.Conn for Close.
type fakeConn struct{ net.Conn }

func (fakeConn) Close() error { return nil }

func fakes() Probes {
	return Probes{
		Links: func() ([]Link, bool) { return []Link{{Name: "以太网", Kind: "ethernet", Gateway: "10.0.0.1"}}, true },
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			if strings.HasSuffix(addr, ":53") {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED} // answered with a reset
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
		Resolve:  func(context.Context, string) error { return nil },
		Upstream: func(context.Context, string) (string, error) { return "阿里 DNS", nil },
		DNS:      func() DNSState { return DNSState{Provider: "阿里 DNS", Encrypted: true, SelfCheck: "ok"} },
		Fetch: func(_ context.Context, url string) (int, []byte, error) {
			return 200, []byte("Microsoft Connect Test Success"), nil
		},
		Portal:  func(context.Context) (bool, string) { return false, "" },
		Trafend: func(string) TrafendState { return TrafendState{Window: 2 * time.Minute} },
		Rates:   func(context.Context) []AppRate { return nil },
	}
}

func TestRun(t *testing.T) {
	var n atomic.Int32
	start := time.Now()
	r := Run(context.Background(), fakes(), "x1", " ", func(p apitypes.DiagnoseReport) {
		n.Add(1)
		if p.Done || p.ID != "x1" {
			t.Errorf("progress %+v", p)
		}
	})
	if !r.Done || r.ID != "x1" || r.State != apitypes.DiagOK || r.Query != "" {
		t.Fatalf("report %+v", r)
	}
	if n.Load() < 5 {
		t.Fatalf("progress calls %d", n.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("a refused port should end the gateway check at once: %v", time.Since(start))
	}
	if l := stepOf(t, r, "network").Line; !strings.Contains(l, "有线网络「以太网」") || !strings.Contains(l, "10.0.0.1 有回应") {
		t.Fatalf("network %q", l)
	}
}

func TestRunErrors(t *testing.T) {
	p := fakes()
	p.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }
	p.Resolve = func(context.Context, string) error { return errors.New("i/o timeout") }
	p.Upstream = func(context.Context, string) (string, error) { return "", errors.New("i/o timeout") }
	p.Fetch = func(_ context.Context, url string) (int, []byte, error) {
		return 302, nil, nil // all redirected: a login page
	}
	r := Run(context.Background(), p, "x2", "", nil)
	if r.Title != "DNS 解析出了问题" || stepOf(t, r, "dns").Items[0].Detail != "超时" {
		t.Fatalf("%q %+v", r.Title, stepOf(t, r, "dns").Items)
	}
	// the router is silent, but a site answered: the link is fine
	if s := stepOf(t, r, "network"); s.State != apitypes.DiagOK {
		t.Fatalf("%+v", s)
	}
	// Microsoft and baidu take any answer; Apple expects its page
	web := stepOf(t, r, "internet")
	if web.Items[1].Detail != errRedirected.Error() || web.Items[2].State != apitypes.DiagOK {
		t.Fatalf("%+v", web.Items)
	}
}

func TestReachGatewayConnected(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return fakeConn{}, nil }
	if p := reachGateway(context.Background(), dial, "192.168.0.1"); !p.ok() {
		t.Fatal(p.Err)
	}
}

func TestRate(t *testing.T) {
	for in, want := range map[int64]string{500: "500 B/s", 3 << 10: "3 KB/s", 3 << 20: "3.0 MB/s"} {
		if got := Rate(in); got != want {
			t.Errorf("Rate(%d) = %q", in, got)
		}
	}
}

func TestVPN(t *testing.T) {
	f := good()
	f.Links = append(f.Links, Link{Name: "Tailscale", Kind: "vpn"})
	r := Compose(f, "")
	n := stepOf(t, r, "network")
	if r.Title != "网络正常" || len(n.Items) != 1 || !strings.Contains(n.Items[0].Detail, "部分流量") || strings.Contains(n.Line, "VPN") {
		t.Fatalf("split VPN: %q %+v", r.Title, n)
	}
	// a full tunnel carries the traffic: a broken internet points at it
	f.Links[1].Default = true
	f.Links = append([]Link{f.Links[1]}, f.Links[0])
	f.Web = []Probe{{Name: "www.microsoft.com", Err: "超时"}, {Name: "www.baidu.com", Err: "超时"}}
	r = Compose(f, "")
	if n := stepOf(t, r, "network"); !strings.Contains(n.Line, "Wi‑Fi「WLAN」") || !strings.Contains(n.Line, "经 VPN「Tailscale」") {
		t.Fatalf("network %q", n.Line)
	}
	if r.Title != "连不上互联网" || !strings.Contains(r.Detail, "先断开它再试") {
		t.Fatalf("%q %q", r.Title, r.Detail)
	}
	if gatewayOf([]Link{{Name: "vpn", Kind: "vpn", Gateway: "10.8.0.1"}, {Name: "WLAN", Kind: "wifi", Gateway: "192.168.1.1"}}) != "192.168.1.1" {
		t.Fatal("the router, not the VPN's far end")
	}
}

func TestAdapterProblems(t *testing.T) {
	f := good()
	f.AdaptersDone = true
	f.Adapters = []Adapter{{Name: "Realtek PCIe GbE", Problem: ProblemDisabled}, {Name: "Intel Wi-Fi 6", Problem: 10}}
	r := Compose(f, "")
	n := stepOf(t, r, "network")
	// a spare adapter off while Wi‑Fi works is not told; a driver fault is
	if n.State != apitypes.DiagOK || len(n.Items) != 1 || !strings.Contains(n.Items[0].Text, "设备无法启动（代码 10）") {
		t.Fatalf("%+v", n)
	}
	// no link: the disabled adapter is why
	f.Links, f.Gateway = nil, Probe{Err: "没有默认网关"}
	f.Web = []Probe{{Name: "www.microsoft.com", Err: "超时"}}
	f.Adapters = f.Adapters[:1]
	r = Compose(f, "")
	if r.Title != "没有连上网络" || !strings.Contains(r.Detail, "「Realtek PCIe GbE」已被禁用") {
		t.Fatalf("%q %q", r.Title, r.Detail)
	}
}

func TestBlockedBeforeAllowed(t *testing.T) {
	f := good()
	f.Trafend.Apps = []apitypes.App{{ID: "wx", Name: "微信", State: apitypes.Allowed}}
	f.Trafend.Blocks = []apitypes.Connection{blocked("wx", "微信", "weixin.qq.com", "", apitypes.DeciderAppOff, 5*time.Minute)}
	r := Compose(f, "wx")
	tr := stepOf(t, r, "trafend")
	if r.State != apitypes.DiagOK || tr.State != apitypes.DiagOK || !strings.Contains(tr.Line, "现已允许联网") ||
		len(tr.Items) != 1 || !strings.Contains(tr.Items[0].Text, "之前被拦截") || tr.Items[0].Action != nil {
		t.Fatalf("%s %q %+v", r.State, r.Title, tr)
	}
	if !strings.Contains(r.Detail, "现在允许它联网") {
		t.Fatalf("detail %q", r.Detail)
	}
	// still off: it is the cause
	f.Trafend.Apps[0].State = apitypes.Denied
	if r := Compose(f, "wx"); r.State != apitypes.DiagWarn || !strings.Contains(r.Title, "被 Trafend 挡住了") {
		t.Fatalf("%s %q", r.State, r.Title)
	}
}

func TestNewReasons(t *testing.T) {
	f := good()
	f.Trafend.Blocks = []apitypes.Connection{
		blocked("a", "网盘", "pan.example.com", "", apitypes.DeciderMetered, time.Minute),
		blocked("b", "游戏", "game.example.com", "", apitypes.DeciderSchedule, time.Minute),
	}
	tr := stepOf(t, Compose(f, ""), "trafend")
	want := map[string]string{"计费网络上暂停联网": "计费网络设置", "不在允许联网的时间": "查看联网时间"}
	for _, it := range tr.Items {
		for label, act := range want {
			if strings.Contains(it.Text, label) {
				if it.Action == nil || it.Action.Label != act {
					t.Errorf("%q: %+v", it.Text, it.Action)
				}
				delete(want, label)
			}
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing %v in %+v", want, tr.Items)
	}
}
