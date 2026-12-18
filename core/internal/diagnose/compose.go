package diagnose

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// Thresholds of "slow".
const (
	slowDNS  = 300 * time.Millisecond
	slowWeb  = 1500 * time.Millisecond
	busyRate = 1 << 20  // an app at 1 MB/s or more…
	idleRate = 50 << 10 // under 50 KB/s in all: the network is idle
)

// Compose turns the facts gathered so far into the report: one step per
// part, and a verdict naming the first thing that is wrong.
// app, when not "", narrows the Trafend step to one app (its ID); the
// report's Query is then the app's name.
func Compose(f Facts, app string) apitypes.DiagnoseReport {
	name := appName(f.Trafend, app)
	steps := []apitypes.DiagnoseStep{networkStep(f), dnsStep(f), internetStep(f), trafendStep(f, app, name), bandwidthStep(f)}
	r := apitypes.DiagnoseReport{Query: name, Steps: steps}
	r.State, r.Title, r.Detail = verdict(f, steps, name)
	return r
}

func step(key, title string) apitypes.DiagnoseStep {
	return apitypes.DiagnoseStep{Key: key, Title: title, State: apitypes.DiagRunning, Line: "正在检查…"}
}

func ms(d time.Duration) string { return fmt.Sprintf("%d 毫秒", max(1, d.Milliseconds())) }

// webOK: at least one site opened.
func webOK(f Facts) bool {
	return f.WebDone && slices.ContainsFunc(f.Web, Probe.ok)
}

func linkName(l Link) string {
	switch l.Kind {
	case "wifi":
		return "Wi‑Fi「" + l.Name + "」"
	case "ethernet":
		return "有线网络「" + l.Name + "」"
	}
	return "「" + l.Name + "」"
}

// ---- 1. 网络连接 ----

func networkStep(f Facts) apitypes.DiagnoseStep {
	s := step("network", "网络连接")
	if !f.LinksDone || !f.GatewayDone || (!f.Gateway.ok() && !f.WebDone) {
		return s
	}
	var link Link
	for _, l := range f.Links {
		if l.Gateway != "" {
			link = l
			break
		}
	}
	if link.Name == "" && len(f.Links) > 0 {
		link = f.Links[0]
	}
	name := "网络"
	if link.Name != "" {
		name = linkName(link)
	}
	web := webOK(f)
	switch {
	case f.Gateway.ok():
		s.State, s.Line = apitypes.DiagOK, fmt.Sprintf("%s已连接，路由器 %s 有回应（%s）", name, f.Gateway.Name, ms(f.Gateway.Latency))
	case web:
		s.State, s.Line = apitypes.DiagOK, name+"已连接"
	case f.LinksKnown && len(f.Links) == 0:
		s.State, s.Line = apitypes.DiagFail, "Wi‑Fi 和网线都没有连上。"
	case f.LinksKnown && link.Gateway == "":
		s.State, s.Line = apitypes.DiagFail, "已连接"+name+"，但没有拿到网关地址。断开重连这个网络，或重启路由器。"
	case !f.LinksKnown:
		s.State, s.Line = apitypes.DiagFail, "上不了网。看看 Wi‑Fi 或网线有没有连好。"
	default:
		s.State, s.Line = apitypes.DiagFail, fmt.Sprintf("连不上路由器 %s。看看 Wi‑Fi 信号或网线，或重启路由器。", f.Gateway.Name)
	}
	return s
}

// ---- 2. DNS ----

func dnsStep(f Facts) apitypes.DiagnoseStep {
	s := step("dns", "DNS 解析")
	if !f.DNSDone {
		return s
	}
	ok, sum := 0, time.Duration(0)
	for _, p := range f.Resolve {
		it := apitypes.DiagnoseItem{State: apitypes.DiagOK, Text: p.Name, Detail: ms(p.Latency)}
		if p.ok() {
			ok++
			sum += p.Latency
		} else {
			it.State, it.Detail = apitypes.DiagFail, p.Err
		}
		s.Items = append(s.Items, it)
	}
	prov := cmp.Or(f.DNS.Provider, f.Upstream.Name, "DNS 服务商")
	up := apitypes.DiagnoseItem{State: apitypes.DiagOK, Text: "DNS 服务商：" + prov, Detail: ms(f.Upstream.Latency)}
	if !f.Upstream.ok() {
		up.State, up.Detail = apitypes.DiagFail, f.Upstream.Err
	}
	s.Items = append(s.Items, up)
	change := apitypes.DiagnoseAction{Kind: "settings", Label: "换一个 DNS 服务商"}
	// Trafend's answers may come from its cache: the provider's own
	// answer time is what a new name costs
	var avg time.Duration
	if ok > 0 {
		avg = sum / time.Duration(ok)
	}
	if f.Upstream.ok() && f.Upstream.Latency > 0 {
		avg = f.Upstream.Latency
	}
	switch {
	case ok == 0 && !f.Upstream.ok() && f.DNS.Fallback:
		s.State, s.Line = apitypes.DiagFail, "加密 DNS 和这个网络自带的 DNS 都没有回应，域名解析不出来。"
	case ok == 0 && !f.Upstream.ok():
		s.State, s.Line = apitypes.DiagFail, "连不上 DNS 服务商 "+prov+"，域名解析不出来，网页会打不开。"
		s.Actions = append(s.Actions, change)
	case ok == 0:
		s.State, s.Line = apitypes.DiagFail, "Trafend 的 DNS 没有解析出结果。"
	case ok < len(f.Resolve):
		s.State, s.Line = apitypes.DiagWarn, fmt.Sprintf("有 %d 个域名没解析出来。", len(f.Resolve)-ok)
	case f.DNS.Fallback || !f.Upstream.ok():
		s.State, s.Line = apitypes.DiagWarn, "加密 DNS 连不上，暂时用这个网络自带的 DNS。常见于酒店、机场 Wi‑Fi 还没登录。"
	case avg > slowDNS:
		s.State, s.Line = apitypes.DiagWarn, "解析偏慢：要 "+ms(avg)+"。网页打开前会多等一会儿。"
		s.Actions = append(s.Actions, change)
	case f.DNS.SelfCheck == "failed":
		s.State, s.Line = apitypes.DiagWarn, "解析正常，但系统的 DNS 没有经过 Trafend，可能是 VPN 接管了网络。"
	default:
		enc := ""
		if f.DNS.Encrypted {
			enc = "，已加密"
		}
		s.State, s.Line = apitypes.DiagOK, fmt.Sprintf("解析正常 · %s%s，回应用时 %s", prov, enc, ms(avg))
	}
	return s
}

// ---- 3. 互联网 ----

func internetStep(f Facts) apitypes.DiagnoseStep {
	s := step("internet", "互联网")
	if !f.WebDone {
		return s
	}
	ok, sum := 0, time.Duration(0)
	var failed []string
	for _, p := range f.Web {
		it := apitypes.DiagnoseItem{State: apitypes.DiagOK, Text: p.Name, Detail: ms(p.Latency)}
		if p.ok() {
			ok++
			sum += p.Latency
		} else {
			it.State, it.Detail = apitypes.DiagFail, p.Err
			failed = append(failed, p.Name)
		}
		s.Items = append(s.Items, it)
	}
	switch {
	case portal(f):
		s.State, s.Line = apitypes.DiagWarn, "这个网络要先登录（酒店、机场、公司的 Wi‑Fi 常见）。登录页 Trafend 已暂时放行。"
		if f.PortalURL != "" {
			s.Actions = append(s.Actions, apitypes.DiagnoseAction{Kind: "open", Label: "打开登录页", URL: f.PortalURL})
		}
	case ok == len(f.Web) && sum/time.Duration(max(1, ok)) > slowWeb:
		s.State, s.Line = apitypes.DiagWarn, "能上网，但很慢：打开测试网站平均 "+ms(sum/time.Duration(ok))+"。"
	case ok == len(f.Web):
		s.State, s.Line = apitypes.DiagOK, "可以访问互联网，打开测试网站平均 "+ms(sum/time.Duration(max(1, ok)))
	case ok > 0:
		s.State, s.Line = apitypes.DiagWarn, "部分网站打不开："+strings.Join(failed, "、")+"。其他网站正常。"
	default:
		s.State, s.Line = apitypes.DiagFail, "打不开任何测试网站。"
	}
	return s
}

// portal: a login page sits in front of the internet (the check says so,
// or every site came back as some other page).
func portal(f Facts) bool {
	if !f.WebDone {
		return false
	}
	if f.Captive {
		return true
	}
	for _, p := range f.Web {
		if p.ok() || (p.Err != errRedirected.Error() && p.Err != errRewritten.Error()) {
			return false
		}
	}
	return len(f.Web) > 0
}

// ---- 4. Trafend 自身 ----

// reasonLabels name why a connection was blocked, as the log does.
var reasonLabels = map[string]string{
	apitypes.ListAds:           "广告与追踪列表",
	apitypes.ListMalware:       "恶意网站列表",
	apitypes.ListAdult:         "成人内容列表",
	apitypes.DeciderAppOff:     "应用已拒绝联网",
	apitypes.DeciderBypass:     "绕过 DNS",
	apitypes.DeciderScope:      "超出允许的范围",
	apitypes.DeciderPromptMiss: "待决定期间拦截",
	apitypes.DeciderUpstream:   "DNS 服务商拦截",
	apitypes.DeciderRebind:     "指向局域网",
	apitypes.DeciderUnknown:    "无法识别的程序",
	apitypes.DeciderRules:      "你设的网站规则",
	apitypes.DeciderKill:       "断网开关",
}

func reasonKey(c apitypes.Connection) string { return cmp.Or(c.Reason.List, c.Reason.Decider) }

// expected blocks are what Trafend is for (ads, malware): they rarely
// break anything. The others often are why something does not connect.
func expected(key string) bool {
	switch key {
	case apitypes.ListAds, apitypes.ListMalware, apitypes.ListAdult, apitypes.DeciderUpstream:
		return true
	}
	return false
}

// blockAction is how to undo a block, where one click can.
func blockAction(key, appID, domain string) *apitypes.DiagnoseAction {
	switch key {
	case apitypes.ListAds, apitypes.ListAdult:
		if domain != "" {
			return &apitypes.DiagnoseAction{Kind: "allowSite", Label: "放行此网站", Domain: domain}
		}
	case apitypes.ListMalware:
		return nil // not one click away
	case apitypes.DeciderAppOff, apitypes.DeciderPromptMiss, apitypes.DeciderUnknown:
		return &apitypes.DiagnoseAction{Kind: "allowApp", Label: "允许此应用", AppID: appID}
	case apitypes.DeciderUpstream:
		return &apitypes.DiagnoseAction{Kind: "settings", Label: "打开设置"}
	}
	if appID != "" {
		return &apitypes.DiagnoseAction{Kind: "openApp", Label: "管理它的联网", AppID: appID}
	}
	return nil
}

// matches reports an app ID within the scope ("" is every app).
func matches(scope, app string) bool { return scope == "" || app == scope }

// appName is the name of the app a diagnosis is about.
func appName(t TrafendState, app string) string {
	if app == "" {
		return ""
	}
	for _, a := range t.Apps {
		if a.ID == app {
			return a.Name
		}
	}
	for _, c := range t.Blocks {
		if c.AppID == app && c.AppName != "" {
			return c.AppName
		}
	}
	return app
}

func trafendStep(f Facts, query, name string) apitypes.DiagnoseStep {
	s := step("trafend", "Trafend 自身")
	if !f.TrafendDone {
		return s
	}
	t := f.Trafend
	win := fmt.Sprintf("最近 %d 分钟", max(1, int(t.Window.Minutes())))
	warn := func(text, detail string, a *apitypes.DiagnoseAction) {
		s.Items = append(s.Items, apitypes.DiagnoseItem{State: apitypes.DiagWarn, Text: text, Detail: detail, Action: a})
	}
	broken := ""
	for _, m := range t.Status.Modules {
		if m.Name == "firewall" && m.Level == apitypes.Red {
			broken = m.Text
		}
	}
	idle := ""
	switch {
	case t.Status.Stopped:
		idle = "拦截已完全停止（游戏模式），Trafend 现在不拦任何连接。"
	case t.Status.Paused:
		idle = "保护已暂停，Trafend 现在不拦任何连接。"
	}
	if idle != "" {
		s.Items = append(s.Items, apitypes.DiagnoseItem{State: apitypes.DiagWarn, Text: idle,
			Action: &apitypes.DiagnoseAction{Kind: "resume", Label: "恢复保护"}})
	}
	// questions waiting: their connections are held until answered
	pending := 0
	for _, p := range t.Prompts {
		if p.Expired || !matches(query, p.AppID) {
			continue
		}
		pending++
		detail := "它的连接在等你决定，暂时停着"
		if p.Domain != "" {
			detail = "想连接 " + p.Domain + "，在等你决定"
		}
		warn(p.AppName+" · 待决定", detail, &apitypes.DiagnoseAction{Kind: "answer", Label: "允许", PromptID: p.ID, AppID: p.AppID})
		s.Items[len(s.Items)-1].AppID = why(query, p.AppID)
	}
	// apps switched off, when asked about one
	denied := 0
	if query != "" {
		// its blocks below say the same, with the count
		shown := map[string]bool{}
		for _, c := range t.Blocks {
			if reasonKey(c) == apitypes.DeciderAppOff {
				shown[c.AppID] = true
			}
		}
		for _, a := range t.Apps {
			if a.State == apitypes.Denied && !shown[a.ID] && matches(query, a.ID) {
				denied++
				warn(a.Name+" · 应用已拒绝", "你关掉了它的联网", &apitypes.DiagnoseAction{Kind: "allowApp", Label: "允许此应用", AppID: a.ID})
			}
		}
	}
	// recent blocks, by app and reason
	type group struct {
		app, name, key string
		n              int
		domains        []string
		last           time.Time
	}
	groups := map[[2]string]*group{}
	var order []*group
	for _, c := range t.Blocks {
		if !matches(query, c.AppID) {
			continue
		}
		k := [2]string{c.AppID, reasonKey(c)}
		g := groups[k]
		if g == nil {
			g = &group{app: c.AppID, name: c.AppName, key: k[1], last: c.Start}
			groups[k] = g
			order = append(order, g)
		}
		g.n++
		d := cmp.Or(c.Domain, c.RemoteIP)
		if d != "" && !slices.Contains(g.domains, d) {
			g.domains = append(g.domains, d)
		}
	}
	slices.SortStableFunc(order, func(a, b *group) int {
		// what may break something first, then the most
		if x, y := expected(a.key), expected(b.key); x != y {
			return cmpBool(x, y)
		}
		return b.n - a.n
	})
	surprising, routine := 0, 0
	for i, g := range order {
		if expected(g.key) && query == "" {
			routine += g.n
		} else {
			surprising++
		}
		if i >= 8 {
			continue
		}
		label := cmp.Or(reasonLabels[g.key], g.key)
		detail := fmt.Sprintf("%d 次", g.n)
		if len(g.domains) > 0 {
			detail += " · " + strings.Join(g.domains[:min(2, len(g.domains))], "、")
			if len(g.domains) > 2 {
				detail += fmt.Sprintf(" 等 %d 个地址", len(g.domains))
			}
		}
		state := apitypes.DiagWarn
		if expected(g.key) && query == "" {
			state = apitypes.DiagOK
		}
		domain := ""
		if len(g.domains) == 1 {
			domain = g.domains[0]
		}
		s.Items = append(s.Items, apitypes.DiagnoseItem{State: state, Text: g.name + " · 被拦截：" + label, Detail: detail,
			Action: blockAction(g.key, g.app, domain), AppID: why(query, g.app)})
	}
	switch {
	case broken != "":
		s.State, s.Line = apitypes.DiagFail, broken+"。"
	case idle != "":
		s.State, s.Line = apitypes.DiagWarn, idle
	case pending > 0:
		s.State, s.Line = apitypes.DiagWarn, fmt.Sprintf("%d 个应用在等你决定，它们的连接暂时停着。", pending)
	case denied > 0:
		s.State, s.Line = apitypes.DiagWarn, "「"+name+"」的联网被你关掉了。"
	case surprising > 0 && query != "" && order[0].key == apitypes.DeciderAppOff:
		s.State, s.Line = apitypes.DiagWarn, "「"+name+"」的联网被你关掉了，"+win+"拦下了它的连接。"
	case surprising > 0 && query != "":
		s.State, s.Line = apitypes.DiagWarn, win+"，Trafend 拦下了「"+name+"」的连接。"
	case surprising > 0:
		s.State, s.Line = apitypes.DiagWarn, fmt.Sprintf("%s有 %d 类连接被拦下，可能有功能因此用不了。", win, surprising)
	case query != "":
		s.State, s.Line = apitypes.DiagOK, win+"没有拦截「"+name+"」的连接。"
	case routine > 0:
		s.State, s.Line = apitypes.DiagOK, fmt.Sprintf("%s拦下 %d 次广告和恶意网站，不影响正常使用。", win, routine)
	default:
		s.State, s.Line = apitypes.DiagOK, win+"没有拦截任何连接。"
	}
	return s
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// ---- 5. 带宽占用 ----

// Rate is bytes per second in words: 1.2 MB/s.
func Rate(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB/s", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%d KB/s", b>>10)
	}
	return fmt.Sprintf("%d B/s", b)
}

func bandwidthStep(f Facts) apitypes.DiagnoseStep {
	s := step("bandwidth", "带宽占用")
	if !f.RatesDone {
		return s
	}
	rates := slices.Clone(f.Rates)
	slices.SortStableFunc(rates, func(a, b AppRate) int { return cmp.Compare(b.In+b.Out, a.In+a.Out) })
	var in, out int64
	for _, r := range rates {
		in, out = in+r.In, out+r.Out
	}
	for i, r := range rates {
		if i == 5 || r.In+r.Out == 0 {
			break
		}
		s.Items = append(s.Items, apitypes.DiagnoseItem{State: apitypes.DiagOK, Text: r.Name,
			Detail: "↓ " + Rate(r.In) + "  ↑ " + Rate(r.Out),
			Action: &apitypes.DiagnoseAction{Kind: "openApp", Label: "查看", AppID: r.AppID}})
	}
	total := in + out
	switch {
	case total < idleRate:
		s.State, s.Line = apitypes.DiagOK, "现在几乎没有应用在占用网络。"
	case len(rates) > 0 && rates[0].In+rates[0].Out >= busyRate && (rates[0].In+rates[0].Out)*10 >= total*6:
		top := rates[0]
		s.State, s.Line = apitypes.DiagWarn, fmt.Sprintf("%s 正在占用大部分带宽（↓ %s  ↑ %s），别的应用可能会慢。", top.Name, Rate(top.In), Rate(top.Out))
		s.Items[0].State = apitypes.DiagWarn
	default:
		s.State, s.Line = apitypes.DiagOK, fmt.Sprintf("共 ↓ %s  ↑ %s，%s 用得最多。", Rate(in), Rate(out), rates[0].Name)
	}
	return s
}

// ---- verdict ----

func verdict(f Facts, steps []apitypes.DiagnoseStep, query string) (state, title, detail string) {
	by := map[string]apitypes.DiagnoseStep{}
	worst, warns := apitypes.DiagOK, 0
	running := false
	for _, s := range steps {
		by[s.Key] = s
		switch s.State {
		case apitypes.DiagRunning:
			running = true
		case apitypes.DiagFail:
			worst = apitypes.DiagFail
		case apitypes.DiagWarn:
			warns++
			if worst == apitypes.DiagOK {
				worst = apitypes.DiagWarn
			}
		}
	}
	// the first failure explains the ones after it (no network: no DNS, no web)
	for _, k := range []struct{ key, title string }{
		{"network", "没有连上网络"},
		{"dns", "DNS 解析出了问题"},
		{"internet", "连不上互联网"},
		{"trafend", "Trafend 的拦截出了问题"},
	} {
		if s := by[k.key]; s.State == apitypes.DiagFail {
			return apitypes.DiagFail, k.title, s.Line
		}
	}
	if running {
		return apitypes.DiagRunning, "正在诊断…", "大约需要几秒。"
	}
	if portal(f) {
		return apitypes.DiagWarn, "需要先登录这个网络", by["internet"].Line
	}
	t := by["trafend"]
	if query != "" {
		if t.State == apitypes.DiagWarn {
			return apitypes.DiagWarn, "「" + query + "」被 Trafend 挡住了", t.Line + "可以在下面处理。"
		}
		if worst == apitypes.DiagOK {
			return worst, "没有找到「" + query + "」连不上的原因", "网络正常，Trafend 最近 30 分钟也没有拦它的连接。可以在它里面再试一次，然后重新诊断；仍连不上，可能是对方的服务出了问题。"
		}
	}
	if worst == apitypes.DiagWarn {
		for _, s := range steps {
			if s.State == apitypes.DiagWarn {
				detail = s.Line
				break
			}
		}
		return worst, fmt.Sprintf("网络可用，有 %d 处值得留意", warns), detail
	}
	return apitypes.DiagOK, "网络正常", "如果某个应用还是连不上，在它的详情页点「诊断联网」。"
}

// why is the app an item can be looked into on its own (only on the
// whole diagnosis: one about the app already is).
func why(scope, app string) string {
	if scope != "" || app == "" {
		return ""
	}
	return app
}
