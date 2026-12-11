// Package privacy looks for ways someone could be watching what you do on
// this computer without your knowing: monitoring and management software,
// remote control, HTTPS being decrypted, and apps whose network habits
// look like reporting in. It only finds and explains; what to do about it
// is the user's call (on a work computer monitoring is often allowed).
package privacy

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
)

// Inputs is what a check looks at.
type Inputs struct {
	System   System
	Apps     []apitypes.App
	Habits   []netlog.Habit // the last 24 hours
	Probes   []Probe
	FileInfo func(path string) (signer, product, company string) // nil: unknown
	Self     string                                              // Trafend's own executable
}

// Check runs every check on the inputs.
func Check(ctx context.Context, in Inputs) apitypes.PrivacyReport {
	r := apitypes.PrivacyReport{At: time.Now()}
	add := func(f apitypes.PrivacyFinding) { r.Findings = append(r.Findings, f) }
	habits := map[string]netlog.Habit{}
	byPath := map[string]apitypes.App{}
	for _, h := range in.Habits {
		habits[h.App.ID] = h
	}
	for _, a := range in.Apps {
		if a.Path != "" {
			byPath[strings.ToLower(a.Path)] = a
		}
	}

	// ① software, by what it is
	found := map[string]*apitypes.PrivacyFinding{}
	var order []string
	matched := map[string]bool{} // app IDs already reported
	consider := func(path, name, display string, service, running bool) {
		if path != "" && strings.EqualFold(path, in.Self) {
			return
		}
		v, ok := match(path, name, display)
		signer := ""
		if !ok && in.FileInfo != nil && path != "" && !inWindows(path) && !appleSystem(path) {
			var product, company string
			signer, product, company = in.FileInfo(path)
			v, ok = match(signer, product, company)
		}
		if !ok {
			return
		}
		f := found[v.name]
		if f == nil {
			f = &apitypes.PrivacyFinding{ID: "sw:" + v.name, Group: v.group, Level: v.level, Kind: v.kind, Sees: pc().Kinds[v.kind].Sees,
				Title: v.name, Advice: advice(v)}
			if v.maker != "" && !strings.Contains(v.name, v.maker) {
				f.Title += " · " + v.maker
			}
			found[v.name] = f
			order = append(order, v.name)
		}
		switch {
		case service && display != "":
			f.Evidence = appendOnce(f.Evidence, fmt.Sprintf("系统服务「%s」%s", display, state(running)))
		case service:
			f.Evidence = appendOnce(f.Evidence, fmt.Sprintf("系统服务 %s %s", name, state(running)))
		case running:
			f.Evidence = appendOnce(f.Evidence, "正在运行："+name)
		}
		if signer != "" {
			f.Evidence = appendOnce(f.Evidence, "数字签名："+signer)
		}
		if path != "" && f.Path == "" {
			f.Path = path
		}
		f.Running = f.Running || running
		if a, ok := byPath[strings.ToLower(path)]; ok {
			f.AppID = a.ID
			matched[a.ID] = true
			if h, ok := habits[a.ID]; ok && h.Conns > 0 {
				f.Evidence = appendOnce(f.Evidence, fmt.Sprintf("过去 24 小时联网 %d 次，上传 %s，下载 %s", h.Conns, size(h.Out), size(h.In)))
			}
		}
	}
	for _, it := range in.System.Items {
		consider(it.Path, it.Name, it.Display, it.Service, it.Running)
	}
	for _, a := range in.Apps {
		consider(a.Path, a.Name, "", false, false)
	}
	// kernel hooks: evidence for software found above, or listed
	kernel := kernelFindings(in.System.Kernel, in.FileInfo, func(v vendor, ev, path string) bool {
		f := found[v.name]
		if f == nil {
			f = &apitypes.PrivacyFinding{ID: "sw:" + v.name, Group: v.group, Level: v.level, Kind: v.kind, Sees: pc().Kinds[v.kind].Sees,
				Title: v.name, Advice: advice(v), Path: path}
			if v.maker != "" && !strings.Contains(v.name, v.maker) {
				f.Title += " · " + v.maker
			}
			found[v.name] = f
			order = append(order, v.name)
		}
		f.Evidence = appendOnce(f.Evidence, ev)
		return true
	})
	for _, n := range order {
		add(*found[n])
	}
	for _, f := range kernel {
		add(f)
	}
	if m := in.System.Managed; m.MDM != "" {
		add(apitypes.PrivacyFinding{ID: "mdm", Group: "remote", Level: "warn", Kind: "设备管理", Title: "这台电脑由组织远程管理",
			Sees:     "管理员可以远程安装软件、改设置、下发证书和策略，有的还能查看位置或抹掉数据",
			Evidence: []string{"已登记到 " + m.MDM}, Advice: pick("公司配发的电脑通常如此。如果这是你自己的电脑，而你不记得登记过，去「设置 → 账户 → 访问工作或学校」里看看。",
				"公司配发的 Mac 通常如此。如果这是你自己的 Mac，而你不记得登记过，去「系统设置 → 通用 → 设备管理」里看看。")})
	}
	if m := in.System.Managed; m.Domain != "" {
		add(apitypes.PrivacyFinding{ID: "domain", Group: "remote", Level: "info", Kind: "设备管理", Title: "这台电脑加入了公司的域",
			Sees:     "域管理员可以下发策略、安装软件和证书，也能登录这台电脑",
			Evidence: []string{"域：" + m.Domain}, Advice: "公司电脑通常如此；个人电脑一般不会加入域。"})
	}

	// ② HTTPS: who signs what this network returns, and extra trusted roots
	reached := 0
	var bad []string
	issuer := ""
	for _, p := range in.Probes {
		if p.Err != "" {
			continue
		}
		reached++
		if !p.Public {
			bad = append(bad, fmt.Sprintf("连 %s 时，证书由「%s」签发，不是公共证书机构", p.Host, p.Issuer))
			issuer = p.Issuer
		}
	}
	if len(bad) > 0 {
		known, av := interceptor(issuer)
		f := apitypes.PrivacyFinding{ID: "https", Group: "https", Level: "alert", Kind: "HTTPS 解密", Evidence: bad,
			Title: "你的 HTTPS 连接正在被解密", Sees: "你访问的网站和其中的内容：搜索、聊天、表单里填的东西，加密的网页也看得到",
			Advice: "这通常是公司网络的上网行为管理设备、电脑上的监控软件，或者你自己装的抓包工具。在公司网络里很常见；在家里或公共 Wi‑Fi 出现，就要当心。"}
		switch {
		case av:
			f.Level, f.Kind, f.Title = "info", "杀毒软件", "杀毒软件在检查你的 HTTPS 连接"
			f.Sees = "杀毒软件能看到加密网页的内容，用来查病毒，通常无害"
			f.Advice = "这是「" + issuer + "」的网页防护功能。不想让它检查，可以在它的设置里关掉 HTTPS 扫描。"
		case known:
			f.Title = "你的 HTTPS 连接正在被「" + issuer + "」解密"
		}
		add(f)
	}
	extra := ExtraRoots(in.System.Roots)
	var odd []string
	for _, c := range extra {
		n := name(c.Subject)
		if pluginRoot(n + " " + strings.Join(c.Subject.Organization, " ")) {
			add(apitypes.PrivacyFinding{ID: "root:" + n, Group: "https", Level: "info", Kind: "网站安全插件", Title: "网站安全插件装的根证书「" + n + "」",
				Sees:     "网银等网站要求装的插件用它和网页在本机通信，不用来解密你的连接。但它留在系统的信任列表里，有研究发现这类证书的私钥可以从插件里取出来，被拿到的话别人能伪造网站",
				Evidence: []string{fmt.Sprintf("根证书「%s」，有效期到 %s", n, c.NotAfter.Format("2006-01-02"))},
				Advice: pick("还在用这家网银就留着；不用了，卸载插件后在「管理计算机证书 → 受信任的根证书颁发机构」里删掉它（卸载程序常常不删）。",
					"还在用这家网银就留着；不用了，卸载插件后在「钥匙串访问 → 系统」里删掉它（卸载程序常常不删）。")})
			continue
		}
		if known, av := interceptor(n + " " + strings.Join(c.Subject.Organization, " ")); known {
			f := apitypes.PrivacyFinding{ID: "root:" + n, Group: "https", Level: "warn", Kind: "根证书", Title: "电脑信任了「" + n + "」的根证书",
				Sees:     "有了它，配套的设备或软件可以解密你的 HTTPS 连接而不报警",
				Evidence: []string{fmt.Sprintf("根证书「%s」，有效期到 %s", n, c.NotAfter.Format("2006-01-02"))},
				Advice: pick("公司电脑常有这种证书。如果这是你自己的电脑，可以在「管理计算机证书 → 受信任的根证书颁发机构」里删掉它。",
					"公司电脑常有这种证书。如果这是你自己的 Mac，可以在「钥匙串访问 → 系统」里删掉它。")}
			if av {
				f.Level, f.Kind = "info", "杀毒软件"
				f.Sees = "杀毒软件用它检查加密网页里的病毒，通常无害"
			}
			add(f)
			continue
		}
		odd = append(odd, fmt.Sprintf("%s（到 %s）", n, c.NotAfter.Format("2006-01-02")))
	}
	if len(odd) > 0 {
		add(apitypes.PrivacyFinding{ID: "roots", Group: "https", Level: "info", Kind: "根证书",
			Title: fmt.Sprintf("电脑额外信任了 %d 个非公共根证书", len(odd)), Evidence: odd[:min(len(odd), 10)],
			Sees:   "这些证书签发的网站证书，浏览器都会当真。大多来自电脑厂商、开发工具或公司",
			Advice: "不认识的可以搜一下名字。上面「HTTPS 正在被解密」没有出现，说明目前没有被用来解密你的连接。"})
	}

	// ③ behaviour (reporting in, uploads, new places) is the behaviour
	// analysis's (internal/risk): it runs all the time, against each app's
	// usual, and the privacy page shows its findings in this group.

	r.Checks = []apitypes.PrivacyCheck{
		{Group: "monitor", Text: fmt.Sprintf("核对了 %d 个程序和系统服务、%d 个内核组件，对照 %d 款监控、管控、远程控制和杀毒软件", len(in.System.Items)+len(in.Apps), len(in.System.Kernel), len(pc().vendors))},
		{Group: "https", Text: httpsCheck(reached, len(in.System.Roots))},
		{Group: "behavior", Text: "持续留意各个应用的联网行为：定时上报、上传突增、陌生去处、可疑的 DNS 查询（每 15 分钟看一次）"},
		{Group: "remote", Text: "检查了远程控制软件、公司域和设备管理（MDM）"},
	}
	order2 := map[string]int{"alert": 0, "warn": 1, "info": 2}
	slices.SortStableFunc(r.Findings, func(x, y apitypes.PrivacyFinding) int { return order2[x.Level] - order2[y.Level] })
	return r
}

func httpsCheck(reached, roots int) string {
	if reached == 0 {
		return fmt.Sprintf("没连上测试网站，这次没能检查 HTTPS 有没有被解密；检查了 %d 个受信任的根证书", roots)
	}
	return fmt.Sprintf("连了 %d 个知名网站核对证书，检查了 %d 个受信任的根证书", reached, roots)
}

func advice(v vendor) string {
	k := pc().Kinds[v.kind]
	if onMac && k.AdviceMac != "" {
		return k.AdviceMac
	}
	return k.Advice
}

// onMac picks the macOS wording of advice (where to find settings).
var onMac = runtime.GOOS == "darwin"

func pick(windows, mac string) string {
	if onMac {
		return mac
	}
	return windows
}

func ordinary(a apitypes.App) bool { return known.Ordinary(a.Name, a.Path) }

func inWindows(p string) bool {
	l := strings.ToLower(strings.ReplaceAll(p, "/", "\\"))
	return strings.HasPrefix(l, `c:\windows\`) || strings.HasPrefix(l, `\systemroot\`) || strings.HasPrefix(l, `system32\`)
}

func state(running bool) string {
	if running {
		return "正在运行"
	}
	return "已安装，开机启动"
}

func appendOnce(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

func size(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}

func every(d time.Duration) string {
	if d >= time.Minute {
		return fmt.Sprintf("%.0f 分钟", d.Minutes())
	}
	return fmt.Sprintf("%.0f 秒", d.Seconds())
}
