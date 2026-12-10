// Package privacy looks for ways someone could be watching what you do on
// this computer without your knowing: monitoring and management software,
// remote control, HTTPS being decrypted, and apps whose network habits
// look like reporting in. It only finds and explains; what to do about it
// is the user's call (on a work computer monitoring is often allowed).
package privacy

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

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
		if !ok && in.FileInfo != nil && path != "" && !inWindows(path) {
			var product, company string
			signer, product, company = in.FileInfo(path)
			v, ok = match(signer, product, company)
		}
		if !ok {
			return
		}
		f := found[v.name]
		if f == nil {
			f = &apitypes.PrivacyFinding{ID: "sw:" + v.name, Group: v.group, Level: v.level, Kind: v.kind, Sees: sees[v.kind],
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
			f = &apitypes.PrivacyFinding{ID: "sw:" + v.name, Group: v.group, Level: v.level, Kind: v.kind, Sees: sees[v.kind],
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
			Evidence: []string{"已登记到 " + m.MDM}, Advice: "公司配发的电脑通常如此。如果这是你自己的电脑，而你不记得登记过，去「设置 → 账户 → 访问工作或学校」里看看。"})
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
		if known, av := interceptor(n + " " + strings.Join(c.Subject.Organization, " ")); known {
			f := apitypes.PrivacyFinding{ID: "root:" + n, Group: "https", Level: "warn", Kind: "根证书", Title: "电脑信任了「" + n + "」的根证书",
				Sees:     "有了它，配套的设备或软件可以解密你的 HTTPS 连接而不报警",
				Evidence: []string{fmt.Sprintf("根证书「%s」，有效期到 %s", n, c.NotAfter.Format("2006-01-02"))},
				Advice:   "公司电脑常有这种证书。如果这是你自己的电脑，可以在「管理计算机证书 → 受信任的根证书颁发机构」里删掉它。"}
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

	// ③ behaviour: reporting in
	var odds []apitypes.PrivacyFinding
	for _, h := range in.Habits {
		a := h.App
		if matched[a.ID] || a.System || a.Kind == "vpn" || ordinary(a) {
			continue
		}
		var ev []string
		heavy := h.Out >= 50<<20 && h.Out >= 3*h.In
		if heavy {
			ev = append(ev, fmt.Sprintf("过去 24 小时上传 %s，只下载了 %s", size(h.Out), size(h.In)))
		}
		if h.NightOut >= 20<<20 {
			ev = append(ev, fmt.Sprintf("深夜 0–6 点还上传了 %s", size(h.NightOut)))
		}
		beacon := h.BeaconN >= 24 && h.Out > h.In && h.Out >= 1<<20
		if beacon {
			ev = append(ev, fmt.Sprintf("每隔约 %s 准时连一次 %s，共 %d 次", every(h.BeaconGap), h.Beacon, h.BeaconN))
		}
		if !(heavy || (beacon && (h.NightOut >= 20<<20 || a.TeamID == ""))) {
			continue
		}
		if a.TeamID == "" {
			ev = append(ev, "没有数字签名")
		}
		odds = append(odds, apitypes.PrivacyFinding{ID: "app:" + a.ID, Group: "behavior", Level: "warn", Kind: "行为可疑",
			Title: a.Name, AppID: a.ID, Path: a.Path, Evidence: ev, Sees: "说不准：它往外传的数据比收到的多得多，像是在上报什么",
			Advice: "不一定有问题：备份、同步、上传视频也会这样。认识它就不用管；不认识，可以在它的页面关掉联网，看看有没有东西坏掉。"})
	}
	slices.SortFunc(odds, func(x, y apitypes.PrivacyFinding) int { return strings.Compare(x.Title, y.Title) })
	for _, f := range odds[:min(len(odds), 5)] {
		add(f)
	}

	r.Checks = []apitypes.PrivacyCheck{
		{Group: "monitor", Text: fmt.Sprintf("核对了 %d 个程序和系统服务、%d 个内核组件，对照 %d 款监控、管控和远程控制软件", len(in.System.Items)+len(in.Apps), len(in.System.Kernel), len(vendors))},
		{Group: "https", Text: httpsCheck(reached, len(in.System.Roots))},
		{Group: "behavior", Text: fmt.Sprintf("看了 %d 个应用过去 24 小时的网络行为：上传量、深夜活动、定时上报", len(in.Habits))},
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
	switch v.kind {
	case "远程控制":
		return "你自己装来用的就没关系。不记得装过，或者设了「无人值守 / 免密码访问」，别人就能随时连进来：卸载它，或关掉无人值守访问。"
	case "公司 VPN":
		return "连公司内网用的。连着它时，走 VPN 的流量公司能看到；断开后就不经过它了。"
	case "企业安全":
		return "公司电脑上很常见，用来防病毒和攻击。个人电脑上出现，说明有人以组织的名义管着这台电脑。"
	case "家长控制":
		return "通常是家长装的。不记得装过，可以在「设置 → 应用」里找到它。"
	case "间谍软件":
		return "这类软件专门用来偷偷监视。不是你自己装的，建议卸载，并改掉重要账号的密码。"
	}
	return "公司电脑上可能是公司按规定装的：先问问 IT。个人电脑上出现，而你不记得装过，可以在「设置 → 应用」里卸载；卸不掉，多半有管理员权限在保护它。" +
		"在 Trafend 里关掉它的联网能拦住上报，但它可能会把「连不上」报告给管理员。"
}

// ordinary apps upload a lot for plain reasons: browsers, sync, meetings,
// chat, developer tools, games and streaming (by executable name).
var ordinaryExes = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`chrome msedge firefox brave opera vivaldi arc safari 360se 360chrome qqbrowser sogouexplorer
		onedrive dropbox googledrivefs icloud icloudservices icloudphotos baidunetdisk nutstore aliyundrive synologydrive boxsync
		zoom ms-teams teams slack wemeetapp dingtalk lark feishu wechat weixin wechatappex qq tim telegram discord whatsapp line
		git git-remote-https ssh scp sftp rsync docker com.docker.backend vmmem code cursor node python pythonw go claude
		obs64 obs steam steamwebhelper spotify backblaze bztransmit veeam acronis macrium`) {
		ordinaryExes[n] = true
	}
}

func ordinary(a apitypes.App) bool {
	base := strings.ToLower(a.Path)
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	if ordinaryExes[base] || ordinaryExes[strings.ToLower(a.Name)] {
		return true
	}
	for _, w := range []string{"百度网盘", "坚果云", "阿里云盘", "腾讯会议", "钉钉", "飞书", "微信"} {
		if strings.Contains(a.Name, w) {
			return true
		}
	}
	return false
}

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
