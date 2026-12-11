package privacy

import (
	"fmt"
	"slices"
	"strings"

	"trafend.local/core/pkg/apitypes"
)

// purpose is what a minifilter's altitude says it is for (Microsoft
// assigns altitudes by purpose); "" for ones that do not watch.
func purpose(alt int) (string, bool) {
	switch {
	case alt >= 360000 && alt <= 389999:
		return "监视文件操作", true // FSFilter Activity Monitor
	case alt >= 320000 && alt <= 329999:
		return "查毒时检查文件", false // Anti-Virus
	case alt >= 140000 && alt <= 149999:
		return "给文件加解密", true // Encryption: DLP
	case alt >= 260000 && alt <= 269999:
		return "审查文件内容", true // Content Screener
	case alt >= 300000 && alt <= 309999:
		return "复制文件", true // Replication
	}
	return "", false
}

// kernelFindings looks at kernel hooks: those of known monitoring software
// join its finding as evidence; other third-party ones are listed so the
// user knows what runs below every app, Trafend included.
func kernelFindings(hooks []Hook, info func(string) (string, string, string), found func(vendor, string, string) bool) []apitypes.PrivacyFinding {
	var unknown, av, nets []string
	for _, h := range hooks {
		what := ""
		watch := true
		switch h.Kind {
		case "file":
			what, watch = purpose(h.Altitude)
			if what == "" {
				continue
			}
		case "wfp":
			what = fmt.Sprintf("检查网络流量（%d 个钩子）", h.Count)
		case "net":
			what = "看到每一个网络数据包"
		case "es":
			what = "看到每个程序的启动和文件读写（端点安全扩展）"
		case "ne":
			what = "看到或过滤网络连接（网络扩展）"
		case "kext":
			what = "在内核里运行（内核扩展）"
		}
		signer, product, company := "", "", ""
		if info != nil && h.Path != "" {
			signer, product, company = info(h.Path)
		}
		if microsoft(h, signer, company) || strings.HasPrefix(h.Name, "com.apple.") || ours(h) {
			continue
		}
		label := display(h)
		ev := fmt.Sprintf("内核驱动「%s」：%s", label, what)
		if h.Kind == "es" || h.Kind == "ne" || h.Kind == "kext" {
			ev = fmt.Sprintf("系统扩展「%s」：%s", label, what)
		}
		team := ""
		if h.Team != "" {
			team = "(" + h.Team + ")" // as in a code signature
		}
		if v, ok := match(h.Name, h.Display, h.Path, h.Service, team, signer, product, company); ok {
			if found(v, ev, h.Path) {
				continue
			}
		}
		if npcap(h) {
			av = append(av, "抓包驱动 Npcap：装了 Wireshark 这类抓包工具就会有，有了它程序能看到所有网络流量")
			continue
		}
		if isAV(label + " " + signer + " " + company) {
			av = append(av, fmt.Sprintf("%s：%s", label, what))
			continue
		}
		if !watch {
			av = append(av, fmt.Sprintf("%s：%s", label, what))
			continue
		}
		if h.Kind == "ne" {
			// every VPN, proxy and firewall on a Mac is one: told, not warned
			nets = append(nets, fmt.Sprintf("%s：%s", label, what))
			continue
		}
		if company != "" && !strings.Contains(label, company) {
			label += "（" + company + "）"
		}
		unknown = append(unknown, fmt.Sprintf("%s：%s", label, what))
	}
	var out []apitypes.PrivacyFinding
	if len(unknown) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "kernel", Group: "monitor", Level: "warn", Kind: pick("内核驱动", "系统扩展"),
			Title: fmt.Sprintf(pick("有 %d 个不认识的第三方组件在内核里监视", "有 %d 个不认识的第三方组件在系统底层监视"), len(unknown)), Evidence: unknown,
			Sees: pick("内核里的组件比所有应用都早一步，能看到文件读写或网络流量，Trafend 也拦不住它在本机看",
				"系统底层的组件比所有应用都早一步，能看到程序启动、文件读写或网络流量，Trafend 也拦不住它在本机看"),
			Advice: pick("很多是正常软件装的：备份、加密盘、虚拟机、VPN、游戏反作弊。挨个搜一下名字；不认识的，到「设置 → 应用」里找对应的软件。",
				"很多是正常软件装的：VPN、备份、虚拟机。挨个搜一下名字；不认识的，到「系统设置 → 通用 → 登录项与扩展」里看是哪个软件装的。")})
	}
	if len(nets) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "sysext-net", Group: "monitor", Level: "info", Kind: "系统扩展",
			Title: fmt.Sprintf("装了 %d 个网络扩展", len(nets)), Evidence: nets,
			Sees:   "网络扩展能看到或改走这台电脑的网络连接，VPN、代理和防火墙都靠它工作",
			Advice: "你自己装的 VPN 或代理就没问题。不认识的，到「系统设置 → 通用 → 登录项与扩展 → 网络扩展」里看是哪个软件装的。"})
	}
	if len(av) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "kernel-av", Group: "monitor", Level: "info", Kind: "内核驱动",
			Title: "杀毒和抓包软件的内核组件", Evidence: av,
			Sees:   "杀毒软件要在内核里检查文件和网络才能拦病毒；抓包驱动能看到全部流量",
			Advice: "你自己装的就没问题。"})
	}
	return out
}

func display(h Hook) string {
	d := h.Display
	if strings.HasPrefix(d, "@") {
		if i := strings.LastIndex(d, ";"); i >= 0 {
			d = d[i+1:]
		} else {
			d = ""
		}
	}
	if d == "" {
		d = h.Name
	}
	return d
}

func microsoft(h Hook, signer, company string) bool {
	// not the signer: drivers Microsoft certifies (WHQL) carry its signature
	s := strings.ToLower(company + " " + h.Name + " " + h.Display)
	return strings.Contains(s, "microsoft") || strings.HasPrefix(strings.ToLower(h.Name), "ms_") ||
		strings.Contains(s, "vmswitch") || strings.Contains(s, "windows defender") ||
		(h.Kind == "wfp" && (strings.Contains(s, "windows") || h.Name == ""))
}

func ours(h Hook) bool {
	s := strings.ToLower(h.Name + " " + h.Display + " " + h.Path)
	return strings.Contains(s, "windivert") || strings.Contains(s, "trafend")
}

func npcap(h Hook) bool {
	s := strings.ToLower(h.Name + " " + h.Display)
	return strings.Contains(s, "npcap") || strings.Contains(s, "winpcap") || strings.Contains(s, "npf")
}

func isAV(s string) bool {
	l := strings.ToLower(s)
	for _, m := range append(slices.Clone(pc().AVInterceptors), "huorong", "火绒", "hrwfp", "sysdiag", "360", "qihoo", "tencent", "腾讯", "kingsoft", "金山", "mcafee", "sophos", "malwarebytes") {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}
