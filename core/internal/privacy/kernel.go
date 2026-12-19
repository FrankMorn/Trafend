package privacy

import (
	"slices"
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// purpose is what a minifilter's altitude says it is for (Microsoft
// assigns altitudes by purpose); "" for ones that do not watch.
func purpose(alt int) (string, bool) {
	switch {
	case alt >= 360000 && alt <= 389999:
		return l10n.T("监视文件操作"), true // FSFilter Activity Monitor
	case alt >= 320000 && alt <= 329999:
		return l10n.T("查毒时扫描文件"), false // Anti-Virus
	case alt >= 140000 && alt <= 149999:
		return l10n.T("文件加解密"), true // Encryption: DLP
	case alt >= 260000 && alt <= 269999:
		return l10n.T("审查文件内容"), true // Content Screener
	case alt >= 300000 && alt <= 309999:
		return l10n.T("复制文件"), true // Replication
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
			what = l10n.Tn(h.Count, "检查网络流量（%d 个钩子）", h.Count)
		case "net":
			what = l10n.T("可见全部网络数据包")
		case "es":
			what = l10n.T("可见程序启动和文件读写（端点安全扩展）")
		case "ne":
			what = l10n.T("查看或过滤网络连接（网络扩展）")
		case "kext":
			what = l10n.T("在内核中运行（内核扩展）")
		}
		signer, product, company := "", "", ""
		if info != nil && h.Path != "" {
			signer, product, company = info(h.Path)
		}
		if microsoft(h, signer, company) || strings.HasPrefix(h.Name, "com.apple.") || ours(h) {
			continue
		}
		label := display(h)
		ev := l10n.Tf("内核驱动「%s」：%s", label, what)
		if h.Kind == "es" || h.Kind == "ne" || h.Kind == "kext" {
			ev = l10n.Tf("系统扩展「%s」：%s", label, what)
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
			av = append(av, l10n.T("抓包驱动 Npcap：随 Wireshark 等工具安装，可见全部网络流量"))
			continue
		}
		if isAV(label + " " + signer + " " + company) {
			av = append(av, l10n.Tf("%s：%s", label, what))
			continue
		}
		if !watch {
			av = append(av, l10n.Tf("%s：%s", label, what))
			continue
		}
		if h.Kind == "ne" {
			// every VPN, proxy and firewall on a Mac is one: told, not warned
			nets = append(nets, l10n.Tf("%s：%s", label, what))
			continue
		}
		if company != "" && !strings.Contains(label, company) {
			label = l10n.Tf("%s（%s）", label, company)
		}
		unknown = append(unknown, l10n.Tf("%s：%s", label, what))
	}
	var out []apitypes.PrivacyFinding
	if len(unknown) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "kernel", Group: "monitor", Level: "warn", Kind: pick(l10n.T("内核驱动"), l10n.T("系统扩展")),
			Title: pick(l10n.Tn(len(unknown), "%d 个未知第三方组件在内核层监视", len(unknown)),
				l10n.Tn(len(unknown), "%d 个未知第三方组件在系统底层监视", len(unknown))), Evidence: unknown,
			Sees: pick(l10n.T("内核组件先于所有应用看到文件读写和网络流量，Trafend 无法阻止其在本机查看"),
				l10n.T("系统底层组件先于所有应用看到程序启动、文件读写和网络流量，Trafend 无法阻止其在本机查看")),
			Advice: pick(l10n.T("多由备份、加密盘、虚拟机、VPN、游戏反作弊等软件安装。不认识的可搜索名称，或在「设置 → 应用」中查找。"),
				l10n.T("多由 VPN、备份、虚拟机等软件安装。不认识的可搜索名称，或在「系统设置 → 通用 → 登录项与扩展」中查看。"))})
	}
	if len(nets) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "sysext-net", Group: "monitor", Level: "info", Kind: l10n.T("系统扩展"),
			Title: l10n.Tn(len(nets), "已安装 %d 个网络扩展", len(nets)), Evidence: nets,
			Sees:   l10n.T("网络扩展可查看或改道本机网络连接，VPN、代理和防火墙均依赖它"),
			Advice: l10n.T("自行安装的 VPN 或代理无需处理。不认识的可在「系统设置 → 通用 → 登录项与扩展 → 网络扩展」中查看。")})
	}
	if len(av) > 0 {
		out = append(out, apitypes.PrivacyFinding{ID: "kernel-av", Group: "monitor", Level: "info", Kind: l10n.T("内核驱动"),
			Title: l10n.T("杀毒和抓包软件的内核组件"), Evidence: av,
			Sees:   l10n.T("杀毒软件需在内核层检查文件和网络以拦截病毒；抓包驱动可见全部流量"),
			Advice: l10n.T("自行安装的无需处理。")})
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
	for _, m := range append(slices.Clone(pc().AVInterceptors), "huorong", "火绒", "hrwfp", "sysdiag", "360", "qihoo", "tencent", "腾讯", "kingsoft", "金山", "mcafee", "sophos", "malwarebytes") { // l10n:keep: matched against names and signers
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}
