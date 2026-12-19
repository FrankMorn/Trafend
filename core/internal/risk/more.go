package risk

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Listener is a program that began to accept connections from other
// devices.
type Listener struct {
	App   string
	Port  int
	First time.Time // when it was first seen listening
}

// Regions is where an app's connections went, by country or region.
type Regions struct {
	Days  int                 // earlier days it connected anywhere
	Known map[string]bool     // countries before today
	Today map[string][]string // today's, with some of the places
}

// more adds the findings about what apps connect to (system tools,
// services that carry data out, odd ports, scanning the network), what
// they open, and who knocks from outside.
func more(in Inputs, out *Output, add func(apitypes.RiskFinding), app func(string) apitypes.App, m float64) {
	r := rs()
	unsigned := func(a apitypes.App) bool { return a.TeamID == "" && a.SigningID == "" && !a.System }
	byApp := map[string][]netlog.Summary{}
	for _, s := range in.Conns {
		byApp[s.App] = append(byApp[s.App], s)
	}
	ids := make([]string, 0, len(byApp))
	for id := range byApp {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	flag := func(app string, dests []string, f string) {
		if len(dests) > 0 {
			out.Flags = append(out.Flags, Flag{App: app, Dests: dests, Flag: f, From: in.Now.Add(-24 * time.Hour)})
		}
	}

	for _, id := range ids {
		a, ss := app(id), byApp[id]

		// ⑦ a system tool that fetches and runs code, reaching outside
		if ScriptTool(a.Path) {
			var dests []string
			n := 0
			by, cmd := "", ""
			for _, s := range ss {
				if !public(s.IP) || benign(strings.ToLower(s.Dest)) {
					continue
				}
				dests = appendNew(dests, s.Dest)
				n += s.Conns
				by, cmd = first(by, s.StartedBy), first(cmd, s.Cmdline)
			}
			if len(dests) > 0 {
				lure := r.lures[exeBase(by)] || r.lures[strings.ToLower(by)]
				hint := ""
				for _, h := range r.CmdHints {
					if strings.Contains(strings.ToLower(cmd)+" ", h) {
						hint = h
						break
					}
				}
				level, title := "info", l10n.Tf("%s 连接了外部网站", a.Name)
				_, agent := known.AgentOf(by, "")
				if lure || hint != "" && !agent {
					level = "notice" // a coding agent runs scripts like this all day
				}
				if lure {
					title = l10n.Tf("由 %s 启动的 %s 连接了外部网站", by, a.Name)
				}
				ev := []string{}
				if by != "" {
					ev = append(ev, l10n.Tf("启动它的程序：%s", by))
				}
				if cmd != "" {
					ev = append(ev, l10n.Tf("命令行：%s", cmd))
				}
				ev = append(ev, l10n.Tf("去向：%s", strings.Join(dests[:min(len(dests), 5)], l10n.T("、"))))
				add(apitypes.RiskFinding{ID: "script:" + id, Kind: "script", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
					Title: title, Detail: l10n.Tn(n, "%s · 24 小时内 %d 次", placesText(dests), n), Evidence: ev,
					Advice: l10n.T("这类系统工具能直接下载并运行代码，常被恶意文档、网页和木马利用。如果是你或已知软件在运行脚本，可确认正常；否则建议拒绝它联网并查杀病毒。")})
				flag(id, dests, apitypes.FlagScript)
			}
		}

		// ⑧ public services that carry data out or commands in
		if !known.Browser(a.Path) {
			type hit struct {
				label string
				sites []string
				conns int
				out   int64
			}
			hits := map[string]*hit{}
			var kinds []string
			for _, s := range ss {
				host := strings.ToLower(s.Dest)
				for _, svc := range r.Services {
					if !under(host, svc.Site) || owned(a.Path, a.Name, svc.Owners) {
						continue
					}
					if a.Kind == "vpn" && (svc.Kind == "tunnel" || svc.Kind == "ddns") {
						continue
					}
					h := hits[svc.Kind]
					if h == nil {
						h = &hit{label: svc.Label}
						hits[svc.Kind] = h
						kinds = append(kinds, svc.Kind)
					}
					h.sites = appendNew(h.sites, s.Dest)
					h.conns += s.Conns
					h.out += s.Out
					break
				}
			}
			for _, k := range kinds {
				h := hits[k]
				risky := unsigned(a) || ScriptTool(a.Path)
				level := "info"
				if risky {
					level = "notice"
				}
				if k == "ipcheck" {
					if !risky {
						continue // many apps look up their own address
					}
					level = "info"
				}
				add(apitypes.RiskFinding{ID: "service:" + k + ":" + id, Kind: "service", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
					Title:    l10n.Tf("连接了%s", l10n.T(h.label)),
					Detail:   l10n.Tn(h.conns, "%s · %d 次，上传 %s", strings.Join(h.sites[:min(len(h.sites), 3)], l10n.T("、")), h.conns, Size(h.out)),
					Evidence: h.sites,
					Advice:   l10n.T(serviceAdvice[k])})
				flag(id, h.sites, apitypes.FlagService)
			}
		}

		// ⑨ an unsigned program run from Downloads or a temporary folder
		if where, level := location(a); where != "" && unsigned(a) && a.Kind != "vpn" && a.Kind != "dev" && !known.Trusted(a.Path) {
			var dests []string
			n := 0
			for _, s := range ss {
				if s.Conns > s.Blocked {
					dests = appendNew(dests, s.Dest)
					n += s.Conns - s.Blocked
				}
			}
			if n > 0 {
				add(apitypes.RiskFinding{ID: "location:" + id, Kind: "location", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
					Title:    l10n.Tf("无签名程序从%s运行并联网", where),
					Detail:   l10n.Tn(n, "%s · 24 小时内 %d 次", placesText(dests), n),
					Evidence: dests[:min(len(dests), 5)],
					Advice:   l10n.T("正规软件通常安装在程序目录并带有数字签名。如不认识此程序，建议拒绝它联网并删除文件。")})
				flag(id, dests, apitypes.FlagLocation)
			}
		}

		// ⑩ ports with a meaning: mining, remote control, IRC, Tor, mail
		if !known.Browser(a.Path) && !a.System {
			type hit struct {
				label string
				ports []int
				dests []string
				conns int
			}
			hits := map[string]*hit{}
			var kinds []string
			for _, s := range ss {
				if !public(s.IP) {
					continue
				}
				for _, p := range r.Ports {
					if !slices.Contains(p.Ports, s.Port) || owned(a.Path, a.Name, p.Owners) {
						continue
					}
					h := hits[p.Kind]
					if h == nil {
						h = &hit{label: p.Label}
						hits[p.Kind] = h
						kinds = append(kinds, p.Kind)
					}
					if !slices.Contains(h.ports, s.Port) {
						h.ports = append(h.ports, s.Port)
					}
					h.dests = appendNew(h.dests, s.Dest)
					h.conns += s.Conns
					break
				}
			}
			for _, k := range kinds {
				h := hits[k]
				level := "info"
				if unsigned(a) || (k == "mining" || k == "remote") && !known.Ordinary(a.Name, a.Path) {
					level = "notice"
				}
				slices.Sort(h.ports)
				ps := make([]string, len(h.ports))
				for i, p := range h.ports {
					ps[i] = itoa(p)
				}
				add(apitypes.RiskFinding{ID: "port:" + k + ":" + id, Kind: "port", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
					Title:    l10n.Tf("连接少见端口 %s：%s", strings.Join(ps, l10n.T("、")), l10n.T(h.label)),
					Detail:   l10n.Tn(h.conns, "%s · 24 小时内 %d 次", placesText(h.dests), h.conns),
					Evidence: h.dests[:min(len(h.dests), 5)],
					Advice:   l10n.T(portAdvice[k])})
				flag(id, h.dests, apitypes.FlagPort)
			}
		}

		// ⑪ scanning the local network: many devices, or many ports of one
		if a.Kind != "vpn" {
			hosts := map[string]map[int]bool{}
			for _, s := range ss {
				// 7680: Windows Delivery Optimization fetching updates from
				// the other PCs on the network, dozens of them in an office
				if lanHost(s.IP) && s.Port != 7680 {
					if hosts[s.IP] == nil {
						hosts[s.IP] = map[int]bool{}
					}
					hosts[s.IP][s.Port] = true
				}
			}
			top, topN := "", 0
			for ip, ps := range hosts {
				if len(ps) > topN || len(ps) == topN && ip < top {
					top, topN = ip, len(ps)
				}
			}
			title := ""
			switch {
			case float64(topN) >= 30*m:
				title = l10n.Tn(topN, "扫描局域网设备 %s 的 %d 个端口", top, topN)
			case float64(len(hosts)) >= 30*m:
				title = l10n.Tn(len(hosts), "扫描局域网：连接了 %d 台设备", len(hosts))
			}
			if title != "" {
				level := "notice"
				if a.TeamID != "" {
					level = "info"
				}
				var ips []string
				for ip := range hosts {
					ips = append(ips, ip)
				}
				slices.Sort(ips)
				add(apitypes.RiskFinding{ID: "lanscan:" + id, Kind: "lanscan", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
					Title: title, Detail: l10n.T("24 小时内"),
					Evidence: []string{l10n.Tf("设备：%s", strings.Join(ips[:min(len(ips), 8)], l10n.T("、")))},
					Advice:   l10n.T("网络工具搜索设备时会这样做；病毒也会借此在局域网内寻找下一个目标。如不认识此应用，建议拒绝它联网。")})
				flag(id, ips, apitypes.FlagScan)
			}
		}
	}

	// ⑫ a program that began to accept connections from other devices
	for _, l := range in.Listeners {
		a := app(l.App)
		if a.System || a.Kind == "vpn" || in.Now.Sub(l.First) > 24*time.Hour {
			continue
		}
		level := "info"
		if unsigned(a) && a.Kind != "dev" {
			level = "notice"
		}
		svc := ""
		if s := LoginService(l.Port); s != "" {
			svc = l10n.Tf("（%s）", l10n.T(s))
		}
		add(apitypes.RiskFinding{ID: fmt.Sprintf("listen:%s:%d", l.App, l.Port), Kind: "listen", Level: level, AppID: l.App, AppName: a.Name, Path: a.Path,
			Title:  l10n.Tf("开始接受外部连接：端口 %d%s", l.Port, svc),
			Detail: l10n.Tf("其他设备可以连接它 · %s 起", l.First.Local().Format("15:04")),
			Advice: l10n.T("共享文件、联机游戏、投屏和开发服务会这样做。如不需要被其他设备访问，可在「设置 → 保护」中开启「阻止入站连接」，或拒绝它联网。")})
	}

	// ⑬ a country or region an app had not connected to before
	rids := make([]string, 0, len(in.Regions))
	for id := range in.Regions {
		rids = append(rids, id)
	}
	slices.Sort(rids)
	for _, id := range rids {
		g := in.Regions[id]
		a := app(id)
		if a.System || a.Kind == "vpn" || known.Browser(a.Path) || g.Days < MinDays || len(g.Known) == 0 {
			continue
		}
		var fresh []string
		var dests, ev []string
		for c := range g.Today {
			if !g.Known[c] {
				fresh = append(fresh, c)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		slices.Sort(fresh)
		for _, c := range fresh {
			ds := g.Today[c]
			dests = append(dests, ds...)
			ev = append(ev, l10n.Tf("%s：%s", c, strings.Join(ds[:min(len(ds), 4)], l10n.T("、"))))
		}
		var before []string
		for c := range g.Known {
			before = append(before, c)
		}
		slices.Sort(before)
		shown := strings.Join(before[:min(len(before), 4)], l10n.T("、"))
		if len(before) > 4 {
			shown = l10n.Tf("%s 等", shown)
		}
		add(apitypes.RiskFinding{ID: "region:" + id, Kind: "region", Level: "info", AppID: id, AppName: a.Name, Path: a.Path,
			Title:    l10n.Tf("今日首次连接到%s", strings.Join(fresh, l10n.T("、"))),
			Detail:   l10n.Tn(g.Days, "以往 %d 天连接过 %s", g.Days, shown),
			Evidence: ev,
			Advice:   l10n.T("可能是服务换了服务器或节点。如不熟悉此应用，可查看这些连接。")})
		flag(id, dests, apitypes.FlagRegion)
	}

	// ⑭ many names that do not exist: a program looking for its server
	for _, f := range in.Fails {
		a := app(f.AppID)
		if a.Name == a.ID && f.AppName != "" {
			a.Name = f.AppName
		}
		if known.Browser(a.Path) {
			continue
		}
		add(apitypes.RiskFinding{ID: "dnsfail:" + f.AppID, Kind: "dnsfail", Level: "notice", AppID: f.AppID, AppName: a.Name, Path: a.Path,
			Title:    l10n.T("大量查询不存在的域名"),
			Detail:   l10n.Tn(f.Sites, "1 小时内 %d 个不同网站的域名不存在", f.Sites),
			Evidence: f.Examples,
			Advice:   l10n.T("部分恶意软件会批量生成域名来寻找控制服务器；网络测试和安全软件偶尔也会如此。如不认识此应用，建议拒绝它联网。")})
	}

	// ⑮ someone outside probing this computer: each round its own finding
	// (an ID with when it began), so a new round is told again
	for _, at := range in.Attacks {
		who := l10n.Tf("局域网设备 %s", at.Remote)
		if !at.LAN {
			who = l10n.Tf("互联网地址 %s", at.Remote)
			if in.Country != nil {
				if c := in.Country(at.Remote); c != "" {
					who = l10n.Tf("互联网地址 %s（%s）", at.Remote, c)
				}
			}
		}
		when := at.First.Local().Format("15:04")
		if l := at.Last.Local().Format("15:04"); l != when {
			when += "–" + l
		}
		ev := []string{l10n.Tf("来源：%s", who), l10n.Tf("时间：%s", when)}
		if at.Blocked > 0 {
			ev = append(ev, l10n.Tn(at.Blocked, "其中 %d 次被防火墙拦截", at.Blocked))
		}
		lan := at.LAN
		switch at.Kind {
		case "scan":
			var ps []string
			for _, p := range at.Ports {
				s := itoa(p)
				if n := LoginService(p); n != "" {
					s = l10n.Tf("%s（%s）", s, l10n.T(n))
				}
				ps = append(ps, s)
			}
			tried := strings.Join(ps, l10n.T("、"))
			if at.NPorts > len(at.Ports) {
				tried = l10n.Tn(at.NPorts, "%s 等 %d 个", tried, at.NPorts)
			}
			ev = append(ev, l10n.Tf("尝试的端口：%s", tried))
			add(apitypes.RiskFinding{ID: "scan:" + at.Remote + ":" + at.First.Format("0102T1504"), Kind: "scan", Level: "notice", Domain: at.Remote,
				Title:    l10n.T("本机正被扫描端口"),
				Detail:   l10n.Tn(at.NPorts, "%s · 10 分钟内尝试了 %d 个端口", who, at.NPorts),
				Evidence: ev,
				Advice: pickLAN(lan, l10n.T("有人在探测本机开放了哪些服务。可在「设置 → 保护」中开启「阻止入站连接」，并检查这台设备是否中毒。"),
					l10n.T("有人在探测本机开放了哪些服务。可在「设置 → 保护」中开启「阻止入站连接」，并在路由器中关闭不需要的端口转发（含 UPnP）。"))})
		case "brute":
			svc := LoginService(at.Port)
			ev = append(ev, l10n.Tf("端口：%d（%s）", at.Port, l10n.T(svc)))
			add(apitypes.RiskFinding{ID: fmt.Sprintf("brute:%s:%d:%s", at.Remote, at.Port, at.First.Format("0102T1504")), Kind: "brute", Level: "notice", Domain: at.Remote,
				Title:    l10n.Tf("有人在反复尝试登录本机的%s", l10n.T(svc)),
				Detail:   l10n.Tn(at.Tries, "%s · 10 分钟内 %d 次", who, at.Tries),
				Evidence: ev,
				Advice: pickLAN(lan, l10n.T("可能是在猜密码。请确认该服务使用强密码，不用时关闭它，并检查这台设备是否中毒。"),
					l10n.T("可能是在猜密码。请确认该服务使用强密码，不用时关闭它，并在路由器中关闭不需要的端口转发（含 UPnP）。"))})
		}
		out.Flags = append(out.Flags, Flag{Remote: at.Remote, Flag: apitypes.FlagAttack, From: at.First})
	}
}

// serviceAdvice and portAdvice are said with T where shown.
var serviceAdvice = map[string]string{
	"bot":      l10n.N("任何程序都能用这类接口收发消息，窃密木马常借它把数据发给攻击者。如不认识此应用，建议拒绝它联网。"),
	"paste":    l10n.N("粘贴站常被木马用来获取指令或上传窃取的数据。如不认识此应用，建议拒绝它联网。"),
	"filedrop": l10n.N("匿名文件中转站常被用来外传文件。如不认识此应用，建议拒绝它联网。"),
	"tunnel":   l10n.N("内网穿透可让外部直接访问本机，也常被用作远控通道。如不是你设置的，建议拒绝它联网。"),
	"ddns":     l10n.N("动态域名常被远控木马用来寻找控制服务器；路由器、NAS 和远程工具也会使用。如不认识此应用，建议拒绝它联网。"),
	"webhook":  l10n.N("请求收集服务常被用来接收窃取的数据或测试漏洞。如不认识此应用，建议拒绝它联网。"),
	"ipcheck":  l10n.N("查询本机公网 IP 本身无害，但窃密木马通常第一步就会这样做。如不认识此应用，可留意它的其他连接。"),
}

var portAdvice = map[string]string{
	"mining": l10n.N("可能有挖矿程序在占用电脑算力。如不认识此应用，建议拒绝它联网并查杀病毒。"),
	"remote": l10n.N("远控工具常用此端口连接控制端。如不认识此应用，建议拒绝它联网并查杀病毒。"),
	"irc":    l10n.N("现在很少有正常软件使用 IRC。如不认识此应用，建议拒绝它联网。"),
	"tor":    l10n.N("Tor 能隐藏通信去向，部分恶意软件借此连接控制服务器。如不是你在使用 Tor，建议拒绝它联网。"),
	"smtp":   l10n.N("非邮件程序直接发信，可能是电脑被用来发送垃圾邮件。如不认识此应用，建议拒绝它联网。"),
	"telnet": l10n.N("Telnet 不加密，账号和密码会以明文传输。"),
}

// location says where an unsigned program runs from when that is not
// where installed software lives, with how much that matters.
func location(a apitypes.App) (where, level string) {
	p := strings.ToLower(strings.ReplaceAll(a.Path, "\\", "/"))
	switch {
	case p == "":
		return "", ""
	case strings.Contains(p, "/downloads/"):
		return l10n.T("下载文件夹"), "notice"
	case strings.Contains(p, "/appdata/local/temp/") || strings.Contains(p, "/windows/temp/") || strings.HasPrefix(p, "/tmp/") ||
		strings.HasPrefix(p, "/private/tmp/") || strings.HasPrefix(p, "/private/var/folders/"):
		return l10n.T("临时文件夹"), "notice"
	case strings.Contains(p, "/appdata/") && !strings.Contains(p, "/appdata/local/programs/"):
		return l10n.T("用户数据文件夹（AppData）"), "info"
	}
	return "", ""
}

func public(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return !(a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() ||
		a.Is4() && a.As4()[0] == 100 && a.As4()[1]&0xc0 == 64) // carrier-grade NAT, Tailscale
}

// lanHost reports one device on the local network (not a broadcast).
func lanHost(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if !a.IsPrivate() || a.IsMulticast() {
		return false
	}
	return !a.Is4() || a.As4()[3] != 255 && a.As4()[3] != 0
}

func placesText(dests []string) string {
	if len(dests) == 1 {
		return dests[0]
	}
	return l10n.Tn(len(dests), "%s 等 %d 处", dests[0], len(dests))
}

func appendNew(s []string, v string) []string {
	if v == "" || slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// pickLAN is a for an attack from the local network, else b.
func pickLAN(lan bool, a, b string) string {
	if lan {
		return a
	}
	return b
}
