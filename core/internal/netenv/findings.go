package netenv

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Findings are what the network watch says is worth a look, as the
// behaviour analysis's findings: the gateway's MAC changing (ARP
// spoofing), a network handing out an unusual DNS server, a device new on
// a home or work network. They only inform. encrypted: Trafend resolves
// names itself over encrypted DNS, so the system's DNS servers are not
// used for them. alerts is the sensitivity setting ("few" leaves out
// what is only for reference).
func (b *Book) Findings(now time.Time, encrypted bool, alerts string) []apitypes.RiskFinding {
	var out []apitypes.RiskFinding
	add := func(f apitypes.RiskFinding) {
		if f.Level == "info" && alerts == "few" {
			return
		}
		out = append(out, f)
	}
	keys := make([]string, 0, len(b.Profiles))
	for k := range b.Profiles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		p := b.Profiles[k]
		for _, c := range p.ARP {
			if now.Sub(c.At) <= keep {
				add(arpFinding(p, c))
			}
		}
		if k == b.cur {
			if f, ok := b.dnsFinding(p, encrypted); ok {
				add(f)
			}
		}
		if !p.muted() {
			for _, f := range deviceFindings(p, now) {
				add(f)
			}
		}
	}
	return out
}

func arpFinding(p *Profile, c ARPChange) apitypes.RiskFinding {
	ev := []string{
		l10n.Tf("网络：%s", p.Name),
		l10n.Tf("时间：%s", c.At.Local().Format("01-02 15:04")),
		l10n.Tf("网关：%s", c.Gateway),
		l10n.Tf("原硬件地址：%s", c.From),
		l10n.Tf("新硬件地址：%s", c.To),
	}
	if c.Also != "" {
		ev = append(ev, l10n.Tf("新地址同时属于局域网设备 %s，它可能在冒充网关", c.Also))
	}
	return apitypes.RiskFinding{ID: "arp:" + p.Key + ":" + c.To, Kind: "arp", Level: "notice", Domain: c.Gateway,
		Title:    l10n.T("网关的硬件地址发生变化"),
		Detail:   l10n.Tf("%s · 网关 %s 由 %s 变为 %s", p.Name, c.Gateway, c.From, c.To),
		Evidence: ev,
		Advice:   l10n.T("网络未变而网关的硬件地址改变，可能有人冒充网关截取流量（ARP 欺骗），公共 Wi‑Fi 上较常见；更换或重启路由器也会如此。如无此类操作，请暂停登录、支付等敏感操作，改用手机热点或开启 VPN。")}
}

// dnsFinding is the current network handing out DNS servers it did not
// before, of a kind that raises a question.
func (b *Book) dnsFinding(p *Profile, encrypted bool) (apitypes.RiskFinding, bool) {
	var odd []string
	lan := false
	for ds := range p.OddDNS {
		odd = append(odd, ds)
		if a, err := netip.ParseAddr(ds); err == nil && (a.IsPrivate() || a.IsLinkLocalUnicast()) {
			lan = true
		}
	}
	if len(odd) == 0 {
		return apitypes.RiskFinding{}, false
	}
	slices.Sort(odd)
	level := "notice"
	if p.EffectiveType() == Public {
		level = "info" // a hotspot's DNS is its own business
	}
	sep := l10n.T("、")
	ev := []string{l10n.Tf("网络：%s", p.Name), l10n.Tf("此前：%s", strings.Join(p.DNS, sep)), l10n.Tf("现在：%s", strings.Join(odd, sep))}
	why := l10n.Tf("%s 不是常见的公共 DNS，也不是此前使用的服务器", strings.Join(odd, sep))
	if lan {
		why = l10n.Tf("%s 是局域网中的另一台设备，不是路由器", strings.Join(odd, sep))
	}
	ev = append(ev, why)
	advice := l10n.T("DNS 服务器决定网址被解析到哪里。若不是你或网络管理员修改的，路由器的设置可能被篡改，或局域网中有设备冒充路由器分配地址。建议登录路由器检查 DNS 设置，并修改管理密码。")
	if encrypted {
		advice = l10n.T("DNS 服务器决定网址被解析到哪里。若不是你或网络管理员修改的，路由器的设置可能被篡改，或局域网中有设备冒充路由器分配地址。建议登录路由器检查 DNS 设置，并修改管理密码。Trafend 已使用加密 DNS，本机的域名查询不经过它。")
	}
	return apitypes.RiskFinding{ID: "dnschange:" + p.Key + ":" + strings.Join(odd, ","), Kind: "dnschange", Level: level,
		Domain:   odd[0],
		Title:    l10n.T("网络分配的 DNS 服务器发生变化"),
		Detail:   l10n.Tf("%s · 现在为 %s", p.Name, strings.Join(odd, sep)),
		Evidence: ev,
		Advice:   advice}, true
}

// deviceFindings are devices that joined a network after its usual set
// was learnt, in the last day. Devices with made-up (random) addresses
// share one finding per network: a phone makes up a new one now and
// then, and one answer covers them all. More than batchDevices new ones
// share one finding too, so a busy day does not fill the page; its ID
// carries the latest one's time, so a device after the answer is told.
func deviceFindings(p *Profile, now time.Time) []apitypes.RiskFinding {
	var fresh []string
	for mac, d := range p.Devices {
		if d.New && now.Sub(d.First) <= keep && mac != p.GatewayMAC {
			fresh = append(fresh, mac)
		}
	}
	slices.SortFunc(fresh, func(a, b string) int {
		if c := p.Devices[a].First.Compare(p.Devices[b].First); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	if len(fresh) > batchDevices {
		return []apitypes.RiskFinding{batchFinding(p, fresh)}
	}
	var out []apitypes.RiskFinding
	var random []string
	advice := l10n.T("如不认识这台设备，可在路由器管理页面查看已连接的设备，必要时修改 Wi‑Fi 密码。")
	for _, mac := range fresh {
		d := p.Devices[mac]
		if RandomMAC(mac) {
			random = append(random, mac)
			continue
		}
		out = append(out, apitypes.RiskFinding{ID: "landevice:" + p.Key + ":" + mac, Kind: "landevice", Level: "info", Domain: d.IP,
			Title:    l10n.Tf("局域网新设备：%s %s", d.IP, mac),
			Detail:   l10n.Tf("%s · 首次出现于 %s", p.Name, d.First.Local().Format("15:04")),
			Evidence: []string{l10n.Tf("网络：%s", p.Name), l10n.Tf("地址：%s", d.IP), l10n.Tf("硬件地址：%s", mac)},
			Advice:   advice})
	}
	if len(random) > 0 {
		d := p.Devices[random[0]]
		ev := []string{l10n.Tf("网络：%s", p.Name)}
		for _, mac := range random {
			ev = append(ev, p.Devices[mac].IP+" · "+mac)
		}
		detail := l10n.Tf("%s · 首次出现于 %s", p.Name, d.First.Local().Format("15:04"))
		if len(random) > 1 {
			detail += l10n.Tn(len(random), " · 共 %d 台", len(random))
		}
		out = append(out, apitypes.RiskFinding{ID: "landevice:" + p.Key + ":random", Kind: "landevice", Level: "info", Domain: d.IP,
			Title:    l10n.Tf("局域网新设备：%s 随机地址", d.IP),
			Detail:   detail,
			Evidence: ev,
			Advice:   l10n.T("随机硬件地址通常来自开启了隐私功能的手机或电脑，同一设备可能隔段时间换一个，此类设备只提醒一次。如不认识这台设备，可在路由器管理页面查看已连接的设备，必要时修改 Wi‑Fi 密码。")})
	}
	return out
}

// batchFinding is several new devices on a network as one finding,
// oldest first.
func batchFinding(p *Profile, macs []string) apitypes.RiskFinding {
	last := p.Devices[macs[len(macs)-1]]
	ev := []string{l10n.Tf("网络：%s", p.Name)}
	for _, mac := range macs {
		d := p.Devices[mac]
		line := d.IP + " · " + mac
		if RandomMAC(mac) {
			line = l10n.Tf("%s（随机地址）", line)
		}
		ev = append(ev, line+" · "+d.First.Local().Format("15:04"))
	}
	return apitypes.RiskFinding{ID: "landevice:" + p.Key + ":batch:" + strconv.FormatInt(last.First.Unix(), 10),
		Kind: "landevice", Level: "info", Domain: last.IP,
		Title:    l10n.Tn(len(macs), "局域网新增 %d 台设备", len(macs)),
		Detail:   l10n.Tf("%s · 最近一台出现于 %s", p.Name, last.First.Local().Format("15:04")),
		Evidence: ev,
		Advice:   l10n.T("一天内此网络出现了多台新设备，展开可查看清单。都认识的话点「都认识」；如有不认识的，可在路由器管理页面查看已连接的设备，必要时修改 Wi‑Fi 密码。")}
}

// Env is the current network and its devices for the app. tight: inbound
// connections are blocked because the network is public.
func (b *Book) Env(now time.Time, tight bool) apitypes.NetEnv {
	p := b.Current()
	if p == nil {
		return apitypes.NetEnv{}
	}
	s := b.last
	n := &apitypes.NetProfile{ID: p.Key, Name: p.Name, SSID: p.SSID, Wireless: p.Wireless, Interface: s.Interface,
		Gateway: p.Gateway, GatewayMAC: b.gwMAC, Category: p.Category, Type: p.EffectiveType(), TypeSet: p.Type != "",
		First: p.First}
	for _, d := range s.DNS {
		if usableDNS(d) {
			n.DNS = append(n.DNS, d.String())
		}
	}
	if s.Local.IsValid() {
		n.Local = s.Local.String()
	}
	online := map[string]bool{}
	for _, nb := range s.Neighbors {
		if nb.Reachable {
			online[nb.MAC] = true
		}
	}
	env := apitypes.NetEnv{Network: n, Tightened: tight, Learning: !p.learned(now)}
	for mac, d := range p.Devices {
		env.Devices = append(env.Devices, apitypes.LANDevice{IP: d.IP, MAC: mac, Random: RandomMAC(mac),
			Gateway: d.IP == p.Gateway, Online: online[mac], First: d.First, Last: d.Last,
			New: d.New && now.Sub(d.First) <= keep})
	}
	slices.SortFunc(env.Devices, func(x, y apitypes.LANDevice) int {
		if x.Gateway != y.Gateway {
			return cmpBool(y.Gateway, x.Gateway)
		}
		return compareIP(x.IP, y.IP)
	})
	return env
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

func compareIP(a, b string) int {
	x, err1 := netip.ParseAddr(a)
	y, err2 := netip.ParseAddr(b)
	if err1 != nil || err2 != nil {
		return strings.Compare(a, b)
	}
	return x.Compare(y)
}
