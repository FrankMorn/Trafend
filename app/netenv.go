package main

import (
	"encoding/json"
	"fmt"
	"net"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/overlay"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 网络环境：现在连着哪个网络，它算家庭、公司还是公共，网关和 DNS 是否
// 被冒充或篡改；局域网设备：这个网络里出现过哪些设备。只读系统已有的
// 信息（路由、邻居表），不扫描网络。

// netTypes are what a network can be called, in menu order.
var netTypes = []struct{ key, label string }{
	{apitypes.NetHome, l10n.N("家庭网络")},
	{apitypes.NetWork, l10n.N("公司网络")},
	{apitypes.NetPublic, l10n.N("公共网络")},
}

func netTypeLabel(t string) string {
	for _, n := range netTypes {
		if n.key == t {
			return l10n.T(n.label)
		}
	}
	return l10n.C("nettype", "网络")
}

// winCategory is Windows' own name for its category of a network.
func winCategory(c string) string {
	s, ok := map[string]string{"public": l10n.N("公用网络"), "private": l10n.N("专用网络"), "domain": l10n.N("域网络")}[c]
	if !ok {
		return ""
	}
	return l10n.T(s)
}

// netFinding reports a finding of the network watch, shown in its own
// group rather than with the apps' behaviour.
func netFinding(f apitypes.RiskFinding) bool {
	switch f.Kind {
	case "arp", "dnschange", "landevice", "proxy", "hosts", "hijack":
		return true
	}
	return false
}

// netAck is the answer to a network finding, "" for others.
func netAck(f apitypes.RiskFinding) string {
	switch f.Kind {
	case "arp":
		return l10n.T("知道了")
	case "dnschange":
		return l10n.T("是我修改的")
	case "landevice":
		if strings.Contains(f.ID, ":batch:") {
			return l10n.T("都认识")
		}
		return l10n.T("认识此设备")
	case "proxy":
		return l10n.T("这是我设置的")
	case "hosts":
		return l10n.T("是我修改的")
	case "hijack":
		return l10n.T("知道了")
	}
	return ""
}

func (st *state) loadNetenv() {
	call(st, apitypes.MNetEnv, nil, func(n apitypes.NetEnv) { st.r.netenv = n })
}

func (st *state) netenvEvent(data json.RawMessage) {
	var n apitypes.NetEnv
	if json.Unmarshal(data, &n) == nil {
		st.r.netenv = n
	}
}

func (st *state) setNetType(id, typ string) {
	call(st, apitypes.MNetEnvSetType, map[string]string{"id": id, "type": typ}, func(n apitypes.NetEnv) {
		st.r.netenv = n
		if n.Network == nil {
			return
		}
		body := ""
		if n.Tightened {
			body = l10n.T("其他设备不能主动连入本机。")
		}
		st.toast(l10n.Tf("已设为%s", netTypeLabel(n.Network.Type)), body)
	})
}

// netTypeMenu is the network's type as a button that opens the choices.
func (st *state) netTypeMenu(c *ui.Context, tk *theme.Tokens, where string, n *apitypes.NetProfile) {
	key := "net:menu:" + where
	open := st.privOpen[key]
	var items []overlay.MenuItem
	for _, t := range netTypes {
		it := overlay.MenuItem{Key: t.key, Label: l10n.T(t.label)}
		if t.key == n.Type {
			it.Icon = lucide.Check()
		}
		items = append(items, it)
	}
	if n.TypeSet {
		auto := overlay.MenuItem{Key: "auto", Label: l10n.T("跟随 Windows"), Extra: winCategory(n.Category)}
		if goruntime.GOOS != "windows" {
			// macOS has no category of its own: back to the default (家庭,
			// netenv.UnknownType)
			auto = overlay.MenuItem{Key: "auto", Label: l10n.T("恢复默认"), Extra: netTypeLabel(apitypes.NetHome)}
		}
		items = append(items, overlay.MenuItem{Divider: true}, auto)
	}
	k := overlay.DropdownMenu(c.Key(key), &open, overlay.DropdownMenuProps{Items: items}, func(t ui.Element) {
		action.StyleButton(c, t, "", action.ButtonProps{Size: theme.Small}).PaddingX(8).Label(l10n.T("网络类型")).Children(func() {
			ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
				ui.Text(c, netTypeLabel(n.Type)).FontSize(13)
				ui.Icon(c, lucide.ChevronDown()).FontSize(12).TextColor(tk.TextTertiary)
			})
		})
	})
	if st.privOpen == nil {
		st.privOpen = map[string]bool{}
	}
	st.privOpen[key] = open
	switch k {
	case "":
	case "auto":
		st.setNetType(n.ID, "")
	default:
		st.setNetType(n.ID, k)
	}
}

func netIcon(n *apitypes.NetProfile) *ui.SVG {
	if n.Wireless {
		return lucide.Wifi()
	}
	return lucide.EthernetPort()
}

// netLine is the overview's line under the protection status: the
// network now, its type (changeable) and whether inbound is blocked.
func (st *state) netLine(c *ui.Context, tk *theme.Tokens) {
	n := st.r.netenv.Network
	if n == nil {
		return
	}
	ui.Row(c).Margin(10, 0, 0, 0).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, netIcon(n)).FontSize(14).TextColor(tk.TextTertiary).Shrink(0)
		text := n.Name
		if st.r.netenv.Tightened {
			text = l10n.Tf("%s · 已阻止其他设备主动连入", text)
		}
		ui.Text(c, text).FontSize(13).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
		st.netTypeMenu(c, tk, "home", n)
	})
}

// netenvSection is the security check's 网络环境.
func (st *state) netenvSection(c *ui.Context, tk *theme.Tokens, title, desc string) {
	env := st.r.netenv
	var netFs []apitypes.RiskFinding
	for _, f := range st.r.risk.Findings {
		if netFinding(f) && f.Kind != "landevice" {
			netFs = append(netFs, f)
		}
	}
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		st.head(c, tk, title, openCount(netFs))
		n := env.Network
		if n == nil {
			icon, head, sub := lucide.WifiOff(), l10n.T("未检测到网络"), desc
			if hostOnline() {
				// connected, but the core has not read the network (yet)
				icon, head = lucide.Wifi(), l10n.T("暂未读取到当前网络")
				sub = l10n.T("本机已联网，但还没有读到网关和局域网设备的信息，稍后会自动重试。")
			}
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
				ui.Icon(c, icon).FontSize(16).TextColor(tk.TextTertiary).Shrink(0).Margin(1, 0, 0, 0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
					ui.Text(c, head).FontSize(14)
					ui.Text(c, sub).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
				})
			})
		} else {
			st.netCard(c, tk, env, len(netFs) == 0)
		}
		for _, f := range sortFindings(netFs) {
			st.riskFinding(c.Key(f.ID), tk, f)
		}
	})
}

// online is whether this computer has an address on a network, checked
// now and then: without one the core's empty network means offline.
var online struct {
	mu sync.Mutex
	at time.Time
	v  bool
}

// hostOnline reports an interface that is up with a routable IPv4
// address (not loopback, not self-assigned 169.254).
func hostOnline() bool {
	online.mu.Lock()
	defer online.mu.Unlock()
	if time.Since(online.at) < 5*time.Second {
		return online.v
	}
	online.at, online.v = time.Now(), false
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
				online.v = true
				return true
			}
		}
	}
	return false
}

// lanGroup is the security check's 局域网设备.
func (st *state) lanGroup(c *ui.Context, tk *theme.Tokens, title string) {
	var lan []apitypes.RiskFinding
	for _, f := range st.r.risk.Findings {
		if f.Kind == "landevice" {
			lan = append(lan, f)
		}
	}
	st.lanSection(c, tk, title, st.r.netenv, lan)
}

// netCard is the current network: its name and type, then the facts.
func (st *state) netCard(c *ui.Context, tk *theme.Tokens, env apitypes.NetEnv, clean bool) {
	n := env.Network
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(16, 20).Gap(12).Children(func() {
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, netIcon(n)).FontSize(20).TextColor(tk.TextSecondary).Shrink(0)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, n.Name).FontSize(16).FontWeight(600).SingleLine()
				sub := l10n.T("类型由你设定")
				switch {
				case n.TypeSet:
				case goruntime.GOOS != "windows":
					sub = l10n.T("macOS 不区分网络类型，暂按家庭网络对待；在咖啡店、机场等公共场所，请在右侧改为公共网络")
				default:
					sub = l10n.T("类型按 Windows 的判断")
					if w := winCategory(n.Category); w != "" {
						sub = l10n.Tf("类型按 Windows 的判断（%s）", w)
					}
				}
				switch {
				case env.Tightened:
					sub = l10n.Tf("%s · 已阻止其他设备主动连入", sub)
				case n.Type == apitypes.NetPublic:
					sub = l10n.Tf("%s · 未收紧（可在设置中开启）", sub)
				}
				ui.Text(c, sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
			})
			st.netTypeMenu(c, tk, "privacy", n)
		})
		ui.Column(c).Gap(4).Padding(10, 12).Radius(tk.BorderRadius).Background(tk.FillQuaternary).Children(func() {
			fact := func(label, value string) {
				ui.Row(c).Gap(12).Children(func() {
					ui.Row(c).Gap(4).AlignItems(ui.Center).Width(76).Shrink(0).Children(func() {
						ui.Text(c, label).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
						helpMark(c, tk, label)
					})
					ui.Text(c, value).FontSize(12).LineHeight(1.6).FontFeatures("tnum").TextColor(tk.TextSecondary).Selectable().Grow(1).Basis(0).MinWidth(0)
				})
			}
			gw := n.Gateway
			if n.GatewayMAC != "" {
				gw += " · " + n.GatewayMAC
			}
			fact(l10n.T("网关"), gw)
			dns := strings.Join(n.DNS, l10n.T("、"))
			if dns == "" {
				dns = l10n.T("无")
			}
			fact("DNS", dns)
			local := n.Local
			if n.Interface != "" {
				local = strings.TrimPrefix(local+" · "+n.Interface, " · ")
			}
			fact(l10n.T("本机"), local)
			proxy := env.Proxy
			if proxy == "" {
				proxy = l10n.T("未使用")
			}
			fact(l10n.T("代理"), proxy)
			hosts := l10n.T("无自定义条目")
			if env.Hosts > 0 {
				hosts = l10n.Tn(env.Hosts, "%d 条自定义条目", env.Hosts)
			}
			fact("hosts", hosts)
		})
		if clean {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, lucide.CircleCheck()).FontSize(14).TextColor(tk.Success).Shrink(0)
				ui.Text(c, l10n.T("持续监测：网关未被冒充，DNS 未被更换，代理和 hosts 文件无异常")).FontSize(12).TextColor(tk.TextTertiary)
			})
		}
	})
}

// lanDevicesShown is how many devices show before 显示全部.
const lanDevicesShown = 8

// lanSection lists the devices seen on the current network.
func (st *state) lanSection(c *ui.Context, tk *theme.Tokens, title string, env apitypes.NetEnv, fs []apitypes.RiskFinding) {
	n := env.Network
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		count := ""
		if len(env.Devices) > 0 {
			count = fmt.Sprint(len(env.Devices))
		}
		st.head(c, tk, title, count)
		for _, f := range sortFindings(fs) {
			st.riskFinding(c.Key(f.ID), tk, f)
		}
		devs := env.Devices
		all := st.privOpen["net:devices"]
		if !all && len(devs) > lanDevicesShown {
			devs = devs[:lanDevicesShown]
		}
		if len(devs) > 0 {
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
				for i, d := range devs {
					if i > 0 {
						ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
					}
					lanRow(c.Key(d.MAC), tk, d)
				}
			})
		}
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			note := l10n.T("仅列出与本机通信过或主动广播的设备，不扫描网络。")
			switch {
			case n.Type == apitypes.NetPublic:
				note = l10n.Tf("公共网络中出现陌生设备属正常，不提醒。%s", note)
			case n.Type == apitypes.NetWork:
				note = l10n.Tf("公司网络中设备进出频繁，不提醒新设备。%s", note)
			case env.Learning:
				note = l10n.Tf("正在熟悉此网络中的设备，之后出现的新设备会提醒。%s", note)
			}
			ui.Text(c, note).FontSize(12).LineHeight(1.6).TextColor(tk.TextQuaternary).Grow(1).Basis(0).MinWidth(0)
			if len(env.Devices) > lanDevicesShown {
				label := l10n.Tn(len(env.Devices), "显示全部 %d 台", len(env.Devices))
				if all {
					label = l10n.T("收起")
				}
				more(c, label, func() {
					if st.privOpen == nil {
						st.privOpen = map[string]bool{}
					}
					st.privOpen["net:devices"] = !all
				})
			}
		})
	})
}

// lanRow is one device: what it is, its address, when it was seen.
func lanRow(c *ui.Context, tk *theme.Tokens, d apitypes.LANDevice) {
	ui.Row(c).Padding(10, 16).Gap(12).AlignItems(ui.Center).Children(func() {
		icon := lucide.MonitorSmartphone()
		switch {
		case d.Gateway:
			icon = lucide.Router()
		case d.Random:
			icon = lucide.Smartphone()
		}
		ui.Icon(c, icon).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, d.IP).FontSize(14).FontFeatures("tnum").Selectable()
				tag := ""
				switch {
				case d.Gateway:
					tag = l10n.T("路由器")
				case d.New:
					tag = l10n.T("新设备")
				}
				if tag != "" {
					ui.Row(c).Height(18).PaddingX(5).Radius(4).Border(1, tk.Border).Center().Shrink(0).Children(func() {
						ui.Text(c, tag).FontSize(12).TextColor(tk.TextSecondary)
					})
				}
			})
			mac := d.MAC
			if d.Random {
				mac = l10n.Tf("随机地址（手机隐私功能）· %s", d.MAC)
			}
			ui.Text(c, mac).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).SingleLine().Selectable()
		})
		ui.Column(c).Gap(2).AlignItems(ui.End).Shrink(0).Children(func() {
			seen := l10n.Tf("最近在线 %s", ago(d.Last))
			if d.Online {
				seen = l10n.T("在线")
			}
			ui.Text(c, seen).FontSize(12).TextColor(tk.TextSecondary)
			ui.Text(c, l10n.Tf("首次 %s", ago(d.First))).FontSize(12).TextColor(tk.TextTertiary)
		})
	})
}

// sortFindings puts open findings first, those worth a look before the rest.
func sortFindings(fs []apitypes.RiskFinding) []apitypes.RiskFinding {
	out := slices.Clone(fs)
	slices.SortStableFunc(out, func(a, b apitypes.RiskFinding) int {
		if x := cmpBool(a.Acked, b.Acked); x != 0 {
			return x
		}
		return cmpBool(a.Level != "notice", b.Level != "notice")
	})
	return out
}

func openCount(fs []apitypes.RiskFinding) string {
	n := 0
	for _, f := range fs {
		if !f.Acked {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprint(n)
}

// netSetting is the 保护 group's switch for public networks.
func (st *state) netSetting(c *ui.Context, fld func(string, string, string, any, func())) {
	if s, ok := st.setting("netenv.publicTighten"); ok {
		st.boolField(c, fld, s.Key, s.Label, s.Help, nil, nil)
	}
}
