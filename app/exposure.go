package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	goruntime "runtime"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 对外开放：本机哪些端口其他设备能连，路由器有没有把其中的端口转发到
// 互联网。只读，不改动路由器和系统。

// exposureShown is how many open ports show before 展开.
const exposureShown = 6

func (st *state) loadExposure() {
	call(st, apitypes.MExposureGet, nil, func(r apitypes.ExposureReport) { st.r.exposure = r })
}

func (st *state) scanExposure() {
	call(st, apitypes.MExposureScan, nil, func(r apitypes.ExposureReport) { st.r.exposure = r })
}

func (st *state) ackExposure(id string, ok bool) {
	call(st, apitypes.MExposureAck, map[string]any{"id": id, "ok": ok}, func(r apitypes.ExposureReport) { st.r.exposure = r })
}

func (st *state) exposureEvent(data json.RawMessage) {
	var r apitypes.ExposureReport
	if json.Unmarshal(data, &r) == nil {
		st.r.exposure = r
	}
}

// exposureAlerts are the open findings worth a look: ports the router
// forwards from the internet.
func (st *state) exposureAlerts() int {
	n := 0
	for _, f := range st.r.exposure.Findings {
		if f.Level == "notice" && !f.Acked {
			n++
		}
	}
	return n
}

// exposureGroup is 对外开放 on the security check page: what is worth a
// look, then the open ports and the router, short.
func (st *state) exposureGroup(c *ui.Context, tk *theme.Tokens, title string) {
	r := st.r.exposure
	fs := slices.Clone(r.Findings)
	slices.SortStableFunc(fs, func(a, b apitypes.ExposureFinding) int {
		if x := cmpBool(a.Acked, b.Acked); x != 0 {
			return x
		}
		return cmpBool(a.Level != "notice", b.Level != "notice")
	})
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		count := ""
		if n := st.exposureAlerts(); n > 0 {
			count = fmt.Sprint(n)
		}
		st.head(c, tk, title, count)
		for _, f := range fs {
			if f.Level == "notice" || f.Acked {
				st.exposureFinding(c.Key(f.ID), tk, f)
			}
		}
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Children(func() {
			st.exposurePorts(c, tk, r, fs)
			ui.Box(c).Height(1).Background(tk.BorderSecondary)
			st.exposureRouter(c, tk, r.Router)
		})
		foot := l10n.T("「局域网可连」指 Trafend 未阻止连入，Windows 防火墙可能另有拦截。只读取路由器，不做改动。")
		if goruntime.GOOS == "darwin" {
			foot = l10n.T("「局域网可连」指 Trafend 未阻止连入，macOS 防火墙（「系统设置 → 网络 → 防火墙」）可能另有拦截。只读取路由器，不做改动。")
		}
		ui.Text(c, foot).FontSize(12).LineHeight(1.6).TextColor(tk.TextQuaternary)
	})
}

// exposureFinding is a forwarded port in full, or a finding the user
// called fine as one quiet line.
func (st *state) exposureFinding(c *ui.Context, tk *theme.Tokens, f apitypes.ExposureFinding) {
	if f.Acked {
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Padding(10, 16).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, lucide.CircleCheck()).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
			ui.Text(c, f.Title).FontSize(14).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
			ui.Text(c, l10n.T("已确认")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			ui.Box(c).Grow(1)
			if action.Button(c, l10n.T("撤销"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
				st.ackExposure(f.ID, false)
			}
		})
		return
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(16, 20).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			riskDot(c, tk, f.Level)
			ui.Text(c, f.Title).FontSize(16).FontWeight(600).Shrink(1).MinWidth(0)
		})
		ui.Column(c).Margin(10, 0, 0, 16).Gap(6).Children(func() {
			if f.Detail != "" {
				ui.Text(c, f.Detail).FontSize(14).LineHeight(1.6)
			}
			if f.Advice != "" {
				ui.Text(c, f.Advice).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary)
			}
			ui.Row(c).Margin(8, 0, 0, 0).Gap(8).AlignItems(ui.Center).Children(func() {
				if action.Button(c, l10n.T("我知道了"), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
					st.ackExposure(f.ID, true)
				}
				if f.AppID != "" && action.Button(c, l10n.T("查看应用"), action.ButtonProps{Size: theme.Small}).Clicked() {
					st.openApp(f.AppID)
				}
			})
		})
	})
}

// exposurePorts lists the open ports, the ones that matter first, the
// rest behind 展开. A login service open to the whole network says so
// under its line.
func (st *state) exposurePorts(c *ui.Context, tk *theme.Tokens, r apitypes.ExposureReport, fs []apitypes.ExposureFinding) {
	ui.Row(c).Padding(14, 16, 6, 16).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, lucide.EthernetPort()).FontSize(16).TextColor(tk.TextSecondary).Shrink(0)
		ui.Text(c, l10n.T("本机开放的端口")).FontSize(14).FontWeight(600)
		if len(r.Ports) > 0 {
			ui.Text(c, l10n.Tn(len(r.Ports), "%d 个端口", len(r.Ports))).FontSize(12).TextColor(tk.TextTertiary)
		}
	})
	if len(r.Ports) == 0 {
		text := l10n.T("未发现其他设备可连接的端口")
		switch {
		case !r.Supported:
			text = l10n.T("此平台暂不能列出开放的端口")
		case r.At.IsZero():
			text = l10n.T("尚未检查")
		}
		ui.Text(c, text).FontSize(12).Padding(0, 16, 14, 40).TextColor(tk.TextTertiary)
		return
	}
	info := map[string]apitypes.ExposureFinding{} // login services open to all, by app and port
	for _, f := range fs {
		if f.Level == "info" && !f.Acked {
			info[fmt.Sprintf("%s|%d", f.AppID, f.Port)] = f
		}
	}
	all := st.privOpen["exposure:ports"]
	shown := r.Ports
	if !all && len(shown) > exposureShown+1 {
		shown = shown[:exposureShown]
	}
	ui.Column(c).Padding(0, 0, 6, 0).Children(func() {
		for _, p := range shown {
			f, ok := info[fmt.Sprintf("%s|%d", p.AppID, p.Port)]
			if p.Protocol != "tcp" {
				ok = false
			}
			st.exposurePort(c.Key(fmt.Sprintf("%s|%s|%d", p.AppID, p.Protocol, p.Port)), tk, p, f, ok)
		}
	})
	if len(r.Ports) > exposureShown+1 {
		label := l10n.Tn(len(r.Ports)-exposureShown, "展开其余 %d 个", len(r.Ports)-exposureShown)
		if all {
			label = l10n.T("收起")
		}
		ui.Row(c).Padding(0, 8, 8, 8).Children(func() {
			if action.Button(c, label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
				if st.privOpen == nil {
					st.privOpen = map[string]bool{}
				}
				st.privOpen["exposure:ports"] = !all
			}
		})
	}
}

// exposurePort is one line: the app, the port and what it is, and
// whether other devices get through.
func (st *state) exposurePort(c *ui.Context, tk *theme.Tokens, p apitypes.OpenPort, f apitypes.ExposureFinding, note bool) {
	ui.Row(c).Padding(7, 16).Gap(10).AlignItems(ui.Center).Children(func() {
		st.appIcon(c, apitypes.App{ID: p.AppID, Name: p.AppName, Path: p.Path, System: p.System}, 22)
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(1).Children(func() {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, fmt.Sprintf("%s %d", strings.ToUpper(p.Protocol), p.Port)).FontSize(14).FontFeatures("tnum").Shrink(0)
				if p.Service != "" {
					ui.Text(c, p.Service).FontSize(13).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
				}
			})
			sub := p.AppName
			if p.Addr != "" {
				sub = l10n.Tf("%s · 仅 %s", sub, p.Addr)
			}
			if note {
				sub += " · " + f.Detail
			}
			ui.Text(c, sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
		})
		status, color := l10n.T("局域网可连"), tk.TextSecondary
		switch {
		case p.Forwarded && behindNAT(st.r.exposure.Router.ExternalIP):
			status, color = l10n.T("路由器已转发"), tk.Text
		case p.Forwarded:
			status, color = l10n.T("互联网可连"), tk.Text
		case p.Blocked:
			status, color = l10n.T("已阻止入站"), tk.TextTertiary
		}
		el := ui.Text(c, status).FontSize(12).TextColor(color).Shrink(0)
		if p.Forwarded {
			el.FontWeight(600)
		}
		if note && action.Button(c, l10n.T("知道了"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).
			Tooltip(f.Advice).Clicked() {
			st.ackExposure(f.ID, true)
		}
	})
}

// exposureRouter is what the router forwards from the internet, as UPnP
// tells it.
func (st *state) exposureRouter(c *ui.Context, tk *theme.Tokens, r apitypes.RouterInfo) {
	title, desc := l10n.T("路由器"), ""
	switch {
	case r.Running && r.At.IsZero():
		desc = l10n.T("正在查询…")
	case r.State == "upnp":
		if r.Name != "" {
			title = r.Name
		}
		desc = l10n.T("已开启 UPnP，未把本机端口转发到互联网")
		if len(r.Mappings) > 0 {
			desc = l10n.Tn(len(r.Mappings), "已开启 UPnP，把本机的 %d 个端口转发到互联网", len(r.Mappings))
			if behindNAT(r.ExternalIP) {
				desc = l10n.Tn(len(r.Mappings), "已开启 UPnP，转发了本机的 %d 个端口", len(r.Mappings))
			}
		}
		if r.Others > 0 {
			desc = l10n.Tn(r.Others, "%s · 另有 %d 条转发到其他设备", desc, r.Others)
		}
	case r.State == "noupnp":
		title, desc = l10n.T("路由器未开启 UPnP"), l10n.T("应用无法自行在路由器上开放端口。在路由器上手动设置的端口转发无法从这里读到。")
	case r.State == "offline":
		title, desc = l10n.T("未找到路由器"), l10n.T("本机未连接局域网。")
	case r.State == "error":
		title, desc = l10n.T("无法读取路由器"), l10n.T("路由器响应了 UPnP 查询，但未能读取端口映射。")
	default:
		desc = l10n.T("尚未查询")
	}
	ui.Row(c).Padding(12, 16).Gap(10).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, lucide.Router()).FontSize(16).TextColor(tk.TextSecondary).Shrink(0).Margin(2, 0, 0, 0)
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
			ui.Text(c, title).FontSize(14).FontWeight(600).SingleLine()
			ui.Text(c, desc).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
			if r.ExternalIP != "" {
				addr := l10n.Tf("外网地址 %s", r.ExternalIP)
				if behindNAT(r.ExternalIP) {
					addr = l10n.Tf("路由器的 WAN 口地址 %s", r.ExternalIP)
				}
				ui.Text(c, addr).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary).Selectable()
				if behindNAT(r.ExternalIP) {
					ui.Text(c, l10n.T("这不是公网地址：路由器前面还有一台路由器，或宽带运营商让多户共用一个公网地址（双重 NAT）。互联网上的设备通常连不进本机，即使路由器转发了端口。")).
						FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
				}
			}
		})
		if r.Running {
			ui.Text(c, l10n.T("查询中…")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0).Margin(4, 0, 0, 0)
		} else if action.Button(c, l10n.T("重新查询"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).Clicked() {
			st.scanExposure()
		}
	})
	for _, m := range r.Mappings {
		ui.Row(c).Padding(0, 16, 10, 42).Gap(8).AlignItems(ui.Center).Children(func() {
			what := l10n.Tf("%s %d → 本机 %d", strings.ToUpper(m.Protocol), m.ExternalPort, m.InternalPort)
			ui.Text(c, what).FontSize(13).FontFeatures("tnum").Shrink(0)
			sub := m.Service
			if m.AppName != "" {
				sub = strings.TrimPrefix(sub+" · "+m.AppName, " · ")
			}
			if !m.Enabled {
				sub = strings.TrimPrefix(sub+" · "+l10n.T("已停用"), " · ")
			}
			if sub != "" {
				ui.Text(c, sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine().Shrink(1).MinWidth(0)
			}
		})
	}
}

// cgnat is the shared address space providers use for carrier-grade NAT.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// behindNAT: the router's external address is not a public one (private
// or CGNAT), so it sits behind another router or the provider's NAT.
// The core's exposure.BehindNAT says the same for its findings.
func behindNAT(external string) bool {
	a, err := netip.ParseAddr(external)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback() || cgnat.Contains(a)
}
