package main

import (
	"fmt"
	goruntime "runtime"
	"slices"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// privGroup is one group of the security check as the page lays it out:
// groups with something to handle first, those with nothing found folded
// into one block at the end, the rest in the order of privacyGroups.
type privGroup struct {
	title   string
	hot     bool   // something open worth a look
	empty   bool   // nothing found: one line in the folded block
	waiting bool   // not checked yet
	note    string // the line beside an empty group
	key     string
	summary string // an informational group's one line (info: folded to it)
	draw    func(c *ui.Context, tk *theme.Tokens)
}

// groupOpen reports whether a finding the group holds is open and worth a
// look (notice), and whether it holds any.
func (st *state) groupOpen(in func(apitypes.RiskFinding) bool) (hot, any bool) {
	for _, f := range st.r.risk.Findings {
		if in(f) {
			any = true
			if !f.Acked && f.Level == "notice" {
				hot = true
			}
		}
	}
	return hot, any
}

func (st *state) privGroups(r apitypes.PrivacyReport) []privGroup {
	var out []privGroup
	for _, g := range privacyGroups {
		g := g
		g.title, g.desc = l10n.T(g.title), l10n.T(g.desc) // said in the language in use from here on
		pg := privGroup{title: g.title, note: g.desc, key: g.key}
		risk := func(checked string, in func(apitypes.RiskFinding) bool) {
			hot, any := st.groupOpen(in)
			pg.hot, pg.empty, pg.waiting = hot, !any, st.r.risk.Updated.IsZero()
			if checked != "" {
				pg.note = checked
			}
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.riskGroup(c, tk, g.title, g.desc, checked, in) }
		}
		checked := ""
		for _, ch := range r.Checks {
			if ch.Group == g.key {
				checked = ch.Text
			}
		}
		switch g.key {
		case "probe":
			risk(l10n.T("实时监测连入本机的连接，发现扫描或反复登录会立即提醒"), probing)
		case "network":
			pg.hot, _ = st.groupOpen(func(f apitypes.RiskFinding) bool { return netFinding(f) && f.Kind != "landevice" })
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.netenvSection(c, tk, g.title, g.desc) }
		case "capaccess":
			cr := st.r.capaccess
			hot, any := st.groupOpen(capturing)
			pg.hot = hot
			pg.empty = !any && len(cr.Apps) == 0 && cr.Supported && !cr.At.IsZero()
			pg.note = l10n.T("近 7 天无应用使用摄像头、麦克风或位置")
			if len(cr.Apps) > 0 {
				pg.summary = l10n.Tn(len(cr.Apps), "近 7 天 %d 个应用", len(cr.Apps))
			}
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.capGroup(c, tk, g.title, g.desc) }
		case "persist":
			if goruntime.GOOS != "windows" {
				continue // Windows only for now
			}
			risk(l10n.T("定期检查启动项、启动文件夹、系统服务和计划任务，新增的会列在这里"), persisting)
		case "behavior":
			risk(checked, func(f apitypes.RiskFinding) bool {
				return !probing(f) && !persisting(f) && !netFinding(f) && !capturing(f)
			})
		case "exposure":
			pg.hot = st.exposureAlerts() > 0
			if er := st.r.exposure; er.Supported && !er.At.IsZero() {
				pg.summary = l10n.Tn(len(er.Ports), "%d 个端口", len(er.Ports))
			}
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.exposureGroup(c, tk, g.title) }
		case "lan":
			if st.r.netenv.Network == nil {
				continue // no network, no devices
			}
			pg.hot, _ = st.groupOpen(func(f apitypes.RiskFinding) bool { return f.Kind == "landevice" })
			pg.summary = l10n.Tn(len(st.r.netenv.Devices), "%d 台", len(st.r.netenv.Devices))
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.lanGroup(c, tk, g.title) }
		case "telemetry":
			tr := st.r.telemetry
			pg.empty = len(tr.Apps) == 0 && !tr.At.IsZero()
			pg.note = l10n.T("近 7 天未发现已知遥测")
			if n, _ := telemetryOpen(tr); n > 0 {
				pg.summary = l10n.Tn(n, "%d 个应用在上报", n)
			} else if len(tr.Apps) > 0 {
				pg.summary = l10n.T("已全部拦截")
			}
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.telemetryGroup(c, tk, g.title, g.desc) }
		default: // monitor, https, remote: the privacy check's own
			var fs []apitypes.PrivacyFinding
			for _, f := range r.Findings {
				if f.Group == g.key {
					fs = append(fs, f)
					if !f.Acked && f.Level != "info" {
						pg.hot = true
					}
				}
			}
			pg.empty, pg.waiting = len(fs) == 0, r.At.IsZero()
			if checked != "" {
				pg.note = checked
			}
			pg.draw = func(c *ui.Context, tk *theme.Tokens) { st.privacyGroup(c, tk, g.title, fs, checked) }
		}
		out = append(out, pg)
	}
	return out
}

// head is a group's title on the security check page, with a red dot
// when the group has something to handle.
func (st *state) head(c *ui.Context, tk *theme.Tokens, title, count string) {
	if !st.privHot[title] {
		section(c, tk, title, count, nil)
		return
	}
	ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Width(6).Height(6).Radius(3).Background(tk.Error).Shrink(0)
		ui.Box(c).Grow(1).Children(func() { section(c, tk, title, count, nil) })
	})
}

// privacyGroup is one of the privacy check's own groups, open ones first.
func (st *state) privacyGroup(c *ui.Context, tk *theme.Tokens, title string, fs []apitypes.PrivacyFinding, checked string) {
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		slices.SortStableFunc(fs, func(a, b apitypes.PrivacyFinding) int { return cmpBool(a.Acked, b.Acked) })
		count, open := "", 0
		for _, f := range fs {
			if !f.Acked {
				open++
			}
		}
		if open > 0 {
			count = fmt.Sprint(open)
		}
		st.head(c, tk, title, count)
		for _, f := range fs {
			st.privacyFinding(c, tk, f)
		}
		if checked != "" {
			ui.Text(c, checked).FontSize(12).TextColor(tk.TextQuaternary)
		}
	})
}

// emptyGroups folds the groups with nothing found into one block, a line
// each.
func emptyGroups(c *ui.Context, tk *theme.Tokens, gs []privGroup) {
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		title := l10n.T("未发现")
		for _, g := range gs {
			if g.waiting {
				title = l10n.T("其他检查") // some not checked yet
			}
		}
		section(c, tk, title, "", nil)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, g := range gs {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				ui.Row(c.Key(g.title)).Padding(10, 16).Gap(10).AlignItems(ui.Start).Children(func() {
					icon, color := lucide.CircleCheck(), tk.Success
					if g.waiting {
						icon, color = lucide.Clock(), tk.TextTertiary
					}
					ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
					ui.Row(c).Gap(4).AlignItems(ui.Center).Width(160).Shrink(0).Children(func() {
						ui.Text(c, g.title).FontSize(14)
						helpMark(c, tk, g.title)
					})
					note := g.note
					if g.waiting {
						note = l10n.T("尚未检查")
					}
					ui.Text(c, note).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary).Grow(1).Basis(0).MinWidth(0).Margin(1, 0, 0, 0)
				})
			}
		})
	})
}

// infoGroups folds what only describes this computer (open ports,
// devices nearby, telemetry, camera use) into a line each; a line opens
// its group below.
func (st *state) infoGroups(c *ui.Context, tk *theme.Tokens, gs []privGroup) {
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		section(c, tk, l10n.T("了解这台电脑"), "", nil)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, g := range gs {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				open := st.privOpen["grp:"+g.key]
				b := ui.ButtonBase(c.Key(g.key)).Label(g.title).Row().Padding(12, 16).Gap(10).AlignItems(ui.Center).Cursor(ui.CursorPointer)
				if b.Hovered() {
					b.Background(tk.FillQuaternary)
				}
				b.Children(func() {
					ui.Row(c).Gap(4).AlignItems(ui.Center).Grow(1).Basis(0).MinWidth(0).Children(func() {
						ui.Text(c, g.title).FontSize(14)
						helpMark(c, tk, g.title)
					})
					ui.Text(c, g.summary).FontSize(13).FontFeatures("tnum").TextColor(tk.TextTertiary).Shrink(0)
					icon := lucide.ChevronRight()
					if open {
						icon = lucide.ChevronDown()
					}
					ui.Icon(c, icon).FontSize(14).TextColor(tk.TextQuaternary).Shrink(0)
				})
				if b.Clicked() {
					if st.privOpen == nil {
						st.privOpen = map[string]bool{}
					}
					st.privOpen["grp:"+g.key] = !open
				}
			}
		})
	})
	for _, g := range gs {
		if st.privOpen["grp:"+g.key] {
			g.draw(c, tk)
		}
	}
}
