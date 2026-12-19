package main

import (
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// reasonOptions are the reasons the log can be filtered by: a key, then
// its label (said with l10n.T where shown; see reasonOpts).
var reasonOptions = []string{
	"", l10n.N("全部原因"),
	apitypes.ListAds, l10n.N("广告与追踪列表"),
	apitypes.ListMalware, l10n.N("恶意网站列表"),
	apitypes.ListAdult, l10n.N("成人内容列表"),
	apitypes.DeciderAppOff, l10n.N("应用已拒绝联网"),
	apitypes.DeciderBypass, l10n.N("绕过 DNS"),
	apitypes.DeciderScope, l10n.N("超出允许的范围"),
	apitypes.DeciderPromptMiss, l10n.N("待决定期间拦截"),
	apitypes.DeciderUpstream, l10n.N("DNS 服务商拦截"),
	apitypes.DeciderRebind, l10n.N("指向局域网"),
	apitypes.DeciderUnknown, l10n.N("无法识别的程序"),
}

// reasonOpts is reasonOptions with the labels in the language in use.
func reasonOpts() []string {
	out := make([]string, len(reasonOptions))
	for i, s := range reasonOptions {
		if i%2 == 1 {
			s = l10n.T(s)
		}
		out[i] = s
	}
	return out
}

func (st *state) logPage(c *ui.Context, tk *theme.Tokens) {
	st.followLogQuery()
	p := st.r.logPage
	// the rows of the last query fade while the new one loads
	stale := st.r.logLoading && !sameQuery(st.logQuery(), st.r.logLoaded)
	listPage(c, func() {
		toolbar(c, &st.lq.text, l10n.T("搜索应用、网站或地址"), func() {
			selectBox(c, &st.lq.reason, 160, reasonOpts()...)
			selectBox(c, &st.lq.rng, 100, "today", l10n.T("今天"), "7d", l10n.T("最近 7 天"))
			selectBox(c, &st.lq.order, 120, "new", l10n.T("最新在前"), "old", l10n.T("最早在前"))
			if action.Button(c, l10n.T("网络诊断"), action.ButtonProps{}).Tooltip(l10n.T("为什么连不上、为什么网慢：逐项检查网络、DNS 和 Trafend")).Clicked() {
				st.openDiagnose()
			}
		})
		// 从别的页面带进来的筛选条件，以可关闭的标签显示
		var chips []func()
		if id := st.lq.appID; id != "" {
			name := id
			if a, ok := st.r.appsByID[id]; ok {
				name = a.Name
			} else if st.r.detail.ID == id {
				name = st.r.detail.Name
			}
			chips = append(chips, func() {
				display.Tag(c.Key("app"), l10n.Tf("应用：%s", name), display.TagProps{Closable: true, OnClose: func() { st.lq.appID = "" }})
			})
		}
		if s := st.lq.session; s != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("session"), l10n.Tf("智能体：%s", st.lq.sessionName), display.TagProps{Closable: true,
					OnClose: func() { st.lq.session, st.lq.sessionName = "", "" }})
			})
		}
		if d := st.lq.agentDir; d != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("agentDir"), l10n.Tf("项目：%s", projectName(d)), display.TagProps{Closable: true,
					OnClose: func() { st.lq.agentDir = "" }})
			})
		}
		if d := st.lq.domain; d != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("domain"), l10n.Tf("网站：%s", d), display.TagProps{Closable: true, OnClose: func() { st.lq.domain = "" }})
			})
		}
		if h := st.lq.hour; h >= 0 {
			chips = append(chips, func() {
				display.Tag(c.Key("hour"), l10n.Tf("时段：%02d:00–%02d:00", h, h+1), display.TagProps{Closable: true, OnClose: func() { st.lq.hour = -1 }})
			})
		}
		if len(chips) > 0 {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Wrap().Children(func() {
				for _, chip := range chips {
					chip()
				}
				more(c, l10n.T("清除筛选"), func() {
					kind, order, rng := st.lq.kind, st.lq.order, st.lq.rng
					st.lq = allLogs()
					st.lq.kind, st.lq.order, st.lq.rng = kind, order, rng
				})
			})
		}
		title := l10n.T("今天")
		if st.lq.rng == "7d" {
			title = l10n.T("最近 7 天")
		}
		st.logStats(c, tk, p.Stats)
		section(c, tk, title, l10n.Tn(p.Total, "%s 条", num(p.Total)), nil)
	}, func(row func(func())) ui.Element {
		if len(p.Items) == 0 {
			if st.r.logLoading {
				return emptyState(c, l10n.T("正在读取…"), "")
			}
			return emptyState(c, l10n.T("没有符合条件的记录"), l10n.T("尝试其他关键词或减少筛选"))
		}
		l := ui.List(c, &st.logList, len(p.Items), func(i int) {
			if i >= len(p.Items)-30 && p.Next != "" {
				st.loadLog(true) // 快滚到底时加载下一页
			}
			e := p.Items[i]
			row(func() { st.logItem(c, tk, e) })
		})
		if stale {
			l.Opacity(0.45)
		}
		return l
	})
}

// reasonLabel is a block reason in words.
func reasonLabel(key string) string {
	for i := 0; i+1 < len(reasonOptions); i += 2 {
		if reasonOptions[i] == key {
			return l10n.T(reasonOptions[i+1])
		}
	}
	return key
}

// logStats sums up what the filter matches as two small charts: one bar
// split by outcome (let through, and each reason for blocking), and bars
// for the apps and sites blocked most. Clicking narrows the list.
func (st *state) logStats(c *ui.Context, tk *theme.Tokens, s *apitypes.LogStats) {
	if s == nil || s.Blocked+s.Allowed == 0 {
		return
	}
	total := s.Blocked + s.Allowed
	shades := []ui.Color{tk.Text, tk.Text.Alpha(0.55), tk.Text.Alpha(0.32), tk.Text.Alpha(0.18)}
	folded := !st.prefs.LogStatsOpen
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(10, 16).Gap(8).Children(func() {
		// 1. the split: how much was blocked, and why
		ui.Row(c).Gap(10).AlignItems(ui.End).Children(func() {
			// distinct addresses: one address retried all day is one
			ui.Text(c, num(s.BlockedSites)).FontSize(20).FontWeight(600).FontFeatures("tnum").LineHeight(1)
			ui.Text(c, l10n.Tn(s.BlockedSites, "个地址被拦截 · 共 %s 次", num(s.Blocked))).FontSize(12).TextColor(tk.TextTertiary)
			ui.Box(c).Grow(1)
			ui.Text(c, l10n.Tn(s.Apps, "共 %s 条 · %d 个应用", num(total), s.Apps)).FontSize(12).TextColor(tk.TextQuaternary)
			if s.Notable > 0 && st.lq.kind != 3 {
				n := ui.ButtonBase(c.Key("notable")).Label(l10n.T("只看值得留意的")).Cursor(ui.CursorPointer).Children(func() {
					ui.Text(c, l10n.Tn(s.Notable, "%s 条值得留意", num(s.Notable))).FontSize(12).TextColor(tk.TextSecondary)
				})
				if n.Clicked() {
					st.lq.kind = 3
				}
			}
			label, a11y := l10n.T("收起"), l10n.T("收起统计")
			if folded {
				label, a11y = l10n.T("展开"), l10n.T("展开统计")
			}
			t := ui.ButtonBase(c.Key("fold")).Label(a11y).Cursor(ui.CursorPointer).Children(func() {
				ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary)
			})
			if t.Clicked() {
				st.prefs.LogStatsOpen = folded
				st.savePrefs()
			}
		})
		type seg struct {
			key, label string
			n          int
			col        ui.Color
		}
		var segs []seg
		rest := s.Blocked
		for i, r := range s.Reasons {
			segs = append(segs, seg{r.Key, reasonLabel(r.Key), r.Count, shades[min(i, len(shades)-1)]})
			rest -= r.Count
		}
		if rest > 0 {
			segs = append(segs, seg{"", l10n.T("其他原因"), rest, shades[len(shades)-1]})
		}
		if s.Allowed > 0 {
			segs = append(segs, seg{"allowed", l10n.T("放行"), s.Allowed, tk.FillSecondary})
		}
		ui.Row(c).Height(8).Radius(4).Clip().Gap(2).Children(func() {
			for _, g := range segs {
				b := ui.Box(c.Key("seg" + g.key)).Grow(float32(g.n)).Basis(0).MinWidth(3).Height(8).Background(g.col).Cursor(ui.CursorPointer).
					Tooltip(l10n.Tn(g.n, "%s：%s 次", g.label, num(g.n)))
				if b.Clicked() {
					switch g.key {
					case "allowed":
						st.lq.kind, st.lq.reason = 2, ""
					case "":
					default:
						st.lq.kind, st.lq.reason = 1, g.key
					}
				}
			}
		})
		if folded {
			return
		}
		ui.Row(c).Gap(14).Wrap().Children(func() {
			for _, g := range segs {
				ui.Row(c.Key("legend" + g.key)).Gap(5).AlignItems(ui.Center).Children(func() {
					ui.Box(c).Size(8, 8).Radius(2).Background(g.col)
					ui.Text(c, g.label).FontSize(12).TextColor(tk.TextSecondary)
				})
			}
		})
		// 2. who and where: bars as long as their share
		appsTitle, sitesTitle := l10n.T("拦截最多的应用"), l10n.T("拦截最多的网站")
		if s.Blocked == 0 {
			appsTitle, sitesTitle = l10n.T("连接最多的应用"), l10n.T("连接最多的网站")
		}
		bars := func(title string, items []apitypes.LogCount, name func(apitypes.LogCount) string, pick func(apitypes.LogCount)) {
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
				ui.Text(c, title).FontSize(12).TextColor(tk.TextTertiary)
				top := 1
				for _, it := range items {
					top = max(top, it.Count)
				}
				// one line each: name, a bar as long as its share, count
				for _, it := range items {
					row := ui.Row(c.Key(title + it.Key)).Gap(8).AlignItems(ui.Center).Cursor(ui.CursorPointer)
					row.Children(func() {
						ui.Text(c, name(it)).FontSize(12).SingleLine().TextColor(tk.TextSecondary).Width(130).Shrink(0)
						ui.Row(c).Grow(1).Basis(0).Height(5).Children(func() {
							ui.Box(c).Grow(float32(it.Count)).Basis(0).Height(5).Radius(2.5).Background(tk.Text.Alpha(0.75))
							if it.Count < top {
								ui.Box(c).Grow(float32(top - it.Count)).Basis(0)
							}
						})
						ui.Text(c, num(it.Count)).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).Width(36).TextAlign(ui.End)
					})
					if row.Hovered() {
						row.Opacity(0.7)
					}
					if row.Clicked() {
						pick(it)
					}
				}
			})
		}
		showApps := len(s.TopApps) > 0 && st.lq.appID == ""
		showSites := len(s.TopSites) > 0 && st.lq.domain == ""
		if showApps || showSites {
			ui.Row(c).Gap(28).AlignItems(ui.Start).Children(func() {
				if showApps {
					bars(appsTitle, s.TopApps, func(a apitypes.LogCount) string { return a.Name },
						func(a apitypes.LogCount) { st.lq.appID = a.Key })
				}
				if showSites {
					bars(sitesTitle, s.TopSites, func(d apitypes.LogCount) string { return d.Key },
						func(d apitypes.LogCount) { st.lq.domain = d.Key })
				}
			})
		}
	})
}
