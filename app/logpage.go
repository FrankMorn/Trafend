package main

import (
	"fmt"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// reasonOptions are the reasons the log can be filtered by.
var reasonOptions = []string{
	"", "全部原因",
	apitypes.ListAds, "广告与追踪列表",
	apitypes.ListMalware, "恶意网站列表",
	apitypes.ListAdult, "成人内容列表",
	apitypes.DeciderAppOff, "应用已拒绝联网",
	apitypes.DeciderBypass, "绕过 DNS",
	apitypes.DeciderScope, "超出允许的范围",
	apitypes.DeciderPromptMiss, "待决定期间拦截",
	apitypes.DeciderUpstream, "DNS 服务商拦截",
	apitypes.DeciderRebind, "指向局域网",
	apitypes.DeciderUnknown, "无法识别的程序",
}

func (st *state) logPage(c *ui.Context, tk *theme.Tokens) {
	st.followLogQuery()
	p := st.r.logPage
	// the rows of the last query fade while the new one loads
	stale := st.r.logLoading && !sameQuery(st.logQuery(), st.r.logLoaded)
	listPage(c, func() {
		toolbar(c, &st.lq.text, "搜索应用、网站或地址", func() {
			selectBox(c, &st.lq.reason, 160, reasonOptions...)
			selectBox(c, &st.lq.rng, 100, "today", "今天", "7d", "最近 7 天")
			selectBox(c, &st.lq.order, 120, "new", "最新在前", "old", "最早在前")
			if action.Button(c, "网络诊断", action.ButtonProps{}).Tooltip("为什么连不上、为什么网慢：逐项检查网络、DNS 和 Trafend").Clicked() {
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
				display.Tag(c.Key("app"), "应用："+name, display.TagProps{Closable: true, OnClose: func() { st.lq.appID = "" }})
			})
		}
		if s := st.lq.session; s != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("session"), "智能体："+st.lq.sessionName, display.TagProps{Closable: true,
					OnClose: func() { st.lq.session, st.lq.sessionName = "", "" }})
			})
		}
		if d := st.lq.agentDir; d != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("agentDir"), "项目："+projectName(d), display.TagProps{Closable: true,
					OnClose: func() { st.lq.agentDir = "" }})
			})
		}
		if d := st.lq.domain; d != "" {
			chips = append(chips, func() {
				display.Tag(c.Key("domain"), "网站："+d, display.TagProps{Closable: true, OnClose: func() { st.lq.domain = "" }})
			})
		}
		if h := st.lq.hour; h >= 0 {
			chips = append(chips, func() {
				display.Tag(c.Key("hour"), fmt.Sprintf("时段：%02d:00–%02d:00", h, h+1), display.TagProps{Closable: true, OnClose: func() { st.lq.hour = -1 }})
			})
		}
		if len(chips) > 0 {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Wrap().Children(func() {
				for _, chip := range chips {
					chip()
				}
				more(c, "清除筛选", func() {
					kind, order, rng := st.lq.kind, st.lq.order, st.lq.rng
					st.lq = allLogs()
					st.lq.kind, st.lq.order, st.lq.rng = kind, order, rng
				})
			})
		}
		title := "今天"
		if st.lq.rng == "7d" {
			title = "最近 7 天"
		}
		st.logStats(c, tk, p.Stats)
		section(c, tk, title, num(p.Total)+" 条", nil)
	}, func(row func(func())) ui.Element {
		if len(p.Items) == 0 {
			if st.r.logLoading {
				return emptyState(c, "正在读取…", "")
			}
			return emptyState(c, "没有符合条件的记录", "尝试其他关键词或减少筛选")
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
			return reasonOptions[i+1]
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
			ui.Text(c, "个地址被拦截 · 共 "+num(s.Blocked)+" 次").FontSize(12).TextColor(tk.TextTertiary)
			ui.Box(c).Grow(1)
			ui.Text(c, fmt.Sprintf("共 %s 条 · %d 个应用", num(total), s.Apps)).FontSize(12).TextColor(tk.TextQuaternary)
			if s.Notable > 0 && st.lq.kind != 3 {
				n := ui.ButtonBase(c.Key("notable")).Label("只看值得留意的").Cursor(ui.CursorPointer).Children(func() {
					ui.Text(c, fmt.Sprintf("%s 条值得留意", num(s.Notable))).FontSize(12).TextColor(tk.TextSecondary)
				})
				if n.Clicked() {
					st.lq.kind = 3
				}
			}
			label := "收起"
			if folded {
				label = "展开"
			}
			t := ui.ButtonBase(c.Key("fold")).Label(label + "统计").Cursor(ui.CursorPointer).Children(func() {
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
			segs = append(segs, seg{"", "其他原因", rest, shades[len(shades)-1]})
		}
		if s.Allowed > 0 {
			segs = append(segs, seg{"allowed", "放行", s.Allowed, tk.FillSecondary})
		}
		ui.Row(c).Height(8).Radius(4).Clip().Gap(2).Children(func() {
			for _, g := range segs {
				b := ui.Box(c.Key("seg" + g.key)).Grow(float32(g.n)).Basis(0).MinWidth(3).Height(8).Background(g.col).Cursor(ui.CursorPointer).
					Tooltip(fmt.Sprintf("%s：%s 次", g.label, num(g.n)))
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
		what := "拦截最多"
		if s.Blocked == 0 {
			what = "连接最多"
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
					bars(what+"的应用", s.TopApps, func(a apitypes.LogCount) string { return a.Name },
						func(a apitypes.LogCount) { st.lq.appID = a.Key })
				}
				if showSites {
					bars(what+"的网站", s.TopSites, func(d apitypes.LogCount) string { return d.Key },
						func(d apitypes.LogCount) { st.lq.domain = d.Key })
				}
			})
		}
	})
}
