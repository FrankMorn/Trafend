package main

import (
	"fmt"

	"github.com/egoist/mygo/ui"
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
	apitypes.DeciderAppOff, "你关闭了它的联网",
	apitypes.DeciderBypass, "绕过 DNS",
	apitypes.DeciderScope, "超出允许的范围",
	apitypes.DeciderPromptMiss, "等你决定时拦下",
	apitypes.DeciderUpstream, "DNS 服务商拦截",
	apitypes.DeciderRebind, "指向局域网",
	apitypes.DeciderUnknown, "认不出的程序",
}

func (st *state) logPage(c *ui.Context, tk *theme.Tokens) {
	p := st.r.logPage
	listPage(c, func() {
		toolbar(c, &st.lq.text, "搜索应用、网站或地址", func() {
			selectBox(c, &st.lq.reason, 160, reasonOptions...)
			selectBox(c, &st.lq.rng, 100, "today", "今天", "7d", "最近 7 天")
			selectBox(c, &st.lq.order, 120, "new", "最新在前", "old", "最早在前")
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
			return emptyState(c, "没有符合条件的记录", "换个关键词或去掉一些筛选试试")
		}
		return ui.List(c, &st.logList, len(p.Items), func(i int) {
			if i >= len(p.Items)-30 && p.Next != "" {
				st.loadLog(true) // 快滚到底时加载下一页
			}
			e := p.Items[i]
			row(func() { st.logItem(c, tk, e) })
		})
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

// logStats sums up what the filter matches: how much was blocked, why,
// and which apps and sites; each line narrows the list to it.
func (st *state) logStats(c *ui.Context, tk *theme.Tokens, s *apitypes.LogStats) {
	if s == nil || s.Blocked+s.Allowed == 0 {
		return
	}
	total := s.Blocked + s.Allowed
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Padding(14, 18).Gap(20).AlignItems(ui.Start).Children(func() {
		col := func(title string, body func()) {
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(6).Children(func() {
				ui.Text(c, title).FontSize(12).TextColor(tk.TextTertiary)
				body()
			})
		}
		// a line that narrows the list when clicked
		line := func(key, label string, n int, pick func()) {
			b := ui.Row(c.Key(key)).Gap(8).AlignItems(ui.Center).Radius(4).Cursor(ui.CursorPointer)
			b.Children(func() {
				ui.Text(c, label).FontSize(13).SingleLine().Shrink(1).MinWidth(0)
				ui.Box(c).Grow(1)
				ui.Text(c, num(n)).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).Shrink(0)
			})
			if b.Hovered() {
				b.Opacity(0.7)
			}
			if b.Clicked() {
				pick()
			}
		}
		col("拦下", func() {
			ui.Text(c, num(s.Blocked)).FontSize(22).FontWeight(600).FontFeatures("tnum")
			ui.Text(c, fmt.Sprintf("占 %d%% · 共 %s 条 · %d 个应用", s.Blocked*100/max(total, 1), num(total), s.Apps)).
				FontSize(12).TextColor(tk.TextTertiary)
		})
		if len(s.Reasons) > 0 {
			col("为什么拦", func() {
				for _, r := range s.Reasons {
					line("r"+r.Key, reasonLabel(r.Key), r.Count, func() { st.lq.reason, st.lq.kind = r.Key, 1 })
				}
			})
		}
		what := "拦得最多的"
		if s.Blocked == 0 {
			what = "连得最多的"
		}
		if len(s.TopApps) > 0 && st.lq.appID == "" {
			col(what+"应用", func() {
				for _, a := range s.TopApps {
					line("a"+a.Key, a.Name, a.Count, func() { st.lq.appID = a.Key })
				}
			})
		}
		if len(s.TopSites) > 0 && st.lq.domain == "" {
			col(what+"网站", func() {
				for _, d := range s.TopSites {
					line("d"+d.Key, d.Key, d.Count, func() { st.lq.domain = d.Key })
				}
			})
		}
	})
}
