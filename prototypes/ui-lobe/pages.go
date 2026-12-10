package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/form"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"
)

// ---------------- 统计 ----------------

// hourBars 是按小时统计的连接数和拦截数。
type hourBars struct{ conns, blocked [24]float64 }

func countHours(rows []logEntry, keep func(logEntry) bool) hourBars {
	var h hourBars
	for _, e := range rows {
		if keep != nil && !keep(e) {
			continue
		}
		h.conns[e.Hour()]++
		if e.Blocked {
			h.blocked[e.Hour()]++
		}
	}
	return h
}

type tally struct {
	key            string
	count, blocked int
	last           int // 最近一次的分钟
}

// countBy 按 key 分组计数，按次数从多到少排。
func countBy(rows []logEntry, keep func(logEntry) bool, key func(logEntry) string) []tally {
	m := map[string]*tally{}
	var order []*tally
	for _, e := range rows {
		if keep != nil && !keep(e) {
			continue
		}
		k := key(e)
		t := m[k]
		if t == nil {
			t = &tally{key: k, last: e.Minute}
			m[k] = t
			order = append(order, t)
		}
		t.count++
		if e.Blocked {
			t.blocked++
		}
	}
	out := make([]tally, len(order))
	for i, t := range order {
		out[i] = *t
	}
	slices.SortStableFunc(out, func(a, b tally) int { return b.count - a.count })
	return out
}

// 图表色阶取自 logo 的四档灰：浅色背景 #141414 #606060 #999999 #C6C6C6，
// 深色背景 #F5F5F5 #B0B0B0 #777777 #454545。全部连接用最浅一档，拦截用第二档。
func barColors(tk *theme.Tokens) (all, blocked ui.Color) {
	if tk.Dark {
		return ui.Hex("#454545"), ui.Hex("#B0B0B0")
	}
	return ui.Hex("#C6C6C6"), ui.Hex("#606060")
}

// barChart 画 24 小时柱状图：每根柱子是这一小时的全部连接（浅），其中被拦截的叠在下面（深）。
// 点某一小时调用 onPick(小时)。
func barChart(c *ui.Context, tk *theme.Tokens, h hourBars, onPick func(hour int)) {
	allColor, blockedColor := barColors(tk)
	labels := make([]string, 24)
	for i := range labels {
		labels[i] = fmt.Sprint(i)
	}
	x := chart.NewBand(labels...).Padding(0.3, 0.1)
	_, hi := chart.Extent(h.conns[:]...)
	y := chart.NewLinear(0, max(hi, 4)).Nice(4)
	var bottom []chart.Tick
	for i, t := range x.Ticks() {
		if i%6 == 0 || i == 23 {
			bottom = append(bottom, t)
		}
	}
	chart.Plot(c, chart.Axes{Left: y.Ticks(4), Bottom: bottom}, func(area ui.Element) {
		for i := range 24 {
			tip := fmt.Sprintf("%02d:00–%02d:00　全部连接 %.0f 次，拦截 %.0f 次", i, i+1, h.conns[i], h.blocked[i])
			all := chart.Rect(c.Key(100+i), x.Band(i), y.Span(0, h.conns[i])).Radius(2).Background(allColor).IgnoreInput(true)
			bar := chart.Rect(c.Key(i), x.Band(i), y.Span(0, h.blocked[i])).Radius(2).Background(blockedColor).IgnoreInput(true)
			// 整列都能点：透明的点击区域盖住整个小时
			hit := chart.Rect(c.Key(200+i), x.Band(i), y.Span(0, y.Hi)).Tooltip(tip).
				Label(fmt.Sprintf("%d 点", i)).Cursor(ui.CursorPointer).Radius(2)
			if hit.Hovered() {
				all.Background(theme.Mix(allColor, blockedColor, 0.25))
				bar.Background(theme.Mix(blockedColor, tk.Text, 0.5))
			}
			if hit.Clicked() && onPick != nil {
				onPick(i)
			}
		}
	}).Height(160).FontSize(11).TextColor(tk.TextTertiary)
}

// chartLegend 是图表右上角的图例。
func chartLegend(c *ui.Context, tk *theme.Tokens) {
	allColor, blockedColor := barColors(tk)
	ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
		for _, l := range []struct {
			label string
			color ui.Color
		}{{"全部连接", allColor}, {"拦截", blockedColor}} {
			ui.Row(c.Key(l.label)).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Box(c).Size(8, 8).Radius(2).Background(l.color)
				ui.Text(c, l.label).FontSize(12).TextColor(tk.TextTertiary)
			})
		}
	})
}

// ---------------- 概览 ----------------

func (st *state) homePage(c *ui.Context, tk *theme.Tokens) {
	var blocked, conns, silent int
	var bytes int64
	var heaviest *app
	for _, a := range st.apps {
		blocked += a.Blocked
		conns += a.Conns
		bytes += a.Bytes
		if !a.Allowed {
			silent++
		}
		if heaviest == nil || a.Bytes > heaviest.Bytes {
			heaviest = a
		}
	}
	page(c, 760, 40, func() {
		// 大标题：保护状态 + 开关
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			title, label := "保护已开启", "暂停 1 小时"
			if !st.protecting {
				title, label = "保护已暂停", "恢复保护"
			}
			ui.Text(c, title).FontSize(22).LineHeight(1.4).LetterSpacing(-0.22).FontWeight(600).Grow(1)
			if action.Button(c, label, action.ButtonProps{Variant: action.Filled, Size: theme.Small}).Clicked() {
				st.toggleProtection(c)
			}
			choice.Switch(c, &st.protecting, choice.SwitchProps{}).Label("保护开关")
		})
		desc := "一切正常。新应用第一次联网时，会先问你。"
		if !st.protecting {
			desc = "现在所有应用都能自由联网，1 小时后自动恢复。"
		}
		ui.Text(c, desc).FontSize(14).TextColor(tk.TextTertiary).Margin(4, 0, 24, 0)

		statCard(c, tk,
			stat{"今日拦截", num(blocked), fmt.Sprintf("占全部连接的 %d%%", blocked*100/max(conns, 1)),
				func() { q := allLogs(); q.kind = 1; st.openLog(q) }},
			stat{"今日流量", humanBytes(bytes), "最多：" + heaviest.Name,
				func() { st.openApps(appQuery{sort: "traffic"}) }},
			stat{"禁止联网的应用", num(silent), "共 " + num(len(st.apps)) + " 个应用",
				func() { st.openApps(appQuery{tab: 2, sort: "blocked"}) }},
		)

		ui.Column(c).Margin(32, 0, 0, 0).Gap(32).Children(func() {
			ui.Column(c).Gap(12).Children(func() {
				section(c, tk, "每小时连接", "", func() { chartLegend(c, tk) })
				barChart(c, tk, countHours(st.log, nil), func(h int) {
					q := allLogs()
					q.kind, q.hour = 1, h
					st.openLog(q)
				})
			})

			byReason := countBy(st.log, func(e logEntry) bool { return e.Blocked }, func(e logEntry) string { return e.Reason })
			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, "拦截原因", fmt.Sprint(len(byReason)), nil)
				ui.Column(c).Gap(2).Children(func() {
					for _, r := range byReason {
						item(c.Key(r.key), tk, func() { ui.Icon(c, reasonIcon(r.key)).FontSize(18).TextColor(tk.TextSecondary) },
							plain(r.key), reasonHint(r.key),
							func() { small(c, tk, num(r.count)+fmt.Sprintf(" 次 · %d%%", r.count*100/max(blocked, 1))) },
							func() { q := allLogs(); q.kind, q.reason = 1, r.key; st.openLog(q) })
					}
				})
			})

			top := slices.Clone(st.apps)
			slices.SortStableFunc(top, func(a, b *app) int { return b.Blocked - a.Blocked })
			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, "拦截最多的应用", "5", func() {
					more(c, "全部应用", func() { st.openApps(appQuery{sort: "blocked"}) })
				})
				ui.Column(c).Gap(2).Children(func() {
					for _, a := range top[:5] {
						item(c.Key(a.ID), tk, func() { st.appIcon(c, a.Name, 28) }, strong(a.Name),
							joinDesc(vendorOf(a), "连接 "+num(a.Conns)+" 次"),
							func() { small(c, tk, "拦截 "+num(a.Blocked)+" 次") },
							func() { st.openApp(a.ID) })
					}
				})
			})

			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, "最近拦截", "5", func() {
					more(c, "查看全部", func() { q := allLogs(); q.kind = 1; st.openLog(q) })
				})
				ui.Column(c).Gap(2).Children(func() {
					n := 0
					for _, e := range st.log {
						if !e.Blocked {
							continue
						}
						st.logItem(c.Key(e.ID), tk, e)
						if n++; n == 5 {
							break
						}
					}
				})
			})
		})
	})
}

func reasonIcon(r string) *ui.SVG {
	switch r {
	case reasonAds:
		return lucide.EyeOff()
	case reasonMalware:
		return lucide.ShieldAlert()
	}
	return lucide.Ban()
}

func reasonHint(r string) string {
	switch r {
	case reasonAds:
		return "广告、统计和追踪你的网站"
	case reasonMalware:
		return "钓鱼、诈骗和带病毒的网站"
	}
	return "你在「应用」里关掉了这些应用的联网"
}

// logItem 是一条记录；点它进入该应用的详情。
func (st *state) logItem(c *ui.Context, tk *theme.Tokens, e logEntry) {
	desc := "已放行"
	if e.Blocked {
		desc = "已拦截 · " + e.Reason
	}
	item(c, tk, func() { st.appBadge(c, tk, e.App, e.Blocked) }, connectTitle(e.App, e.Domain), desc,
		func() { small(c, tk, clock(e.Minute)).MinWidth(56).TextAlign(ui.End) },
		func() { st.openApp(e.AppID) })
}

// ---------------- 列表页的共用骨架 ----------------

// listPage 是长列表页：顶部（工具栏、分组标题）居中限宽，列表占满剩余高度，行也居中限宽。
func listPage(c *ui.Context, top func(), list func(row func(func())) ui.Element) {
	ui.Column(c).AlignItems(ui.Center).Padding(20, 24, 8, 24).Shrink(0).Children(func() {
		ui.Column(c).Width(760).MaxWidthPercent(100).Gap(12).Children(top)
	})
	list(func(body func()) {
		ui.Column(c).AlignItems(ui.Center).PaddingX(24).Children(func() {
			ui.Column(c).Width(760).MaxWidthPercent(100).Children(body)
		})
	}).Grow(1).Basis(0)
}

// toolbar 是搜索框 + 若干下拉框。
func toolbar(c *ui.Context, query *string, placeholder string, selects func()) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Column(c).Grow(1).Basis(0).AlignItems(ui.Stretch).Children(func() {
			field.SearchBar(c, query, field.SearchBarProps{Placeholder: placeholder})
		})
		selects()
	})
}

func selectBox(c *ui.Context, value *string, width float32, opts ...string) {
	options := make([]field.SelectOption, 0, len(opts)/2)
	for i := 0; i+1 < len(opts); i += 2 {
		options = append(options, field.SelectOption{Value: opts[i], Label: opts[i+1]})
	}
	ui.Column(c).Width(width).AlignItems(ui.Stretch).Children(func() {
		field.Select(c, value, field.SelectProps{Options: options})
	})
}

func emptyState(c *ui.Context, title, desc string) ui.Element {
	return ui.Column(c).Center().Children(func() {
		display.Empty(c, display.EmptyProps{Icon: lucide.Search(), Title: title, Description: desc})
	})
}

// ---------------- 应用 ----------------

func (st *state) filterApps() {
	q := strings.ToLower(strings.TrimSpace(st.aq.text))
	st.appRows = st.appRows[:0]
	for _, a := range st.apps {
		if st.aq.tab == 1 && !a.Allowed || st.aq.tab == 2 && a.Allowed {
			continue
		}
		if q != "" && !contains(a.Name, q) && !contains(a.Vendor, q) {
			continue
		}
		st.appRows = append(st.appRows, a)
	}
	slices.SortStableFunc(st.appRows, func(a, b *app) int {
		switch st.aq.sort {
		case "blocked":
			return b.Blocked - a.Blocked
		case "conns":
			return b.Conns - a.Conns
		case "name":
			return strings.Compare(a.Name, b.Name)
		}
		switch {
		case a.Bytes > b.Bytes:
			return -1
		case a.Bytes < b.Bytes:
			return 1
		}
		return 0
	})
}

func (st *state) appsPage(c *ui.Context, tk *theme.Tokens) {
	st.filterApps()
	listPage(c, func() {
		toolbar(c, &st.aq.text, "搜索应用或开发者", func() {
			selectBox(c, &st.aq.sort, 140, "traffic", "按流量排序", "blocked", "按拦截次数", "conns", "按连接次数", "name", "按名称")
		})
		section(c, tk, "应用", num(len(st.appRows))+" 个", nil)
	}, func(row func(func())) ui.Element {
		if len(st.appRows) == 0 {
			return emptyState(c, "没有找到应用", "换个关键词或筛选试试")
		}
		return ui.List(c, &st.appList, len(st.appRows), func(i int) {
			a := st.appRows[i]
			row(func() {
				item(c, tk, func() { st.appIcon(c, a.Name, 28) }, strong(a.Name),
					joinDesc(vendorOf(a), humanBytes(a.Bytes), "拦截 "+num(a.Blocked)+" 次"),
					func() {
						choice.Switch(c, &a.Allowed, choice.SwitchProps{Size: theme.Small}).Label("允许 " + a.Name + " 联网")
					},
					func() { st.openApp(a.ID) })
			})
		})
	})
}

// ---------------- 应用详情 ----------------

func (st *state) appPage(c *ui.Context, tk *theme.Tokens) {
	a := st.byID[st.route.appID]
	mine := func(e logEntry) bool { return e.AppID == a.ID }
	domains := countBy(st.log, mine, func(e logEntry) string { return e.Domain })
	page(c, 760, 32, func() {
		ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
			st.appIcon(c, a.Name, 44)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, a.Name).FontSize(22).LineHeight(1.4).FontWeight(600).SingleLine()
				if v := vendorOf(a); v != "" {
					ui.Text(c, v).FontSize(13).TextColor(tk.TextTertiary)
				}
			})
			label := "允许联网"
			if !a.Allowed {
				label = "已禁止联网"
			}
			ui.Text(c, label).FontSize(13).TextColor(tk.TextSecondary)
			choice.Switch(c, &a.Allowed, choice.SwitchProps{}).Label("允许 " + a.Name + " 联网")
		})
		hint := "允许联网。广告、追踪和恶意网站仍会按列表拦截。"
		if !a.Allowed {
			hint = "已禁止联网：它的所有连接都会被拦截。"
		}
		ui.Text(c, hint).FontSize(14).TextColor(tk.TextTertiary).Margin(8, 0, 24, 0)

		statCard(c, tk,
			stat{"今日流量", humanBytes(a.Bytes), "上传和下载合计", nil},
			stat{"今日连接", num(a.Conns), fmt.Sprintf("连过 %d 个网站", len(domains)),
				func() { q := allLogs(); q.appID = a.ID; st.openLog(q) }},
			stat{"今日拦截", num(a.Blocked), fmt.Sprintf("占它连接的 %d%%", a.Blocked*100/max(a.Conns, 1)),
				func() { q := allLogs(); q.appID, q.kind = a.ID, 1; st.openLog(q) }},
		)

		ui.Column(c).Margin(32, 0, 0, 0).Gap(32).Children(func() {
			ui.Column(c).Gap(12).Children(func() {
				section(c, tk, "每小时连接", "", func() { chartLegend(c, tk) })
				barChart(c, tk, countHours(st.log, mine), func(h int) {
					q := allLogs()
					q.appID, q.hour = a.ID, h
					st.openLog(q)
				})
			})
			ui.Column(c).Gap(8).Children(func() {
				shown := domains
				if !st.allDomains && len(shown) > 6 {
					shown = shown[:6]
				}
				section(c, tk, "连过的网站", fmt.Sprint(len(domains)), func() {
					if len(domains) > 6 {
						label := "显示全部"
						if st.allDomains {
							label = "收起"
						}
						more(c, label, func() { st.allDomains = !st.allDomains })
					}
				})
				ui.Column(c).Gap(2).Children(func() {
					for _, d := range shown {
						desc := fmt.Sprintf("连接 %d 次", d.count)
						if d.blocked > 0 {
							desc += fmt.Sprintf(" · 拦截 %d 次", d.blocked)
						}
						item(c.Key(d.key), tk, blockedIcon(c, tk, d.blocked == d.count), plain(d.key), desc,
							func() { small(c, tk, "最近 "+clock(d.last)) },
							func() { q := allLogs(); q.appID, q.domain = a.ID, d.key; st.openLog(q) })
					}
				})
			})
			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, "最近记录", "", func() {
					more(c, "查看全部", func() { q := allLogs(); q.appID = a.ID; st.openLog(q) })
				})
				ui.Column(c).Gap(2).Children(func() {
					n := 0
					for _, e := range st.log {
						if e.AppID != a.ID {
							continue
						}
						item(c.Key(e.ID), tk, blockedIcon(c, tk, e.Blocked), plain(e.Domain), logDesc(e),
							func() { small(c, tk, clock(e.Minute)) },
							func() { q := allLogs(); q.appID, q.domain = a.ID, e.Domain; st.openLog(q) })
						if n++; n == 5 {
							break
						}
					}
				})
			})
		})
	})
}

func logDesc(e logEntry) string {
	if e.Blocked {
		return "已拦截 · " + e.Reason
	}
	return "已放行"
}

// ---------------- 记录 ----------------

func (st *state) filterLog() {
	q := st.lq
	text := strings.ToLower(strings.TrimSpace(q.text))
	st.logRows = st.logRows[:0]
	for _, e := range st.log {
		switch {
		case q.kind == 1 && !e.Blocked, q.kind == 2 && e.Blocked,
			q.appID != 0 && e.AppID != q.appID,
			q.domain != "" && e.Domain != q.domain,
			q.hour >= 0 && e.Hour() != q.hour,
			q.reason != "" && e.Reason != q.reason,
			text != "" && !contains(e.App, text) && !contains(e.Domain, text):
			continue
		}
		st.logRows = append(st.logRows, e)
	}
	if q.order == "old" {
		slices.Reverse(st.logRows)
	}
}

func (st *state) logPage(c *ui.Context, tk *theme.Tokens) {
	st.filterLog()
	listPage(c, func() {
		toolbar(c, &st.lq.text, "搜索应用或网站", func() {
			selectBox(c, &st.lq.reason, 160, "", "全部原因", reasonAds, reasonAds, reasonMalware, reasonMalware, reasonApp, reasonApp)
			selectBox(c, &st.lq.order, 120, "new", "最新在前", "old", "最早在前")
		})
		// 从别的页面带进来的筛选条件，以可关闭的标签显示
		var chips []func()
		if id := st.lq.appID; id != 0 {
			chips = append(chips, func() {
				display.Tag(c.Key("app"), "应用："+st.byID[id].Name, display.TagProps{Closable: true, OnClose: func() { st.lq.appID = 0 }})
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
					kind, order := st.lq.kind, st.lq.order
					st.lq = allLogs()
					st.lq.kind, st.lq.order = kind, order
				})
			})
		}
		section(c, tk, "今天", num(len(st.logRows))+" 条", nil)
	}, func(row func(func())) ui.Element {
		if len(st.logRows) == 0 {
			return emptyState(c, "没有符合条件的记录", "换个关键词或去掉一些筛选试试")
		}
		return ui.List(c, &st.logList, len(st.logRows), func(i int) {
			e := st.logRows[i]
			row(func() { st.logItem(c, tk, e) })
		})
	})
}

// ---------------- 设置 ----------------

func (st *state) settingsPage(c *ui.Context, tk *theme.Tokens) {
	f := st.settings
	page(c, 760, 24, func() {
		form.View(c, f, form.Props[prefs]{Variant: form.Filled, ItemMinWidth: 240, ItemMinWidthPercent: 34, Gap: 36}, func() {
			form.Group(c, f, form.GroupProps{Title: "外观", Fixed: true}, func() {
				form.Field(c, f, form.FieldProps{Name: "appearance", Label: "深浅色", Desc: "跟随系统时，随 macOS / Windows 的设置自动切换", Value: f.Values.Appearance}, func() {
					action.Segmented(c, &f.Values.Appearance, []string{"跟随系统", "浅色", "深色"}, action.SegmentedProps{})
				})
			})
			form.Group(c, f, form.GroupProps{Title: "保护", Fixed: true}, func() {
				form.Field(c, f, form.FieldProps{Name: "askNew", Label: "新应用联网前先问我", Desc: "关掉后，新应用默认允许联网", Value: f.Values.AskNew}, func() {
					choice.Switch(c, &f.Values.AskNew, choice.SwitchProps{}).Label("新应用联网前先问我")
				})
				form.Field(c, f, form.FieldProps{Name: "autoStart", Label: "开机自动启动", Desc: "登录后在菜单栏运行", Value: f.Values.AutoStart}, func() {
					choice.Switch(c, &f.Values.AutoStart, choice.SwitchProps{}).Label("开机自动启动")
				})
			})
			form.Group(c, f, form.GroupProps{Title: "通知", Fixed: true}, func() {
				form.Field(c, f, form.FieldProps{Name: "notify", Label: "拦截时通知我", Desc: "每次拦截都发一条系统通知，可能比较频繁", Value: f.Values.Notify}, func() {
					choice.Switch(c, &f.Values.Notify, choice.SwitchProps{}).Label("拦截时通知我")
				})
			})
		})
	})
}

// ---------------- 验证项 ----------------

var checklist = []string{
	"V9 长列表滚动顺滑，实时数据刷新不卡",
	"V11 搜索框能用中文输入法",
	"V12 屏幕阅读器能读出开关和按钮",
	"深浅色切换正常",
}

func (st *state) labPage(c *ui.Context, tk *theme.Tokens) {
	f := st.lab
	page(c, 760, 24, func() {
		form.View(c, f, form.Props[struct{}]{Variant: form.Filled, ItemMinWidth: 120, Gap: 36}, func() {
			form.Group(c, f, form.GroupProps{Title: "实时数据", Fixed: true}, func() {
				form.Field(c, f, form.FieldProps{Name: "live", Label: "每秒新增记录、刷新流量", Desc: "打开后去「应用」「记录」页快速滚动，看是否卡顿", Value: st.live}, func() {
					choice.Switch(c, &st.live, choice.SwitchProps{}).Label("实时数据")
				})
			})
			form.Group(c, f, form.GroupProps{Title: "检查清单", Fixed: true}, func() {
				for i, s := range checklist {
					form.Field(c, f, form.FieldProps{Name: fmt.Sprint("check", i), Label: s, Value: st.checks[i]}, func() {
						choice.Checkbox(c, &st.checks[i], "", choice.CheckboxProps{}).Label(s)
					})
				}
			})
		})
	})
}

// num 给整数加千位分隔符：7247 → 7,247。
func num(n int) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return "-" + num(-n)
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// vendorOf 返回开发者名；和应用名相同时返回空，避免 “Zoom · Zoom”。
func vendorOf(a *app) string {
	if strings.EqualFold(a.Vendor, a.Name) {
		return ""
	}
	return a.Vendor
}

// joinDesc 用 “ · ” 连接非空的几段说明。
func joinDesc(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " · ")
}
