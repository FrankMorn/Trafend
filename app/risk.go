package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 连接风险：核心按每个应用平时的样子，留意定时上报、上传突增、陌生去处、
// 藏数据的 DNS 查询这些行为。只提醒，不拦截；认识就点「没问题」。

func (st *state) loadRisk() {
	call(st, apitypes.MRiskGet, nil, func(r apitypes.RiskReport) { st.r.risk = r })
}

func (st *state) riskEvent(data json.RawMessage) {
	var r apitypes.RiskReport
	if json.Unmarshal(data, &r) != nil {
		return
	}
	st.r.risk = r
	st.notifyRisk(r)
}

func (st *state) ackRisk(id string, ok bool) {
	call(st, apitypes.MRiskAck, map[string]any{"id": id, "ok": ok}, func(r apitypes.RiskReport) {
		st.r.risk = r
		if st.route.page == "app" {
			st.loadBehavior(st.route.appID)
		}
	})
}

func (st *state) loadBehavior(id string) {
	call(st, apitypes.MAppBehavior, map[string]string{"appId": id}, func(b apitypes.AppBehavior) {
		if st.route.appID == id {
			st.r.behavior = b
		}
	})
}

// riskOpen is the findings not yet called fine, those worth a look first.
func (st *state) riskOpen() []apitypes.RiskFinding {
	var fs []apitypes.RiskFinding
	for _, f := range st.r.risk.Findings {
		if !f.Acked {
			fs = append(fs, f)
		}
	}
	slices.SortStableFunc(fs, func(a, b apitypes.RiskFinding) int { return cmpBool(a.Level != "notice", b.Level != "notice") })
	return fs
}

// riskCard is the overview's 值得留意: the first three findings, each with
// what it did and its picture.
func (st *state) riskCard(c *ui.Context, tk *theme.Tokens) {
	fs := st.riskOpen()
	if len(fs) == 0 {
		return
	}
	ui.Column(c).Margin(32, 0, 0, 0).Gap(8).Children(func() {
		section(c, tk, l10n.T("值得留意"), fmt.Sprint(len(fs)), func() {
			more(c, l10n.T("全部"), func() { st.goTo(route{page: "privacy"}) })
		})
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, f := range fs[:min(3, len(fs))] {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				st.riskRow(c.Key(f.ID), tk, f)
			}
		})
	})
}

// riskDot is ● for 建议看看 and ○ for 仅供参考.
func riskDot(c *ui.Context, tk *theme.Tokens, level string) {
	d := ui.Box(c).Size(8, 8).Radius(4).Shrink(0)
	if level == "notice" {
		d.Background(tk.Text)
	} else {
		d.Border(1.5, tk.TextTertiary)
	}
}

// riskRow is one finding on the overview: dot, what, who, picture, answer.
func (st *state) riskRow(c *ui.Context, tk *theme.Tokens, f apitypes.RiskFinding) {
	ui.Row(c).Padding(12, 16).Gap(12).AlignItems(ui.Center).Children(func() {
		riskDot(c, tk, f.Level)
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
			ui.Text(c, f.Title).FontSize(14).SingleLine()
			sub := f.AppName
			if f.Detail != "" {
				sub += " · " + f.Detail
			}
			ui.Text(c, sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
		})
		riskChart(c, tk, f, 72, 22)
		if f.AppID != "" && action.Button(c, l10n.T("看看它"), action.ButtonProps{Size: theme.Small}).Clicked() {
			st.openApp(f.AppID)
		}
		if action.Button(c, l10n.T("没问题"), action.ButtonProps{Size: theme.Small, Variant: action.Text}).Tooltip(l10n.T("我认识它，这样没问题：以后不再提这件事")).Clicked() {
			st.ackRisk(f.ID, true)
		}
	})
}

// riskChart is a finding's picture: a beat's connections per hour over
// the last 24 hours (a steady beat is the same height all day, night
// included), or the last days for an amount (today darkest).
func riskChart(c *ui.Context, tk *theme.Tokens, f apitypes.RiskFinding, w, h float32) {
	switch f.Chart {
	case "hours":
		top := 0.0
		for _, v := range f.Series {
			top = max(top, v)
		}
		if top == 0 {
			return
		}
		ui.Row(c).Size(w, h).Gap(1).AlignItems(ui.End).Shrink(0).Tooltip(l10n.T("过去 24 小时每小时的次数")).Children(func() {
			for _, v := range f.Series {
				col := tk.Text.Alpha(0.7)
				if v == 0 {
					col = tk.Text.Alpha(0.12) // an hour without: a faint line
				}
				ui.Box(c).Grow(1).Basis(0).Height(max(1, h*float32(v/top))).Radius(0.5).Background(col)
			}
		})
	case "series":
		top := 0.0
		for _, v := range f.Series {
			top = max(top, v)
		}
		if top == 0 {
			return
		}
		ui.Row(c).Size(w, h).Gap(3).AlignItems(ui.End).Shrink(0).Children(func() {
			for i, v := range f.Series {
				col := tk.Text.Alpha(0.25)
				if i == len(f.Series)-1 {
					col = tk.Text
				}
				ui.Box(c).Grow(1).Basis(0).Height(max(2, h*float32(v/top))).Radius(1).Background(col)
			}
		})
	}
}

// riskFinding is a finding on the privacy page, in its 按行为发现 group:
// the same card as the check's own findings.
func (st *state) riskFinding(c *ui.Context, tk *theme.Tokens, f apitypes.RiskFinding) {
	if f.Acked {
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Padding(10, 16).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, lucide.CircleCheck()).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
			ui.Text(c, l10n.Tf("%s：%s", f.AppName, f.Title)).FontSize(14).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
			ui.Text(c, l10n.T("你已确认没问题")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			ui.Box(c).Grow(1)
			if action.Button(c, l10n.T("撤销"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
				st.ackRisk(f.ID, false)
			}
		})
		return
	}
	open := st.privOpen[f.ID]
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(16, 20).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			riskDot(c, tk, f.Level)
			ui.Text(c, f.Title).FontSize(16).FontWeight(600).Shrink(1).MinWidth(0)
			ui.Row(c).Height(20).PaddingX(6).Radius(5).Background(tk.FillTertiary).Center().Shrink(0).Children(func() {
				ui.Text(c, f.AppName).FontSize(12).TextColor(tk.TextSecondary)
			})
			ui.Box(c).Grow(1)
			riskChart(c, tk, f, 96, 24)
		})
		ui.Column(c).Margin(10, 0, 0, 16).Gap(6).Children(func() {
			if f.Detail != "" {
				ui.Text(c, f.Detail).FontSize(14).LineHeight(1.6)
			}
			if f.Advice != "" {
				ui.Text(c, f.Advice).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary)
			}
			if open && f.AppID != "" {
				st.riskTimeline(c, tk, f)
			}
			if open && (len(f.Evidence) > 0 || f.Path != "") {
				ui.Column(c).Margin(4, 0, 0, 0).Padding(10, 12).Radius(tk.BorderRadius).Background(tk.FillQuaternary).Gap(2).Children(func() {
					for _, e := range f.Evidence {
						ui.Text(c, e).FontSize(12).LineHeight(1.6).TextColor(tk.TextSecondary).Selectable()
					}
					if f.Path != "" {
						ui.Text(c, f.Path).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary).Selectable()
					}
					if !f.Since.IsZero() {
						ui.Text(c, l10n.Tf("最早发现于 %s", ago(f.Since))).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
					}
				})
			}
			ui.Row(c).Margin(8, 0, 0, 0).Gap(8).AlignItems(ui.Center).Children(func() {
				v := action.Primary
				if f.Level != "notice" {
					v = action.Default
				}
				if action.Button(c, l10n.T("我认识它，没问题"), action.ButtonProps{Variant: v, Size: theme.Small}).Clicked() {
					st.ackRisk(f.ID, true)
				}
				if f.AppID != "" {
					if action.Button(c, l10n.T("管理它的联网"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.openApp(f.AppID)
					}
					if action.Button(c, l10n.T("在记录里看全部"), action.ButtonProps{Size: theme.Small}).Clicked() {
						q := allLogs()
						q.appID, q.domain, q.rng = f.AppID, f.Domain, "7d"
						if f.Domain == "" {
							q.kind = 3
						}
						st.openLog(q)
					}
				}
				ui.Box(c).Grow(1)
				if n := len(f.Evidence); n > 0 || f.AppID != "" {
					label := l10n.T("看它的连接和证据")
					if f.AppID == "" {
						label = l10n.Tf("证据（%d）", n)
					}
					if open {
						label = l10n.T("收起")
					}
					if action.Button(c, label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).Clicked() {
						if st.privOpen == nil {
							st.privOpen = map[string]bool{}
						}
						st.privOpen[f.ID] = !open
						delete(st.riskConns, f.ID) // read afresh each time it opens
					}
				}
			})
		})
	})
}

// riskTimeline lists a finding's recent connections, newest first, with
// the time since the one before: a beat shows as the same gap again and
// again. Loaded when the finding is opened.
func (st *state) riskTimeline(c *ui.Context, tk *theme.Tokens, f apitypes.RiskFinding) {
	if st.riskConns == nil {
		st.riskConns = map[string]*apitypes.LogPage{}
	}
	page, ok := st.riskConns[f.ID]
	if !ok {
		st.riskConns[f.ID] = nil
		q := apitypes.LogQuery{AppID: f.AppID, Domain: f.Domain, Range: "7d", Limit: 12}
		if f.Domain == "" {
			q.Notable = true // what the analysis flagged for it
		}
		id := f.ID
		call(st, apitypes.MLog, q, func(p apitypes.LogPage) { st.riskConns[id] = &p })
	}
	ui.Column(c).Margin(4, 0, 0, 0).Gap(2).Children(func() {
		title := l10n.T("最近的连接")
		if page != nil && page.Total > len(page.Items) {
			title = l10n.Tf("最近的连接（7 天内共 %s 次，这里是最新的 %d 次）", num(page.Total), len(page.Items))
		}
		ui.Text(c, title).FontSize(12).FontWeight(600).TextColor(tk.TextSecondary).Margin(0, 0, 4, 0)
		switch {
		case page == nil:
			ui.Text(c, l10n.T("正在读取…")).FontSize(12).TextColor(tk.TextTertiary)
			return
		case len(page.Items) == 0:
			ui.Text(c, l10n.T("7 天内的记录里没有找到。")).FontSize(12).TextColor(tk.TextTertiary)
			return
		}
		for i, e := range page.Items {
			gap := ""
			if i+1 < len(page.Items) {
				gap = "+" + shortGap(e.Start.Sub(page.Items[i+1].Start))
			}
			b := ui.ButtonBase(c.Key(e.ID)).Label(e.Domain).Row().Gap(10).AlignItems(ui.Center).Padding(3, 6).
				Margin(0, -6, 0, -6).Radius(tk.BorderRadiusSM).Cursor(ui.CursorPointer)
			if b.Hovered() {
				b.Background(tk.FillQuaternary)
			}
			b.Children(func() {
				ui.Text(c, e.Start.Local().Format("01-02 15:04:05")).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).Width(96).Shrink(0)
				ui.Text(c, gap).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).Width(76).Shrink(0)
				target := e.Domain
				if target == "" {
					target = e.RemoteIP
				}
				color := tk.Text
				if e.Verdict == apitypes.Block {
					color = tk.Error
				}
				ui.Text(c, target).FontSize(12).TextColor(color).SingleLine().Grow(1).Basis(0).MinWidth(0)
				if e.BytesIn+e.BytesOut > 0 {
					ui.Text(c, "↑"+humanBytes(e.BytesOut)+" ↓"+humanBytes(e.BytesIn)).FontSize(12).FontFeatures("tnum").TextColor(tk.TextSecondary).Shrink(0)
				} else if e.Verdict == apitypes.Block {
					ui.Text(c, l10n.T("已拦截")).FontSize(12).TextColor(tk.Error).Shrink(0)
				}
			})
			if b.Clicked() {
				rec := e
				st.record, st.moreInfo = &rec, false
			}
		}
	})
}

// shortGap is a gap between two connections: 31 秒, 4:59 (minutes and
// seconds, so a steady beat reads as steady), 2 小时.
func shortGap(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return l10n.Tn(int(d.Seconds()), "%d 秒", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d:%02d", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return l10n.Tn(int(d.Hours()), "%d 小时", int(d.Hours()))
	}
	return l10n.Tn(int(d.Hours()/24), "%d 天", int(d.Hours()/24))
}

// behaviorSection is the app page's 它平时什么样: what it sends up each
// day, where it goes, and what stands out today.
func (st *state) behaviorSection(c *ui.Context, tk *theme.Tokens) {
	b := st.r.behavior
	if b.AppID != st.route.appID || b.Days == 0 && len(b.Findings) == 0 {
		return
	}
	ui.Column(c).Gap(10).Children(func() {
		count := ""
		if n := len(b.Findings); n > 0 {
			count = fmt.Sprint(n)
		}
		section(c, tk, l10n.T("它平时什么样"), count, nil)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(14, 16).Gap(12).Children(func() {
			ui.Row(c).Gap(24).AlignItems(ui.End).Children(func() {
				// the last days' uploads, today darkest
				ui.Column(c).Gap(6).Grow(1).Basis(0).MinWidth(0).Children(func() {
					ui.Text(c, l10n.T("每天上传")).FontSize(12).TextColor(tk.TextTertiary)
					series := make([]float64, len(b.DailyOut))
					for i, v := range b.DailyOut {
						series[i] = float64(v)
					}
					riskChart(c, tk, apitypes.RiskFinding{Chart: "series", Series: series}, 160, 36)
					today := int64(0)
					if n := len(b.DailyOut); n > 0 {
						today = b.DailyOut[n-1]
					}
					line := l10n.Tf("今天 %s", humanBytes(today))
					if b.TypicalOut > 0 {
						line = l10n.Tf("今天 %s · 平时约 %s", humanBytes(today), humanBytes(b.TypicalOut))
					}
					ui.Text(c, line).FontSize(13).TextColor(tk.TextSecondary)
				})
				fact := func(label, value string) {
					ui.Column(c).Gap(4).Shrink(0).Children(func() {
						ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary)
						ui.Text(c, value).FontSize(15).FontWeight(500).FontFeatures("tnum")
					})
				}
				if b.Places > 0 || b.PlacesToday > 0 {
					fact(l10n.T("今天去了"), l10n.Tn(b.PlacesToday, "%d 个地方", b.PlacesToday))
					if b.Places > 0 {
						fact(l10n.T("平时一天"), l10n.Tn(b.Places, "%d 个地方", b.Places))
					}
				}
			})
			var notes []string
			if b.BeatGap > 0 {
				notes = append(notes, l10n.Tf("每 %s往 %s 发一次数据", every(b.BeatGap), b.BeatDest))
			}
			if n := len(b.NewPlaces); n > 0 {
				notes = append(notes, l10n.Tn(n, "今天新去了 %d 个地方：%s", n, joinShort(b.NewPlaces, 3)))
			}
			if b.NoDNS > 0 {
				notes = append(notes, l10n.Tn(b.NoDNS, "今天有 %d 次没经过系统 DNS 直接联网", b.NoDNS))
			}
			if b.BrowserLike {
				notes = append(notes, l10n.T("没有签名，联网时的握手却和浏览器一模一样"))
			}
			if b.Days < 3 {
				notes = append(notes, l10n.Tn(b.Days, "才看了 %d 天，还摸不清它平时的样子", b.Days))
			}
			for _, n := range notes {
				ui.Text(c, "· "+n).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary)
			}
		})
		for _, f := range b.Findings {
			st.riskFinding(c.Key("b"+f.ID), tk, f)
		}
	})
}

// every is a beat's gap in words: 5 分钟, 1 小时 30 分钟.
func every(d time.Duration) string {
	switch {
	case d < time.Minute:
		return l10n.Tn(int(d.Seconds()), "%d 秒", int(d.Seconds()))
	case d < time.Hour:
		return l10n.Tn(int(d.Minutes()), "%d 分钟", int(d.Minutes()))
	case d%time.Hour == 0:
		return l10n.Tn(int(d.Hours()), "%d 小时", int(d.Hours()))
	}
	return l10n.Tf("%d 小时 %d 分钟", int(d.Hours()), int(d.Minutes())%60)
}

func joinShort(s []string, n int) string {
	out := ""
	for i, x := range s[:min(n, len(s))] {
		if i > 0 {
			out += l10n.T("、")
		}
		out += x
	}
	if len(s) > n {
		out += l10n.T(" 等")
	}
	return out
}

// flagLabels are the log's tags for what the analysis noticed.
var flagLabels = map[string]string{
	apitypes.FlagNew:         l10n.N("新地方"),
	apitypes.FlagBeat:        l10n.N("像心跳"),
	apitypes.FlagUpload:      l10n.N("上传很多"),
	apitypes.FlagNoDNS:       l10n.N("绕过 DNS"),
	apitypes.FlagBrowserLike: l10n.N("装成浏览器"),
}

// notifyRisk tells the user once about each new finding worth a look,
// at most one notification in ten minutes, and not during quiet time.
func (st *state) notifyRisk(r apitypes.RiskReport) {
	known := map[string]bool{}
	for _, k := range st.prefs.RiskKnown {
		known[k] = true
	}
	var cur []string
	var fresh []apitypes.RiskFinding
	for _, f := range r.Findings {
		if f.Acked || f.Level != "notice" {
			continue
		}
		cur = append(cur, f.ID)
		if !known[f.ID] {
			fresh = append(fresh, f)
		}
	}
	if len(fresh) == 0 || st.win == nil || st.quiet() != "" || time.Since(st.riskToldAt) < 10*time.Minute {
		return // told later, when it is still there
	}
	if !slices.Equal(cur, st.prefs.RiskKnown) {
		st.prefs.RiskKnown = cur
		st.savePrefs()
	}
	if st.win.IsVisible() && (st.route.page == "home" || st.route.page == "privacy") {
		return // on screen already
	}
	st.riskToldAt = time.Now()
	body := l10n.Tf("%s：%s", fresh[0].AppName, fresh[0].Title)
	if n := len(fresh) - 1; n > 0 {
		body = l10n.Tn(n, "%s。另有 %d 件", body, n)
	}
	body = l10n.Tf("%s。认识它就不用管，点这里查看。", body)
	mygo.NewNotification(mygo.NotificationOptions{ID: "risk", Title: l10n.T("有个应用的联网行为值得留意"), Body: body}).Show()
}

// flagTags are a log row's tags: 新地方, 像心跳…
func flagTags(c *ui.Context, tk *theme.Tokens, flags []string) {
	for _, f := range flags {
		label, ok := flagLabels[f]
		if !ok {
			continue
		}
		ui.Row(c.Key("flag"+f)).Height(18).PaddingX(5).Radius(4).Border(1, tk.Border).Center().Shrink(0).Children(func() {
			ui.Text(c, l10n.T(label)).FontSize(11).TextColor(tk.TextSecondary)
		})
	}
}

// riskGroup is the privacy page's 按行为发现: the behaviour analysis's
// findings, open ones first.
func (st *state) riskGroup(c *ui.Context, tk *theme.Tokens, title, desc, checked string) {
	fs := slices.Clone(st.r.risk.Findings)
	slices.SortStableFunc(fs, func(a, b apitypes.RiskFinding) int {
		if x := cmpBool(a.Acked, b.Acked); x != 0 {
			return x
		}
		return cmpBool(a.Level != "notice", b.Level != "notice")
	})
	open := 0
	for _, f := range fs {
		if !f.Acked {
			open++
		}
	}
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		count := ""
		if open > 0 {
			count = fmt.Sprint(open)
		}
		section(c, tk, title, count, nil)
		if len(fs) == 0 {
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
				text, icon, color := l10n.T("没有发现"), lucide.CircleCheck(), tk.Success
				if st.r.risk.Updated.IsZero() {
					text, icon, color = l10n.T("还在观察"), lucide.Clock(), tk.TextTertiary
				}
				ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
					ui.Text(c, text).FontSize(14)
					if checked != "" {
						desc = checked
					}
					ui.Text(c, desc).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
				})
			})
			return
		}
		for _, f := range fs {
			st.riskFinding(c.Key(f.ID), tk, f)
		}
		if checked != "" {
			ui.Text(c, checked).FontSize(12).TextColor(tk.TextQuaternary)
		}
	})
}
