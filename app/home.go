package main

import (
	"fmt"
	goruntime "runtime"
	"time"

	"github.com/lobehub/lobe-mygo/pkg/layout"

	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/overlay"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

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
func barChart(c *ui.Context, tk *theme.Tokens, hours []apitypes.HourStat, onPick func(hour int)) {
	var conns, blocked [24]float64
	for _, h := range hours {
		i := h.Hour.Local().Hour()
		conns[i] += float64(h.Conns)
		blocked[i] += float64(h.Blocked)
	}
	allColor, blockedColor := barColors(tk)
	labels := make([]string, 24)
	for i := range labels {
		labels[i] = fmt.Sprint(i)
	}
	x := chart.NewBand(labels...).Padding(0.3, 0.1)
	_, hi := chart.Extent(conns[:]...)
	y := chart.NewLinear(0, max(hi, 4)).Nice(4)
	var bottom []chart.Tick
	for i, t := range x.Ticks() {
		if i%6 == 0 || i == 23 {
			bottom = append(bottom, t)
		}
	}
	chart.Plot(c, chart.Axes{Left: y.Ticks(4), Bottom: bottom}, func(area ui.Element) {
		for i := range 24 {
			tip := fmt.Sprintf("%02d:00–%02d:00　全部连接 %.0f 次，拦截 %.0f 次", i, i+1, conns[i], blocked[i])
			all := chart.Rect(c.Key(100+i), x.Band(i), y.Span(0, conns[i])).Radius(2).Background(allColor).IgnoreInput(true)
			bar := chart.Rect(c.Key(i), x.Band(i), y.Span(0, blocked[i])).Radius(2).Background(blockedColor).IgnoreInput(true)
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
	}).Height(160).FontSize(12).TextColor(tk.TextTertiary)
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
	s := st.r.status
	sum := st.r.summary
	page(c, 760, 32, func() {
		// 大标题：保护状态 + 暂停 + 开关
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			title := "保护已开启"
			off := s.Paused || s.Stopped
			switch {
			case s.Stopped:
				title = "网络保护已关闭"
			case s.Paused:
				title = "保护已暂停"
			case s.Level == "red":
				title = "保护服务异常"
			case s.Level == "yellow":
				title = "部分保护功能未启用"
			}
			ui.Text(c, title).FontSize(26).LineHeight(1.35).LetterSpacing(-0.26).FontWeight(600).Grow(1)
			// one switch: off asks for how long (and stays on until that
			// is chosen); on resumes
			on := !off
			if switchChanged(c, &on, "保护开关") {
				if on {
					st.resume()
				} else {
					st.pauseOpen = true
				}
			}
		})
		ui.Text(c, s.Text).FontSize(14).TextColor(tk.TextTertiary).Margin(4, 0, 24, 0)
		st.interceptBanner(c)
		st.updateBanner(c)
		st.learningBanner(c, s)
		st.learnedReview(c, tk, s)

		if len(st.r.prompts) > 0 {
			st.pendingSection(c, tk)
		}
		// what needs the user first, then what happened today
		st.riskCard(c, tk)

		// what is going on, and what the user decided, before what was
		// blocked: blocks are mostly a few addresses retried all day
		top := "今天还没有应用联网"
		switch {
		case len(sum.TopApps) > 0:
			top = humanBytes(sum.BytesToday) + " · 最多：" + sum.TopApps[0].Name
		case sum.ConnsToday > 0:
			top = "共 " + num(sum.ConnsToday) + " 次连接"
		}
		blocked := "今天暂无拦截记录"
		if sum.BlockedToday > 0 {
			blocked = "共 " + num(sum.BlockedToday) + " 次 · 昨天 " + num(sum.BlockedSitesYesterday) + " 个"
		}
		statCard(c, tk,
			stat{"今日联网应用", num(sum.AppsToday), top,
				func() { st.openApps(appQuery{sort: "traffic"}) }},
			stat{"已禁止联网的应用", num(sum.DeniedApps), "共 " + num(sum.TotalApps) + " 个应用",
				func() { st.openApps(appQuery{tab: 2, sort: "blocked"}) }},
			stat{"今日拦截地址", num(sum.BlockedSitesToday), blocked,
				func() { q := allLogs(); q.kind = 1; st.openLog(q) }},
		)
		st.flowSection(c, tk)
		st.dnsCard(c, tk, sum.DNS)
		st.privacyHint(c, tk)

		ui.Column(c).Margin(32, 0, 0, 0).Gap(32).Children(func() {
			ui.Column(c).Gap(12).Children(func() {
				section(c, tk, "每小时连接", "", func() { chartLegend(c, tk) })
				barChart(c, tk, sum.Hourly, func(h int) {
					q := allLogs()
					q.kind, q.hour = 1, h
					st.openLog(q)
				})
			})

			if len(sum.Reasons) > 0 {
				ui.Column(c).Gap(8).Children(func() {
					section(c, tk, "拦截原因", fmt.Sprint(len(sum.Reasons)), nil)
					ui.Column(c).Gap(2).Children(func() {
						for _, r := range sum.Reasons {
							item(c.Key(r.Key), tk, func() { ui.Icon(c, reasonIcon(r.Key)).FontSize(18).TextColor(tk.TextSecondary) },
								plain(r.Text), reasonHint(r.Key),
								func() {
									small(c, tk, num(r.Sites)+" 个地址 · "+num(r.Count)+" 次")
								},
								func() { q := allLogs(); q.kind, q.reason = 1, r.Key; st.openLog(q) })
						}
					})
				})
			}

			if len(sum.TopBlocked) > 0 {
				ui.Column(c).Gap(8).Children(func() {
					section(c, tk, "拦截最多的应用", fmt.Sprint(len(sum.TopBlocked)), func() {
						more(c, "全部应用", func() { st.openApps(appQuery{sort: "blocked"}) })
					})
					ui.Column(c).Gap(2).Children(func() {
						for _, a := range sum.TopBlocked {
							item(c.Key(a.ID), tk, func() { st.appIcon(c, a.App, 28) }, strong(a.Name),
								joinDesc(vendorOf(a.App), "连接 "+num(a.Conns)+" 次"),
								func() { small(c, tk, "拦截 "+num(a.Blocked)+" 次") },
								func() { st.openApp(a.ID) })
						}
					})
				})
			}

			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, "最近拦截", fmt.Sprint(len(sum.RecentBlocked)), func() {
					more(c, "查看全部", func() { q := allLogs(); q.kind = 1; st.openLog(q) })
				})
				if len(sum.RecentBlocked) == 0 {
					ui.Text(c, "今天还没有拦截任何连接。").FontSize(13).TextColor(tk.TextTertiary).Padding(8, 0)
				}
				ui.Column(c).Gap(2).Children(func() {
					for _, e := range sum.RecentBlocked {
						st.logItem(c.Key(e.ID), tk, e)
					}
				})
			})
		})
	})
}

// decideButtons answer a pending app for this run; the split-off arrow
// holds the lasting choices, named as such.
func (st *state) decideButtons(c *ui.Context, p apitypes.Prompt) {
	dv, av := action.ButtonProps{Size: theme.Small}, action.ButtonProps{Variant: action.Primary, Size: theme.Small}
	if adv, _ := advice(p); adv == "deny" {
		dv, av = av, dv
	}
	ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
		if action.Button(c.Key("deny:"+p.ID), "这次拒绝", dv).Clicked() {
			st.answer(p, apitypes.DecideDenyOnce)
		}
		ui.Row(c).Gap(1).AlignItems(ui.Center).Children(func() {
			if action.Button(c.Key("allow:"+p.ID), "这次允许", av).Clicked() {
				st.answer(p, apitypes.DecideOnce)
			}
			open := st.decideMenu == p.ID
			items := []overlay.MenuItem{
				{Key: "allow", Label: "始终允许"},
				{Key: "deny", Label: "始终拒绝"},
			}
			if p.Signer != "" {
				items = append(items, overlay.MenuItem{Key: "trust", Label: "信任 " + signerShort(p.Signer), Extra: "它的程序都直接允许"})
			}
			items = append(items, overlay.MenuItem{Divider: true}, overlay.MenuItem{Key: "app", Label: "查看应用信息"})
			k := overlay.DropdownMenu(c.Key("menu:"+p.ID), &open, overlay.DropdownMenuProps{Items: items}, func(t ui.Element) {
				action.StyleButton(c, t, "", av).PaddingX(5).Label("更多选择").Children(func() {
					ui.Icon(c, lucide.ChevronDown()).FontSize(12)
				})
			})
			if open {
				st.decideMenu = p.ID
			} else if st.decideMenu == p.ID {
				st.decideMenu = ""
			}
			switch k {
			case "allow":
				st.answer(p, apitypes.DecideAllow)
			case "deny":
				st.answer(p, apitypes.DecideDeny)
			case "trust":
				st.trustDeveloper(p.Signer, true)
			case "app":
				st.openApp(p.AppID)
			}
		})
	})
}

// pendingSection lists apps waiting for a decision (design: "待处理").
func (st *state) pendingSection(c *ui.Context, tk *theme.Tokens) {
	ui.Column(c).Gap(8).Margin(0, 0, 28, 0).Children(func() {
		feedback.Alert(c, fmt.Sprintf("%d 个应用等你决定能不能联网", len(st.r.prompts)), feedback.AlertProps{
			Type: feedback.Warning, Description: "没回答之前，它们的连接会先被拦下。"})
		if len(st.r.prompts) >= 2 {
			ui.Row(c).Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				for _, g := range st.signedGroups() {
					if action.Button(c.Key("group:"+g.vendor), g.allowLabel(), action.ButtonProps{Size: theme.Small}).
						Tooltip("这几个程序都有 " + g.vendor + " 经过验证的签名").Clicked() {
						st.answerAll(g.prompts, apitypes.DecideAllow)
					}
				}
				if action.Button(c.Key("deny-all"), fmt.Sprintf("全部拒绝（%d 个）", len(st.r.prompts)), action.ButtonProps{Size: theme.Small}).
					Tooltip(denyAllNote).Clicked() {
					st.answerAll(st.r.prompts, apitypes.DecideDenyOnce)
				}
			})
		}
		shown := st.r.prompts
		const few = 3
		if len(shown) > few+1 && !st.pendingAll {
			shown = shown[:few]
		}
		ui.Column(c).Gap(2).Children(func() {
			for _, p := range shown {
				desc := "想要联网"
				if p.Domain != "" {
					desc = "想连接 " + p.Domain
				}
				desc = joinDesc(desc, clock(p.Created))
				item(c.Key(p.ID), tk, func() { st.appIcon(c, apitypes.App{ID: p.AppID, Name: p.AppName, Path: p.AppPath}, 28) }, strong(p.AppName), desc,
					func() {
						st.decideButtons(c, p)
					}, nil)
			}
		})
		if len(st.r.prompts) > few+1 {
			label := fmt.Sprintf("另有 %d 项待确认，展开", len(st.r.prompts)-few)
			if st.pendingAll {
				label = "收起"
			}
			ui.Row(c).Children(func() {
				if action.Button(c.Key("pending-more"), label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
					st.pendingAll = !st.pendingAll
				}
			})
		}
	})
}

func reasonIcon(key string) *ui.SVG {
	switch key {
	case apitypes.ListAds:
		return lucide.EyeOff()
	case apitypes.ListMalware:
		return lucide.ShieldAlert()
	case apitypes.ListAdult:
		return lucide.EyeOff()
	case apitypes.DeciderBypass:
		return lucide.Route()
	case apitypes.DeciderScope:
		return lucide.Network()
	case apitypes.DeciderUpstream:
		return lucide.Server()
	case apitypes.DeciderRebind:
		return lucide.House()
	case apitypes.DeciderPromptMiss, apitypes.DeciderPrompt:
		return lucide.Clock()
	}
	return lucide.Ban()
}

func reasonHint(key string) string {
	switch key {
	case apitypes.ListAds:
		return "广告、统计和追踪你的网站"
	case apitypes.ListMalware:
		return "钓鱼、诈骗和带病毒的网站"
	case apitypes.ListAdult:
		return "成人内容网站"
	case apitypes.DeciderAppOff:
		return "你在「应用」里关掉了这些应用的联网"
	case apitypes.DeciderBypass:
		return "应用想绕开 Trafend 自己查网址"
	case apitypes.DeciderUpstream:
		return "DNS 服务商自己的拦截"
	case apitypes.DeciderRebind:
		return "公网网址指向了你家里或公司的设备"
	case apitypes.DeciderPromptMiss:
		return "新应用在等你决定时，连接先被拦下"
	case apitypes.DeciderUnknown:
		return "严格模式下，认不出来的程序不许联网"
	case apitypes.DeciderKill:
		return "断开了全部网络"
	case apitypes.DeciderScope:
		return "按你设的范围：连入、局域网、互联网或直连 IP"
	}
	return ""
}

// logItem 是一条记录；点它打开详情。
func (st *state) logItem(c *ui.Context, tk *theme.Tokens, e apitypes.Connection) {
	app := apitypes.App{ID: e.AppID, Name: e.AppName}
	if a, ok := st.r.appsByID[e.AppID]; ok {
		app = a.App
	}
	target := e.Domain
	if target == "" {
		target = e.RemoteIP
	}
	item(c, tk, func() { st.appBadge(c, tk, app, e.Verdict == apitypes.Block) }, connectTitle(e.AppName, target), logDesc(e),
		func() {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				flagTags(c, tk, e.Flags)
				small(c, tk, clock(e.Start)).MinWidth(56).TextAlign(ui.End)
			})
		},
		func() { rec := e; st.record, st.moreInfo = &rec, false })
}

func logDesc(e apitypes.Connection) string {
	switch e.Verdict {
	case apitypes.Block:
		return "已拦截 · " + shortReason(e.Reason)
	case apitypes.Ask:
		return "等你决定"
	}
	if e.Kind == "flow" && e.BytesIn+e.BytesOut > 0 {
		return "已放行 · " + humanBytes(e.BytesIn+e.BytesOut)
	}
	return "已放行"
}

// clock 把时间写成人话：刚刚、N 分钟前、今天的 HH:MM、更早的 M 月 D 日 HH:MM。
func clock(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := time.Since(t)
	now := time.Now()
	switch {
	case d < time.Minute:
		return "刚刚"
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d/time.Minute))
	case t.YearDay() == now.YearDay() && t.Year() == now.Year():
		return t.Format("15:04")
	}
	return fmt.Sprintf("%d 月 %d 日 %s", t.Month(), t.Day(), t.Format("15:04"))
}

// interceptBanner says plainly when real apps are not being filtered: the
// built-in core runs on the simulator.
func (st *state) interceptBanner(c *ui.Context) {
	button := func(label string, fn func()) {
		ui.Row(c).Children(func() {
			if st.r.serviceBusy {
				label = "等待管理员同意…"
			}
			b := action.Button(c, label, action.ButtonProps{Variant: action.Primary, Size: theme.Small})
			if b.Clicked() && !st.r.serviceBusy {
				fn()
			}
		})
	}
	alert := func(typ feedback.AlertType, title, desc string, extra func()) {
		ui.Column(c).Gap(8).Margin(0, 0, 24, 0).Children(func() {
			feedback.Alert(c, title, feedback.AlertProps{Type: typ, Description: desc})
			if extra != nil {
				extra()
			}
		})
	}
	switch {
	case st.r.intercept == "service" && st.r.serviceOutdated:
		alert(feedback.Info, "后台服务需要更新", "Trafend 更新了，后台服务还是旧版本。更新需要管理员同意一次。",
			func() { button("更新后台服务", st.enableService) })
		return
	case st.r.intercept != "simulator":
		return
	}
	why := st.r.interceptWhy
	switch {
	case goruntime.GOOS == "darwin":
		st.macBanner(c, button, alert)
	case st.r.serviceDown:
		alert(feedback.Warning, "后台服务没有响应",
			"Trafend 的后台服务装了，但连不上。可以重新安装一次（需要管理员同意），或者重启电脑。",
			func() { button("重新安装后台服务", st.enableService) })
	case why == "admin" || (why != "" && goruntime.GOOS == "windows"):
		desc := "装一个后台服务就能开始拦截，只需管理员同意一次。之后开机自动保护，不用开着窗口。"
		if why != "admin" {
			desc += "（上次开启拦截出错：" + why + "）"
		}
		alert(feedback.Warning, "没有真正拦截：现在是模拟模式", desc, func() { button("开启真实拦截", st.enableService) })
	default:
		alert(feedback.Warning, "没有真正拦截：现在是模拟模式", "现在只处理「模拟联网」产生的连接。", nil)
	}
}

// macBanner: the built-in core runs on the simulator; the system
// extension turns on real interception.
func (st *state) macBanner(c *ui.Context, button func(string, func()), alert func(feedback.AlertType, string, string, func())) {
	r := &st.r
	if r.sysextID == "" {
		alert(feedback.Warning, "没有真正拦截：现在是模拟模式",
			"现在只处理「模拟联网」产生的连接。这个 Trafend 里没有系统扩展（从源码运行时就是这样），用 scripts/build-macos.sh 打包的 Trafend.app 才能真正拦截。", nil)
		return
	}
	switch r.sysextStep {
	case "activating", "approval", "configuring", "waiting":
		alert(feedback.Info, "正在开启真实拦截", "按下面的步骤走，Trafend 会自己接着往下做。", func() { st.sysextSteps(c) })
	default:
		desc := "要拦截这台 Mac 上真实应用的联网，Trafend 需要装一个系统扩展。系统会请你同意两次，按下面的步骤做，大约一分钟。装好以后开机就开始保护，不用打开 Trafend 窗口。"
		if r.sysextErr != "" {
			desc = r.sysextErr
		}
		alert(feedback.Warning, "没有真正拦截：现在是模拟模式", desc, func() {
			st.sysextSteps(c)
			button("开启真实拦截", st.enableSysext)
		})
	}
}

// sysextSteps lists what turning on the system extension asks of the
// user, where to go and what to press, with the current step marked.
func (st *state) sysextSteps(c *ui.Context) {
	tk := theme.TokensOf(c)
	cur := map[string]int{"activating": 0, "approval": 0, "configuring": 1, "waiting": 2}[st.r.sysextStep]
	started := st.r.sysextStep != ""
	steps := []struct{ title, how, note string }{
		{"在系统设置里允许 Trafend 的系统扩展",
			"打开「系统设置 → 通用 → 登录项与扩展」，往下翻到「扩展」，点「网络扩展」右边的 ⓘ，打开 Trafend 的开关，再点「完成」。可能要输入开机密码或按指纹。",
			"macOS 14 及更早：在「系统设置 → 隐私与安全性」最下面，点「允许」。"},
		{"同意「过滤网络内容」",
			"弹出「“Trafend”想要过滤网络内容」时点「允许」。如果接着弹出「添加代理配置」，也点「允许」：那是 Trafend 用来查网址的部分。", ""},
		{"等它启动",
			"不用做什么。系统扩展启动后，Trafend 会自动重新打开，这条提示就会消失。", ""},
	}
	ui.Column(c).Gap(10).Padding(4, 4, 4, 4).Children(func() {
		for i, s := range steps {
			done, now := started && i < cur, started && i == cur
			ui.Row(c.Key(i)).Gap(10).AlignItems(ui.Start).Children(func() {
				ui.Row(c).Size(22, 22).Shrink(0).Radius(11).Center().Background(map[bool]ui.Color{true: tk.Text, false: tk.FillTertiary}[now]).Children(func() {
					switch {
					case done:
						ui.Icon(c, lucide.Check()).FontSize(13).TextColor(tk.Success)
					default:
						ui.Text(c, fmt.Sprint(i+1)).FontSize(12).FontWeight(600).TextColor(map[bool]ui.Color{true: tk.BgContainer, false: tk.TextSecondary}[now])
					}
				})
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(3).Children(func() {
					color := tk.Text
					if done {
						color = tk.TextTertiary
					}
					ui.Text(c, s.title).FontSize(14).FontWeight(600).TextColor(color)
					if done {
						return
					}
					ui.Text(c, s.how).FontSize(13).LineHeight(1.5).TextColor(tk.TextSecondary)
					if s.note != "" {
						ui.Text(c, s.note).FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary)
					}
					if now && i == 0 && st.r.sysextStep == "approval" {
						ui.Row(c).Margin(4, 0, 0, 0).Children(func() {
							if action.Button(c, "打开系统设置", action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
								openExtensionSettings()
							}
						})
					}
				})
			})
		}
	})
}

// learningBanner explains the first-run learning period.
func (st *state) learningBanner(c *ui.Context, s apitypes.Status) {
	if s.LearningUntil.IsZero() {
		return
	}
	d := time.Until(s.LearningUntil)
	left := fmt.Sprintf("还剩 %d 分钟", max(1, int(d.Minutes()+0.5)))
	if d > 90*time.Minute {
		left = fmt.Sprintf("还剩约 %d 小时，到 %s", int(d.Hours()+0.5), s.LearningUntil.Local().Format("1 月 2 日 15:04"))
	}
	ui.Column(c).Gap(8).Margin(0, 0, 24, 0).Children(func() {
		feedback.Alert(c, "正在熟悉你的电脑（"+left+"）", feedback.AlertProps{Type: feedback.Info,
			Description: "电脑上原有的正规程序先直接放行，新装的、来路不明的照样问你。放行过的在「应用」里标着「刚装好时自动允许」，随时可以关掉。"})
		ui.Row(c).Children(func() {
			if action.Button(c, "现在就结束，开始询问", action.ButtonProps{Size: theme.Small}).Clicked() {
				st.prefs.LearnUntil = time.Time{}
				st.savePrefs()
				call(st, apitypes.MLearnStop, nil, func(s apitypes.Status) { st.r.status = s })
			}
		})
	})
}

// learnedReview, after the learning period: the apps allowed on their own,
// to look over once — anything unfamiliar can be switched off right here.
func (st *state) learnedReview(c *ui.Context, tk *theme.Tokens, s apitypes.Status) {
	if !s.LearningUntil.IsZero() || st.prefs.LearnReviewed {
		return
	}
	var learned []apitypes.AppStats
	for _, a := range st.r.apps {
		if a.Learned && a.State == apitypes.Allowed && !a.System {
			learned = append(learned, a)
		}
	}
	if len(learned) == 0 {
		return
	}
	ui.Column(c).Gap(8).Margin(0, 0, 24, 0).Children(func() {
		feedback.Alert(c, fmt.Sprintf("刚装好时自动允许了 %d 个应用，看一眼有没有不认识的", len(learned)), feedback.AlertProps{Type: feedback.Info,
			Description: "只有电脑上原有的正规程序（有数字签名或装在 Program Files）会被自动允许。不认识的就点「不许联网」。"})
		ui.Column(c).Gap(2).Children(func() {
			for i, a := range learned {
				if i == 8 {
					small(c, tk, fmt.Sprintf("还有 %d 个，在「应用」里标着「刚装好时自动允许」", len(learned)-i))
					break
				}
				item(c.Key("learned:"+a.ID), tk, func() { st.appIcon(c, a.App, 28) }, strong(a.Name), joinDesc(vendorOf(a.App), a.Path),
					func() {
						if action.Button(c.Key("deny:"+a.ID), "不许联网", action.ButtonProps{Size: theme.Small}).Clicked() {
							call(st, apitypes.MAppSetState, map[string]string{"id": a.ID, "state": string(apitypes.Denied)}, func(apitypes.App) {
								st.toast("已禁止 "+a.Name+" 联网", "")
								st.loadApps()
							})
						}
					}, func() { st.openApp(a.ID) })
			}
		})
		ui.Row(c).Children(func() {
			if action.Button(c, "都认识，收起", action.ButtonProps{Size: theme.Small}).Clicked() {
				st.prefs.LearnReviewed = true
				st.savePrefs()
			}
		})
	})
}

// dnsCard is safe DNS at a glance: is looking up addresses private and
// filtered right now, and what it did today.
func (st *state) dnsCard(c *ui.Context, tk *theme.Tokens, d apitypes.DNSSummary) {
	if d.Provider == "" && d.Queries == 0 {
		return // not loaded yet
	}
	icon, color := lucide.ShieldCheck(), tk.Text
	title := "已加密"
	if d.Provider != "" {
		title += " · 由 " + d.Provider + " 替你查网址"
	}
	desc := "Wi‑Fi 提供方和运营商看不到你访问了哪些网站，也没法把你带到假网站；广告和恶意网站在这一步就被挡掉。"
	var fix func()
	fixLabel := ""
	switch {
	case !d.Encrypted && !d.Fallback:
		icon, color = lucide.ShieldOff(), tk.Warning
		title = "没有加密：正在用网络自带的 DNS"
		desc = "Wi‑Fi 提供方和运营商能看到你访问了哪些网站，也可能篡改结果。广告和恶意网站仍会按列表拦截。"
		fixLabel, fix = "改用加密（推荐）", func() { st.setSetting("dns.provider", "cloudflare") }
	case d.Fallback:
		icon, color = lucide.ShieldAlert(), tk.Warning
		title = "暂时没加密：加密连接连不上"
		desc = "多半是酒店、机场 Wi‑Fi 还没登录。先用网络自带的 DNS，拦截照常，连得上会自动换回加密。"
	case !d.Healthy:
		icon, color = lucide.ShieldX(), tk.Error
		title = "连不上 " + d.Provider
		desc = "网页可能打不开。可以在设置里换一个服务商。"
		fixLabel, fix = "换一个服务商", func() { st.goTo(route{page: "settings"}) }
	case d.SelfCheck == "failed":
		icon, color = lucide.ShieldAlert(), tk.Warning
		desc = "不过自检没通过：有别的程序（比如 VPN）接管了查网址，这部分没有经过 Trafend。"
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Column().Margin(16, 0, 0, 0).Children(func() {
		ui.Row(c).Gap(12).Padding(16, 20, 14, 20).AlignItems(ui.Start).Children(func() {
			ui.Icon(c, icon).FontSize(22).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "安全查网址").FontSize(15).FontWeight(600)
					ui.Text(c, title).FontSize(13).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
				})
				ui.Text(c, desc).FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
				if fix != nil {
					ui.Row(c).Margin(4, 0, 0, 0).Children(func() {
						if action.Button(c, fixLabel, action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
							fix()
						}
					})
				}
			})
			more(c, "设置", func() { st.goTo(route{page: "settings"}) })
		})
		ui.Box(c).Height(1).Margin(0, 20).Background(tk.BorderSecondary)
		ui.Row(c).Padding(12, 20, 14, 20).Gap(24).Children(func() {
			mini := func(label, value string) {
				ui.Column(c).Grow(1).Basis(0).Gap(2).Children(func() {
					ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary)
					ui.Text(c, value).FontSize(18).FontWeight(600).FontFeatures("tnum")
				})
			}
			mini("今天替你查了", num(d.Queries)+" 次")
			share := ""
			if d.Queries > 0 && d.Blocked > 0 {
				share = fmt.Sprintf("（%d%%）", d.Blocked*100/d.Queries)
			}
			mini("在这一步挡掉", num(d.Blocked)+" 次"+share)
			mini("自检", selfCheckText(d.SelfCheck))
		})
	})
}
