package main

import (
	"fmt"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/lobehub/lobe-mygo/pkg/layout"

	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/app/internal/restart"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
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
			tip := l10n.Tf("%02d:00–%02d:00　全部连接 %.0f 次，拦截 %.0f 次", i, i+1, conns[i], blocked[i])
			all := chart.Rect(c.Key(100+i), x.Band(i), y.Span(0, conns[i])).Radius(2).Background(allColor).IgnoreInput(true)
			bar := chart.Rect(c.Key(i), x.Band(i), y.Span(0, blocked[i])).Radius(2).Background(blockedColor).IgnoreInput(true)
			hit := chart.Rect(c.Key(200+i), x.Band(i), y.Span(0, y.Hi)).Tooltip(tip).
				Label(l10n.Tf("%d 点", i)).Cursor(ui.CursorPointer).Radius(2)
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
		}{{l10n.T("全部连接"), allColor}, {l10n.C("chart", "拦截"), blockedColor}} {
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
			title := l10n.T("保护已开启")
			off := s.Paused || s.Stopped
			switch {
			case s.Stopped:
				title = l10n.T("拦截已完全停止")
			case s.Paused:
				title = l10n.T("保护已暂停")
			case s.Level == "red":
				title = l10n.T("保护出了问题")
			case s.Level == "yellow":
				title = l10n.T("保护不完整")
			}
			ui.Text(c, title).FontSize(22).LineHeight(1.4).LetterSpacing(-0.22).FontWeight(600).Grow(1)
			if off {
				if action.Button(c, l10n.T("恢复保护"), action.ButtonProps{Variant: action.Filled, Size: theme.Small}).Clicked() {
					st.resume()
				}
			} else if action.Button(c, l10n.T("暂停…"), action.ButtonProps{Variant: action.Filled, Size: theme.Small}).Clicked() {
				st.pauseOpen = true
			}
			on := !off
			if switchChanged(c, &on, l10n.T("保护开关")) {
				if on {
					st.resume()
				} else {
					st.pause(60)
					st.toast(l10n.T("已暂停保护"), l10n.T("1 小时后自动恢复"))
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

		// what is going on, and what the user decided, before what was
		// blocked: blocks are mostly a few addresses retried all day
		top := l10n.T("今天还没有应用联网")
		switch {
		case len(sum.TopApps) > 0:
			top = l10n.Tf("%s · 最多：%s", humanBytes(sum.BytesToday), sum.TopApps[0].Name)
		case sum.ConnsToday > 0:
			top = l10n.Tn(sum.ConnsToday, "共 %s 次连接", num(sum.ConnsToday))
		}
		blocked := l10n.T("今天还没拦过")
		if sum.BlockedToday > 0 {
			blocked = l10n.Tn(sum.BlockedToday, "共 %s 次 · 昨天 %s 个", num(sum.BlockedToday), num(sum.BlockedSitesYesterday))
		}
		statCard(c, tk,
			stat{l10n.T("今天联网的应用"), num(sum.AppsToday), top,
				func() { st.openApps(appQuery{sort: "traffic"}) }},
			stat{l10n.T("你禁止联网的应用"), num(sum.DeniedApps), l10n.Tn(sum.TotalApps, "共 %s 个应用", num(sum.TotalApps)),
				func() { st.openApps(appQuery{tab: 2, sort: "blocked"}) }},
			stat{l10n.T("今天拦下的地址"), num(sum.BlockedSitesToday), blocked,
				func() { q := allLogs(); q.kind = 1; st.openLog(q) }},
		)
		st.flowSection(c, tk)
		st.dnsCard(c, tk, sum.DNS)
		st.riskCard(c, tk)
		st.privacyHint(c, tk)

		ui.Column(c).Margin(32, 0, 0, 0).Gap(32).Children(func() {
			ui.Column(c).Gap(12).Children(func() {
				section(c, tk, l10n.T("每小时连接"), "", func() { chartLegend(c, tk) })
				barChart(c, tk, sum.Hourly, func(h int) {
					q := allLogs()
					q.kind, q.hour = 1, h
					st.openLog(q)
				})
			})

			if len(sum.Reasons) > 0 {
				ui.Column(c).Gap(8).Children(func() {
					section(c, tk, l10n.T("拦截原因"), fmt.Sprint(len(sum.Reasons)), nil)
					ui.Column(c).Gap(2).Children(func() {
						for _, r := range sum.Reasons {
							item(c.Key(r.Key), tk, func() { ui.Icon(c, reasonIcon(r.Key)).FontSize(18).TextColor(tk.TextSecondary) },
								plain(r.Text), reasonHint(r.Key),
								func() {
									small(c, tk, joinDesc(l10n.Tn(r.Sites, "%s 个地址", num(r.Sites)), l10n.Tn(r.Count, "%s 次", num(r.Count))))
								},
								func() { q := allLogs(); q.kind, q.reason = 1, r.Key; st.openLog(q) })
						}
					})
				})
			}

			if len(sum.TopBlocked) > 0 {
				ui.Column(c).Gap(8).Children(func() {
					section(c, tk, l10n.T("拦截最多的应用"), fmt.Sprint(len(sum.TopBlocked)), func() {
						more(c, l10n.T("全部应用"), func() { st.openApps(appQuery{sort: "blocked"}) })
					})
					ui.Column(c).Gap(2).Children(func() {
						for _, a := range sum.TopBlocked {
							item(c.Key(a.ID), tk, func() { st.appIcon(c, a.App, 28) }, strong(a.Name),
								joinDesc(vendorOf(a.App), l10n.Tn(a.Conns, "连接 %s 次", num(a.Conns))),
								func() { small(c, tk, l10n.Tn(a.Blocked, "拦截 %s 次", num(a.Blocked))) },
								func() { st.openApp(a.ID) })
						}
					})
				})
			}

			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, l10n.T("最近拦截"), fmt.Sprint(len(sum.RecentBlocked)), func() {
					more(c, l10n.T("查看全部"), func() { q := allLogs(); q.kind = 1; st.openLog(q) })
				})
				if len(sum.RecentBlocked) == 0 {
					ui.Text(c, l10n.T("今天还没有拦截任何连接。")).FontSize(13).TextColor(tk.TextTertiary).Padding(8, 0)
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

// pendingSection lists apps waiting for a decision (design: "待处理").
func (st *state) pendingSection(c *ui.Context, tk *theme.Tokens) {
	ui.Column(c).Gap(8).Margin(0, 0, 28, 0).Children(func() {
		feedback.Alert(c, l10n.Tn(len(st.r.prompts), "%d 个应用等你决定能不能联网", len(st.r.prompts)), feedback.AlertProps{
			Type: feedback.Warning, Description: l10n.T("没回答之前，它们的连接会先被拦下。")})
		if len(st.r.prompts) >= 2 {
			ui.Row(c).Gap(8).Children(func() {
				ui.Box(c).Grow(1)
				for _, g := range st.signedGroups() {
					if action.Button(c.Key("group:"+g.vendor), g.allowLabel(), action.ButtonProps{Size: theme.Small}).
						Tooltip(l10n.Tf("这几个程序都有 %s 经过验证的签名", g.vendor)).Clicked() {
						st.answerAll(g.prompts, apitypes.DecideAllow)
					}
				}
				if action.Button(c.Key("deny-all"), l10n.Tf("全部拒绝（%d 个）", len(st.r.prompts)), action.ButtonProps{Size: theme.Small}).
					Tooltip(l10n.T(denyAllNote)).Clicked() {
					st.answerAll(st.r.prompts, apitypes.DecideDeny)
				}
			})
		}
		ui.Column(c).Gap(2).Children(func() {
			for _, p := range st.r.prompts {
				desc := l10n.T("想要联网")
				if p.Domain != "" {
					desc = l10n.Tf("想连接 %s", p.Domain)
				}
				desc = joinDesc(desc, clock(p.Created))
				item(c.Key(p.ID), tk, func() { st.appIcon(c, apitypes.App{ID: p.AppID, Name: p.AppName, Path: p.AppPath}, 28) }, strong(p.AppName), desc,
					func() {
						ui.Row(c).Gap(6).Children(func() {
							if action.Button(c, l10n.T("拒绝"), action.ButtonProps{Size: theme.Small}).Clicked() {
								st.answer(p, apitypes.DecideDeny)
							}
							if action.Button(c, l10n.T("允许"), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
								st.answer(p, apitypes.DecideAllow)
							}
						})
					}, nil)
			}
		})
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
		return l10n.T("广告、统计和追踪你的网站")
	case apitypes.ListMalware:
		return l10n.T("钓鱼、诈骗和带病毒的网站")
	case apitypes.ListAdult:
		return l10n.T("成人内容网站")
	case apitypes.DeciderAppOff:
		return l10n.T("你在「应用」里关掉了这些应用的联网")
	case apitypes.DeciderBypass:
		return l10n.T("应用想绕开 Trafend 自己查网址")
	case apitypes.DeciderUpstream:
		return l10n.T("DNS 服务商自己的拦截")
	case apitypes.DeciderRebind:
		return l10n.T("公网网址指向了你家里或公司的设备")
	case apitypes.DeciderPromptMiss:
		return l10n.T("新应用在等你决定时，连接先被拦下")
	case apitypes.DeciderUnknown:
		return l10n.T("严格模式下，认不出来的程序不许联网")
	case apitypes.DeciderKill:
		return l10n.T("断开了全部网络")
	case apitypes.DeciderScope:
		return l10n.T("按你设的范围：连入、局域网、互联网或直连 IP")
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
		return l10n.Tf("已拦截 · %s", e.Reason.Text)
	case apitypes.Ask:
		return l10n.T("等你决定")
	}
	if e.Kind == "flow" && e.BytesIn+e.BytesOut > 0 {
		return l10n.Tf("已放行 · %s", humanBytes(e.BytesIn+e.BytesOut))
	}
	return l10n.T("已放行")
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
		return l10n.T("刚刚")
	case d < time.Hour:
		return l10n.Tn(int(d/time.Minute), "%d 分钟前", int(d/time.Minute))
	case t.YearDay() == now.YearDay() && t.Year() == now.Year():
		return t.Format("15:04")
	}
	return t.Format(l10n.T("1 月 2 日 15:04"))
}

// interceptBanner says plainly when real apps are not being filtered: the
// built-in core runs on the simulator.
func (st *state) interceptBanner(c *ui.Context) {
	button := func(label string, fn func()) {
		ui.Row(c).Children(func() {
			if st.r.serviceBusy {
				label = l10n.T("等待管理员同意…")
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
		alert(feedback.Info, l10n.T("后台服务需要更新"), l10n.T("Trafend 更新了，后台服务还是旧版本。更新需要管理员同意一次。"),
			func() { button(l10n.T("更新后台服务"), st.enableService) })
		return
	case st.r.intercept != "simulator":
		return
	}
	why := st.r.interceptWhy
	switch {
	case goruntime.GOOS == "darwin":
		st.macBanner(c, button, alert)
	case strings.HasPrefix(why, "av:"):
		alert(feedback.Warning, l10n.T("拦截驱动被杀毒软件拦住了"),
			l10n.Tf("Trafend 用开源的 WinDivert 驱动拦截联网，有些杀毒软件（如火绒、360）会把它当成风险工具隔离掉。请在杀毒软件里把 Trafend 的安装目录加入信任区（火绒：先在「隔离区」恢复 WinDivert 文件，再到「信任区」添加文件夹），然后重试。（%s）",
				strings.TrimPrefix(why, "av:")),
			func() {
				button(l10n.T("重试"), func() {
					if restart.Self() == nil {
						mygo.App.Quit()
					}
				})
			})
	case st.r.serviceDown:
		alert(feedback.Warning, l10n.T("后台服务没有响应"),
			l10n.T("Trafend 的后台服务装了，但连不上。可以重新安装一次（需要管理员同意），或者重启电脑。"),
			func() { button(l10n.T("重新安装后台服务"), st.enableService) })
	case why == "admin" || (why != "" && goruntime.GOOS == "windows"):
		desc := l10n.T("要拦截这台电脑上真实应用的联网，Trafend 需要装一个后台服务，只要管理员同意一次。装好以后开机就开始保护，不用打开 Trafend 窗口，也不用每次以管理员身份运行。")
		if why != "admin" {
			desc += l10n.Tf("（上次加载拦截驱动出错：%s）", why)
		}
		alert(feedback.Warning, l10n.T("没有真正拦截：现在是模拟模式"), desc, func() { button(l10n.T("开启真实拦截"), st.enableService) })
	default:
		alert(feedback.Warning, l10n.T("没有真正拦截：现在是模拟模式"), l10n.T("现在只处理「模拟联网」产生的连接。"), nil)
	}
}

// macBanner: the built-in core runs on the simulator; the system
// extension turns on real interception.
func (st *state) macBanner(c *ui.Context, button func(string, func()), alert func(feedback.AlertType, string, string, func())) {
	r := &st.r
	if r.sysextID == "" {
		alert(feedback.Warning, l10n.T("没有真正拦截：现在是模拟模式"),
			l10n.T("现在只处理「模拟联网」产生的连接。这个 Trafend 里没有系统扩展（从源码运行时就是这样），用 scripts/build-macos.sh 打包的 Trafend.app 才能真正拦截。"), nil)
		return
	}
	switch r.sysextStep {
	case "activating", "approval", "configuring", "waiting":
		alert(feedback.Info, l10n.T("正在开启真实拦截"), l10n.T("按下面的步骤走，Trafend 会自己接着往下做。"), func() { st.sysextSteps(c) })
	default:
		desc := l10n.T("要拦截这台 Mac 上真实应用的联网，Trafend 需要装一个系统扩展。系统会请你同意两次，按下面的步骤做，大约一分钟。装好以后开机就开始保护，不用打开 Trafend 窗口。")
		if r.sysextErr != "" {
			desc = r.sysextErr
		}
		alert(feedback.Warning, l10n.T("没有真正拦截：现在是模拟模式"), desc, func() {
			st.sysextSteps(c)
			button(l10n.T("开启真实拦截"), st.enableSysext)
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
		{l10n.T("在系统设置里允许 Trafend 的系统扩展"),
			l10n.T("打开「系统设置 → 通用 → 登录项与扩展」，往下翻到「扩展」，点「网络扩展」右边的 ⓘ，打开 Trafend 的开关，再点「完成」。可能要输入开机密码或按指纹。"),
			l10n.T("macOS 14 及更早：在「系统设置 → 隐私与安全性」最下面，点「允许」。")},
		{l10n.T("同意「过滤网络内容」"),
			l10n.T("弹出「“Trafend”想要过滤网络内容」时点「允许」。如果接着弹出「添加代理配置」，也点「允许」：那是 Trafend 用来查网址的部分。"), ""},
		{l10n.T("等它启动"),
			l10n.T("不用做什么。系统扩展启动后，Trafend 会自动重新打开，这条提示就会消失。"), ""},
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
							if action.Button(c, l10n.T("打开系统设置"), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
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
	mins := max(1, int(d.Minutes()+0.5))
	left := l10n.Tn(mins, "还剩 %d 分钟", mins)
	if d > 90*time.Minute {
		hours := int(d.Hours() + 0.5)
		left = l10n.Tn(hours, "还剩约 %d 小时，到 %s", hours, s.LearningUntil.Local().Format(l10n.T("1 月 2 日 15:04")))
	}
	ui.Column(c).Gap(8).Margin(0, 0, 24, 0).Children(func() {
		feedback.Alert(c, l10n.Tf("正在熟悉你的电脑（%s）", left), feedback.AlertProps{Type: feedback.Info,
			Description: l10n.T("这段时间里，装 Trafend 之前就在、而且正规安装的程序直接允许联网，免得你被一堆提问淹没；新装的、来路不明的照样先问你。自动允许的应用在「应用」里标着「刚装好时自动允许」，随时可以关掉。")})
		ui.Row(c).Children(func() {
			if action.Button(c, l10n.T("现在就结束，开始询问"), action.ButtonProps{Size: theme.Small}).Clicked() {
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
		feedback.Alert(c, l10n.Tn(len(learned), "刚装好时自动允许了 %d 个应用，看一眼有没有不认识的", len(learned)), feedback.AlertProps{Type: feedback.Info,
			Description: l10n.T("只有装 Trafend 之前就在电脑上、而且是正规安装（有数字签名或装在 Program Files）的程序才会被自动允许。不认识的就点「不许联网」。")})
		ui.Column(c).Gap(2).Children(func() {
			for i, a := range learned {
				if i == 8 {
					small(c, tk, l10n.Tn(len(learned)-i, "还有 %d 个，在「应用」里标着「刚装好时自动允许」", len(learned)-i))
					break
				}
				item(c.Key("learned:"+a.ID), tk, func() { st.appIcon(c, a.App, 28) }, strong(a.Name), joinDesc(vendorOf(a.App), a.Path),
					func() {
						if action.Button(c.Key("deny:"+a.ID), l10n.T("不许联网"), action.ButtonProps{Size: theme.Small}).Clicked() {
							call(st, apitypes.MAppSetState, map[string]string{"id": a.ID, "state": string(apitypes.Denied)}, func(apitypes.App) {
								st.toast(l10n.Tf("已禁止 %s 联网", a.Name), "")
								st.loadApps()
							})
						}
					}, func() { st.openApp(a.ID) })
			}
		})
		ui.Row(c).Children(func() {
			if action.Button(c, l10n.T("都认识，收起"), action.ButtonProps{Size: theme.Small}).Clicked() {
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
	title := l10n.T("已加密")
	if d.Provider != "" {
		title += l10n.Tf(" · 由 %s 替你查网址", d.Provider)
	}
	desc := l10n.T("Wi‑Fi 提供方和运营商看不到你访问了哪些网站，也没法把你带到假网站；广告和恶意网站在这一步就被挡掉。")
	var fix func()
	fixLabel := ""
	switch {
	case !d.Encrypted && !d.Fallback:
		icon, color = lucide.ShieldOff(), tk.Warning
		title = l10n.T("没有加密：正在用网络自带的 DNS")
		desc = l10n.T("Wi‑Fi 提供方和运营商能看到你访问了哪些网站，也可能篡改结果。广告和恶意网站仍会按列表拦截。")
		fixLabel, fix = l10n.T("改用加密（推荐）"), func() { st.setSetting("dns.provider", "cloudflare") }
	case d.Fallback:
		icon, color = lucide.ShieldAlert(), tk.Warning
		title = l10n.T("暂时没加密：加密连接连不上")
		desc = l10n.T("常见于酒店、机场 Wi‑Fi 还没登录，或者网络挡住了加密 DNS。现在先用这个网络自带的 DNS，广告和恶意网站照样拦截；连得上时会自动换回加密。")
	case !d.Healthy:
		icon, color = lucide.ShieldX(), tk.Error
		title = l10n.Tf("连不上 %s", d.Provider)
		desc = l10n.T("网页可能打不开。可以在设置里换一个服务商。")
		fixLabel, fix = l10n.T("换一个服务商"), func() { st.goTo(route{page: "settings"}) }
	case d.SelfCheck == "failed":
		icon, color = lucide.ShieldAlert(), tk.Warning
		desc = l10n.T("不过自检没通过：有别的程序（比如 VPN）接管了查网址，这部分没有经过 Trafend。")
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Column().Margin(16, 0, 0, 0).Children(func() {
		ui.Row(c).Gap(12).Padding(16, 20, 14, 20).AlignItems(ui.Start).Children(func() {
			ui.Icon(c, icon).FontSize(22).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, l10n.T("安全查网址")).FontSize(15).FontWeight(600)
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
			more(c, l10n.T("设置"), func() { st.goTo(route{page: "settings"}) })
		})
		ui.Box(c).Height(1).Margin(0, 20).Background(tk.BorderSecondary)
		ui.Row(c).Padding(12, 20, 14, 20).Gap(24).Children(func() {
			mini := func(label, value string) {
				ui.Column(c).Grow(1).Basis(0).Gap(2).Children(func() {
					ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary)
					ui.Text(c, value).FontSize(18).FontWeight(600).FontFeatures("tnum")
				})
			}
			mini(l10n.T("今天替你查了"), l10n.Tn(d.Queries, "%s 次", num(d.Queries)))
			share := ""
			if d.Queries > 0 && d.Blocked > 0 {
				share = l10n.Tf("（%d%%）", d.Blocked*100/d.Queries)
			}
			mini(l10n.T("在这一步挡掉"), l10n.Tn(d.Blocked, "%s 次", num(d.Blocked))+share)
			mini(l10n.T("自检"), selfCheckText(d.SelfCheck))
		})
	})
}
