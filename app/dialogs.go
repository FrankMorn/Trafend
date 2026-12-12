package main

import (
	"fmt"
	"math"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// dialogs draws every modal (prompts have their own window): pause, forget, clear, record.
func (st *state) dialogs(c *ui.Context, tk *theme.Tokens) {
	if st.pauseOpen {
		feedback.Modal(c.Key("pause"), &st.pauseOpen, feedback.ModalProps{Title: l10n.T("暂停保护"), Width: 380, NoFooter: true}, func() {
			ui.Column(c).Gap(8).Children(func() {
				ui.Text(c, l10n.T("暂停期间所有应用都能自由联网，广告和恶意网站也不会被拦截。")).FontSize(13).TextColor(tk.TextTertiary).Margin(0, 0, 8, 0)
				for _, o := range []struct {
					label string
					min   int
				}{{l10n.T("15 分钟"), 15}, {l10n.T("1 小时"), 60}, {l10n.T("直到我手动恢复"), 0}} {
					if action.Button(c.Key(o.label), o.label, action.ButtonProps{}).AlignSelf(ui.Stretch).Clicked() {
						st.pause(o.min)
						st.pauseOpen = false
					}
				}
				if st.canStopAll() {
					ui.Text(c, l10n.T("玩游戏打不开？有些游戏的反作弊不允许拦截驱动存在。游戏模式会让驱动完全停下，玩完再恢复。")).
						FontSize(13).TextColor(tk.TextTertiary).Margin(12, 0, 4, 0)
					for _, o := range []struct {
						label string
						min   int
					}{{l10n.T("游戏模式：3 小时"), 180}, {l10n.T("游戏模式：直到我手动恢复"), 0}} {
						if action.Button(c.Key(o.label), o.label, action.ButtonProps{}).AlignSelf(ui.Stretch).Clicked() {
							st.stopAll(o.min)
							st.pauseOpen = false
						}
					}
				}
			})
		})
	}

	if st.forgetOpen {
		d := st.r.detail
		if feedback.Modal(c.Key("forget"), &st.forgetOpen, feedback.ModalProps{Title: l10n.Tf("忘记 %s？", d.Name), Width: 400, OkText: l10n.T("忘记"), CancelText: l10n.T("取消")}, func() {
			ui.Text(c, l10n.T("会删掉你对它的设置。它下次联网时，Trafend 会重新问你。记录不会删除。")).FontSize(14).TextColor(tk.TextSecondary)
		}) {
			st.forgetApp(d.ID, d.Name)
		}
	}

	if st.clearOpen {
		if feedback.Modal(c.Key("clear"), &st.clearOpen, feedback.ModalProps{Title: l10n.T("清空全部记录？"), Width: 400, OkText: l10n.T("清空"), CancelText: l10n.T("取消")}, func() {
			ui.Text(c, l10n.T("所有连接记录和统计都会删掉，不能恢复。应用的设置不受影响。")).FontSize(14).TextColor(tk.TextSecondary)
		}) {
			call(st, apitypes.MLogClear, nil, func(bool) {
				st.toast(l10n.T("记录已清空"), "")
				st.r.logPage = apitypes.LogPage{}
				st.loadUsage()
				st.loadSummary()
			})
		}
	}

	if st.record != nil {
		st.recordDialog(c, tk)
	}
}

// recordDialog shows one record; technical details are folded (design §8).
func (st *state) recordDialog(c *ui.Context, tk *theme.Tokens) {
	e := *st.record
	open := true
	target := e.Domain
	if target == "" {
		target = e.RemoteIP
	}
	feedback.Modal(c.Key("record"), &open, feedback.ModalProps{Title: e.AppName + " → " + target, Width: 480, NoFooter: true}, func() {
		ui.Column(c).Gap(12).Children(func() {
			verdict := l10n.T("已放行")
			icon, color := lucide.CircleCheck(), tk.Success
			if e.Verdict == apitypes.Block {
				verdict, icon, color = l10n.T("已拦截"), lucide.Ban(), tk.Error
			}
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, icon).FontSize(18).TextColor(color)
				ui.Text(c, verdict+" · "+e.Reason.Text).FontSize(15).FontWeight(500)
			})
			row := func(k, v string) {
				if v == "" {
					return
				}
				ui.Row(c.Key(k)).Gap(12).Children(func() {
					ui.Text(c, k).FontSize(13).TextColor(tk.TextTertiary).Width(72).Shrink(0)
					ui.Text(c, v).FontSize(13).Selectable()
				})
			}
			row(l10n.T("时间"), e.Start.Local().Format("2006-01-02 15:04:05"))
			row(l10n.C("field", "应用"), e.AppName)
			if path := st.appPath(e.AppID); path != "" {
				ui.Row(c.Key("loc")).Gap(12).Children(func() {
					ui.Text(c, l10n.T("位置")).FontSize(13).TextColor(tk.TextTertiary).Width(72).Shrink(0)
					ui.Column(c).Grow(1).Basis(0).MinWidth(0).Children(func() { st.pathLink(c, tk, path, 13) })
				})
			}
			if e.StartedBy != "" {
				row(l10n.T("启动者"), viaName(e.StartedBy))
			}
			if e.Agent != "" {
				who := e.Agent
				if e.AgentDir != "" {
					who += " · " + projectName(e.AgentDir)
				}
				if v := viaLabel(e.AgentVia); v != "" {
					who += l10n.Tf("（%s）", fromVia(v))
				}
				row(l10n.T("AI 会话"), who)
			}
			row(l10n.T("网站"), e.Domain)
			if e.SNI != "" && e.SNI != e.Domain {
				row(l10n.T("握手里的"), e.SNI)
			}
			if len(e.Flags) > 0 {
				ui.Row(c.Key("flags")).Gap(12).AlignItems(ui.Center).Children(func() {
					ui.Text(c, l10n.T("留意")).FontSize(13).TextColor(tk.TextTertiary).Width(72).Shrink(0)
					ui.Row(c).Gap(6).Children(func() { flagTags(c, tk, e.Flags) })
				})
			}
			if e.Reason.Domain != "" && e.Reason.Domain != e.Domain {
				row(l10n.T("命中"), e.Reason.Domain)
			}
			if e.BytesIn+e.BytesOut > 0 {
				row(l10n.T("流量"), l10n.Tf("下载 %s，上传 %s", humanBytes(e.BytesIn), humanBytes(e.BytesOut)))
			}
			label := l10n.T("更多信息")
			if st.moreInfo {
				label = l10n.T("收起")
			}
			ui.Row(c).Children(func() {
				if action.Button(c, label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Margin(0, 0, 0, -4).Clicked() {
					st.moreInfo = !st.moreInfo
				}
			})
			if st.moreInfo {
				kind := l10n.T("网络连接")
				if e.Kind == "dns" {
					kind = l10n.T("DNS 查询")
				}
				row(l10n.T("类型"), kind)
				row(l10n.T("命令行"), e.Cmdline)
				row(l10n.T("工作目录"), e.Dir)
				if e.Agent != "" {
					row(l10n.T("AI 目录"), e.AgentDir)
				}
				row(l10n.T("地址"), e.RemoteIP)
				if e.RemotePort > 0 {
					row(l10n.T("端口"), fmt.Sprint(e.RemotePort))
				}
				row(l10n.T("协议"), e.Protocol)
				row(l10n.T("方向"), map[string]string{"out": l10n.T("出站"), "in": l10n.T("入站")}[e.Direction])
				row(l10n.T("判定"), e.Reason.Decider)
				row(l10n.T("应用 ID"), e.AppID)
				row(l10n.T("TLS 指纹"), e.JA4)
			}
			ui.Row(c).Gap(8).Margin(8, 0, 0, 0).Children(func() {
				if e.Verdict == apitypes.Block && e.Reason.List != "" {
					d := e.Reason.Domain
					if d == "" {
						d = e.Domain
					}
					if action.Button(c, l10n.T("这个网站坏了？放行它"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.allowDomain(d, true)
						st.record = nil
					}
				}
				ui.Box(c).Grow(1)
				if action.Button(c, l10n.T("查看这个应用"), action.ButtonProps{Size: theme.Small, Variant: action.Filled}).Clicked() {
					st.record = nil
					st.openApp(e.AppID)
				}
			})
		})
	})
	if !open {
		st.record = nil
	}
}

// welcomePage is the first-run guide (design §7.1): what it does, the
// preset, then turn protection on.
func (st *state) welcomePage(c *ui.Context, tk *theme.Tokens) {
	page(c, 560, 24, func() {
		ui.Column(c).Gap(12).Children(func() {
			ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
				logo(c, tk.Dark, 32)
				ui.Text(c, l10n.T("欢迎使用 Trafend")).FontSize(24).FontWeight(600).LetterSpacing(-0.3)
			})
			ui.Column(c).Gap(6).Children(func() {
				for i, s := range []string{
					l10n.T("它能看到哪个应用在联网、连去了哪里。"),
					l10n.T("新应用第一次联网时，会先问你允不允许。"),
					l10n.T("广告、追踪和恶意网站会被自动挡掉。"),
				} {
					ui.Row(c.Key(i)).Gap(10).AlignItems(ui.Center).Children(func() {
						ui.Icon(c, lucide.Check()).FontSize(16).TextColor(tk.TextSecondary)
						ui.Text(c, s).FontSize(15).TextColor(tk.TextSecondary)
					})
				}
			})
			ui.Column(c).Gap(8).Margin(6, 0, 0, 0).Children(func() {
				ui.Text(c, l10n.T("保护强度")).FontSize(13).FontWeight(600).TextColor(tk.TextSecondary)
				cur := st.settingString("preset")
				for _, p := range presets {
					selected := p.key == cur || cur == "" && p.key == "standard"
					b := ui.ButtonBase(c.Key(p.key)).Label(l10n.T(p.label)).Column().AlignItems(ui.Start).Gap(2).
						Padding(8, 14).Radius(tk.BorderRadiusLG).Border(1, tk.BorderSecondary).Cursor(ui.CursorPointer)
					if selected {
						b.Border(1.5, tk.Text)
					} else if b.Hovered() {
						b.Background(tk.FillQuaternary)
					}
					b.Children(func() {
						name := l10n.T(p.label)
						if p.key == "standard" {
							name = l10n.Tf("%s（推荐）", name)
						}
						ui.Text(c, name).FontSize(14).FontWeight(600)
						if selected {
							ui.Text(c, l10n.T(p.desc)).FontSize(13).TextColor(tk.TextTertiary)
						}
					})
					if b.Clicked() && st.r.connected {
						st.setPreset(p.key)
					}
				}
			})
			ui.Column(c).Gap(8).Margin(4, 0, 0, 0).Children(func() {
				ui.Text(c, l10n.T("刚开始，电脑上已有的程序会一下子都来联网")).FontSize(13).FontWeight(600).TextColor(tk.TextSecondary)
				for i, o := range learnChoices {
					b := ui.ButtonBase(c.Key(fmt.Sprint("learn", i))).Label(l10n.T(o.label)).Column().AlignItems(ui.Start).Gap(2).
						Padding(8, 14).Radius(tk.BorderRadiusLG).Border(1, tk.BorderSecondary).Cursor(ui.CursorPointer)
					if st.learnChoice == i {
						b.Border(1.5, tk.Text)
					} else if b.Hovered() {
						b.Background(tk.FillQuaternary)
					}
					b.Children(func() {
						ui.Text(c, l10n.T(o.label)).FontSize(14).FontWeight(600)
						if st.learnChoice == i {
							ui.Text(c, l10n.T(o.desc)).FontSize(13).LineHeight(1.5).TextColor(tk.TextTertiary)
						}
					})
					if b.Clicked() {
						st.learnChoice = i
					}
				}
			})
			ui.Column(c).Gap(4).Children(func() {
				dev := st.settingBool("dev.mode")
				before := dev
				choice.Checkbox(c, &dev, l10n.T("我写代码（开发者模式）"), choice.CheckboxProps{}).
					Tooltip(l10n.T("开发工具下载依赖不再询问；熟悉期里已有的开发工具直接允许"))
				if dev != before && st.r.connected {
					st.setSetting("dev.mode", dev)
				}
				if dev {
					ui.Text(c, l10n.T("Go、Python、Node.js 等开发工具下载依赖时不再询问；刚开始熟悉的这段时间里，电脑上已有的开发工具也直接允许联网（包括用它们跑的脚本）。")).
						FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary).Margin(0, 0, 0, 24)
				}
			})
		})
	})
}

// welcomeFooter keeps 开启保护 in sight below the welcome page, however
// small the window.
func (st *state) welcomeFooter(c *ui.Context, tk *theme.Tokens) {
	ui.Box(c).Height(1).Shrink(0).Background(tk.BorderSecondary)
	ui.Column(c).AlignItems(ui.Center).Padding(12, 24, 16, 24).Shrink(0).Children(func() {
		ui.Column(c).Width(560).MaxWidthPercent(100).Gap(10).Children(func() {
			if st.r.embedded && st.r.sysextID != "" {
				ui.Text(c, l10n.T("下一步，系统会请你同意两次：在系统设置里允许 Trafend 的网络扩展，再允许它过滤网络内容。首页会一步步告诉你去哪里、点哪个。")).
					FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary)
			}
			ui.Row(c).Children(func() {
				label := l10n.T("开启保护")
				if !st.r.connected {
					label = l10n.T("正在连接核心…")
				}
				if action.Button(c, label, action.ButtonProps{Variant: action.Primary, Size: theme.Large}).Disabled(!st.r.connected).Clicked() {
					st.activate()
				}
			})
		})
	})
}

// activate turns protection on. On macOS, when the system extension is
// not running yet, it starts turning it on; the overview page shows how far
// that got (approval in System Settings, the filter alert).
func (st *state) activate() {
	st.prefs.LearnChosen, st.prefs.LearnUntil = true, time.Time{}
	if m := learnChoices[st.learnChoice].minutes; m > 0 {
		st.prefs.LearnUntil = time.Now().Add(time.Duration(m) * time.Minute)
	}
	if st.r.connected {
		call(st, apitypes.MLearnSet, map[string]int{"minutes": learnChoices[st.learnChoice].minutes},
			func(s apitypes.Status) { st.r.status = s })
	}
	st.prefs.Onboarded = true
	st.savePrefs()
	st.route = route{page: "home"}
	st.refreshAll()
	if st.r.embedded && st.r.sysextID != "" {
		st.enableSysext()
	}
}

// learnChoices: how long new apps that were already on the computer are
// allowed without asking, chosen on the welcome page.
var learnChoices = []struct {
	label, desc string
	minutes     int
}{
	{l10n.N("安静熟悉一天（推荐）"), l10n.N("今天先不打扰你：装 Trafend 之前就在、而且正规安装的程序直接允许。新装的、来路不明的照样先问你。明天起再逐个询问"), 24 * 60},
	{l10n.N("只熟悉 15 分钟"), l10n.N("开机常驻的程序联网一轮就够了，之后新应用都先问你"), 15},
	{l10n.N("从现在就问我"), l10n.N("每个应用第一次联网都先问你。一开始提问会比较多"), 0},
}

// syncLearn keeps the core's learning period to the welcome page's
// choice: a core started after it (the Windows service, installed later
// with a fresh store) begins with its own 15 minutes.
func (st *state) syncLearn(s apitypes.Status) {
	if !st.prefs.LearnChosen || !st.r.connected {
		return
	}
	want := st.prefs.LearnUntil
	if !want.After(time.Now()) {
		want = time.Time{}
	}
	have := s.LearningUntil
	switch {
	case want.IsZero() && !have.IsZero():
		call(st, apitypes.MLearnStop, nil, func(s apitypes.Status) { st.r.status = s })
	case !want.IsZero() && (have.IsZero() || have.Sub(want).Abs() > time.Minute):
		minutes := int(math.Ceil(time.Until(want).Minutes()))
		call(st, apitypes.MLearnSet, map[string]int{"minutes": minutes},
			func(s apitypes.Status) { st.r.status = s })
	}
}
