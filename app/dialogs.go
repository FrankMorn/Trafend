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
				ui.Text(c, l10n.T("暂停期间，所有应用均可联网，广告和恶意网站也不再拦截。")).FontSize(13).TextColor(tk.TextTertiary).Margin(0, 0, 8, 0)
				for _, o := range []struct {
					label string
					min   int
				}{{l10n.T("15 分钟"), 15}, {l10n.T("1 小时"), 60}, {l10n.T("直到手动恢复"), 0}} {
					if action.Button(c.Key(o.label), o.label, action.ButtonProps{}).AlignSelf(ui.Stretch).FontWeight(400).Clicked() {
						st.pause(o.min)
						st.pauseOpen = false
					}
				}
				if st.canStopAll() {
					ui.Text(c, l10n.T("部分游戏的反作弊程序与网络过滤冲突。游戏模式会完全关闭 Trafend 的网络过滤。")).
						FontSize(13).TextColor(tk.TextTertiary).Margin(12, 0, 4, 0)
					for _, o := range []struct {
						label string
						min   int
					}{{l10n.T("游戏模式：3 小时"), 180}, {l10n.T("游戏模式：直到手动恢复"), 0}} {
						if action.Button(c.Key(o.label), o.label, action.ButtonProps{}).AlignSelf(ui.Stretch).FontWeight(400).Clicked() {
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
			ui.Text(c, l10n.T("将删除对它的所有设置，下次联网时重新询问。连接记录会保留。")).FontSize(14).TextColor(tk.TextSecondary)
		}) {
			st.forgetApp(d.ID, d.Name)
		}
	}

	if st.trustAsk != "" {
		open, signer := true, st.trustAsk
		if feedback.Modal(c.Key("trust"), &open, feedback.ModalProps{Title: l10n.Tf("信任 %s？", signerShort(signer)), Width: 420, OkText: l10n.T("信任开发者"), CancelText: l10n.T("取消")}, func() {
			ui.Column(c).Gap(8).Children(func() {
				ui.Text(c, l10n.T("它的应用首次联网时直接允许，不再逐个询问；正在等你决定的也一并允许。")).FontSize(14).LineHeight(1.6).TextColor(tk.TextSecondary)
				ui.Text(c, l10n.T("已单独设置过的应用不变。可在「设置 → 信任的开发者」中撤销。")).FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
			})
		}) {
			st.trustDeveloper(signer, true)
			open = false
		}
		if !open {
			st.trustAsk = ""
		}
	}

	if st.clearOpen {
		if feedback.Modal(c.Key("clear"), &st.clearOpen, feedback.ModalProps{Title: l10n.T("清空全部记录？"), Width: 400, OkText: l10n.T("清空"), CancelText: l10n.T("取消")}, func() {
			ui.Text(c, l10n.T("将删除所有连接记录和统计，且无法恢复。应用设置不受影响。")).FontSize(14).TextColor(tk.TextSecondary)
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
				row(l10n.T("智能体"), who)
			}
			row(l10n.T("网站"), e.Domain)
			if e.SNI != "" && e.SNI != e.Domain {
				row(l10n.T("握手域名"), e.SNI)
			}
			if len(e.Flags) > 0 {
				ui.Row(c.Key("flags")).Gap(12).AlignItems(ui.Center).Children(func() {
					ui.Text(c, l10n.T("注意")).FontSize(13).TextColor(tk.TextTertiary).Width(72).Shrink(0)
					ui.Row(c).Gap(6).Children(func() { flagTags(c, tk, e.Flags) })
				})
			}
			if e.Reason.Domain != "" && e.Reason.Domain != e.Domain {
				row(l10n.T("匹配域名"), e.Reason.Domain)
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
					row(l10n.T("项目目录"), e.AgentDir)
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
					if action.Button(c, l10n.T("始终放行此网站"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.allowDomain(d, true)
						st.record = nil
					}
				}
				ui.Box(c).Grow(1)
				if action.Button(c, l10n.T("查看应用"), action.ButtonProps{Size: theme.Small, Variant: action.Filled}).Clicked() {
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
	if !st.setup.on && st.prefs.Setup != nil {
		// the setup began before Trafend last quit: back to it
		st.setup.on, st.setup.resume = true, true
	}
	if st.setup.on {
		st.resumeSetup()
		st.sysextSetup(c, tk)
		return
	}
	page(c, 560, 24, func() {
		ui.Column(c).Gap(12).Children(func() {
			ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
				logo(c, tk.Dark, 32)
				ui.Text(c, l10n.T("欢迎使用 Trafend")).FontSize(24).FontWeight(600).LetterSpacing(-0.3)
			})
			ui.Column(c).Gap(6).Children(func() {
				for i, s := range []string{
					l10n.T("查看每个应用的联网情况和去向。"),
					l10n.T("新应用首次联网时，询问你是否允许。"),
					l10n.T("自动拦截广告、追踪和恶意网站。"),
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
			ui.Column(c).Gap(4).Margin(4, 0, 0, 0).Children(func() {
				quiet := st.learnChoice == 0
				choice.Checkbox(c, &quiet, l10n.T("首日少打扰"), choice.CheckboxProps{})
				if quiet {
					st.learnChoice = 0
					ui.Text(c, l10n.T("24 小时内，本机已安装的正规应用联网时不询问；新装的按保护强度处理。")).
						FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary).Margin(0, 0, 0, 24)
				} else {
					st.learnChoice = 1
				}
			})
			ui.Column(c).Gap(4).Children(func() {
				dev := st.settingBool("dev.mode")
				before := dev
				choice.Checkbox(c, &dev, l10n.T("开发者模式"), choice.CheckboxProps{}).
					Tooltip(l10n.T("开发工具下载依赖时不再询问；熟悉期内已有的开发工具直接允许"))
				if dev != before && st.r.connected {
					st.setSetting("dev.mode", dev)
				}
				if dev {
					ui.Text(c, l10n.T("Go、Python、Node.js 等开发工具下载依赖时不再询问；熟悉期内，已有的开发工具及用它们运行的脚本直接允许联网。")).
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
			if st.setup.on {
				st.sysextSetupFooter(c)
				return
			}
			if st.r.embedded && st.r.sysextID != "" {
				ui.Text(c, l10n.T("接下来需要两次系统授权：在系统设置中允许 Trafend 的网络扩展，再允许它过滤网络内容。下一步会逐步引导。")).
					FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary)
			}
			ui.Row(c).Children(func() {
				label := l10n.T("开启保护")
				if !st.r.connected {
					label = l10n.T("正在连接服务…")
				}
				if action.Button(c, label, action.ButtonProps{Variant: action.Primary, Size: theme.Large}).Disabled(!st.r.connected).Clicked() {
					st.activate()
				}
			})
		})
	})
}

// activate turns protection on. On macOS, when the system extension is
// not running yet, the welcome page goes on to its setup screen, which
// guides the approvals; the first run is over when that succeeded (and
// Trafend restarted onto the extension) or the user skipped it.
func (st *state) activate() {
	st.prefs.LearnChosen, st.prefs.LearnUntil = true, time.Time{}
	if m := learnChoices[st.learnChoice].minutes; m > 0 {
		st.prefs.LearnUntil = time.Now().Add(time.Duration(m) * time.Minute)
	}
	if st.r.connected {
		call(st, apitypes.MLearnSet, map[string]int{"minutes": learnChoices[st.learnChoice].minutes},
			func(s apitypes.Status) { st.r.status = s })
	}
	if st.r.embedded && st.r.sysextID != "" {
		st.startSetup()
		return
	}
	st.prefs.Onboarded = true
	st.savePrefs()
	st.route = route{page: "home"}
	st.refreshAll()
}

// sysextSetup is the welcome page's setup screen on macOS: how far turning
// on the system extension got, what macOS shows at each step and where to
// click, and why it asks.
func (st *state) sysextSetup(c *ui.Context, tk *theme.Tokens) {
	cur, bad := sysextProgress(st.r.sysextStep, st.r.sysextErr, st.setup.failed)
	n := len(sysextOrder)
	page(c, 560, 24, func() {
		ui.Column(c).Gap(16).Children(func() {
			ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
				logo(c, tk.Dark, 32)
				ui.Text(c, l10n.T("开启保护")).FontSize(24).FontWeight(600).LetterSpacing(-0.3)
			})
			ui.Text(c, l10n.T("macOS 会请求两次授权，约需一分钟。点下方「开始设置」后按步骤操作，其余由 Trafend 自动完成。")).
				FontSize(14).LineHeight(1.5).TextColor(tk.TextSecondary)
			// step N of M, and a bar
			at, pct, status := cur, float32(0), feedback.ProgressActive
			switch {
			case bad >= 0:
				at, pct, status = bad, (float32(bad)+0.5)/float32(n)*100, feedback.ProgressException
			case cur >= n:
				at, pct, status = n-1, 100, feedback.ProgressSuccess
			case cur >= 0:
				pct = (float32(cur) + 0.5) / float32(n) * 100
			default:
				at = 0
			}
			label := l10n.Tf("第 %d 步，共 %d 步", at+1, n)
			switch {
			case st.setup.resume:
				label = l10n.T("正在查看上次进行到哪一步…")
			case st.setup.reboot:
				label = l10n.T("需要重启 Mac 才能完成")
				status = feedback.ProgressNormal
			case bad >= 0:
				label = l10n.Tf("第 %d 步，共 %d 步：未完成", at+1, n)
			case st.r.sysextStep == "done":
				label = l10n.T("已全部完成")
			case cur >= n:
				label = l10n.T("Trafend 正在重新打开…")
			}
			feedback.Progress(c, pct, feedback.ProgressProps{Label: label, Status: status, Size: theme.Middle})
			switch {
			case st.r.sysextStep == "done":
				feedback.Alert(c, l10n.T("保护已开启"), feedback.AlertProps{Type: feedback.Success,
					Description: l10n.T("Trafend 的系统扩展已在运行。请让系统设置里 Trafend 的开关保持打开，关掉后网络就不再受保护。")})
			case st.setup.reboot:
				feedback.Alert(c, l10n.T("需要重启 Mac 才能完成"), feedback.AlertProps{Type: feedback.Warning, Description: st.r.sysextErr})
			case st.r.sysextErr != "" && st.r.sysextStep == "":
				feedback.Alert(c, l10n.T("没能开启真实拦截"), feedback.AlertProps{Type: feedback.Error, Description: st.r.sysextErr})
			case st.setup.resume || st.setup.resumed:
				feedback.Alert(c, l10n.T("从上次中断的地方继续"), feedback.AlertProps{Type: feedback.Info,
					Description: l10n.T("上次的设置没有完成。已经做完的步骤不用再做，Trafend 会接着往下走。")})
			}
			ui.Column(c).Gap(10).Padding(12, 12, 12, 12).Radius(tk.BorderRadiusLG).Border(1, tk.BorderSecondary).Children(func() {
				st.sysextSteps(c)
				if !st.setup.reboot {
					ui.Box(c).Height(1).Background(tk.BorderSecondary)
					ui.Row(c).Gap(8).AlignItems(ui.Center).Padding(0, 4, 0, 4).Children(func() {
						ui.Icon(c, lucide.RotateCw()).FontSize(13).TextColor(tk.TextTertiary)
						ui.Text(c, l10n.T("无需重启电脑。完成后点「进入 Trafend」，Trafend 会重新打开一次。")).FontSize(12).TextColor(tk.TextTertiary)
					})
				}
			})
			ui.Row(c).Gap(10).AlignItems(ui.Start).Padding(12, 14, 12, 14).Radius(tk.BorderRadiusLG).Background(tk.FillQuaternary).Children(func() {
				ui.Icon(c, lucide.ShieldCheck()).FontSize(16).TextColor(tk.TextSecondary).Margin(2, 0, 0, 0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
					ui.Text(c, l10n.T("为什么需要这些权限")).FontSize(13).FontWeight(600).TextColor(tk.TextSecondary)
					for i, s := range []string{
						l10n.T("网络扩展：让 Trafend 看到哪个应用连向哪里。"),
						l10n.T("过滤网络内容：按你的选择放行或拦截连接。"),
						l10n.T("代理配置（DNS）：拦截广告、追踪和恶意网站。"),
						l10n.T("一切都在这台电脑上完成，连接记录不会离开它。"),
					} {
						ui.Text(c.Key(i), s).FontSize(12).LineHeight(1.5).TextColor(tk.TextTertiary)
					}
				})
			})
		})
	})
}

// sysextSetupFooter: 开始设置 or 重试, and a quiet way to the overview,
// where the banner still offers to turn protection on.
func (st *state) sysextSetupFooter(c *ui.Context) {
	busy := st.r.sysextStep != "" || st.setup.resume
	ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
		if st.r.sysextStep == "done" {
			if action.Button(c, l10n.T("进入 Trafend"), action.ButtonProps{Variant: action.Primary, Size: theme.Large}).Clicked() {
				st.enterExtension()
			}
			return
		}
		if !busy {
			label := l10n.T("重试")
			if st.r.sysextErr == "" {
				label = l10n.T("开始设置")
			}
			// after a restart of the Mac, the next launch continues by itself
			if !st.setup.reboot && action.Button(c, label, action.ButtonProps{Variant: action.Primary, Size: theme.Large}).Clicked() {
				st.enableSysext()
			}
		} else if st.r.sysextStep == "restarting" || st.r.sysextStep == "waiting" || st.setup.resume {
			return
		}
		if action.Button(c, l10n.T("先进入 Trafend，稍后在概览页完成"), action.ButtonProps{Variant: action.Link}).Margin(0, 0, 0, -8).Clicked() {
			st.skipSysext()
		}
	})
}

// learnChoices: how long apps already on the computer are allowed
// without asking (首日少打扰 on or off on the welcome page). How new apps
// are treated is the protection preset's, not this.
var learnChoices = []struct{ minutes int }{{24 * 60}, {0}}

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
