package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// AI 助手：Claude Code、Codex 这类 agent 每跑一次，它和它拉起来的所有程序
// （node、git、curl…）连了哪里，按“模型接口 / 软件源 / 代码托管 / 它自己的服务 /
// 其他”归好类。其他里的值得看一眼。

// places in display order: the ones worth a look first.
var agentPlaces = []struct{ key, label, hint string }{
	{"other", "其他地方", "不是模型接口、软件源或代码托管，值得看一眼"},
	{"model", "模型接口", "它和 AI 模型对话的地方"},
	{"registry", "软件源", "下载依赖和工具"},
	{"code", "代码托管", "GitHub、GitLab、Gitee 这类"},
	{"own", "它自己的服务", "登录、更新、统计"},
}

func (st *state) loadAgents() {
	rng := "today"
	if st.agRange == 1 {
		rng = "7d"
	}
	call(st, apitypes.MAgentSessions, map[string]string{"range": rng}, func(s []apitypes.AgentSession) {
		st.r.agents = s
		if len(s) > 0 {
			st.r.agentsSeen = true
		}
	})
}

// checkAgents finds out whether any agent ran this week: the page shows
// in the sidebar only then.
func (st *state) checkAgents() {
	call(st, apitypes.MAgentSessions, map[string]string{"range": "7d"}, func(s []apitypes.AgentSession) {
		st.r.agentsSeen = len(s) > 0
	})
}

func (st *state) agentsPage(c *ui.Context, tk *theme.Tokens) {
	page(c, 760, 32, func() {
		ui.Column(c).Gap(4).Children(func() {
			ui.Text(c, "AI 助手干了什么").FontSize(22).FontWeight(600)
			ui.Text(c, "Claude Code、Codex 这类 AI 助手每跑一次，它和它拉起来的程序（node、git、curl…）连过的地方都在这里。"+
				"连模型接口、下依赖、拉代码都正常；「其他地方」值得看一眼，比如它有没有把东西发到陌生网站。").
				FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
		})
		ss := st.r.agents
		if len(ss) == 0 {
			ui.Box(c).Height(24)
			text := "今天还没有 AI 助手联网"
			if st.agRange == 1 {
				text = "最近 7 天没有 AI 助手联网"
			}
			emptyState(c, text, "Trafend 认得 Claude Code、Codex、Gemini CLI、Cursor、Qwen Code、OpenCode 等")
			return
		}
		ui.Column(c).Margin(24, 0, 0, 0).Gap(12).Children(func() {
			for _, s := range ss {
				st.agentSession(c.Key(s.ID), tk, s)
			}
		})
	})
}

// agentSession is one run: who, when, how many places, a bar by kind of
// place, and the places when opened.
func (st *state) agentSession(c *ui.Context, tk *theme.Tokens, s apitypes.AgentSession) {
	open := st.agOpen[s.ID]
	counts := map[string]int{}
	for _, p := range s.Places {
		counts[p.Place]++
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(14, 18).Gap(10).Children(func() {
		head := ui.ButtonBase(c.Key("head")).Label(s.Name).Row().Gap(12).AlignItems(ui.Center).Cursor(ui.CursorPointer)
		head.Children(func() {
			ui.Row(c).Size(36, 36).Radius(8).Background(tk.FillTertiary).Center().Shrink(0).Children(func() {
				ui.Icon(c, lucide.Bot()).FontSize(20).TextColor(tk.Text)
			})
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, s.Name).FontSize(15).FontWeight(600)
					ui.Text(c, sessionWhen(s)).FontSize(12).TextColor(tk.TextTertiary)
				})
				line := fmt.Sprintf("连了 %d 个地方 · %s 次连接", len(s.Places), num(s.Conns))
				if s.BytesOut > 0 {
					line += " · 上传 " + humanBytes(s.BytesOut)
				}
				ui.Text(c, line).FontSize(12).TextColor(tk.TextSecondary).SingleLine()
			})
			if s.Other > 0 {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Shrink(0).Children(func() {
					riskDot(c, tk, "notice")
					ui.Text(c, fmt.Sprintf("%d 个其他地方", s.Other)).FontSize(13)
				})
			} else {
				ui.Text(c, "都在常见范围").FontSize(13).TextColor(tk.TextTertiary).Shrink(0)
			}
			icon := lucide.ChevronDown()
			if open {
				icon = lucide.ChevronUp()
			}
			ui.Icon(c, icon).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
		})
		if head.Clicked() {
			if st.agOpen == nil {
				st.agOpen = map[string]bool{}
			}
			st.agOpen[s.ID] = !open
		}
		// the split by kind of place: other darkest
		shades := map[string]ui.Color{"other": tk.Text, "model": tk.Text.Alpha(0.45), "registry": tk.Text.Alpha(0.3),
			"code": tk.Text.Alpha(0.2), "own": tk.Text.Alpha(0.12)}
		ui.Row(c).Height(6).Radius(3).Clip().Gap(2).Children(func() {
			for _, g := range agentPlaces {
				if n := counts[g.key]; n > 0 {
					ui.Box(c.Key("bar" + g.key)).Grow(float32(n)).Basis(0).MinWidth(3).Height(6).Background(shades[g.key]).
						Tooltip(fmt.Sprintf("%s：%d 个", g.label, n))
				}
			}
		})
		ui.Row(c).Gap(14).Wrap().Children(func() {
			for _, g := range agentPlaces {
				if n := counts[g.key]; n > 0 {
					ui.Row(c.Key("legend" + g.key)).Gap(5).AlignItems(ui.Center).Children(func() {
						ui.Box(c).Size(8, 8).Radius(2).Background(shades[g.key])
						ui.Text(c, fmt.Sprintf("%s %d", g.label, n)).FontSize(12).TextColor(tk.TextSecondary)
					})
				}
			}
		})
		if !open {
			return
		}
		for _, g := range agentPlaces {
			var ps []apitypes.AgentPlace
			for _, p := range s.Places {
				if p.Place == g.key {
					ps = append(ps, p)
				}
			}
			if len(ps) == 0 {
				continue
			}
			ui.Column(c.Key("g"+g.key)).Margin(6, 0, 0, 0).Gap(2).Children(func() {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
					ui.Text(c, g.label).FontSize(12).FontWeight(600).TextColor(tk.TextSecondary)
					ui.Text(c, g.hint).FontSize(12).TextColor(tk.TextQuaternary)
				})
				for _, p := range ps {
					desc := fmt.Sprintf("%s 次", num(p.Conns))
					if p.BytesOut > 0 {
						desc += " · 上传 " + humanBytes(p.BytesOut)
					}
					if p.Blocked > 0 {
						desc += fmt.Sprintf(" · 拦下 %d 次", p.Blocked)
					}
					progs := joinShort(p.Programs, 3)
					item(c.Key(p.Dest), tk, blockedIcon(c, tk, p.Blocked == p.Conns), plain(p.Dest), progs+" · "+desc,
						func() { small(c, tk, clock(p.First)) },
						func() {
							q := allLogs()
							q.session, q.sessionName, q.domain, q.rng = s.ID, s.Name+" "+s.Started.Format("15:04"), p.Dest, "7d"
							st.openLog(q)
						})
				}
			})
		}
		ui.Row(c).Margin(4, 0, 0, 0).Gap(8).Children(func() {
			if action.Button(c, "看这次的全部记录", action.ButtonProps{Size: theme.Small}).Clicked() {
				q := allLogs()
				q.session, q.sessionName, q.rng = s.ID, s.Name+" "+s.Started.Format("15:04"), "7d"
				st.openLog(q)
			}
			if len(s.Programs) > 0 {
				ui.Text(c, "联网的程序："+joinShort(s.Programs, 6)).FontSize(12).TextColor(tk.TextTertiary).AlignSelf(ui.Center)
			}
		})
	})
}

// sessionWhen is when a session ran: 10:32 开始 · 25 分钟.
func sessionWhen(s apitypes.AgentSession) string {
	start := clock(s.Started)
	if time.Since(s.Started) >= time.Hour {
		start = s.Started.Format("15:04")
		if s.Started.YearDay() != time.Now().YearDay() {
			start = fmt.Sprintf("%d 月 %d 日 %s", s.Started.Month(), s.Started.Day(), start)
		}
	}
	began := start + " 开始"
	if start == "刚刚" || strings.HasSuffix(start, "前") {
		began = start + "开始"
	}
	d := s.Last.Sub(s.Started)
	switch {
	case time.Since(s.Last) < 2*time.Minute:
		return began + " · 还在运行"
	case d < time.Minute:
		return start
	case d < time.Hour:
		return fmt.Sprintf("%s · %d 分钟", began, int(d.Minutes()))
	}
	return fmt.Sprintf("%s · %d 小时 %d 分钟", began, int(d.Hours()), int(d.Minutes())%60)
}
