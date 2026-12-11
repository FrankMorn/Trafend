package main

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// AI 工具：Claude Code、Codex 这类 agent 每跑一次，它和它拉起来的所有程序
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
	ss := st.r.agents
	page(c, 760, 32, func() {
		ui.Column(c).Gap(6).Children(func() {
			ui.Text(c, "AI 工具都连了哪里").FontSize(22).FontWeight(600)
			ui.Text(c, "你电脑上的 Claude Code、Codex、Cursor 这类 AI 编程工具，和它们启动的程序（node、git、curl…）连过哪里。").
				FontSize(13).TextColor(tk.TextTertiary)
			if len(ss) > 0 {
				st.agentsVerdict(c, tk, ss)
			}
		})
		if len(ss) == 0 {
			ui.Box(c).Height(24)
			text := "今天还没有 AI 工具联网"
			if st.agRange == 1 {
				text = "最近 7 天没有 AI 工具联网"
			}
			emptyState(c, text, "Trafend 认得 Claude Code、Codex、Gemini CLI、Cursor、Qwen Code、OpenCode 等。"+
				"它们和它们拉起来的程序（node、git、curl…）连过哪里，会在这里分门别类列出来")
			return
		}
		ui.Column(c).Margin(24, 0, 0, 0).Gap(32).Children(func() {
			st.agentsTimeline(c, tk, ss)
			st.agentsOther(c, tk, ss)
			st.agentsModels(c, tk, ss)
			st.agentsList(c, tk, ss)
		})
	})
}

// agentRuns counts runs per agent, in order of first appearance.
func agentRuns(ss []apitypes.AgentSession) (names []string, runs map[string]int) {
	runs = map[string]int{}
	for i := len(ss) - 1; i >= 0; i-- { // oldest first
		if runs[ss[i].Name] == 0 {
			names = append(names, ss[i].Name)
		}
		runs[ss[i].Name]++
	}
	return names, runs
}

// agentsVerdict is the page in one line: who ran how often, and whether
// anything is worth a look.
func (st *state) agentsVerdict(c *ui.Context, tk *theme.Tokens, ss []apitypes.AgentSession) {
	names, runs := agentRuns(ss)
	var parts []string
	for _, n := range names {
		parts = append(parts, fmt.Sprintf("%s %d 次", n, runs[n]))
	}
	when := "今天"
	if st.agRange == 1 {
		when = "最近 7 天"
	}
	other := 0
	for _, s := range ss {
		other += s.Other
	}
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		if other > 0 {
			riskDot(c, tk, "notice")
			ui.Text(c, fmt.Sprintf("%s跑了 %s，有 %d 个其他地方值得看一眼", when, strings.Join(parts, "、"), other)).FontSize(14)
		} else {
			ui.Icon(c, lucide.CircleCheck()).FontSize(16).TextColor(tk.Success)
			ui.Text(c, fmt.Sprintf("%s跑了 %s，都只连了模型接口、软件源、代码托管这些常见的地方", when, strings.Join(parts, "、"))).FontSize(14)
		}
	})
}

// agentsTimeline is one lane per agent across the day (or the week), a
// bar per run: dark when it went somewhere outside the usual.
func (st *state) agentsTimeline(c *ui.Context, tk *theme.Tokens, ss []apitypes.AgentSession) {
	now := time.Now()
	from := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	span := 24 * time.Hour
	if st.agRange == 1 {
		from, span = from.AddDate(0, 0, -6), 7*24*time.Hour
	}
	names, _ := agentRuns(ss)
	ui.Column(c).Gap(10).Children(func() {
		section(c, tk, "时间线", "", func() {
			ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
				for _, l := range []struct {
					col   ui.Color
					label string
				}{{tk.Text.Alpha(0.3), "只连常见的地方"}, {tk.Text, "连过其他地方"}} {
					ui.Row(c.Key(l.label)).Gap(5).AlignItems(ui.Center).Children(func() {
						ui.Box(c).Size(10, 6).Radius(2).Background(l.col)
						ui.Text(c, l.label).FontSize(12).TextColor(tk.TextTertiary)
					})
				}
			})
		})
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(14, 16).Gap(10).Children(func() {
			for _, name := range names {
				var runs []apitypes.AgentSession
				for _, s := range ss {
					if s.Name == name {
						runs = append(runs, s)
					}
				}
				slices.SortFunc(runs, func(a, b apitypes.AgentSession) int { return a.Started.Compare(b.Started) })
				ui.Row(c.Key("lane" + name)).Gap(12).AlignItems(ui.Center).Children(func() {
					ui.Text(c, name).FontSize(12).TextColor(tk.TextSecondary).Width(92).Shrink(0).SingleLine()
					// gaps and bars as flex shares of the span
					ui.Row(c).Grow(1).Basis(0).Height(14).Radius(3).Background(tk.FillTertiary).AlignItems(ui.Center).Children(func() {
						at := from
						for _, s := range runs {
							start, end := s.Started, s.Last
							if least := s.Started.Add(span / 400); end.Before(least) {
								end = least // a short run still shows
							}
							if start.Before(at) {
								start = at
							}
							if !end.After(start) {
								continue
							}
							if gap := start.Sub(at); gap > 0 {
								ui.Box(c.Key("gap" + s.ID)).Grow(float32(gap)).Basis(0)
							}
							col := tk.Text.Alpha(0.3)
							if s.Other > 0 {
								col = tk.Text
							}
							b := ui.Box(c.Key("run" + s.ID)).Grow(float32(end.Sub(start))).Basis(0).MinWidth(4).Height(10).Radius(2).
								Background(col).Cursor(ui.CursorPointer).
								Tooltip(strings.TrimPrefix(fmt.Sprintf("%s · %s · %d 个地方", runWhere(s), sessionWhen(s), len(s.Places)), " · "))
							if b.Hovered() {
								b.Opacity(0.7)
							}
							if b.Clicked() {
								st.agOpen = map[string]bool{s.ID: true}
							}
							at = end
						}
						if rest := from.Add(span).Sub(at); rest > 0 {
							ui.Box(c.Key("rest")).Grow(float32(rest)).Basis(0)
						}
					})
				})
			}
			// the axis
			ui.Row(c).Gap(12).Children(func() {
				ui.Box(c).Width(92).Shrink(0)
				ui.Row(c).Grow(1).Basis(0).Children(func() {
					var ticks []string
					if st.agRange == 1 {
						for d := range 7 {
							day := from.AddDate(0, 0, d)
							ticks = append(ticks, fmt.Sprintf("%d/%d", day.Month(), day.Day()))
						}
					} else {
						ticks = []string{"0 点", "6 点", "12 点", "18 点"}
					}
					for _, tick := range ticks {
						ui.Text(c.Key("tick"+tick), tick).FontSize(11).TextColor(tk.TextQuaternary).Grow(1).Basis(0)
					}
				})
			})
		})
	})
}

// agentsOther gathers the places outside the usual from every run: the
// part worth reading.
func (st *state) agentsOther(c *ui.Context, tk *theme.Tokens, ss []apitypes.AgentSession) {
	type hit struct {
		s apitypes.AgentSession
		p apitypes.AgentPlace
	}
	var hits []hit
	for _, s := range ss {
		for _, p := range s.Places {
			if p.Place == "other" {
				hits = append(hits, hit{s, p})
			}
		}
	}
	if len(hits) == 0 {
		return
	}
	slices.SortFunc(hits, func(a, b hit) int { return b.p.First.Compare(a.p.First) })
	ui.Column(c).Gap(8).Children(func() {
		section(c, tk, "值得看一眼", fmt.Sprint(len(hits)), nil)
		ui.Text(c, "不是模型接口、软件源、代码托管，也不是工具自己的服务。多半是它查资料、调用工具时去的；"+
			"认不出来，或者上传不少，就点开看看是哪个程序、发了多少。").FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, h := range hits {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				row := ui.ButtonBase(c.Key("other"+h.s.ID+h.p.Dest)).Label(h.p.Dest).Row().Padding(10, 16).Gap(12).AlignItems(ui.Center).Cursor(ui.CursorPointer)
				row.Children(func() {
					riskDot(c, tk, "notice")
					ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
						ui.Text(c, h.p.Dest).FontSize(14).SingleLine()
						who := h.s.Name
						if p := projectName(h.s.Dir); p != "" {
							who += " · 在 " + p
						}
						ui.Text(c, fmt.Sprintf("%s · %s · %s", who, joinShort(h.p.Programs, 2), clock(h.p.First))).
							FontSize(12).TextColor(tk.TextTertiary).SingleLine()
					})
					up := "上传 " + humanBytes(h.p.BytesOut)
					if h.p.BytesOut == 0 {
						up = fmt.Sprintf("%d 次", h.p.Conns)
					}
					ui.Text(c, up).FontSize(12).FontFeatures("tnum").TextColor(tk.TextSecondary).Shrink(0)
					ui.Icon(c, lucide.ChevronRight()).FontSize(14).TextColor(tk.TextQuaternary).Shrink(0)
				})
				if row.Hovered() {
					row.Background(tk.FillQuaternary)
				}
				if row.Clicked() {
					q := allLogs()
					q.session, q.sessionName, q.domain, q.rng = h.s.ID, h.s.Name+" "+h.s.Started.Format("15:04"), h.p.Dest, "7d"
					st.openLog(q)
				}
			}
		})
	})
}

// agentsModels is where each agent's model traffic actually went: the
// check that a relay set in cc-switch is the only place it talks to.
func (st *state) agentsModels(c *ui.Context, tk *theme.Tokens, ss []apitypes.AgentSession) {
	type host struct {
		name  string
		conns int
		up    int64
	}
	names, _ := agentRuns(ss)
	per := map[string][]host{}
	for _, s := range ss {
		for _, p := range s.Places {
			if p.Place != "model" {
				continue
			}
			hs := per[s.Name]
			i := slices.IndexFunc(hs, func(h host) bool { return h.name == p.Dest })
			if i < 0 {
				hs = append(hs, host{name: p.Dest})
				i = len(hs) - 1
			}
			hs[i].conns += p.Conns
			hs[i].up += p.BytesOut
			per[s.Name] = hs
		}
	}
	if len(per) == 0 {
		return
	}
	shades := []ui.Color{tk.Text, tk.Text.Alpha(0.5), tk.Text.Alpha(0.3), tk.Text.Alpha(0.18)}
	ui.Column(c).Gap(8).Children(func() {
		section(c, tk, "模型流量去了哪", "", nil)
		ui.Text(c, "每个工具和哪个模型接口对话。用 cc-switch 这类工具切换了服务商或中转，可以在这里核对它是不是真的只连了那一家。").
			FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(14, 16).Gap(14).Children(func() {
			for _, name := range names {
				hs := per[name]
				if len(hs) == 0 {
					continue
				}
				slices.SortFunc(hs, func(a, b host) int { return b.conns - a.conns })
				total, up := 0, int64(0)
				for _, h := range hs {
					total += h.conns
					up += h.up
				}
				ui.Column(c.Key("m" + name)).Gap(6).Children(func() {
					ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
						ui.Text(c, name).FontSize(13).FontWeight(600)
						ui.Box(c).Grow(1)
						line := num(total) + " 次"
						if up > 0 {
							line += " · 上传 " + humanBytes(up)
						}
						ui.Text(c, line).FontSize(12).TextColor(tk.TextTertiary)
					})
					ui.Row(c).Height(6).Radius(3).Clip().Gap(2).Children(func() {
						for i, h := range hs {
							ui.Box(c.Key("mb" + h.name)).Grow(float32(h.conns)).Basis(0).MinWidth(3).Height(6).Background(shades[min(i, len(shades)-1)])
						}
					})
					ui.Row(c).Gap(14).Wrap().Children(func() {
						for i, h := range hs {
							ui.Row(c.Key("ml" + h.name)).Gap(5).AlignItems(ui.Center).Children(func() {
								ui.Box(c).Size(8, 8).Radius(2).Background(shades[min(i, len(shades)-1)])
								ui.Text(c, fmt.Sprintf("%s %d%%", h.name, h.conns*100/max(total, 1))).FontSize(12).TextColor(tk.TextSecondary)
							})
						}
					})
				})
			}
		})
	})
}

// agentsList is every run, one line each; a run opens into its places.
func (st *state) agentsList(c *ui.Context, tk *theme.Tokens, ss []apitypes.AgentSession) {
	// runs that barely did anything (a version check, a tool calling the
	// agent for one answer) fold into one line
	var main, brief []apitypes.AgentSession
	for _, s := range ss {
		if briefRun(s) {
			brief = append(brief, s)
		} else {
			main = append(main, s)
		}
	}
	ui.Column(c).Gap(8).Children(func() {
		section(c, tk, "每次运行", fmt.Sprint(len(ss)), nil)
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, s := range main {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				st.agentRun(c.Key(s.ID), tk, s)
			}
			if len(brief) == 0 {
				return
			}
			if len(main) > 0 {
				ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
			}
			open := st.agOpen["brief"]
			row := ui.ButtonBase(c.Key("brief")).Label("很短的运行").Row().Padding(10, 16).Gap(12).AlignItems(ui.Center).Cursor(ui.CursorPointer)
			row.Children(func() {
				ui.Icon(c, lucide.Ellipsis()).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
					ui.Text(c, fmt.Sprintf("另有 %d 次很短的运行", len(brief))).FontSize(14).TextColor(tk.TextSecondary)
					ui.Text(c, "各连了一两次，没去常见范围以外的地方。多半是别的程序调用它回答一句话，或检查版本").
						FontSize(12).TextColor(tk.TextTertiary).SingleLine()
				})
				icon := lucide.ChevronDown()
				if open {
					icon = lucide.ChevronUp()
				}
				ui.Icon(c, icon).FontSize(14).TextColor(tk.TextQuaternary).Shrink(0)
			})
			if row.Hovered() {
				row.Background(tk.FillQuaternary)
			}
			if row.Clicked() {
				if st.agOpen == nil {
					st.agOpen = map[string]bool{}
				}
				st.agOpen["brief"] = !open
			}
			if open {
				for _, s := range brief {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
					st.agentRun(c.Key(s.ID), tk, s)
				}
			}
		})
	})
}

// briefRun is a run that connected once or twice, briefly, to the usual
// places only.
func briefRun(s apitypes.AgentSession) bool {
	return s.Conns <= 2 && s.Other == 0 && s.Last.Sub(s.Started) < 2*time.Minute && time.Since(s.Last) > 2*time.Minute
}

// projectName is the last folder of an agent's working folder.
func projectName(dir string) string {
	d := strings.TrimRight(strings.ReplaceAll(dir, "\\", "/"), "/")
	if i := strings.LastIndex(d, "/"); i >= 0 {
		d = d[i+1:]
	}
	if d == "" || strings.HasSuffix(d, ":") {
		return ""
	}
	return d
}

// viaLabel names the program that started an agent.
func viaLabel(via string) string {
	switch strings.ToLower(via) {
	case "":
		return ""
	case "windowsterminal":
		return "Windows Terminal"
	case "code", "code - insiders":
		return "VS Code"
	case "powershell", "pwsh":
		return "PowerShell"
	case "cmd":
		return "命令提示符"
	case "terminal":
		return "终端"
	case "iterm2":
		return "iTerm"
	case "explorer", "finder":
		return ""
	}
	return via
}

// fromVia is 从 VS Code 启动, or 从终端启动 for a Chinese name.
func fromVia(v string) string {
	for _, r := range v {
		if r > 0x2E80 {
			return "从" + v + "启动"
		}
	}
	return "从 " + v + " 启动"
}

// runWhere is where a run worked and what started it: 在 Trafend · 从 VS Code 启动.
func runWhere(s apitypes.AgentSession) string {
	var parts []string
	if p := projectName(s.Dir); p != "" {
		parts = append(parts, "在 "+p)
	}
	if v := viaLabel(s.Via); v != "" {
		parts = append(parts, fromVia(v))
	}
	return strings.Join(parts, " · ")
}

func (st *state) agentRun(c *ui.Context, tk *theme.Tokens, s apitypes.AgentSession) {
	open := st.agOpen[s.ID]
	ui.Column(c).Children(func() {
		head := ui.ButtonBase(c.Key("head")).Label(s.Name+" "+sessionWhen(s)).Row().Padding(10, 16).Gap(12).AlignItems(ui.Center).Cursor(ui.CursorPointer)
		head.Children(func() {
			ui.Icon(c, lucide.SquareTerminal()).FontSize(16).TextColor(tk.TextSecondary).Shrink(0)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, s.Name).FontSize(14).FontWeight(500).Shrink(0)
					if p := projectName(s.Dir); p != "" {
						ui.Row(c).Height(20).PaddingX(6).Radius(5).Background(tk.FillTertiary).Center().Shrink(1).MinWidth(0).
							Tooltip(s.Dir).Children(func() {
							ui.Icon(c, lucide.Folder()).FontSize(12).TextColor(tk.TextSecondary).Margin(0, 4, 0, 0)
							ui.Text(c, p).FontSize(12).TextColor(tk.TextSecondary).SingleLine()
						})
					}
					ui.Text(c, sessionWhen(s)).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
				})
				line := fmt.Sprintf("%d 个地方 · %s 次连接", len(s.Places), num(s.Conns))
				if v := viaLabel(s.Via); v != "" {
					line = fromVia(v) + " · " + line
				}
				if s.BytesOut > 0 {
					line += " · 上传 " + humanBytes(s.BytesOut)
				}
				ui.Text(c, line).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
			})
			if s.Other > 0 {
				ui.Row(c).Gap(6).AlignItems(ui.Center).Shrink(0).Children(func() {
					riskDot(c, tk, "notice")
					ui.Text(c, fmt.Sprintf("%d 个其他地方", s.Other)).FontSize(12)
				})
			}
			icon := lucide.ChevronDown()
			if open {
				icon = lucide.ChevronUp()
			}
			ui.Icon(c, icon).FontSize(14).TextColor(tk.TextQuaternary).Shrink(0)
		})
		if head.Hovered() {
			head.Background(tk.FillQuaternary)
		}
		if head.Clicked() {
			if st.agOpen == nil {
				st.agOpen = map[string]bool{}
			}
			st.agOpen[s.ID] = !open
		}
		if open {
			ui.Column(c).Padding(0, 16, 12, 44).Gap(6).Children(func() { st.agentRunPlaces(c, tk, s) })
		}
	})
}

// agentRunPlaces is a run's places by kind, the other ones first.
func (st *state) agentRunPlaces(c *ui.Context, tk *theme.Tokens, s apitypes.AgentSession) {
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
		ui.Column(c.Key("g" + g.key)).Gap(2).Children(func() {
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
				item(c.Key(p.Dest), tk, blockedIcon(c, tk, p.Blocked == p.Conns), plain(p.Dest), joinShort(p.Programs, 3)+" · "+desc,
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
