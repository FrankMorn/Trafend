package main

import (
	"embed"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// 智能体网控：Claude Code、Codex 这类编程智能体把代码和对话发给了谁，
// 它们自己往哪上报，还有它们拉起来的程序（curl、node…）有没有去不认识的地方。
// 平常一屏看完；有事时顶上出提醒。

//go:embed agentlogos/*.svg
var agentLogoFS embed.FS

var (
	agentLogoMu sync.Mutex
	agentLogos  = map[string]*ui.SVG{}
)

// agentLogo is the agent's mark (Lobe Icons, MIT), or nil when there is
// none for it.
func agentLogo(kind string) *ui.SVG {
	agentLogoMu.Lock()
	defer agentLogoMu.Unlock()
	if svg, ok := agentLogos[kind]; ok {
		return svg
	}
	var svg *ui.SVG
	if b, err := agentLogoFS.ReadFile("agentlogos/" + kind + ".svg"); err == nil {
		svg, _ = ui.ParseSVG(b)
	}
	agentLogos[kind] = svg
	return svg
}

// agentMark draws the agent's logo in a 28 tile, a terminal when it has none.
func agentMark(c *ui.Context, tk *theme.Tokens, kind string) {
	icon := agentLogo(kind)
	if icon == nil {
		icon = lucide.SquareTerminal()
	}
	ui.Row(c).Size(28, 28).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
		ui.Icon(c, icon).FontSize(16).TextColor(tk.Text)
	})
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

// agentDest is one place one agent went, summed over its runs.
type agentDest struct {
	kind, name string // the agent
	apitypes.AgentPlace
	projects []string // project folders it was used in
	callers  []string // programs that ran the agent in the background
}

func (d agentDest) key(prefix string) string { return prefix + "|" + d.kind + "|" + d.Dest }

// agentView is the page's data: the sessions folded by agent and place.
type agentView struct {
	models, reports, others []agentDest
	projects                []agentProject
	callers                 []agentCaller
	loose                   int // runs with no folder (before folders were recorded)
}

type agentProject struct {
	dir, via    string
	runs        int // > 0: that many throwaway folders of one name (claude-run-123…), as one row
	kinds       []string
	names       []string
	first, last time.Time
	conns       int
}

type agentCaller struct {
	via, kind, name string
	runs            int
	last            time.Time
}

func buildAgentView(ss []apitypes.AgentSession) agentView {
	var v agentView
	dests := map[string]*agentDest{}
	var order []string
	projects := map[string]*agentProject{}
	callers := map[string]*agentCaller{}
	for i := len(ss) - 1; i >= 0; i-- { // oldest first
		s := ss[i]
		proj, caller := "", ""
		switch {
		case projectDir(s.Dir):
			proj = s.Dir
		case s.Via != "":
			caller = s.Via
		default:
			v.loose++
		}
		if proj != "" {
			p := projects[proj]
			if p == nil {
				p = &agentProject{dir: proj, via: s.Via, first: s.Started}
				projects[proj] = p
			}
			if !slices.Contains(p.kinds, s.Agent) {
				p.kinds = append(p.kinds, s.Agent)
				p.names = append(p.names, s.Name)
			}
			p.conns += s.Conns
			if s.Last.After(p.last) {
				p.last = s.Last
			}
		}
		if caller != "" {
			k := caller + "|" + s.Agent
			cl := callers[k]
			if cl == nil {
				cl = &agentCaller{via: caller, kind: s.Agent, name: s.Name}
				callers[k] = cl
			}
			cl.runs++
			if s.Last.After(cl.last) {
				cl.last = s.Last
			}
		}
		for _, p := range s.Places {
			if p.Place != "model" && p.Place != "report" && p.Place != "other" {
				continue
			}
			k := p.Place + "|" + s.Agent + "|" + p.Dest
			d := dests[k]
			if d == nil {
				d = &agentDest{kind: s.Agent, name: s.Name, AgentPlace: apitypes.AgentPlace{
					Dest: p.Dest, Place: p.Place, Vendor: p.Vendor, AppID: p.AppID, First: p.First}}
				dests[k] = d
				order = append(order, k)
			}
			d.Conns += p.Conns
			d.Blocked += p.Blocked
			d.BytesIn += p.BytesIn
			d.BytesOut += p.BytesOut
			for _, prog := range p.Programs {
				if !slices.Contains(d.Programs, prog) {
					d.Programs = append(d.Programs, prog)
				}
			}
			if p.First.After(d.First) {
				d.First = p.First // the latest visit
			}
			if d.AppID == "" {
				d.AppID = p.AppID
			}
			if proj != "" && !slices.Contains(d.projects, projectName(proj)) {
				d.projects = append(d.projects, projectName(proj))
			}
			if caller != "" && !slices.Contains(d.callers, viaName(caller)) {
				d.callers = append(d.callers, viaName(caller))
			}
		}
	}
	for _, k := range order {
		d := *dests[k]
		switch d.Place {
		case "model":
			v.models = append(v.models, d)
		case "report":
			v.reports = append(v.reports, d)
		default:
			v.others = append(v.others, d)
		}
	}
	busiest := func(a, b agentDest) int { return b.Conns - a.Conns }
	slices.SortStableFunc(v.models, busiest)
	slices.SortStableFunc(v.reports, busiest)
	slices.SortStableFunc(v.others, func(a, b agentDest) int { return b.First.Compare(a.First) })
	for _, p := range projects {
		v.projects = append(v.projects, *p)
	}
	v.projects = groupRuns(v.projects)
	slices.SortFunc(v.projects, func(a, b agentProject) int { return b.last.Compare(a.last) })
	for _, cl := range callers {
		v.callers = append(v.callers, *cl)
	}
	slices.SortFunc(v.callers, func(a, b agentCaller) int { return b.last.Compare(a.last) })
	return v
}

// agentAlert is one thing worth a word: a third-party model API, or the
// places outside the usual one program went to (one card, however many).
type agentAlertItem struct {
	place string // model / other
	dests []agentDest
}

// agentAlerts are the things worth a word until the user says they are fine.
func (st *state) agentAlerts(v agentView) []agentAlertItem {
	var out []agentAlertItem
	for _, d := range v.models {
		if d.Vendor == "third" && !slices.Contains(st.prefs.AgentOK, d.key("model")) {
			out = append(out, agentAlertItem{"model", []agentDest{d}})
		}
	}
	byProg := map[string]int{}
	for _, d := range v.others {
		if slices.Contains(st.prefs.AgentOK, d.key("other")) {
			continue
		}
		k := d.kind + "|" + joinShort(d.Programs, 1)
		if i, ok := byProg[k]; ok {
			out[i].dests = append(out[i].dests, d)
			continue
		}
		byProg[k] = len(out)
		out = append(out, agentAlertItem{"other", []agentDest{d}})
	}
	return out
}

func (st *state) agentOK(key string) {
	if !slices.Contains(st.prefs.AgentOK, key) {
		st.prefs.AgentOK = append(st.prefs.AgentOK, key)
		st.savePrefs()
	}
}

func (st *state) agentsPage(c *ui.Context, tk *theme.Tokens) {
	ss := st.r.agents
	v := buildAgentView(ss)
	alerts := st.agentAlerts(v)
	page(c, 760, 32, func() {
		ui.Text(c, "智能体都连了哪里").FontSize(22).LineHeight(1.4).LetterSpacing(-0.22).FontWeight(600)
		when := "今天"
		if st.agRange == 1 {
			when = "最近 7 天"
		}
		if len(ss) == 0 {
			ui.Text(c, "Claude Code、Codex 这类编程智能体，和它们启动的程序，把东西发去了哪里。").
				FontSize(14).TextColor(tk.TextTertiary).Margin(4, 0, 24, 0)
			emptyState(c, when+"没有用过编程智能体", "Trafend 认得 Claude Code、Codex、Gemini CLI、Cursor、Qwen Code、OpenCode 等。"+
				"用过之后，它们把代码发给了谁、自己往哪上报，会在这里列出来")
			return
		}
		ui.Text(c, st.agentsVerdict(v, alerts)).FontSize(14).TextColor(tk.TextTertiary).Margin(4, 0, 24, 0)
		ui.Column(c).Gap(32).Children(func() {
			if len(alerts) > 0 {
				ui.Column(c).Gap(10).Children(func() {
					for _, a := range alerts {
						st.agentAlertCard(c.Key(a.place+a.dests[0].key(a.place)), tk, a)
					}
				})
			}
			st.agentModels(c, tk, v)
			st.agentReports(c, tk, v)
			st.agentWhere(c, tk, v)
		})
	})
}

func (st *state) agentsVerdict(v agentView, alerts []agentAlertItem) string {
	if len(alerts) > 0 {
		return fmt.Sprintf("有 %d 项活动需要确认", len(alerts))
	}
	third := false
	for _, d := range v.models {
		third = third || d.Vendor == "third"
	}
	switch {
	case len(v.models) == 0:
		return "都正常：没有去不认识的地方"
	case third:
		return "都正常：代码只发给了你认可的模型接口，没去别的地方"
	}
	return "都正常：代码只发给了官方模型接口，没去别的地方"
}

// agentAlertCard is one thing worth a word, with the two answers.
func (st *state) agentAlertCard(c *ui.Context, tk *theme.Tokens, a agentAlertItem) {
	d := a.dests[0]
	var title, desc, ok string
	if a.place == "model" {
		title = fmt.Sprintf("%s 在用第三方模型接口：%s", d.name, d.Dest)
		desc = "你的代码和对话正发给它，不是官方接口。是你或 cc-switch 设的中转就不用管；不认识的话，查一下智能体的配置。"
		ok = "认识，是我设的"
	} else {
		prog := joinShort(d.Programs, 1)
		var up int64
		var hosts []string
		for _, x := range a.dests {
			up += x.BytesOut
			hosts = append(hosts, x.Dest)
		}
		if len(a.dests) == 1 {
			title = fmt.Sprintf("%s 连了 %s", prog, d.Dest)
			if up >= 64<<10 {
				title = fmt.Sprintf("%s 往 %s 上传了 %s", prog, d.Dest, humanBytes(up))
			}
		} else {
			title = fmt.Sprintf("%s 连了 %d 个不常见的地方", prog, len(a.dests))
			if up >= 64<<10 {
				title += "，上传了 " + humanBytes(up)
			}
		}
		where := ""
		if len(d.projects) > 0 {
			where = "在 " + d.projects[0] + " 里"
		} else if len(d.callers) > 0 {
			where = "被 " + d.callers[0] + " 调用时"
		}
		desc = strings.TrimSpace(d.name+" "+where) + agentWhen(d.First) + "启动的。"
		if len(a.dests) > 1 {
			desc += "去了 " + joinShort(hosts, 3) + "。"
		}
		desc += "不是模型接口、依赖源或代码托管，确认一下是不是你让它连的。"
		ok = "这是正常的"
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Padding(14, 16).Gap(12).AlignItems(ui.Start).Children(func() {
		ui.Box(c).Margin(7, 0, 0, 0).Children(func() { riskDot(c, tk, "notice") })
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
			ui.Text(c, title).FontSize(14).FontWeight(600)
			ui.Text(c, desc).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary)
			ui.Row(c).Gap(8).Margin(6, 0, 0, 0).Children(func() {
				if action.Button(c, ok, action.ButtonProps{Variant: action.Filled, Size: theme.Small}).Clicked() {
					for _, x := range a.dests {
						st.agentOK(x.key(a.place))
					}
				}
				if action.Button(c, "查看连接", action.ButtonProps{Size: theme.Small}).Clicked() {
					if len(a.dests) == 1 {
						st.agentLog(d)
					} else {
						q := allLogs()
						q.appID = d.AppID
						if st.agRange == 1 {
							q.rng = "7d"
						}
						st.openLog(q)
					}
				}
			})
		})
	})
}

// agentWhen puts a time in a sentence: " 14:31 " or " 35 分钟前" or "刚刚",
// spaced against the words around it.
func agentWhen(t time.Time) string {
	w := clock(t)
	if w == "" {
		return ""
	}
	if w[0] >= '0' && w[0] <= '9' {
		w = " " + w
	}
	if last := w[len(w)-1]; last >= '0' && last <= '9' {
		w += " "
	}
	return w
}

// agentLog opens the log on where one agent went.
func (st *state) agentLog(d agentDest) {
	q := allLogs()
	q.domain = d.Dest
	if st.agRange == 1 {
		q.rng = "7d"
	}
	st.openLog(q)
}

// agentModels: where the code and the conversation went.
func (st *state) agentModels(c *ui.Context, tk *theme.Tokens, v agentView) {
	if len(v.models) == 0 {
		return
	}
	ui.Column(c).Gap(4).Children(func() {
		section(c, tk, "代码和对话发去了哪", "", nil)
		ui.Text(c, "你的代码、提示词都随请求发给这些地址。").FontSize(12).TextColor(tk.TextTertiary).Margin(0, 0, 6, 0)
		for _, d := range v.models {
			var where []string
			if len(d.projects) > 0 {
				where = append(where, "在 "+strings.Join(d.projects, "、")+" 里")
			}
			if len(d.callers) > 0 {
				where = append(where, "被 "+strings.Join(d.callers, "、")+" 调用")
			}
			desc := strings.Join(where, " · ")
			title := []span{{d.name, spanStrong}, {" → ", spanMuted}, {d.Dest, spanPlain}}
			item(c.Key(d.kind+d.Dest), tk, func() { agentMark(c, tk, d.kind) }, title, desc, func() {
				switch d.Vendor {
				case "official":
					agentTag(c, tk, "官方", false)
				case "third":
					agentTag(c, tk, "第三方", true)
				}
				small(c, tk, num(d.Conns)+" 次").Margin(0, 0, 0, 8)
			}, func() { st.agentLog(d) })
		}
	})
}

// agentReports: the agents' own usage and error reports, each one a click
// from stopped.
func (st *state) agentReports(c *ui.Context, tk *theme.Tokens, v agentView) {
	if len(v.reports) == 0 {
		return
	}
	ui.Column(c).Gap(4).Children(func() {
		section(c, tk, "智能体自己的上报", "", nil)
		ui.Text(c, "使用统计和错误日志，不含你的代码。不想发可以直接拦掉，不影响使用。").
			FontSize(12).TextColor(tk.TextTertiary).Margin(0, 0, 6, 0)
		for _, d := range v.reports {
			stopped := st.siteBlocked(d.AppID, d.Dest)
			desc := num(d.Conns) + " 次"
			if d.Note != "" {
				desc = d.Note + " · " + desc
			}
			if stopped {
				desc = "已拦截"
				if d.Blocked > 0 {
					desc += " · 拦下 " + num(d.Blocked) + " 次"
				}
			}
			title := []span{{d.name, spanStrong}, {" → ", spanMuted}, {d.Dest, spanPlain}}
			item(c.Key(d.kind+d.Dest), tk, func() { agentMark(c, tk, d.kind) }, title, desc, func() {
				if d.AppID == "" {
					return
				}
				label := "阻止发送"
				if stopped {
					label = "恢复"
				}
				if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() {
					st.blockSite(d.AppID, d.Dest, !stopped)
				}
			}, nil)
		}
	})
}

// runName matches a folder made for one run: claude-run-1236213726.
var runName = regexp.MustCompile(`^(.+?)[-_]\d{6,}$`)

// groupRuns folds throwaway folders of one name, made by one program for
// each run, into one row: three or more of them say nothing apiece.
func groupRuns(ps []agentProject) []agentProject {
	groups := map[string][]int{}
	for i, p := range ps {
		if m := runName.FindStringSubmatch(projectName(p.dir)); m != nil {
			k := p.via + "|" + filepath.Dir(p.dir) + "|" + m[1]
			groups[k] = append(groups[k], i)
		}
	}
	drop := map[int]bool{}
	var out []agentProject
	for _, idx := range groups {
		if len(idx) < 3 {
			continue
		}
		g := ps[idx[0]]
		g.dir = filepath.Join(filepath.Dir(g.dir), runName.FindStringSubmatch(projectName(g.dir))[1]+"-*")
		g.kinds, g.names = slices.Clone(g.kinds), slices.Clone(g.names)
		g.runs = len(idx)
		for _, i := range idx[1:] {
			p := ps[i]
			for j, k := range p.kinds {
				if !slices.Contains(g.kinds, k) {
					g.kinds, g.names = append(g.kinds, k), append(g.names, p.names[j])
				}
			}
			g.conns += p.conns
			if p.first.Before(g.first) {
				g.first = p.first
			}
			if p.last.After(g.last) {
				g.last = p.last
			}
		}
		for _, i := range idx {
			drop[i] = true
		}
		out = append(out, g)
	}
	for i, p := range ps {
		if !drop[i] {
			out = append(out, p)
		}
	}
	return out
}

// agentWhereFew is how many rows 在哪里用过 shows before 展开.
const agentWhereFew = 8

// agentWhere: the projects the agents worked in, and the programs that
// ran them in the background. A project opens the log on it.
func (st *state) agentWhere(c *ui.Context, tk *theme.Tokens, v agentView) {
	if len(v.projects) == 0 && len(v.callers) == 0 {
		return
	}
	ui.Column(c).Gap(4).Children(func() {
		section(c, tk, "在哪里用过", fmt.Sprint(len(v.projects)+len(v.callers)), nil)
		total := len(v.projects) + len(v.callers)
		shown := total
		if total > agentWhereFew+1 && !st.agWhereAll {
			shown = agentWhereFew
		}
		for i, p := range v.projects {
			if i >= shown {
				break
			}
			desc := strings.Join(p.names, "、")
			if via := viaLabel(p.via); via != "" {
				desc += " · " + fromVia(via)
			}
			desc += " · " + workedWhen(p.first, p.last)
			title := strong(projectName(p.dir))
			var open func()
			if p.runs > 0 {
				title = []span{{projectName(p.dir), spanStrong}, {fmt.Sprintf("  %d 次运行", p.runs), spanMuted}}
			} else {
				open = func() {
					q := allLogs()
					q.agentDir = p.dir
					if st.agRange == 1 {
						q.rng = "7d"
					}
					st.openLog(q)
				}
			}
			item(c.Key("p"+p.dir), tk, func() {
				ui.Icon(c, lucide.Folder()).FontSize(18).TextColor(tk.TextSecondary)
			}, title, desc, func() {
				small(c, tk, num(p.conns)+" 次连接")
			}, open)
		}
		for i, cl := range v.callers {
			if len(v.projects)+i >= shown {
				break
			}
			title := []span{{viaName(cl.via), spanStrong}, {" 在后台调用 ", spanMuted}, {cl.name, spanPlain}}
			item(c.Key("c"+cl.via+cl.kind), tk, func() {
				ui.Icon(c, lucide.AppWindow()).FontSize(18).TextColor(tk.TextSecondary)
			}, title, "不在你的项目里，多是别的软件叫它回答问题 · 最近一次 "+clock(cl.last), func() {
				small(c, tk, num(cl.runs)+" 次")
			}, nil)
		}
		if total > agentWhereFew+1 {
			label := fmt.Sprintf("另有 %d 个，展开", total-agentWhereFew)
			if st.agWhereAll {
				label = "收起"
			}
			ui.Row(c).Children(func() {
				if action.Button(c.Key("where-more"), label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
					st.agWhereAll = !st.agWhereAll
				}
			})
		}
		if v.loose > 0 {
			ui.Text(c, fmt.Sprintf("另有 %d 次没记下在哪个目录运行", v.loose)).FontSize(12).TextColor(tk.TextQuaternary).Margin(6, 0, 0, 0)
		}
	})
}

// siteBlocked tells whether an app may not reach a site (or a parent
// domain of it).
func (st *state) siteBlocked(appID, domain string) bool {
	for _, s := range st.r.appsByID[appID].BlockedSites {
		if domain == s || strings.HasSuffix(domain, "."+s) {
			return true
		}
	}
	return false
}

func agentTag(c *ui.Context, tk *theme.Tokens, text string, dark bool) {
	t := ui.Row(c).Height(18).PaddingX(6).Radius(4).Center().Shrink(0)
	if dark {
		t.Background(tk.Text)
	} else {
		t.Background(tk.FillTertiary)
	}
	t.Children(func() {
		txt := ui.Text(c, text).FontSize(11).LineHeight(1)
		if dark {
			txt.TextColor(tk.BgContainer)
		} else {
			txt.TextColor(tk.TextSecondary)
		}
	})
}

// workedWhen is when a project was worked on: 12:58 起 · 还在用, or 12:58–13:54.
func workedWhen(first, last time.Time) string {
	f := first.Format("15:04")
	if first.YearDay() != time.Now().YearDay() {
		f = fmt.Sprintf("%d 月 %d 日 %s", first.Month(), first.Day(), f)
	}
	if time.Since(last) < 2*time.Minute {
		return f + " 起 · 还在用"
	}
	return f + "–" + last.Format("15:04")
}

// projectDir tells a project folder from where a program happens to run:
// the system folder, an app's install folder.
func projectDir(dir string) bool {
	if projectName(dir) == "" {
		return false
	}
	d := strings.ToLower(strings.ReplaceAll(dir, "\\", "/")) + "/"
	for _, s := range []string{"/windows/", "/program files", "/windowsapps/", "/programdata/", ".app/", "/applications/", "/usr/", "/system/"} {
		if strings.Contains(d, s) {
			return false
		}
	}
	return true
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

// viaLabel names the terminal or editor that started an agent; "" for
// the desktop itself.
func viaLabel(via string) string {
	switch strings.ToLower(via) {
	case "", "explorer", "finder":
		return ""
	}
	return viaName(via)
}

// viaName is a program's display name: WindowsTerminal → Windows Terminal.
func viaName(via string) string {
	switch strings.ToLower(via) {
	case "windowsterminal":
		return "Windows Terminal"
	case "code", "code - insiders", "visual studio code":
		return "VS Code"
	case "launchd":
		return "系统的定时或后台任务（launchd）"
	case "cron":
		return "定时任务（cron）"
	case "powershell", "pwsh":
		return "PowerShell"
	case "cmd":
		return "命令提示符"
	case "terminal":
		return "终端"
	case "iterm2":
		return "iTerm"
	case "chatgpt":
		return "ChatGPT 应用"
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
