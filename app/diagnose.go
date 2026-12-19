package main

import (
	"context"
	"encoding/json"
	"fmt"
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

// 网络诊断：为什么连不上、为什么网慢。核心逐项检查网络、DNS、互联网、
// Trafend 自己和带宽占用，这里按清单显示，最上面一句结论。

// diagUI is the diagnosis page's state.
type diagUI struct {
	report apitypes.DiagnoseReport
	app    string          // the app the diagnosis is about (its ID); "" every app
	id     string          // the run asked for; reports of others are ignored
	busy   bool            // a run is under way
	open   map[string]bool // steps showing their details by choice
}

// diagSteps are the checklist's lines before the core says anything.
var diagSteps = [][2]string{{"network", l10n.N("网络连接")}, {"dns", l10n.N("DNS 解析")}, {"internet", l10n.N("互联网")},
	{"trafend", l10n.N("Trafend 自身")}, {"bandwidth", l10n.N("带宽占用")}}

// openDiagnose shows the diagnosis and starts one.
func (st *state) openDiagnose() { st.diagnoseApp("") }

// diagnoseApp diagnoses with the Trafend step about one app ("" all):
// why it does not connect.
func (st *state) diagnoseApp(id string) {
	st.goTo(route{page: "diagnose"})
	if st.dg.app != id || !st.dg.busy {
		st.dg.app = id
		st.runDiagnose()
	}
}

func (st *state) runDiagnose() {
	c := st.r.c
	if c == nil {
		return
	}
	app := st.dg.app
	id := fmt.Sprintf("d%d", time.Now().UnixNano())
	st.dg.id, st.dg.busy = id, true
	r := apitypes.DiagnoseReport{ID: id, Query: st.diagName(), Started: time.Now(), State: apitypes.DiagRunning, Title: l10n.T("正在诊断…"), Detail: l10n.T("大约需要几秒。")}
	for _, s := range diagSteps {
		r.Steps = append(r.Steps, apitypes.DiagnoseStep{Key: s[0], Title: l10n.T(s[1]), State: apitypes.DiagRunning, Line: l10n.T("正在检查…")})
	}
	st.dg.report = r
	run := func() {
		var out apitypes.DiagnoseReport
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := c.Call(ctx, apitypes.MDiagnose, map[string]string{"id": id, "appId": app}, &out)
		cancel()
		st.postUI(func() {
			if st.dg.id != id {
				return
			}
			st.dg.busy = false
			if err != nil {
				st.dg.report.State, st.dg.report.Title, st.dg.report.Detail = apitypes.DiagFail, l10n.T("没能完成诊断"), err.Error()
				return
			}
			st.dg.report = out
		})
	}
	if st.post == nil {
		run()
		return
	}
	go run()
}

// diagnoseEvent takes a partial report of the run under way.
func (st *state) diagnoseEvent(data json.RawMessage) {
	var r apitypes.DiagnoseReport
	if json.Unmarshal(data, &r) == nil && st.dg.busy && r.ID == st.dg.id {
		st.dg.report = r
	}
}

func (st *state) diagnosePage(c *ui.Context, tk *theme.Tokens) {
	r := st.dg.report
	page(c, 760, 32, func() {
		st.diagVerdict(c, tk, r)
		if st.dg.app != "" {
			// about one app: say so, and the way back to everything
			ui.Row(c).Margin(16, 0, 0, 0).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, l10n.Tf("「Trafend 自身」只看 %s 最近 30 分钟的连接", st.diagName())).FontSize(13).TextColor(tk.TextSecondary)
				if action.Button(c, l10n.T("诊断全部"), action.ButtonProps{Variant: action.Link, Size: theme.Small}).Disabled(st.dg.busy).Clicked() {
					st.dg.app = ""
					st.runDiagnose()
				}
			})
		}
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Margin(16, 0, 0, 0).Padding(4, 0).Children(func() {
			for i, s := range r.Steps {
				if i > 0 {
					ui.Box(c.Key(-i-1)).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				st.diagStep(c.Key(s.Key), tk, s)
			}
		})
		ui.Column(c).Margin(24, 0, 0, 0).Gap(6).Children(func() {
			for _, s := range []string{
				l10n.T("诊断只读取状态、连接几个知名网站，不改任何设置。"),
				l10n.T("「Trafend 自身」列出最近 2 分钟被拦下的连接。点某个应用的「查看原因」，只看它最近 30 分钟的情况。"),
			} {
				ui.Text(c, "· "+s).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
			}
		})
	})
}

// diagIcon is a state as an icon: ✓ quiet, ⚠ dark, ✗ red.
func diagIcon(c *ui.Context, tk *theme.Tokens, state string, size float32) {
	icon, color := lucide.CircleCheck(), tk.TextTertiary
	switch state {
	case apitypes.DiagWarn:
		icon, color = lucide.TriangleAlert(), tk.Text
	case apitypes.DiagFail:
		icon, color = lucide.CircleX(), tk.Error
	case apitypes.DiagRunning:
		icon, color = lucide.LoaderCircle(), tk.TextQuaternary
	}
	ui.Icon(c, icon).FontSize(size).TextColor(color).Shrink(0)
}

func (st *state) diagVerdict(c *ui.Context, tk *theme.Tokens, r apitypes.DiagnoseReport) {
	if r.ID == "" {
		r.State, r.Title, r.Detail = apitypes.DiagRunning, l10n.T("正在准备…"), ""
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Row().Gap(16).Padding(20).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(48, 48).Shrink(0).Center().Radius(24).Background(tk.FillQuaternary).Children(func() {
			diagIcon(c, tk, r.State, 26)
		})
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
			ui.Text(c, r.Title).FontSize(18).FontWeight(600)
			if r.Detail != "" {
				ui.Text(c, r.Detail).FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
			}
			if r.Done && !r.Started.IsZero() {
				ui.Text(c, l10n.Tf("检查于 %s", r.Started.Local().Format("15:04:05"))).FontSize(12).TextColor(tk.TextQuaternary)
			}
		})
		label := l10n.T("重新诊断")
		if st.dg.busy {
			label = l10n.T("正在诊断…")
		}
		if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Disabled(st.dg.busy).Shrink(0).Clicked() {
			st.runDiagnose()
		}
	})
}

// diagStep is one line of the checklist: its state, what was found, what
// to do, and the details (shown at once when something is wrong).
func (st *state) diagStep(c *ui.Context, tk *theme.Tokens, s apitypes.DiagnoseStep) {
	// what is wrong, and lists that are the point (blocks, bandwidth), show at once
	auto := s.State == apitypes.DiagWarn || s.State == apitypes.DiagFail || s.Key == "trafend" || s.Key == "bandwidth"
	open, chose := st.dg.open[s.Key]
	if !chose {
		open = auto
	}
	ui.Column(c).Padding(12, 16).Gap(8).Children(func() {
		ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
			ui.Box(c).Margin(2, 0, 0, 0).Children(func() { diagIcon(c, tk, s.State, 18) })
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
					ui.Text(c, s.Title).FontSize(14).FontWeight(600)
					helpMark(c, tk, s.Title)
				})
				color := tk.TextSecondary
				if s.State == apitypes.DiagRunning {
					color = tk.TextQuaternary
				}
				ui.Text(c, s.Line).FontSize(13).LineHeight(1.6).TextColor(color)
			})
			ui.Row(c).Gap(8).AlignItems(ui.Center).Shrink(0).Children(func() {
				for i, a := range s.Actions {
					if action.Button(c.Key(i), a.Label, action.ButtonProps{Size: theme.Small}).Clicked() {
						st.diagAct(a)
					}
				}
				if len(s.Items) > 0 {
					label := l10n.T("详情")
					if open {
						label = l10n.T("收起")
					}
					if action.Button(c, label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).Clicked() {
						if st.dg.open == nil {
							st.dg.open = map[string]bool{}
						}
						st.dg.open[s.Key] = !open
					}
				}
			})
		})
		if !open || len(s.Items) == 0 {
			return
		}
		ui.Column(c).Margin(0, 0, 0, 30).Padding(6, 10).Radius(tk.BorderRadius).Background(tk.FillQuaternary).Gap(2).Children(func() {
			for i, it := range s.Items {
				ui.Row(c.Key(i)).Gap(8).MinHeight(26).AlignItems(ui.Center).Children(func() {
					diagIcon(c, tk, it.State, 13)
					ui.Text(c, it.Text).FontSize(12).TextColor(tk.Text).SingleLine().Shrink(1).MinWidth(0)
					ui.Text(c, it.Detail).FontSize(12).FontFeatures("tnum").TextColor(tk.TextTertiary).SingleLine().Shrink(1).MinWidth(0)
					ui.Box(c).Grow(1)
					if it.AppID != "" {
						if action.Button(c.Key("why"), l10n.T("查看原因"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Shrink(0).Clicked() {
							st.diagnoseApp(it.AppID)
						}
					}
					if a := it.Action; a != nil {
						if action.Button(c, a.Label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Shrink(0).Clicked() {
							st.diagAct(*a)
						}
					}
				})
			}
		})
	})
}

// diagAct does what a step or item offers, then checks again where the
// answer may have changed.
func (st *state) diagAct(a apitypes.DiagnoseAction) {
	again := func() {
		st.r.dirty = true
		if st.route.page == "diagnose" {
			st.runDiagnose()
		}
	}
	name := a.AppID
	if x, ok := st.r.appsByID[a.AppID]; ok {
		name = x.Name
	}
	switch a.Kind {
	case "allowSite":
		call(st, apitypes.MAllowDomain, map[string]any{"domain": a.Domain, "allow": true}, func(d []string) {
			st.r.allowed = d
			st.toast(l10n.Tf("已始终放行 %s", a.Domain), l10n.T("以后不再按拦截列表拦它。"))
			again()
		})
	case "allowApp":
		call(st, apitypes.MAppSetState, map[string]string{"id": a.AppID, "state": string(apitypes.Allowed)}, func(apitypes.App) {
			st.toast(l10n.Tf("已始终允许 %s 联网", name), "")
			st.loadApps()
			again()
		})
	case "answer": // as the prompt's own 始终允许: the reconnect check included
		p := apitypes.Prompt{ID: a.PromptID, AppID: a.AppID}
		for _, x := range st.r.prompts {
			if x.ID == a.PromptID {
				p = x
			}
		}
		st.answer(p, apitypes.DecideAllow)
		st.toast(l10n.Tf("已始终允许 %s 联网", name), "")
		again()
	case "resume":
		call(st, apitypes.MResume, nil, func(s apitypes.Status) {
			st.r.status = s
			st.trayChanged()
			again()
		})
	case "openApp":
		st.openApp(a.AppID)
	case "settings":
		st.goTo(route{page: "settings"})
	case "open":
		if a.URL != "" && st.win != nil {
			mygo.Shell.OpenExternal(a.URL)
		}
	}
}

// navLabel is a page's name in the side bar.
func navLabel(key string) string {
	for _, n := range navItems {
		if n.key == key {
			return l10n.T(n.label)
		}
	}
	return key
}

// diagName is the name of the app the diagnosis is about.
func (st *state) diagName() string {
	if a, ok := st.r.appsByID[st.dg.app]; ok {
		return a.Name
	}
	if q := st.dg.report.Query; q != "" {
		return q
	}
	return st.dg.app
}
