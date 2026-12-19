package main

// 定时规则: when an app may go online. Edited on the app's page; the
// settings page lists the apps that have one. The core decides; this
// only shows and edits.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// timedUI is what the app knows of metered networks and schedules, and
// the schedule editor's draft.
type timedUI struct {
	metered   apitypes.MeteredState
	schedules []apitypes.AppSchedule

	editApp  string   // the app whose rule is open in the editor; "" none
	editIdx  int      // the rule edited; -1 a new one
	days     []string // weekdays pressed, "0" Sunday … "6" Saturday
	from, to string
	mode     int // 0 禁止联网 in the period, 1 只在这段时间允许
}

func (st *state) loadTimed() {
	call(st, apitypes.MMeteredGet, nil, func(m apitypes.MeteredState) { st.tm.metered = m })
	call(st, apitypes.MSchedules, nil, func(s []apitypes.AppSchedule) { st.tm.schedules = s })
}

// scheduleOf is an app's schedule (zero without one).
func (st *state) scheduleOf(id string) apitypes.AppSchedule {
	for _, s := range st.tm.schedules {
		if s.AppID == id {
			return s
		}
	}
	return apitypes.AppSchedule{AppID: id}
}

// timedApp: apps that may have a schedule or be paused on their own.
// System components share their process with other services.
func timedApp(a apitypes.App) bool {
	return a.ID != "" && !a.System && a.ID != "unknown" && a.ID != "trafend" && a.ID != "system"
}

// weekdays in display order, Monday first, in the language in use.
func weekdays() []choice.ToggleItem {
	return []choice.ToggleItem{{Value: "1", Label: l10n.C("weekday", "一")}, {Value: "2", Label: l10n.C("weekday", "二")},
		{Value: "3", Label: l10n.C("weekday", "三")}, {Value: "4", Label: l10n.C("weekday", "四")}, {Value: "5", Label: l10n.C("weekday", "五")},
		{Value: "6", Label: l10n.C("weekday", "六")}, {Value: "0", Label: l10n.C("weekday", "日")}}
}

// halfHours are the times offered: 00:00, 00:30 … 23:30.
func halfHours(extra string) []string {
	var out []string
	for m := 0; m < 24*60; m += 30 {
		out = append(out, fmt.Sprintf("%02d:%02d", m/60, m%60))
	}
	if extra != "" && !slices.Contains(out, extra) {
		out = append(out, extra)
		slices.Sort(out)
	}
	return out
}

// scheduleSection is the app page's 定时规则: its rules, and the editor.
func (st *state) scheduleSection(c *ui.Context, tk *theme.Tokens, a apitypes.App) {
	sc := st.scheduleOf(a.ID)
	ui.Column(c).Gap(8).Children(func() {
		count := ""
		if len(sc.Rules) > 0 {
			count = fmt.Sprint(len(sc.Rules))
		}
		section(c, tk, l10n.T("定时规则"), count, func() {
			if st.tm.editApp != a.ID && len(sc.Rules) < 8 {
				more(c, l10n.T("添加"), func() { st.editRule(a.ID, -1) })
			}
		})
		if len(sc.Rules) == 0 && st.tm.editApp != a.ID {
			ui.Text(c, l10n.T("设定禁止联网的时间段，例如工作日白天禁止游戏联网，或每晚 22:00 后断网。")).
				FontSize(12).TextColor(tk.TextTertiary)
		}
		ui.Column(c).Gap(2).Children(func() {
			for i, r := range sc.Rules {
				text := r.From + "–" + r.To
				if i < len(sc.Texts) {
					text = sc.Texts[i]
				}
				desc := ""
				if inForce(sc, r) {
					desc = l10n.T("正在生效，禁止联网")
				}
				idx := i
				item(c.Key(i), tk, func() { ui.Icon(c, lucide.CalendarClock()).FontSize(18).TextColor(tk.TextTertiary) },
					plain(text), desc, func() {
						ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
							if action.Button(c.Key(fmt.Sprint("edit", idx)), l10n.T("编辑"), action.ButtonProps{Size: theme.Small}).Clicked() {
								st.editRule(a.ID, idx)
							}
							if action.Button(c.Key(fmt.Sprint("del", idx)), l10n.T("删除"), action.ButtonProps{Size: theme.Small}).Clicked() {
								rules := slices.Delete(slices.Clone(sc.Rules), idx, idx+1)
								st.saveSchedule(a, rules, l10n.T("已删除定时规则"))
							}
						})
					}, nil)
			}
		})
		if sc.Blocked && !slices.ContainsFunc(sc.Rules, func(r apitypes.ScheduleRule) bool { return inForce(sc, r) }) {
			ui.Text(c, l10n.T("当前不在允许的时间段内，禁止联网")).FontSize(12).TextColor(tk.TextTertiary)
		}
		if st.tm.editApp == a.ID {
			st.ruleEditor(c, tk, a, sc)
		}
	})
}

// inForce: a deny rule that forbids the app now (the core's reason names
// its period, in the language in use: the core says it with the same
// words).
func inForce(sc apitypes.AppSchedule, r apitypes.ScheduleRule) bool {
	span := r.From + "–" + r.To
	if r.From == r.To {
		span = l10n.T("全天")
	}
	return sc.Blocked && !r.Allow && strings.Contains(sc.Reason, l10n.Tf("按定时规则禁止（%s）", span))
}

// editRule opens the editor on rule i of an app (-1: a new rule, 工作日
// 09:00–18:00 to start from).
func (st *state) editRule(appID string, i int) {
	t := &st.tm
	t.editApp, t.editIdx = appID, i
	t.days, t.from, t.to, t.mode = []string{"1", "2", "3", "4", "5"}, "09:00", "18:00", 0
	if sc := st.scheduleOf(appID); i >= 0 && i < len(sc.Rules) {
		r := sc.Rules[i]
		t.days = nil
		for _, d := range r.Days {
			t.days = append(t.days, strconv.Itoa(d))
		}
		if len(t.days) == 0 {
			t.days = []string{"0", "1", "2", "3", "4", "5", "6"}
		}
		t.from, t.to = r.From, r.To
		if r.Allow {
			t.mode = 1
		}
	}
}

func (st *state) ruleEditor(c *ui.Context, tk *theme.Tokens, a apitypes.App, sc apitypes.AppSchedule) {
	t := &st.tm
	label := func(s string) {
		ui.Text(c, s).FontSize(13).TextColor(tk.TextSecondary).Width(40).Shrink(0)
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(16).Gap(14).Margin(4, 0, 0, 0).Children(func() {
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			label(l10n.T("星期"))
			choice.ToggleGroup(c, &t.days, choice.ToggleGroupProps{Items: weekdays(), Multiple: true, Size: theme.Small})
			ui.Row(c).Gap(2).Children(func() {
				for _, q := range []struct {
					name string
					days []string
				}{{l10n.T("工作日"), []string{"1", "2", "3", "4", "5"}}, {l10n.T("周末"), []string{"0", "6"}}, {l10n.T("每天"), []string{"0", "1", "2", "3", "4", "5", "6"}}} {
					if action.Button(c.Key(q.name), q.name, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
						t.days = slices.Clone(q.days)
					}
				}
			})
		})
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			label(l10n.T("时间"))
			selectBox(c.Key("from"), &t.from, 100, pairs(halfHours(t.from))...)
			ui.Text(c, l10n.T("至")).FontSize(13).TextColor(tk.TextTertiary)
			selectBox(c.Key("to"), &t.to, 100, pairs(halfHours(t.to))...)
			switch {
			case t.from == t.to:
				small(c, tk, l10n.T("全天"))
			case t.to < t.from:
				small(c, tk, l10n.Tf("到第二天 %s", t.to))
			}
		})
		ui.Row(c).Gap(12).AlignItems(ui.Center).Children(func() {
			label(l10n.T("规则"))
			action.Segmented(c, &t.mode, []string{l10n.T("禁止联网"), l10n.T("只在这段时间允许")}, action.SegmentedProps{Size: theme.Small})
		})
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Width(40).Shrink(0)
			if action.Button(c, l10n.T("保存"), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Disabled(len(t.days) == 0).Clicked() {
				st.saveSchedule(a, st.draftRules(sc), l10n.T("已保存定时规则"))
			}
			if action.Button(c, l10n.T("取消"), action.ButtonProps{Size: theme.Small}).Clicked() {
				t.editApp = ""
			}
			if len(t.days) == 0 {
				small(c, tk, l10n.T("至少选一天"))
			}
		})
	})
}

// pairs turns values into value, label pairs for selectBox.
func pairs(vs []string) []string {
	out := make([]string, 0, 2*len(vs))
	for _, v := range vs {
		out = append(out, v, v)
	}
	return out
}

// draftRules is the app's rules with the editor's draft in place.
func (st *state) draftRules(sc apitypes.AppSchedule) []apitypes.ScheduleRule {
	t := &st.tm
	r := apitypes.ScheduleRule{From: t.from, To: t.to, Allow: t.mode == 1}
	for _, d := range t.days {
		if n, err := strconv.Atoi(d); err == nil {
			r.Days = append(r.Days, n)
		}
	}
	rules := slices.Clone(sc.Rules)
	if t.editIdx >= 0 && t.editIdx < len(rules) {
		rules[t.editIdx] = r
	} else {
		rules = append(rules, r)
	}
	return rules
}

func (st *state) saveSchedule(a apitypes.App, rules []apitypes.ScheduleRule, done string) {
	call(st, apitypes.MScheduleSet, map[string]any{"appId": a.ID, "rules": rules}, func(list []apitypes.AppSchedule) {
		st.tm.schedules = list
		st.tm.editApp = ""
		desc := ""
		if sc := st.scheduleOf(a.ID); sc.Blocked {
			desc = l10n.Tf("%s 当前禁止联网", a.Name)
		}
		st.toast(done, desc)
	})
}

// scheduleList is the settings page's list of apps with a schedule;
// each leads to its app.
func (st *state) scheduleList(c *ui.Context, tk *theme.Tokens) {
	if len(st.tm.schedules) == 0 {
		small(c, tk, l10n.T("还没有"))
		return
	}
	ui.Column(c).Gap(4).AlignItems(ui.End).MaxWidth(360).Children(func() {
		for _, s := range st.tm.schedules {
			text := s.AppName
			if len(s.Texts) > 0 {
				text = l10n.Tf("%s：%s", text, s.Texts[0])
			}
			if len(s.Texts) > 1 {
				text = l10n.Tn(len(s.Texts), "%s 等 %d 条", text, len(s.Texts))
			}
			id := s.AppID
			if action.Button(c.Key(id), text, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
				st.openApp(id)
			}
		}
	})
}
