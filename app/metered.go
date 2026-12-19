package main

// 计费网络: pausing chosen apps on a metered network (the user's setting)
// and telling about heavy use (only informs).

import (
	"encoding/json"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/form"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// meteredEvent takes the core's news: the network or the list changed, or
// an app used a lot.
func (st *state) meteredEvent(ev string, data json.RawMessage) {
	switch ev {
	case "changed":
		var m apitypes.MeteredState
		if json.Unmarshal(data, &m) != nil {
			return
		}
		was := st.tm.metered.Pausing
		st.tm.metered = m
		if m.Pausing && !was && st.win != nil {
			if t, b := meteredPauseNote(m); t != "" {
				mygo.NewNotification(mygo.NotificationOptions{ID: "metered", Title: t, Body: b, Silent: true}).Show()
			}
		}
	case "heavy":
		var u apitypes.MeteredUsage
		if json.Unmarshal(data, &u) != nil || st.win == nil {
			return
		}
		title, body := meteredHeavyNote(u, st.r.appsByID[u.AppID].System)
		st.notifyApp(u.AppID, title, body)
	}
}

// meteredPauseNote: on a metered network with pausing on, which apps
// stopped. Nothing to say when none did.
func meteredPauseNote(m apitypes.MeteredState) (title, body string) {
	var names []string
	for _, a := range m.Apps {
		if a.Paused {
			names = append(names, a.Name)
		}
	}
	switch len(names) {
	case 0:
		return "", ""
	case 1:
		body = l10n.Tf("已暂停 %s", names[0])
	default:
		body = l10n.Tn(len(names), "已暂停 %s 等 %d 个应用", names[0], len(names))
	}
	return l10n.Tf("已连上%s", m.Text), body
}

// meteredHeavyNote: an app used a lot of a metered network. Clicking it
// opens the app, where it can be paused (not system components).
func meteredHeavyNote(u apitypes.MeteredUsage, system bool) (title, body string) {
	title = l10n.Tf("计费网络：%s 已用 %d MB", u.AppName, (u.Bytes+(1<<19))>>20)
	body = l10n.Tn(u.Minutes, "最近 %d 分钟。点击可设置计费网络时暂停", u.Minutes)
	if system {
		body = l10n.Tn(u.Minutes, "最近 %d 分钟", u.Minutes)
	}
	return title, body
}

// meteredPaused reports whether an app stops on a metered network.
func (st *state) meteredPaused(id string) bool {
	for _, a := range st.tm.metered.Apps {
		if a.AppID == id {
			return a.Paused
		}
	}
	return false
}

func (st *state) setMeteredApp(a apitypes.App, pause bool) {
	call(st, apitypes.MMeteredSetApp, map[string]any{"appId": a.ID, "pause": pause}, func(m apitypes.MeteredState) {
		st.tm.metered = m
	})
}

// meteredRow is the app page's switch for pausing it on metered networks.
func (st *state) meteredRow(c *ui.Context, tk *theme.Tokens, a apitypes.App) {
	desc := l10n.T("连接手机热点或按流量计费的网络时禁止联网")
	switch {
	case !st.settingBool("metered.pause"):
		desc = l10n.T("需在设置中开启「计费网络时暂停后台大流量应用」后生效")
	case st.tm.metered.Pausing && st.meteredPaused(a.ID):
		desc = l10n.Tf("当前连接%s，已暂停", st.tm.metered.Text)
	}
	on := st.meteredPaused(a.ID)
	item(c.Key("metered"), tk, func() { ui.Icon(c, lucide.Smartphone()).FontSize(18).TextColor(tk.TextTertiary) },
		plain(l10n.T("计费网络时暂停")), desc, func() {
			before := on
			choice.Switch(c, &on, choice.SwitchProps{Size: theme.Small}).Label(l10n.Tf("计费网络时暂停 %s", a.Name))
			if on != before {
				st.setMeteredApp(a, on)
			}
		}, nil)
}

// timedSection is the app page's 定时规则 and 计费网络 for apps that can
// have them.
func (st *state) timedSection(c *ui.Context, tk *theme.Tokens, a apitypes.App) {
	if !timedApp(a) {
		return
	}
	st.scheduleSection(c, tk, a)
	ui.Column(c).Gap(8).Children(func() {
		section(c, tk, l10n.T("计费网络"), "", nil)
		st.meteredRow(c, tk, a)
	})
}

// timedGroup is the settings page's 计费网络与定时规则.
func (st *state) timedGroup(c *ui.Context, fld func(string, string, string, any, func())) {
	tk := theme.TokensOf(c)
	m := st.tm.metered
	form.Group(c, settingsForm, form.GroupProps{Title: l10n.T("计费网络与定时规则"), Fixed: true}, func() {
		now := l10n.T("当前网络不按流量计费")
		if m.Metered {
			now = l10n.Tf("当前连接%s", m.Text)
		}
		if s, ok := st.setting("metered.pause"); ok {
			st.boolField(c, fld, s.Key, s.Label, joinDesc(s.Help, now), nil, nil)
		}
		fld("meteredApps", l10n.T("计费网络时暂停的应用"), l10n.T("已识别的网盘、游戏平台和更新程序列在此处；其他应用可在详情页添加"), "", func() {
			st.meteredApps(c, tk)
		})
		if s, ok := st.setting("metered.alert"); ok {
			st.boolField(c, fld, s.Key, s.Label, s.Help, nil, nil)
		}
		fld("schedules", l10n.T("定时规则"), l10n.T("在应用详情页设定应用可联网的时间"), "", func() {
			st.scheduleList(c, tk)
		})
	})
}

// meteredApps: the paused apps (× takes one off) and the suggested ones
// taken off (+ puts one back).
func (st *state) meteredApps(c *ui.Context, tk *theme.Tokens) {
	if len(st.tm.metered.Apps) == 0 {
		small(c, tk, l10n.T("还没有"))
		return
	}
	ui.Row(c).Gap(6).Wrap().MaxWidth(360).Justify(ui.End).Children(func() {
		for _, x := range st.tm.metered.Apps {
			a := apitypes.App{ID: x.AppID, Name: x.Name}
			label, v := x.Name+"  ×", action.Default
			if !x.Paused {
				label, v = "+ "+x.Name, action.Dashed
			}
			if action.Button(c.Key(x.AppID), label, action.ButtonProps{Variant: v, Size: theme.Small}).Clicked() {
				st.setMeteredApp(a, !x.Paused)
			}
		}
	})
}
