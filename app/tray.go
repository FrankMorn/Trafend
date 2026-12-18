package main

// The menu bar / tray menu.

import (
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/egoist/mygo"

	"trafend.local/core/pkg/apitypes"
)

func (st *state) setupTray() {
	t, err := mygo.NewTray(mygo.TrayOptions{ID: "trafend", Icon: trayIcon(), IconIsTemplate: true, ToolTip: appName})
	if err != nil {
		log.Printf("tray: %v", err)
		return
	}
	st.tray = t
	t.OnClick(func() { st.showWindow() })
	st.trayChanged()
}

// trayChanged rebuilds the menu: status, today's blocks, pause, open, prompts.
func (st *state) trayChanged() {
	if st.tray == nil {
		return
	}
	s := st.r.status
	head := "正在连接核心…"
	switch {
	case !st.r.connected:
		head = "未连接 Trafend 核心"
	case s.Stopped:
		head = "网络保护已关闭（游戏模式）"
	case s.Paused:
		head = "保护已暂停"
	case s.Level == "green":
		head = "保护中"
	case s.Level != "":
		head = "需要注意：" + s.Text
	}
	items := []*mygo.MenuItem{
		{Label: head, Disabled: true},
		{Label: fmt.Sprintf("今日已拦截 %s 个地址", num(st.r.summary.BlockedSitesToday)), Disabled: true},
		mygo.Separator(),
	}
	if n := len(st.r.prompts); n > 0 {
		items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("%d 个应用待决定", n), Disabled: true})
		items = append(items, st.trayPrompts()...)
		if n >= 2 {
			for _, g := range st.signedGroups() {
				items = append(items, &mygo.MenuItem{Label: g.allowLabel(), Click: func(*mygo.MenuItem, *mygo.Window) {
					st.postUI(func() { st.answerAll(g.prompts, apitypes.DecideAllow) })
				}})
			}
			items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("这次全部拒绝（%d 个）", n), Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.answerAll(st.r.prompts, apitypes.DecideDenyOnce) })
			}})
		}
		items = append(items, mygo.Separator())
	}
	if denied := st.trayDenied(); len(denied) > 0 {
		items = append(items, &mygo.MenuItem{Label: "最近拒绝的应用", Submenu: denied}, mygo.Separator())
	}
	if len(st.r.scenarios) > 0 {
		var sub []*mygo.MenuItem
		for _, sc := range st.r.scenarios {
			sub = append(sub, &mygo.MenuItem{Label: sc.Label, Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.simulate(sc.Key) })
			}})
		}
		items = append(items, &mygo.MenuItem{Label: "模拟联网（开发模式）", Submenu: sub}, mygo.Separator())
	}
	if s.Paused || s.Stopped {
		items = append(items, &mygo.MenuItem{Label: "恢复保护", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(st.resume) }})
	} else {
		items = append(items, &mygo.MenuItem{Label: "暂停保护", Submenu: []*mygo.MenuItem{
			{Label: "15 分钟", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(15) }) }},
			{Label: "1 小时", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(60) }) }},
			{Label: "直到手动恢复", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(0) }) }},
		}})
		if st.canStopAll() {
			items = append(items, &mygo.MenuItem{Label: "游戏模式（完全停止拦截）", Submenu: []*mygo.MenuItem{
				{Label: "3 小时", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.stopAll(180) }) }},
				{Label: "直到手动恢复", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.stopAll(0) }) }},
			}})
		}
	}
	if up := st.upd.found; up != nil {
		items = append(items, &mygo.MenuItem{Label: "更新到 " + up.Version + " 并重启", Click: func(*mygo.MenuItem, *mygo.Window) {
			st.postUI(st.installUpdate)
		}}, mygo.Separator())
	}
	items = append(items,
		&mygo.MenuItem{Label: "网络诊断…", Click: func(*mygo.MenuItem, *mygo.Window) {
			st.postUI(st.openDiagnose)
			st.showWindow()
		}},
		&mygo.MenuItem{Label: "打开 Trafend", Click: func(*mygo.MenuItem, *mygo.Window) { st.showWindow() }},
		mygo.Separator(),
		&mygo.MenuItem{Label: "退出 Trafend", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
	)
	// Rebuilding the menu is a call into the system; most reloads change
	// nothing in it. The prompt IDs are in the key: the same labels can
	// stand for other questions, which the clicks answer.
	key := menuKey(items) + head
	for _, p := range st.r.prompts {
		key += "|" + p.ID
	}
	if key == st.trayKey {
		return
	}
	st.trayKey = key
	st.tray.SetMenu(mygo.NewMenu(items))
	st.tray.SetToolTip(appName + " · " + head)
}

// menuKey is the labels of a menu and its submenus.
func menuKey(items []*mygo.MenuItem) string {
	var b strings.Builder
	for _, it := range items {
		fmt.Fprintf(&b, "%s/%v/%v{%s}", it.Label, it.Disabled, it.Type, menuKey(it.Submenu))
	}
	return b.String()
}

// trayMaxPrompts is how many pending apps the tray menu lists itself.
const trayMaxPrompts = 8

// trayPrompts lists pending apps in the tray menu, each with a submenu to
// answer it without opening a window.
func (st *state) trayPrompts() []*mygo.MenuItem {
	var items []*mygo.MenuItem
	ps := st.r.prompts
	for i, p := range ps {
		if i == trayMaxPrompts {
			items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("另有 %d 个，打开 Trafend 查看…", len(ps)-i), Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.goTo(route{page: "home"}) })
				st.showWindow()
			}})
			break
		}
		label := p.AppName
		if p.Domain != "" {
			label += " → " + p.Domain
		}
		do := func(decision string) func(*mygo.MenuItem, *mygo.Window) {
			return func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.answerFromPanel(p, decision) })
			}
		}
		items = append(items, &mygo.MenuItem{Label: label, Submenu: []*mygo.MenuItem{
			{Label: "始终允许", Click: do(apitypes.DecideAllow)},
			{Label: "始终拒绝", Click: do(apitypes.DecideDeny)},
			mygo.Separator(),
			{Label: "这次允许", Click: do(apitypes.DecideOnce)},
			{Label: "这次拒绝", Click: do(apitypes.DecideDenyOnce)},
		}})
	}
	return items
}

// trayDenied lists the apps the user switched off that were active today,
// most recent first, to allow one again without opening a window (a
// feature broke because of a hasty 拒绝).
func (st *state) trayDenied() []*mygo.MenuItem {
	var apps []apitypes.AppStats
	for _, a := range st.r.apps {
		if a.State == apitypes.Denied && !a.System && !a.LastSeen.IsZero() {
			apps = append(apps, a)
		}
	}
	slices.SortFunc(apps, func(a, b apitypes.AppStats) int { return b.LastSeen.Compare(a.LastSeen) })
	var items []*mygo.MenuItem
	for i, a := range apps {
		if i == 6 {
			break
		}
		items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("允许 %s 联网（今日拦截 %s 次）", a.Name, num(a.Blocked)),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() {
					call(st, apitypes.MAppSetState, map[string]string{"id": a.ID, "state": string(apitypes.Allowed)}, func(apitypes.App) {
						st.toast("已允许 "+a.Name+" 联网", "")
						st.loadApps()
					})
				})
			}})
	}
	return items
}
