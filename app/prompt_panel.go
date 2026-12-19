package main

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/app/internal/quiet"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 询问小窗：新应用要联网时，在屏幕右下角弹出一个浮在所有应用之上的小窗，
// 不用打开主窗口。倒计时结束（核心的 prompt.timeout，默认 15 秒）就先拒绝这一次；
// 应用留在「待决定」里，之后还能在主窗口回答。

const (
	panelH      = 158
	panelMargin = 16
)

// Leave room for the translated checkbox and both actions on one row.
func panelWidth() int {
	if l10n.Lang() == l10n.Chinese {
		return 340
	}
	return 420
}

// currentPrompt is the prompt the panel asks about: the oldest one that is
// still counting down and that the user did not put off.
func (st *state) currentPrompt() (apitypes.Prompt, bool) {
	if !st.prefs.Onboarded {
		return apitypes.Prompt{}, false
	}
	now := time.Now()
	// one being read (详情 open) stays, run out or not
	for _, p := range st.r.prompts {
		if p.ID == st.promptMore && !st.promptLater[p.ID] {
			return p, true
		}
	}
	for _, p := range st.r.prompts {
		if p.Expired || !p.Expires.After(now) || st.promptLater[p.ID] {
			continue
		}
		return p, true
	}
	// then the questions that ran out while nobody was there, once
	// someone is
	for _, p := range st.r.prompts {
		if st.missed[p.ID] && !st.promptLater[p.ID] {
			return p, true
		}
	}
	return apitypes.Prompt{}, false
}

// noteExpired remembers the questions that ran out while the user was
// away (or the screen locked, or a game was on): they come back in the
// panel when the user is, instead of only waiting in 待决定.
func (st *state) noteExpired() {
	if st.missed == nil {
		st.missed = map[string]bool{}
	}
	live := map[string]bool{}
	for _, p := range st.r.prompts {
		live[p.ID] = true
		if p.Expired && !st.seenExpired[p.ID] {
			if st.seenExpired == nil {
				st.seenExpired = map[string]bool{}
			}
			st.seenExpired[p.ID] = true
			if st.quiet() != "" {
				st.missed[p.ID] = true
			}
		}
	}
	for id := range st.missed {
		if !live[id] {
			delete(st.missed, id)
		}
	}
	for id := range st.seenExpired {
		if !live[id] {
			delete(st.seenExpired, id)
		}
	}
}

// background reports a question from a job the system starts on its own
// (a LaunchAgent, a cron job): it connects whether or not anyone is there.
func background(p apitypes.Prompt) bool {
	switch strings.ToLower(p.StartedBy) {
	case "launchd", "cron":
		return !strings.Contains(p.AppPath, ".app/")
	}
	return false
}

// openPanel creates the (hidden) prompt window once; syncPanel shows it.
func (st *state) openPanel() {
	st.panel = mygo.NewWindow(mygo.WindowOptions{
		Title:           panelTitle(),
		Width:           panelWidth(),
		Height:          panelH,
		Hidden:          true,
		Panel:           true,
		AlwaysOnTop:     true,
		Frameless:       true,
		SkipTaskbar:     true,
		DisableResize:   true,
		CornerRadius:    12,
		BackgroundColor: "light-dark(#ffffff, #1a1a1a)",
		Content:         ui.View(st.panelView),
	})
	st.panel.OnClose(func(e *mygo.CloseEvent) {
		if st.quitting.Load() {
			return
		}
		e.PreventDefault()
		if p, ok := st.currentPrompt(); ok {
			st.promptLater[p.ID] = true
		}
		st.panel.Hide()
	})
	// While hidden for quiet time, look again every 2 s.
	go func() {
		for range time.Tick(2 * time.Second) {
			if !st.panelShown.Load() {
				st.panel.Update(st.syncPanel)
			}
		}
	}()
	// The countdown redraws while the panel shows; expiry moves on.
	go func() {
		for range time.Tick(250 * time.Millisecond) {
			if st.panelShown.Load() {
				st.panel.Update(st.syncPanel)
			}
		}
	}()
}

// syncPanel shows the panel when there is something to ask and hides it
// otherwise. Runs on the UI thread.
func (st *state) syncPanel() {
	if st.panel == nil {
		return
	}
	cur, ask := st.currentPrompt()
	if ask && st.quiet() != "" {
		// a game, a presentation, or nobody there: the question waits in
		// the tray and the main window; held connections time out as usual
		ask = false
	}
	h := st.panelHeight(cur)
	switch {
	case ask && !st.panelShown.Load():
		st.placePanel(h)
		st.panel.ShowInactive() // keep the keyboard in the app the user is typing in
		st.panelShown.Store(true)
	case ask && (h != st.panelAt || panelWidth() != st.panelLastW):
		st.placePanel(h) // the next question has a line more or less
	case !ask && st.panelShown.Load():
		st.panel.Hide()
		st.panelShown.Store(false)
	}
	if ask {
		st.panel.Update(func() {}) // redraw: the state changed on another window's thread turn
	}
}

// placePanel puts the panel in the bottom right corner, h tall.
func (st *state) placePanel(h int) {
	wa := mygo.Screen.PrimaryDisplay().WorkArea
	w := panelWidth()
	st.panel.SetBounds(mygo.Rectangle{X: wa.X + wa.Width - w - panelMargin, Y: wa.Y + wa.Height - h - panelMargin,
		Width: w, Height: h})
	st.panelAt, st.panelLastW = h, w
}

// panelHeight is how tall the panel must be for p: taller when the card
// carries a warning or a hint (promptCard).
func (st *state) panelHeight(p apitypes.Prompt) int {
	h := panelH
	if strings.HasPrefix(p.AppID, "dev:") && !st.settingBool("dev.mode") {
		h += 26
	}
	if _, ok := st.groupOf(p); ok && len(st.r.prompts) >= 2 {
		h += 26
	}
	if st.promptMore == p.ID {
		h += 18
		if p.Signer != "" {
			h += 18
		}
		if a, ok := st.r.appsByID[p.AppID]; ok && a.Kind == "vpn" {
			h += 18
		}
		if p.Cmdline != "" {
			h += 36
		}
		if p.StartedBy != "" {
			h += 18
		}
	}
	return h
}

// promptNote is the line above the buttons: time left, what happens then.
func (st *state) promptNote(p apitypes.Prompt, secs int) string {
	note := l10n.Tn(secs, "%d 秒后自动拒绝这次", secs)
	if p.Expired {
		note = l10n.T("首次连接已拦截，选择对后续连接生效")
	}
	return note // how many wait: 全部拒绝（N） next to it
}

func (st *state) panelView(c *ui.Context) {
	st.applyAppearance(c)
	tk := theme.TokensOf(c)
	ui.Column(c).Fill().Lang(uiLang()).Background(tk.BgContainer).Children(func() {
		if p, ok := st.currentPrompt(); ok {
			st.promptCard(c, tk, p, time.Now())
		}
	})
}

// promptCard 是小窗的内容：谁、想连哪里、倒计时、三个选择。
func (st *state) promptCard(c *ui.Context, tk *theme.Tokens, p apitypes.Prompt, now time.Time) {
	total := p.Expires.Sub(p.Created)
	left := max(p.Expires.Sub(now), 0)
	frac := float32(1)
	if total > 0 {
		frac = float32(left) / float32(total)
	}
	secs := int((left + time.Second - 1) / time.Second)

	// 倒计时条：贴在顶边，随时间缩短
	ui.Box(c).Height(3).Shrink(0).Background(tk.FillTertiary).Children(func() {
		ui.Box(c).Height(3).WidthPercent(frac * 100).Background(tk.Text)
	})
	ui.Column(c).Grow(1).Padding(12, 14, 12, 14).Gap(8).Children(func() {
		ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
			st.appIcon(c, apitypes.App{ID: p.AppID, Name: p.AppName, Path: p.AppPath}, 32)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(1).Children(func() {
				ui.Row(c).Children(func() {
					ui.Text(c, p.AppName).FontSize(14).FontWeight(600).SingleLine()
					ui.Text(c, l10n.T(" 想要联网")).FontSize(14).PreserveSpaces().Shrink(0)
				})
				adv, why := advice(p)
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
					switch adv {
					case "allow":
						ui.Icon(c, lucide.CircleCheck()).FontSize(13).TextColor(tk.Success).Shrink(0)
						ui.Text(c, l10n.Tf("建议允许 · %s", why)).FontSize(12).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
					case "deny":
						ui.Icon(c, lucide.TriangleAlert()).FontSize(13).TextColor(tk.Warning).Shrink(0)
						ui.Text(c, l10n.Tf("建议拒绝 · %s", why)).FontSize(12).TextColor(tk.Warning).SingleLine().Shrink(1).MinWidth(0)
					default:
						ui.Text(c, why).FontSize(12).TextColor(tk.TextTertiary).SingleLine().Shrink(1).MinWidth(0)
					}
				}).Tooltip(why)
			})
			close := ui.ButtonBase(c.Key("later")).Label(l10n.T("稍后决定")).Size(22, 22).Radius(6).Center().
				Cursor(ui.CursorPointer).Tooltip(l10n.T("稍后决定（暂时拒绝）")).AlignSelf(ui.Start)
			if close.Hovered() {
				close.Background(tk.FillTertiary)
			}
			close.Children(func() { ui.Icon(c, lucide.X()).FontSize(14).TextColor(tk.TextTertiary) })
			if close.Clicked() {
				st.promptLater[p.ID] = true
				st.syncPanel()
			}
		})
		ui.Column(c).Gap(4).Margin(0, 0, 0, 42).Children(func() {
			target := l10n.T("首次联网")
			if p.Domain != "" {
				target = l10n.Tf("连接 %s", p.Domain)
			}
			if background(p) {
				target += " · " + l10n.T("后台任务")
			}
			ui.Text(c, target).FontSize(13).SingleLine()
			if st.promptMore == p.ID {
				if a, ok := st.r.appsByID[p.AppID]; ok && a.Kind == "vpn" {
					// recognized, but not where installed software lives
					ui.Text(c, l10n.T("疑似 VPN 或代理软件，但位于下载或临时文件夹")).FontSize(12).TextColor(tk.Warning)
				}
				if p.Signer != "" {
					ui.Text(c, l10n.Tf("数字签名：%s", p.Signer)).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
				}
				st.pathLink(c, tk, p.AppPath, 12)
				if p.Cmdline != "" {
					ui.Text(c, p.Cmdline).FontSize(12).TextColor(tk.TextTertiary).MaxLines(2).Selectable()
				}
				if p.StartedBy != "" {
					ui.Text(c, fromVia(viaName(p.StartedBy))).FontSize(12).TextColor(tk.TextTertiary)
				}
			}
			if g, ok := st.groupOf(p); ok && len(st.r.prompts) >= 2 {
				ui.Row(c).Children(func() {
					if action.Button(c.Key("group"), g.allowLabel(), action.ButtonProps{Variant: action.Link, Size: theme.Small}).
						Tooltip(l10n.Tf("均带有 %s 的已验证签名", g.vendor)).Clicked() {
						st.answerAll(g.prompts, apitypes.DecideAllow)
					}
				})
			}
			if strings.HasPrefix(p.AppID, "dev:") && !st.settingBool("dev.mode") {
				ui.Row(c).Children(func() {
					if action.Button(c, l10n.T("打开开发者模式，减少开发工具的询问"), action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
						st.setSetting("dev.mode", true)
					}
				})
			}
		})
		ui.Box(c).Grow(1)
		// time left, then the links: one line
		ui.Row(c).Gap(8).AlignItems(ui.Center).Margin(0, 0, 0, 42).Children(func() {
			ui.Text(c, st.promptNote(p, secs)).FontSize(12).TextColor(tk.TextTertiary).SingleLine().Grow(1).Shrink(1).MinWidth(0)
			label := l10n.T("详情")
			if st.promptMore == p.ID {
				label = l10n.T("收起")
			}
			if action.Button(c.Key("more"), label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
				if st.promptMore == p.ID {
					st.promptMore = ""
				} else {
					st.promptMore = p.ID
				}
				st.syncPanel() // taller or shorter
			}
			if len(st.r.prompts) >= 2 {
				if action.Button(c.Key("deny-all"), l10n.Tn(len(st.r.prompts), "全部拒绝（%d）", len(st.r.prompts)), action.ButtonProps{Variant: action.Link, Size: theme.Small}).
					Tooltip(l10n.T(denyAllNote)).Clicked() {
					st.answerAll(st.r.prompts, apitypes.DecideDenyOnce)
				}
			}
		})
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			// unticked for every new question: a lasting rule is a
			// choice made on purpose, not under a countdown
			remember := st.rememberFor == p.ID
			choice.Checkbox(c, &remember, l10n.T("记住这个选择"), choice.CheckboxProps{}).
				Tooltip(l10n.T("勾选后长期有效；否则仅限这次运行"))
			if remember {
				st.rememberFor = p.ID
			} else if st.rememberFor == p.ID {
				st.rememberFor = ""
			}
			ui.Box(c).Grow(1)
			deny, allow := apitypes.DecideDenyOnce, apitypes.DecideOnce
			denyLabel, allowLabel := l10n.T("这次拒绝"), l10n.T("这次允许")
			if remember {
				deny, allow = apitypes.DecideDeny, apitypes.DecideAllow
				denyLabel, allowLabel = l10n.T("始终拒绝"), l10n.T("始终允许")
			}
			// the advised choice is the strong one; allowing stays one
			// click either way, nothing is chosen for the user
			dv, av := action.ButtonProps{Size: theme.Small}, action.ButtonProps{Variant: action.Primary, Size: theme.Small}
			if adv, _ := advice(p); adv == "deny" {
				dv, av = av, dv
			}
			if action.Button(c, denyLabel, dv).Clicked() {
				st.answerFromPanel(p, deny)
			}
			allowTip := ""
			if st.r.status.Platform == "wfp" {
				allowTip = l10n.T("首次连接已被拦截，允许后需应用重新连接")
			}
			if action.Button(c, allowLabel, av).Tooltip(allowTip).Clicked() {
				st.answerFromPanel(p, allow)
			}
		})
	})
}

// advice is the panel's second line: what the facts suggest and why, or
// who signed the program when they suggest nothing.
func advice(p apitypes.Prompt) (string, string) {
	switch {
	case p.Advice != "":
		return p.Advice, p.AdviceWhy
	case p.Caution != "": // a core from before advice
		return "deny", l10n.T("未验证，从临时位置运行")
	case p.Signer != "":
		return "", l10n.Tf("已验证开发者 · %s", p.Signer)
	}
	return "", l10n.T("无法验证开发者")
}

// panelTitle names the prompt window, as the system's window lists show it.
func panelTitle() string { return l10n.Tf("%s 询问", appName) }

func (st *state) answerFromPanel(p apitypes.Prompt, decision string) {
	st.answer(p, decision)
	st.syncPanel()
	if st.win != nil {
		st.win.Update(func() {}) // the main window lists pending apps too
	}
}

// appPath finds an app's executable.
func (st *state) appPath(id string) string {
	if a, ok := st.r.appsByID[id]; ok {
		return a.Path
	}
	if st.r.detail.ID == id {
		return st.r.detail.Path
	}
	return ""
}

// quiet is quietReason, or what a test says.
func (st *state) quiet() string {
	if st.quietTest != "" {
		return st.quietTest
	}
	if testing.Testing() {
		return ""
	}
	return quiet.Reason()
}
