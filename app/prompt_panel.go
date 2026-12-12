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
	"trafend.local/core/pkg/l10n"

	"trafend.local/app/internal/quiet"
	"trafend.local/core/pkg/apitypes"
)

// 询问小窗：新应用要联网时，在屏幕右下角弹出一个浮在所有应用之上的小窗，
// 不用打开主窗口。倒计时结束（核心的 prompt.timeout，默认 15 秒）就先拒绝这一次；
// 应用留在「待决定」里，之后还能在主窗口回答。

const (
	panelW, panelH = 340, 164
	panelMargin    = 16
)

// currentPrompt is the prompt the panel asks about: the oldest one that is
// still counting down and that the user did not put off.
func (st *state) currentPrompt() (apitypes.Prompt, bool) {
	if !st.prefs.Onboarded {
		return apitypes.Prompt{}, false
	}
	now := time.Now()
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
		Width:           panelW,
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
	case ask && h != st.panelAt:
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
	st.panel.SetBounds(mygo.Rectangle{X: wa.X + wa.Width - panelW - panelMargin, Y: wa.Y + wa.Height - h - panelMargin,
		Width: panelW, Height: h})
	st.panelAt = h
}

// panelHeight is how tall the panel must be for p: taller when the card
// carries a warning or a hint (promptCard).
func (st *state) panelHeight(p apitypes.Prompt) int {
	h := panelH
	if a, ok := st.r.appsByID[p.AppID]; ok && a.Kind == "vpn" {
		h += 36
	}
	if strings.HasPrefix(p.AppID, "dev:") && !st.settingBool("dev.mode") {
		h += 26
	}
	if p.Caution != "" {
		h += 36
	}
	if p.Cmdline != "" {
		h += 18
		if len([]rune(p.Cmdline)) > 48 {
			h += 18 // two lines
		}
	}
	if background(p) {
		h += 36
	} else if p.StartedBy != "" {
		h += 18
	}
	if p.Expired {
		h += 18 // the note takes two lines
	}
	return h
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
				target := l10n.T("第一次联网")
				if p.Domain != "" {
					target = p.Domain
				}
				ui.Text(c, target).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
			})
			close := ui.ButtonBase(c.Key("later")).Label(l10n.T("稍后决定")).Size(22, 22).Radius(6).Center().
				Cursor(ui.CursorPointer).Tooltip(l10n.T("稍后决定（这次先拒绝）")).AlignSelf(ui.Start)
			if close.Hovered() {
				close.Background(tk.FillTertiary)
			}
			close.Children(func() { ui.Icon(c, lucide.X()).FontSize(14).TextColor(tk.TextTertiary) })
			if close.Clicked() {
				st.promptLater[p.ID] = true
				st.syncPanel()
			}
		})
		note := l10n.Tn(secs, "%d 秒内不选，就先拒绝这一次", secs)
		if p.Expired {
			note = l10n.T("你刚才不在，它的连接先被拒绝了。现在决定，它下次联网就照办")
		}
		if n := len(st.r.prompts) - 1; n > 0 {
			note += " · " + l10n.Tn(n, "还有 %d 个在等", n)
		}
		ui.Column(c).Gap(3).Margin(0, 0, 0, 42).Children(func() {
			st.pathLink(c, tk, p.AppPath, 12)
			if p.Cmdline != "" {
				ui.Text(c, p.Cmdline).FontSize(12).TextColor(tk.TextTertiary).MaxLines(2).Selectable()
			}
			if background(p) {
				ui.Text(c, l10n.T("后台任务：开机或定时自己运行，你不在时也会联网。允许或拒绝后就不再问。")).
					FontSize(12).LineHeight(1.5).TextColor(tk.TextSecondary)
			} else if p.StartedBy != "" {
				ui.Text(c, fromVia(viaName(p.StartedBy))).FontSize(12).TextColor(tk.TextTertiary)
			}
			if a, ok := st.r.appsByID[p.AppID]; ok && a.Kind == "vpn" {
				// recognized, but not where installed software lives
				ui.Text(c, l10n.T("它的名字像 VPN 或代理软件，但放在下载或临时文件夹里。确认是你自己装的再允许。")).
					FontSize(12).TextColor(tk.Warning)
			}
			if p.Caution != "" {
				ui.Text(c, p.Caution).FontSize(12).LineHeight(1.5).TextColor(tk.Warning)
			}
			if strings.HasPrefix(p.AppID, "dev:") && !st.settingBool("dev.mode") {
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
					ui.Text(c, l10n.T("开发工具不想每次都问？")).FontSize(12).TextColor(tk.TextTertiary)
					if action.Button(c, l10n.T("打开开发者模式"), action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
						st.setSetting("dev.mode", true)
					}
				})
			}
			ui.Text(c, note).FontSize(12).TextColor(tk.TextTertiary)
			if len(st.r.prompts) >= 2 {
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
					if g, ok := st.groupOf(p); ok {
						if action.Button(c.Key("group"), g.allowLabel(), action.ButtonProps{Variant: action.Link, Size: theme.Small}).
							Tooltip(l10n.Tf("这几个程序都有 %s 经过验证的签名", g.vendor)).Clicked() {
							st.answerAll(g.prompts, apitypes.DecideAllow)
						}
					}
					if action.Button(c.Key("deny-all"), l10n.Tn(len(st.r.prompts), "全部拒绝（%d 个）", len(st.r.prompts)), action.ButtonProps{Variant: action.Link, Size: theme.Small}).
						Tooltip(l10n.T(denyAllNote)).Clicked() {
						st.answerAll(st.r.prompts, apitypes.DecideDeny)
					}
				})
			}
		})
		ui.Box(c).Grow(1)
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			// ticked again for every new question: unticking is a
			// choice about this one, not a setting that sticks
			remember := st.onceFor != p.ID
			choice.Checkbox(c, &remember, l10n.T("记住我的选择"), choice.CheckboxProps{}).
				Tooltip(l10n.T("勾上：以后不再问这个应用。不勾：只对这一次连接有效，下次还会问"))
			if remember {
				st.onceFor = ""
			} else {
				st.onceFor = p.ID
			}
			ui.Box(c).Grow(1)
			deny, allow := apitypes.DecideDeny, apitypes.DecideAllow
			if !remember {
				deny, allow = apitypes.DecideDenyOnce, apitypes.DecideOnce
			}
			if action.Button(c, l10n.T("拒绝"), action.ButtonProps{Size: theme.Small}).Clicked() {
				st.answerFromPanel(p, deny)
			}
			if action.Button(c, l10n.T("允许"), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
				st.answerFromPanel(p, allow)
			}
		})
	})
}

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

// panelTitle names the prompt window, as the system's window lists show it.
func panelTitle() string { return l10n.Tf("%s 询问", appName) }
