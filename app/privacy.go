package main

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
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

// 隐私体检：有没有人能在你不知情时看到你在这台电脑上做什么。

var privacyGroups = []struct{ key, title, desc string }{
	{"monitor", l10n.N("监控和管控软件"), l10n.N("员工监控、终端管控、数据防泄漏、家长控制和间谍软件")},
	{"https", l10n.N("HTTPS 有没有被解密"), l10n.N("加密网页的内容会不会被中途看到")},
	{"behavior", l10n.N("按行为发现"), l10n.N("定时上报、上传突增、陌生去处、藏数据的 DNS 查询")},
	{"remote", l10n.N("远程控制和设备管理"), l10n.N("别人能不能连进这台电脑，或由组织统一管理")},
}

func (st *state) loadPrivacy() {
	call(st, apitypes.MPrivacyGet, nil, func(r apitypes.PrivacyReport) {
		st.r.privacy = r
		if r.At.IsZero() && !r.Running && !st.r.privacyAsked {
			st.r.privacyAsked = true
			st.scanPrivacy() // never checked: check now
		}
	})
}

func (st *state) scanPrivacy() {
	st.privScanAt, st.privDoneAt = time.Now(), time.Time{}
	call(st, apitypes.MPrivacyScan, nil, func(r apitypes.PrivacyReport) { st.r.privacy = r })
}

func (st *state) privacyEvent(ev string, data json.RawMessage) {
	var r apitypes.PrivacyReport
	if json.Unmarshal(data, &r) != nil {
		return
	}
	now := time.Now()
	switch ev {
	case "running": // started elsewhere (the daily check)
		if now.Sub(st.privScanAt) > time.Minute {
			st.privScanAt = now
		}
	case "done": // the result pops up once the scan has shown long enough
		st.privDoneAt = now
		if end := st.privScanAt.Add(privMinScan); end.After(now) {
			st.privDoneAt = end
		}
		st.r.privacy = r
		st.notifyPrivacy(r)
		return
	}
	st.r.privacy = r
}

// privacyAlerts is how many findings deserve a look (alert or warn).
func (st *state) privacyAlerts() int {
	n := 0
	for _, f := range st.r.privacy.Findings {
		if f.Level != "info" && !f.Acked {
			n++
		}
	}
	return n
}

func (st *state) privacyPage(c *ui.Context, tk *theme.Tokens) {
	r := st.r.privacy
	page(c, 760, 32, func() {
		st.privacyVerdict(c, tk, r)
		for _, g := range privacyGroups {
			var fs []apitypes.PrivacyFinding
			for _, f := range r.Findings {
				if f.Group == g.key {
					fs = append(fs, f)
				}
			}
			checked := ""
			for _, ch := range r.Checks {
				if ch.Group == g.key {
					checked = ch.Text
				}
			}
			if g.key == "behavior" {
				st.riskGroup(c, tk, l10n.T(g.title), l10n.T(g.desc), checked)
				continue
			}
			ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
				// open ones first; acknowledged ones are not counted
				slices.SortStableFunc(fs, func(a, b apitypes.PrivacyFinding) int { return cmpBool(a.Acked, b.Acked) })
				count, open := "", 0
				for _, f := range fs {
					if !f.Acked {
						open++
					}
				}
				if open > 0 {
					count = fmt.Sprint(open)
				}
				section(c, tk, l10n.T(g.title), count, nil)
				if len(fs) == 0 {
					layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
						icon, color, text := lucide.CircleCheck(), tk.TextTertiary, l10n.T("没有发现")
						if r.At.IsZero() {
							icon, text = lucide.Clock(), l10n.T("还没检查")
						} else {
							color = tk.Success
						}
						ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
						ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
							ui.Text(c, text).FontSize(14)
							desc := l10n.T(g.desc)
							if checked != "" {
								desc = checked
							}
							ui.Text(c, desc).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
						})
					})
					return
				}
				for _, f := range fs {
					st.privacyFinding(c, tk, f)
				}
				if checked != "" {
					ui.Text(c, checked).FontSize(12).TextColor(tk.TextQuaternary)
				}
			})
		}
		ui.Column(c).Margin(32, 0, 0, 0).Gap(6).Children(func() {
			for _, s := range []string{
				l10n.T("体检只找出线索并说明，不会动任何软件；该怎么处理由你决定。"),
				l10n.T("公司配发的电脑装管控软件通常是合规的，有疑问先问 IT。"),
				l10n.T("内核级的安全软件（EDR）可能在 Trafend 之前就能看到网络，拦住它的联网不代表它看不到本机。"),
				l10n.T("Trafend 不是杀毒软件，没发现不等于一定没有。"),
			} {
				ui.Text(c, "· "+s).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
			}
		})
	})
}

func (st *state) privacyVerdict(c *ui.Context, tk *theme.Tokens, r apitypes.PrivacyReport) {
	alerts, warns := 0, 0
	acked := 0
	for _, f := range r.Findings {
		if f.Acked {
			acked++
			continue
		}
		switch f.Level {
		case "alert":
			alerts++
		case "warn":
			warns++
		}
	}
	icon, color := lucide.ShieldCheck(), tk.Success
	title, desc := l10n.T("没有发现监视你的迹象"), l10n.T("没找到监控软件、HTTPS 解密或可疑的上报行为。")
	if acked > 0 {
		title, desc = l10n.T("没有需要处理的"), l10n.Tn(acked, "发现的 %d 处你都确认过没问题。有新情况会再提醒你。", acked)
	}
	switch {
	case r.At.IsZero() && r.Running:
		icon, color, title, desc = lucide.Loader(), tk.TextTertiary, l10n.T("正在检查…"), l10n.T("大约需要十几秒。")
	case r.At.IsZero():
		icon, color, title, desc = lucide.ShieldQuestion(), tk.TextTertiary, l10n.T("还没有体检过"), l10n.T("看看有没有人能在你不知情时看到你在这台电脑上做什么。")
	case alerts > 0:
		icon, color = lucide.ShieldAlert(), tk.Error
		title = l10n.Tn(alerts, "发现 %d 处可能在监视你", alerts)
		desc = l10n.T("下面写了它们是什么、能看到什么，以及你可以怎么做。")
		if warns > 0 {
			desc = l10n.Tn(warns, "另有 %d 处值得留意。%s", warns, desc)
		}
	case warns > 0:
		icon, color = lucide.ShieldAlert(), tk.Warning
		title = l10n.Tn(warns, "有 %d 处值得留意", warns)
		desc = l10n.T("多半是你自己装的软件或公司的设置，看一眼确认一下。")
	}
	now := time.Now()
	busy := r.Running || now.Before(st.privScanAt.Add(privMinScan))
	if busy {
		title = l10n.T("正在体检…")
		desc = l10n.T(privacySteps[min(int(now.Sub(st.privScanAt)/privStep), len(privacySteps)-1)])
		c.After(200 * time.Millisecond) // the step text moves on
	}
	pop := float32(-1) // the result appearing: 0→1
	if since := now.Sub(st.privDoneAt); !busy && !st.privDoneAt.IsZero() && since < privPop {
		pop = float32(since) / float32(privPop)
		c.After(16 * time.Millisecond)
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Column().Children(func() {
		ui.Row(c).Gap(16).Padding(20).AlignItems(ui.Center).Children(func() {
			badge := ui.Box(c).Size(56, 56).Shrink(0).Center()
			if busy {
				badge.Draw(func(p *ui.Painter, rc ui.Rect) { radar(p, rc, tk) })
			} else if pop >= 0 {
				badge.Draw(func(p *ui.Painter, rc ui.Rect) { burst(p, rc, color, pop) })
			}
			badge.Children(func() {
				ic := icon
				if busy {
					ic, color = lucide.ScanEye(), tk.Text
				}
				el := ui.Icon(c, ic).FontSize(30).TextColor(color)
				if pop >= 0 {
					s := backOut(pop)
					el.Scale(s, s)
				}
			})
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
				ui.Text(c, title).FontSize(18).FontWeight(600)
				ui.Text(c, desc).FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
				if !r.At.IsZero() && !busy {
					ui.Text(c, l10n.Tf("上次检查：%s · 每天自动检查一次", ago(r.At))).FontSize(12).TextColor(tk.TextQuaternary)
				}
			})
			ui.Column(c).Gap(8).AlignItems(ui.End).Shrink(0).Children(func() {
				if !busy && alerts+warns > 0 {
					v := action.Default
					if alerts > 0 {
						v = action.Primary
					}
					if action.Button(c, l10n.T("复制给 AI 分析"), action.ButtonProps{Variant: v, Size: theme.Small}).
						Tooltip(l10n.T("生成一段提问，粘贴给 Claude、DeepSeek、豆包等 AI 助手，让它帮你判断。用户名、电脑名、邮箱和 IP 会先隐去")).Clicked() {
						mygo.Clipboard.WriteText(privacyPrompt(r))
						st.toast(l10n.T("已复制，可以粘贴给 AI 了"), l10n.T("用户名、电脑名、邮箱和 IP 已隐去。粘贴给 Claude、DeepSeek、豆包等任一 AI 助手，它会逐项帮你判断。"))
					}
				}
				label := l10n.T("重新检查")
				switch {
				case busy:
					label = l10n.T("正在检查…")
				case r.At.IsZero():
					label = l10n.T("开始检查")
				}
				if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Disabled(busy).Clicked() {
					st.scanPrivacy()
				}
			})
		})
		if busy {
			// progress: an estimate that slows down near the end, until the result is in
			ui.Box(c).Height(2).Margin(0, 20, 0, 20).Draw(func(p *ui.Painter, rc ui.Rect) {
				e := float64(p.Now().Sub(st.privScanAt)) / float64(8*time.Second)
				f := float32(1-math.Exp(-2*e)) * 0.95
				p.Fill(rc, tk.FillSecondary, 1)
				p.Fill(ui.Rect{X: rc.X, Y: rc.Y, W: rc.W * f, H: rc.H}, tk.Text, 1)
				p.AnimationFrameRate(60)
			})
			ui.Box(c).Height(12)
		}
	})
}

const (
	privMinScan = 3200 * time.Millisecond // the check shows at least this long
	privStep    = 900 * time.Millisecond
	privPop     = 700 * time.Millisecond
)

var privacySteps = []string{
	l10n.N("正在核对运行的程序和系统服务…"),
	l10n.N("正在查看内核里的驱动和网络钩子…"),
	l10n.N("正在连知名网站，核对 HTTPS 证书…"),
	l10n.N("正在检查受信任的根证书…"),
	l10n.N("正在分析各个应用过去 24 小时的联网行为…"),
	l10n.N("正在检查远程控制和设备管理…"),
	l10n.N("马上就好…"),
}

// radar is a sweep turning around the badge while the check runs.
func radar(p *ui.Painter, rc ui.Rect, tk *theme.Tokens) {
	cx, cy := rc.X+rc.W/2, rc.Y+rc.H/2
	turn := float64(p.Now().UnixMilli()%1400) / 1400 * 2 * math.Pi
	const n = 18
	for i := range n {
		a := turn - float64(i)*0.16
		alpha := float32(1 - float64(i)/n)
		rad := float32(2.6) * (0.5 + 0.5*alpha)
		x := cx + float32(math.Cos(a))*26
		y := cy + float32(math.Sin(a))*26
		p.Fill(ui.Rect{X: x - rad, Y: y - rad, W: 2 * rad, H: 2 * rad}, tk.Text.Alpha(alpha*0.85), rad)
	}
	// a soft pulse behind the eye
	b := float32(0.5 + 0.5*math.Sin(float64(p.Now().UnixMilli())/500))
	g := 14 + 4*b
	p.Fill(ui.Rect{X: cx - g, Y: cy - g, W: 2 * g, H: 2 * g}, tk.FillTertiary.Alpha(0.6+0.4*b), g)
	p.AnimationFrameRate(60)
}

// burst is a ring that spreads from the result as it appears.
func burst(p *ui.Painter, rc ui.Rect, col ui.Color, k float32) {
	cx, cy := rc.X+rc.W/2, rc.Y+rc.H/2
	g := 16 + 22*k
	p.Stroke(ui.Rect{X: cx - g, Y: cy - g, W: 2 * g, H: 2 * g}, col.Alpha(0.6*(1-k)), g, 2)
	p.AnimationFrameRate(60)
}

// backOut overshoots a little and settles: 0→1.
func backOut(k float32) float32 {
	const s = 1.9
	k--
	return 0.4 + 0.6*(k*k*((s+1)*k+s)+1)
}

func (st *state) ackPrivacy(id string, ok bool) {
	call(st, apitypes.MPrivacyAck, map[string]any{"id": id, "ok": ok}, func(r apitypes.PrivacyReport) { st.r.privacy = r })
}

func (st *state) privacyFinding(c *ui.Context, tk *theme.Tokens, f apitypes.PrivacyFinding) {
	if f.Acked {
		// looked at and fine: one quiet line
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Padding(10, 16).Gap(10).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, lucide.CircleCheck()).FontSize(16).TextColor(tk.TextTertiary).Shrink(0)
			ui.Text(c, f.Title).FontSize(14).TextColor(tk.TextSecondary).SingleLine().Shrink(1).MinWidth(0)
			ui.Text(c, l10n.T("你已确认没问题")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			ui.Box(c).Grow(1)
			if action.Button(c, l10n.T("撤销"), action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
				st.ackPrivacy(f.ID, false)
			}
		})
		return
	}
	color := tk.TextTertiary
	switch f.Level {
	case "alert":
		color = tk.Error
	case "warn":
		color = tk.Warning
	}
	open := st.privOpen[f.ID]
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(16, 20).Gap(0).Children(func() {
		// 1. what it is
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(8, 8).Radius(4).Shrink(0).Background(color)
			ui.Text(c, f.Title).FontSize(16).FontWeight(600).Shrink(1).MinWidth(0)
			if f.Kind != "" {
				ui.Row(c).Height(20).PaddingX(6).Radius(5).Background(tk.FillTertiary).Center().Shrink(0).Children(func() {
					ui.Text(c, f.Kind).FontSize(12).TextColor(tk.TextSecondary)
				})
			}
			if f.Running {
				ui.Text(c, l10n.T("正在运行")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			}
		})
		ui.Column(c).Margin(10, 0, 0, 16).Gap(6).Children(func() {
			// 2. what it can see: the point
			if f.Sees != "" {
				ui.Text(c, l10n.Tf("能看到：%s", f.Sees)).FontSize(14).LineHeight(1.6).TextColor(tk.Text)
			}
			// 3. what to do
			if f.Advice != "" {
				ui.Text(c, f.Advice).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary)
			}
			// 4. evidence, on request
			if open && (len(f.Evidence) > 0 || f.Path != "") {
				ui.Column(c).Margin(4, 0, 0, 0).Padding(10, 12).Radius(tk.BorderRadius).Background(tk.FillQuaternary).Gap(2).Children(func() {
					for _, e := range f.Evidence {
						ui.Text(c, e).FontSize(12).LineHeight(1.6).TextColor(tk.TextSecondary)
					}
					if f.Path != "" {
						ui.Text(c, f.Path).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary).Selectable()
					}
				})
			}
			// 5. actions: the answer first, then where to look
			ui.Row(c).Margin(8, 0, 0, 0).Gap(8).AlignItems(ui.Center).Children(func() {
				v := action.Primary
				if f.Level == "info" {
					v = action.Default
				}
				if action.Button(c, ackLabel(f), action.ButtonProps{Variant: v, Size: theme.Small}).Clicked() {
					st.ackPrivacy(f.ID, true)
				}
				if f.AppID != "" {
					if action.Button(c, l10n.T("管理它的联网"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.openApp(f.AppID)
					}
					if action.Button(c, l10n.T("看它的连接"), action.ButtonProps{Size: theme.Small}).Clicked() {
						q := allLogs()
						q.appID, q.rng = f.AppID, "7d"
						st.openLog(q)
					}
				}
				ui.Box(c).Grow(1)
				if n := len(f.Evidence); n > 0 {
					label := l10n.Tf("证据（%d）", n)
					if open {
						label = l10n.T("收起证据")
					}
					if action.Button(c, label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).Clicked() {
						if st.privOpen == nil {
							st.privOpen = map[string]bool{}
						}
						st.privOpen[f.ID] = !open
					}
				}
			})
		})
	})
}

// ago is a time in plain words: 刚刚, 5 分钟前, 3 小时前, 12 月 9 日.
func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return l10n.T("刚刚")
	case d < time.Hour:
		return l10n.Tn(int(d.Minutes()), "%d 分钟前", int(d.Minutes()))
	case d < 24*time.Hour:
		return l10n.Tn(int(d.Hours()), "%d 小时前", int(d.Hours()))
	}
	return t.Format(l10n.T("1 月 2 日"))
}

// privacyHint is a line on the overview when the privacy check found
// something worth a look.
func (st *state) privacyHint(c *ui.Context, tk *theme.Tokens) {
	n := st.privacyAlerts()
	if n == 0 {
		return
	}
	color, title := tk.Warning, l10n.Tn(n, "隐私体检：有 %d 处值得留意", n)
	for _, f := range st.r.privacy.Findings {
		if f.Level == "alert" && !f.Acked {
			color, title = tk.Error, l10n.T("隐私体检：发现可能在监视你的软件或设置")
			break
		}
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Row().Margin(16, 0, 0, 0).Padding(14, 20).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, lucide.ScanEye()).FontSize(20).TextColor(color).Shrink(0)
		ui.Text(c, title).FontSize(14).Grow(1).Basis(0).MinWidth(0)
		more(c, l10n.T("查看"), func() { st.goTo(route{page: "privacy"}) })
	})
}

func cmpBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// ackLabel is how the user says a finding is fine, in words that fit it.
func ackLabel(f apitypes.PrivacyFinding) string {
	switch {
	case f.Group == "behavior":
		return l10n.T("我认识它，没问题")
	case f.Group == "https", f.ID == "mdm", f.ID == "domain", f.ID == "kernel":
		return l10n.T("我知道，没问题")
	}
	return l10n.T("是我装的，没问题")
}

// notifyPrivacy tells the user when a check finds something new that
// deserves a look: software or a setting not seen in an earlier check.
// What was already told, or called fine, stays quiet.
func (st *state) notifyPrivacy(r apitypes.PrivacyReport) {
	// A finding is known by its ID, level and how much evidence it has,
	// not by its title: the title is in the language in use, and a change
	// of language is nothing new. Keys of the older form (ID|title) still
	// count as known for their ID.
	known, knownID := map[string]bool{}, map[string]bool{}
	for _, k := range st.prefs.PrivacyKnown {
		known[k] = true
		if id, _, ok := strings.Cut(k, "|"); ok {
			knownID[id] = true
		}
	}
	var cur []string
	var fresh []apitypes.PrivacyFinding
	for _, f := range r.Findings {
		if f.Acked || f.Level == "info" {
			continue
		}
		k := fmt.Sprintf("%s#%s#%d", f.ID, f.Level, len(f.Evidence))
		cur = append(cur, k)
		if !known[k] && !knownID[f.ID] {
			fresh = append(fresh, f)
		}
	}
	if !slices.Equal(cur, st.prefs.PrivacyKnown) {
		st.prefs.PrivacyKnown = cur
		st.savePrefs()
	}
	if len(fresh) == 0 || st.win == nil || (st.route.page == "privacy" && st.win.IsVisible()) {
		return
	}
	title := l10n.T("隐私体检有新发现")
	for _, f := range fresh {
		if f.Level == "alert" {
			title = l10n.T("隐私体检发现可能在监视你的软件或设置")
			break
		}
	}
	body := l10n.Tf("「%s」", fresh[0].Title)
	if fresh[0].Sees != "" {
		body = l10n.Tf("「%s」：能看到%s", fresh[0].Title, fresh[0].Sees)
	}
	if n := len(fresh) - 1; n > 0 {
		body = l10n.Tn(n, "%s。另有 %d 处", body, n)
	}
	body = l10n.Tf("%s。点这里查看。", body)
	mygo.NewNotification(mygo.NotificationOptions{ID: "privacy", Title: title, Body: body}).Show()
}
