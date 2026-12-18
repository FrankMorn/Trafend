package main

import (
	"encoding/json"
	"fmt"
	"math"
	goruntime "runtime"
	"slices"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// 安全体检：有没有人从外面探测这台电脑，有没有人能在你不知情时看到
//你在上面做什么，应用联网有没有可疑之处。最紧急的在最上面。

var privacyGroups = []struct{ key, title, desc string }{
	{"probe", "外部探测", "端口扫描和反复尝试登录本机"},
	{"exposure", "对外开放", "其他设备能连接的端口，以及路由器转发到互联网的端口"},
	{"network", "网络环境", "当前网络的网关与 DNS，以及网关冒充和 DNS 篡改"},
	{"monitor", "监控和管控软件", "员工监控、终端管控、数据防泄漏、家长控制和间谍软件"},
	{"https", "HTTPS 解密", "加密连接是否被中途解密查看"},
	{"remote", "远程控制和设备管理", "他人能否远程连入，或由组织统一管理"},
	{"capaccess", "摄像头与麦克风", "近 7 天使用过摄像头、麦克风或位置的应用"},
	{"telemetry", "遥测", "应用向厂商上报的使用统计、诊断数据和崩溃报告"},
	{"persist", "开机启动与后台", "新增的开机启动项、系统服务和计划任务"},
	{"behavior", "应用联网行为", "定时上报、上传突增、可疑服务、少见端口、系统工具联网等"},
}

// probing reports a finding about someone outside probing this computer.
func probing(f apitypes.RiskFinding) bool { return f.Kind == "scan" || f.Kind == "brute" }

// persisting reports a finding about something new set to start by
// itself.
func persisting(f apitypes.RiskFinding) bool { return f.Kind == "persist" }

// probes are the open findings of someone probing from outside.
func (st *state) probes() int {
	n := 0
	for _, f := range st.r.risk.Findings {
		if probing(f) && !f.Acked {
			n++
		}
	}
	return n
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
	n := st.probes() + st.exposureAlerts()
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
			switch g.key {
			case "exposure":
				st.exposureGroup(c, tk, g.title)
				continue
			case "probe":
				st.riskGroup(c, tk, g.title, g.desc, "实时监测连入本机的连接，发现扫描或反复登录会立即提醒", probing)
				continue
			case "persist":
				if goruntime.GOOS != "windows" {
					continue // Windows only for now
				}
				st.riskGroup(c, tk, g.title, g.desc, "定期检查启动项、启动文件夹、系统服务和计划任务，新增的会列在这里", persisting)
				continue
			case "network":
				st.netenvSection(c, tk, g.title, g.desc)
				continue
			case "behavior":
				st.riskGroup(c, tk, g.title, g.desc, checked, func(f apitypes.RiskFinding) bool {
					return !probing(f) && !persisting(f) && !netFinding(f) && !capturing(f)
				})
				continue
			case "capaccess":
				st.capGroup(c, tk, g.title, g.desc)
				continue
			case "telemetry":
				st.telemetryGroup(c, tk, g.title, g.desc)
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
				section(c, tk, g.title, count, nil)
				if len(fs) == 0 {
					layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
						icon, color, text := lucide.CircleCheck(), tk.TextTertiary, "未发现"
						if r.At.IsZero() {
							icon, text = lucide.Clock(), "尚未检查"
						} else {
							color = tk.Success
						}
						ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
						ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
							ui.Text(c, text).FontSize(14)
							desc := g.desc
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
				"体检只发现和说明，不改动任何软件，如何处理由你决定。",
				"公司电脑装有管控软件通常属于合规，有疑问请咨询 IT。",
				"内核级安全软件（EDR）可先于 Trafend 看到网络流量；拦截它联网，不能阻止它在本机查看。",
				"Trafend 不是杀毒软件，未发现不代表不存在。",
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
	probes := st.probes()
	opened := st.exposureAlerts() // ports the router forwards from the internet
	warns += opened
	icon, color := lucide.ShieldCheck(), tk.Success
	title, desc := "未发现异常", "未发现外部探测、监控软件、HTTPS 解密或可疑上报。"
	if acked > 0 {
		title, desc = "无待处理项", fmt.Sprintf("%d 项均已确认，有新情况会再提醒。", acked)
	}
	switch {
	case r.At.IsZero() && r.Running:
		icon, color, title, desc = lucide.Loader(), tk.TextTertiary, "正在检查…", "约需十几秒。"
	case r.At.IsZero():
		icon, color, title, desc = lucide.ShieldQuestion(), tk.TextTertiary, "尚未体检", "检查这台电脑是否被监视或被探测，以及应用的可疑联网。"
	case probes > 0:
		icon, color = lucide.ShieldAlert(), tk.Error
		title = fmt.Sprintf("发现 %d 次外部探测", probes)
		desc = "有人在扫描本机端口或反复尝试登录。"
		if alerts > 0 {
			desc += fmt.Sprintf("另有 %d 项可能的监视。", alerts)
		} else if warns > 0 {
			desc += fmt.Sprintf("另有 %d 项值得留意。", warns)
		}
	case alerts > 0:
		icon, color = lucide.ShieldAlert(), tk.Error
		title = fmt.Sprintf("发现 %d 项可能的监视", alerts)
		desc = "下方列出各项能看到什么、如何处理。"
		if warns > 0 {
			desc = fmt.Sprintf("另有 %d 项值得留意。", warns) + desc
		}
	case warns > 0:
		icon, color = lucide.ShieldAlert(), tk.Warning
		title = fmt.Sprintf("%d 项值得留意", warns)
		desc = "通常是自行安装的软件或公司设置，请逐项确认。"
		if opened == warns {
			desc = "路由器把本机的端口开放到了互联网，请确认是否需要。"
		}
	}
	now := time.Now()
	busy := r.Running || now.Before(st.privScanAt.Add(privMinScan))
	step := 0
	if busy {
		title = "正在体检…"
		step = min(int(now.Sub(st.privScanAt)/privStep), len(privacySteps)-1)
		desc = privacySteps[step]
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
				badge.Draw(func(p *ui.Painter, rc ui.Rect) { gateScan(p, rc, tk) })
			} else if pop >= 0 {
				badge.Draw(func(p *ui.Painter, rc ui.Rect) { burst(p, rc, color, pop) })
			}
			badge.Children(func() {
				if busy {
					return // the mark, drawn
				}
				el := ui.Icon(c, icon).FontSize(30).TextColor(color)
				if pop >= 0 {
					s := backOut(pop)
					el.Scale(s, s)
				}
			})
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(4).Children(func() {
				ui.Text(c, title).FontSize(18).FontWeight(600)
				ui.Text(c, desc).FontSize(13).LineHeight(1.6).TextColor(tk.TextTertiary)
				if !r.At.IsZero() && !busy {
					ui.Text(c, "上次检查："+ago(r.At)+" · 每天自动检查").FontSize(12).TextColor(tk.TextQuaternary)
				}
			})
			ui.Column(c).Gap(8).AlignItems(ui.End).Shrink(0).Children(func() {
				if !busy && alerts+warns > 0 {
					v := action.Default
					if alerts > 0 {
						v = action.Primary
					}
					if action.Button(c, "复制给 AI 分析", action.ButtonProps{Variant: v, Size: theme.Small}).
						Tooltip("生成提问，可粘贴给 Claude、DeepSeek、豆包等 AI 助手分析。用户名、电脑名、邮箱和 IP 会隐去").Clicked() {
						mygo.Clipboard.WriteText(privacyPrompt(r))
						st.toast("已复制", "用户名、电脑名、邮箱和 IP 已隐去，可粘贴给任一 AI 助手逐项分析。")
					}
				}
				if !busy && !r.At.IsZero() && action.Button(c, "导出报告", action.ButtonProps{Size: theme.Small}).
					Tooltip("把所有还没确认的发现存成 Markdown 文件到「下载」").Clicked() {
					st.exportReport(st.openFindings())
				}
				label := "重新检查"
				switch {
				case busy:
					label = "正在检查…"
				case r.At.IsZero():
					label = "开始检查"
				}
				if busy {
					return // the title says so already
				}
				if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() {
					st.scanPrivacy()
				}
			})
		})
		if busy {
			// progress: the steps the line above names
			ui.Box(c).Height(3).Margin(0, 20, 0, 20).Draw(func(p *ui.Painter, rc ui.Rect) { scanSteps(p, rc, tk, step) })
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
	"核对运行中的程序和系统服务…",
	"检查内核驱动和网络过滤组件…",
	"连接知名网站，核对 HTTPS 证书…",
	"检查受信任的根证书…",
	"分析各应用近 24 小时的联网行为…",
	"检查远程控制和设备管理…",
	"即将完成…",
}

// gateScan draws Trafend's mark, four nested arches, while the check
// runs: a band of ink passes through them from the outside in, over and
// over, as the check goes through the computer. Still, it is the mark.
func gateScan(p *ui.Painter, rc ui.Rect, tk *theme.Tokens) {
	// the mark's geometry (brand/logo-on-light.svg): viewBox 280×240,
	// arches centred at x 140, legs from y 212 up to 120, arc height 96
	s := min(rc.W/280, rc.H/240)
	ox, oy := rc.X+(rc.W-280*s)/2, rc.Y+(rc.H-240*s)/2
	base := [4]float32{0.22, 0.4, 0.62, 0.92} // outer light, inner dark, as the mark
	k := float32(-1)
	if !p.Preferences().ReduceMotion {
		k = float32(p.Now().UnixMilli()%1600) / 1600 * 1.6 // 0..1.6: the band, then a pause
		p.AnimationFrameRate(60)
	}
	for i, a := range [4]float32{112, 86, 60, 34} {
		pts := [][2]float32{{140 - a, 212}, {140 - a, 120}}
		for n := 1; n < 24; n++ {
			t := math.Pi * float64(n) / 24
			pts = append(pts, [2]float32{140 - a*float32(math.Cos(t)), 120 - 96*float32(math.Sin(t))})
		}
		pts = append(pts, [2]float32{140 + a, 120}, [2]float32{140 + a, 212})
		for n := range pts {
			pts[n] = [2]float32{ox + pts[n][0]*s, oy + pts[n][1]*s}
		}
		alpha := base[i]
		if k >= 0 {
			// the band: arch i is reached at k = i/4 and fades after
			d := k - float32(i)/4
			if d >= 0 && d < 0.5 {
				alpha += (1 - alpha) * float32(math.Sin(float64(d/0.5)*math.Pi))
			}
		}
		p.StrokePolyline(pts, 16*s, tk.Text.Alpha(alpha))
	}
}

// scanSteps is the progress under the check: one segment per step it
// says it is on, filled as they pass, the current one breathing.
func scanSteps(p *ui.Painter, rc ui.Rect, tk *theme.Tokens, cur int) {
	n := len(privacySteps)
	const gap = 4
	w := (rc.W - gap*float32(n-1)) / float32(n)
	breathe := float32(0.55)
	if !p.Preferences().ReduceMotion {
		breathe = 0.35 + 0.4*float32(0.5+0.5*math.Sin(float64(p.Now().UnixMilli())/260))
		p.AnimationFrameRate(30)
	}
	for i := range n {
		r := ui.Rect{X: rc.X + float32(i)*(w+gap), Y: rc.Y, W: w, H: rc.H}
		switch {
		case i < cur:
			p.Fill(r, tk.Text, rc.H/2)
		case i == cur:
			p.Fill(r, tk.Text.Alpha(breathe), rc.H/2)
		default:
			p.Fill(r, tk.FillSecondary, rc.H/2)
		}
	}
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
			ui.Text(c, "已确认").FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			ui.Box(c).Grow(1)
			if action.Button(c, "撤销", action.ButtonProps{Variant: action.Text, Size: theme.Small}).Clicked() {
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
				ui.Text(c, "正在运行").FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
			}
		})
		ui.Column(c).Margin(10, 0, 0, 16).Gap(6).Children(func() {
			// 2. what it can see: the point
			if f.Sees != "" {
				ui.Text(c, "能看到："+f.Sees).FontSize(14).LineHeight(1.6).TextColor(tk.Text)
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
					if action.Button(c, "联网规则", action.ButtonProps{Size: theme.Small}).Clicked() {
						st.openApp(f.AppID)
					}
					if action.Button(c, "查看连接", action.ButtonProps{Size: theme.Small}).Clicked() {
						q := allLogs()
						q.appID, q.rng = f.AppID, "7d"
						st.openLog(q)
					}
				}
				if open && action.Button(c, "导出报告", action.ButtonProps{Size: theme.Small}).Tooltip("存成 Markdown 文件到「下载」，可以发给 IT 或留档").Clicked() {
					st.exportReport([]reportItem{privacyItem(f)})
				}
				ui.Box(c).Grow(1)
				if n := len(f.Evidence); n > 0 {
					label := fmt.Sprintf("证据（%d）", n)
					if open {
						label = "收起"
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
		return "刚刚"
	case d < time.Hour:
		return fmt.Sprintf("%d 分钟前", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%d 小时前", int(d.Hours()))
	}
	return t.Format("1 月 2 日")
}

// privacyHint is a line on the overview when the privacy check found
// something worth a look.
func (st *state) privacyHint(c *ui.Context, tk *theme.Tokens) {
	n := st.privacyAlerts()
	if n == 0 {
		return
	}
	color, title := tk.Warning, fmt.Sprintf("安全体检：%d 项值得留意", n)
	for _, f := range st.r.privacy.Findings {
		if f.Level == "alert" && !f.Acked {
			color, title = tk.Error, "安全体检：发现可能的监视"
			break
		}
	}
	if st.probes() > 0 {
		color, title = tk.Error, "安全体检：发现外部探测"
	}
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Row().Margin(16, 0, 0, 0).Padding(14, 20).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Icon(c, lucide.ScanEye()).FontSize(20).TextColor(color).Shrink(0)
		ui.Text(c, title).FontSize(14).Grow(1).Basis(0).MinWidth(0)
		more(c, "查看", func() { st.goTo(route{page: "privacy"}) })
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
		return "确认正常"
	case f.Group == "https", f.ID == "mdm", f.ID == "domain", f.ID == "kernel":
		return "我知道了"
	}
	return "由我安装"
}

// notifyPrivacy tells the user when a check finds something new that
// deserves a look: software or a setting not seen in an earlier check.
// What was already told, or called fine, stays quiet.
func (st *state) notifyPrivacy(r apitypes.PrivacyReport) {
	known := map[string]bool{}
	for _, k := range st.prefs.PrivacyKnown {
		known[k] = true
	}
	var cur []string
	var fresh []apitypes.PrivacyFinding
	for _, f := range r.Findings {
		if f.Acked || f.Level == "info" {
			continue
		}
		k := f.ID + "|" + f.Title
		cur = append(cur, k)
		if !known[k] {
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
	title := "安全体检有新发现"
	for _, f := range fresh {
		if f.Level == "alert" {
			title = "发现疑似监视软件"
			break
		}
	}
	body := fresh[0].Title
	if len(fresh) > 1 {
		body += fmt.Sprintf(" · 另有 %d 项", len(fresh)-1)
	}
	mygo.NewNotification(mygo.NotificationOptions{ID: "privacy", Title: title, Body: body}).Show()
}
