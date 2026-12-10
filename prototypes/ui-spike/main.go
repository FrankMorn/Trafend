// ui-spike 是 Trafend 的界面验证原型（M0：V9 观感与长列表、V11 中文输入法、V12 读屏）。
// 数据全是假的，不连接任何核心服务。
//
// 外观完全使用 MyGo 的默认组件和默认主题（跟随系统的浅色/深色和强调色），
// 页面结构沿用 MyGo 官方 gallery 示例的写法：侧边栏 + 大标题 + 白色卡片。
//
//	go run .            # 默认 1000 个应用
//	go run . -apps 5000 # 加大压力
package main

import (
	"flag"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/chart"
)

const titleBarHeight = 44

// 与 MyGo gallery 示例相同的几种样式
var (
	window   = s.Of(s.Direction(s.Horizontal), s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch))
	mainPane = s.Of(s.Grow(1), s.MinWidth(0))
	pageBody = s.Of(s.Grow(1), s.Padding(4, 32, 28), s.Gap(18))
	title    = s.Of(s.FontSize(26), s.FontWeight(s.Bold))
	small    = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	bold     = s.FontWeight(s.Bold)
	grow     = s.Grow(1)
	row      = s.Of(s.Direction(s.Horizontal), s.Gap(8), s.Align(s.Center))
	cardLook = s.Of(s.Padding(18), s.Gap(12), s.Radius(10), s.Background(s.Palette.Background), s.BorderWidth(1),
		s.BorderColor(s.Palette.Border), s.Shadow(s.BoxShadow{Y: 1, Blur: 3, Color: s.RGBA(0, 0, 0, 0.06)}))
	cardTitle = s.Of(s.FontSize(15), s.FontWeight(s.Bold))
	listBox   = s.Of(s.Grow(1), s.Radius(10), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Background(s.Palette.Background), s.Overflow(s.Clip))
)

func card(title string, body func()) ui.Element {
	return ui.Column().BaseStyle(cardLook).Children(func() {
		if title != "" {
			ui.Text(title).Style(cardTitle)
		}
		body()
	})
}

// grid 把卡片按 n 列等宽排列。
func grid(n int, cards ...func()) {
	ui.Box().Style(s.Columns(s.Repeat(n, s.Fr(1))), s.Gap(16), s.Align(s.Stretch)).Children(func() {
		for _, fn := range cards {
			ui.Column().Style(s.MinWidth(0)).Children(fn)
		}
	})
}

func svg(shapes string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round">` + shapes + `</svg>`))
}

var (
	icHome  = svg(`<path d="M2 7.5 8 2.5l6 5"/><path d="M3.5 6.5V13.5h9V6.5"/>`)
	icApps  = svg(`<rect x="2" y="2" width="5" height="5" rx="1.3"/><rect x="9" y="2" width="5" height="5" rx="1.3"/><rect x="2" y="9" width="5" height="5" rx="1.3"/><rect x="9" y="9" width="5" height="5" rx="1.3"/>`)
	icLog   = svg(`<path d="M5.5 4h8.5M5.5 8h8.5M5.5 12h8.5"/><circle cx="2.5" cy="4" r=".6"/><circle cx="2.5" cy="8" r=".6"/><circle cx="2.5" cy="12" r=".6"/>`)
	icLab   = svg(`<path d="M6 2h4M6.5 2v4.5L3 12.5A1.2 1.2 0 0 0 4 14h8a1.2 1.2 0 0 0 1-1.5L9.5 6.5V2"/>`)
	icBlock = svg(`<circle cx="8" cy="8" r="6"/><path d="m3.8 3.8 8.4 8.4"/>`)
	icCheck = svg(`<circle cx="8" cy="8" r="6"/><path d="m5.5 8 1.8 1.8 3.2-3.6"/>`)
)

// accents 是可选的强调色，第一个（零值）表示跟随系统。
var accents = []struct {
	name  string
	color s.Color
}{
	{"跟随系统", s.Color{}},
	{"蓝色", s.Hex("#2563eb")},
	{"紫色", s.Hex("#7c3aed")},
	{"粉色", s.Hex("#db2777")},
	{"红色", s.Hex("#dc2626")},
	{"橙色", s.Hex("#ea580c")},
	{"绿色", s.Hex("#16a34a")},
	{"青色", s.Hex("#0d9488")},
	{"石墨", s.Hex("#52525b")},
}

var icGear = svg(`<circle cx="8" cy="8" r="2.2"/><path d="M8 1.8v1.6M8 12.6v1.6M1.8 8h1.6M12.6 8h1.6M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M3.6 12.4l1.1-1.1M11.3 4.7l1.1-1.1"/>`)

// ---------------- 状态 ----------------

type state struct {
	page       *ui.Signal[string]
	protecting *ui.Signal[bool]
	live       *ui.Signal[bool] // 模拟实时流量：每秒更新所有应用
	query      *ui.Signal[string]
	filter     *ui.Signal[int] // 0 全部 1 已允许 2 已阻止
	logFilter  *ui.Signal[int]
	appearance *ui.Signal[int] // 0 跟随系统 1 浅色 2 深色
	accent     *ui.Signal[int] // accents 的下标，0 跟随系统
	rounded    *ui.Signal[int] // 0 标准 1 圆润
	apps       []*app
	items      *ui.Memo[[]*app]
	log        []logEntry
	hours      []float64
}

func newState(n int) *state {
	return &state{
		page:       ui.NewSignal("home"),
		protecting: ui.NewSignal(true),
		live:       ui.NewSignal(false),
		query:      ui.NewSignal(""),
		filter:     ui.NewSignal(0),
		logFilter:  ui.NewSignal(0),
		appearance: ui.NewSignal(0),
		accent:     ui.NewSignal(0),
		rounded:    ui.NewSignal(0),
		apps:       makeApps(n),
		log:        makeLog(3000),
		hours:      hourly(),
	}
}

func main() {
	n := flag.Int("apps", 1000, "应用列表的行数")
	flag.Parse()
	st := newState(*n)

	mygo.App.WhenReady(func() {
		mygo.NewWindow(mygo.WindowOptions{
			Title:          "流盾",
			Width:          1080,
			Height:         740,
			MinWidth:       820,
			MinHeight:      540,
			TitleBarStyle:  mygo.TitleBarHiddenInset,
			TitleBarHeight: titleBarHeight,
			Content:        ui.View(st.view),
		})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func (st *state) view() {
	c := ui.Current()
	st.startLive(c)
	st.items = ui.NewMemoFunc(st.visibleApps, nil)
	st.applyTheme(c)

	ui.Row().Style(window).Children(func() {
		ui.Column().Style(s.Width(200), s.NoShrink(true), s.Background(s.Palette.Surface)).Children(func() {
			ui.Box().Style(s.Height(titleBarHeight), s.NoShrink(true)).DragWindow()
			ui.Sidebar(st.page, func() {
				ui.SidebarSection("流盾", nil, func() {
					ui.SidebarItem("home", icHome, "概览")
					ui.SidebarItem("apps", icApps, "应用")
					ui.SidebarItem("log", icLog, "记录")
					ui.SidebarItem("settings", icGear, "设置")
				})
				ui.SidebarSection("开发", nil, func() {
					ui.SidebarItem("lab", icLab, "验证项")
				})
			}).Style(grow).Label("页面")
		})
		ui.Column().Style(mainPane).Children(func() {
			ui.Box().Style(s.Dynamic(func() s.Attr {
				return s.Of(s.Height(titleBarHeight), s.NoShrink(true), s.Padding(0, c.TitleBar().Get().Right, 0, 0))
			})).DragWindow()
			ui.Dynamic(func() {
				switch st.page.Get() {
				case "apps":
					st.appsPage()
				case "log":
					st.logPage()
				case "lab":
					st.labPage()
				case "settings":
					st.settingsPage()
				default:
					st.homePage()
				}
			})
		})
	})
}

// ---------------- 概览 ----------------

func (st *state) homePage() {
	c := ui.Current()
	ui.ScrollView().Style(pageBody).Children(func() {
		ui.Text("概览").Style(title)

		card("", func() {
			ui.Row().Style(s.Gap(16), s.Align(s.Center)).Children(func() {
				ui.Column().Style(grow, s.Gap(4)).Children(func() {
					ui.Text(func() string {
						if st.protecting.Get() {
							return "保护已开启"
						}
						return "保护已暂停"
					}).Style(s.FontSize(17), bold)
					ui.Text(func() string {
						if st.protecting.Get() {
							return "一切正常。新应用第一次联网时，会先问你。"
						}
						return "现在所有应用都能随意联网。"
					}).Style(small)
				})
				ui.Show(st.protecting, func() {
					ui.Button("暂停 1 小时").OnClick(func() { st.protecting.Set(false); c.Toast("已暂停 1 小时") })
				})
				ui.Switch(st.protecting, "").Label("保护开关")
			})
		})

		grid(3,
			func() {
				stat("今日拦截", func() string { return fmt.Sprint(st.totalBlocked()) }, "比昨天少 12%")
			},
			func() { stat("今日流量", func() string { return humanBytes(st.totalBytes()) }, "下载占 86%") },
			func() { stat("应用", func() string { return fmt.Sprint(len(st.apps)) }, "3 个等你决定") },
		)

		grid(2,
			func() { card("每小时拦截", st.hourChart).Style(s.Height(s.Fill)) },
			func() { card("流量最多", st.topApps).Style(s.Height(s.Fill)) },
		)

		card("最近拦截", func() {
			shown := 0
			for _, e := range st.log {
				if !e.Blocked {
					continue
				}
				logRow(e)
				if shown++; shown == 5 {
					break
				}
			}
			ui.Row().Style(row).Children(func() {
				ui.Spacer()
				ui.Button("查看全部").OnClick(func() { st.logFilter.Set(1); st.page.Set("log") })
			})
		})
	})
}

func stat(label string, value func() string, sub string) {
	card("", func() {
		ui.Text(label).Style(small)
		ui.Text(value).Style(s.FontSize(26), bold)
		ui.Text(sub).Style(small)
	})
}

func (st *state) hourChart() {
	labels := make([]string, 24)
	for h := range labels {
		labels[h] = fmt.Sprint(h)
	}
	x := chart.NewBand(labels...).Padding(0.3, 0.1)
	_, hi := chart.Extent(st.hours...)
	y := chart.NewLinear(0, hi).Nice(3)
	ticks := y.Ticks(3)
	var bottom []chart.Tick
	for _, h := range []int{0, 6, 12, 18, 23} {
		bottom = append(bottom, chart.Tick{At: x.At(h), Value: float64(h), Label: fmt.Sprint(h)})
	}
	chart.Plot(chart.Axes{Left: ticks, Bottom: bottom, Gap: 6}, func(area ui.Element) {
		area.Draw(func(p *ui.Painter, r ui.Rect) {
			for _, t := range ticks {
				py := chart.Y(r, t.At)
				p.Line(r.X, py, r.X+r.W, py, 1, p.Theme().Border)
			}
		})
		for h, v := range st.hours {
			chart.Rect(x.Band(h), y.Span(0, v)).
				Style(s.Radius(2), s.Background(s.Palette.Accent)).
				Tooltip(fmt.Sprintf("%d 点：拦截 %.0f 次", h, v))
		}
	}).Label("每小时拦截次数").Style(s.Height(160), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
}

func (st *state) topApps() {
	top := st.top(5)
	ui.Column().Style(s.Gap(10)).Children(func() {
		for _, a := range top {
			ui.Column().Style(s.Gap(4)).Children(func() {
				ui.Row().Style(row).Children(func() {
					ui.Text(a.Name).Style(grow, s.MinWidth(0), s.SingleLine(true))
					ui.Text(func() string { return humanBytes(a.Bytes.Get()) }).Style(small, s.NoShrink(true))
				})
				ui.ProgressBar(func() float64 { return float64(a.Bytes.Get()) / float64(max(top[0].Bytes.Get(), 1)) })
			})
		}
	})
}

func logRow(e logEntry) {
	ui.Row().Style(row, s.Gap(10)).Children(func() {
		if e.Blocked {
			ui.Icon(icBlock).Style(s.Width(16), s.Height(16), s.NoShrink(true), s.TextColor(s.Palette.Danger))
		} else {
			ui.Icon(icCheck).Style(s.Width(16), s.Height(16), s.NoShrink(true), s.TextColor(s.Palette.Success))
		}
		verb, tail := "访问了", "已允许"
		if e.Blocked {
			verb, tail = "想连接", "已拦截 · "+e.Reason
		}
		ui.Text(fmt.Sprintf("%s %s %s", e.App, verb, e.Domain)).Style(grow, s.MinWidth(0), s.SingleLine(true))
		ui.Text(tail).Style(small, s.NoShrink(true))
		ui.Text(fmt.Sprintf("%d 分钟前", e.Minutes)).Style(small, s.Width(64), s.NoShrink(true))
	})
}

// ---------------- 应用 ----------------

func (st *state) visibleApps() []*app {
	q := strings.ToLower(strings.TrimSpace(st.query.Get()))
	f := st.filter.Get()
	out := make([]*app, 0, len(st.apps))
	for _, a := range st.apps {
		if q != "" && !strings.Contains(strings.ToLower(a.Name), q) && !strings.Contains(strings.ToLower(a.Vendor), q) {
			continue
		}
		if f == 1 && !a.Allowed.Peek() || f == 2 && a.Allowed.Peek() {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (st *state) appsPage() {
	items := st.items
	ui.Column().Style(pageBody).Children(func() {
		ui.Text("应用").Style(title)
		ui.Row().Style(row, s.Gap(12)).Children(func() {
			ui.SearchField(st.query).Placeholder("搜索应用或开发者").Label("搜索应用").Style(s.Width(280))
			ui.Segmented(st.filter, "全部", "已允许", "已阻止").Label("筛选")
			ui.Spacer()
			ui.Text(func() string { return fmt.Sprintf("%d 个", len(items.Get())) }).Style(small)
		})
		ui.Show(func() bool { return len(items.Get()) == 0 }, func() {
			ui.Text("没有找到匹配的应用").Style(small, s.Padding(12, 0))
		}, func() {
			ui.List(items, func(a *app) int { return a.ID }, func(a *app, r ui.ListRow) {
				ui.Row().Style(row, s.Gap(12), s.Padding(0, 16), s.Height(s.Fill)).Children(func() {
					ui.Column().Style(grow, s.Gap(1), s.MinWidth(0)).Children(func() {
						ui.Text(a.Name).Style(s.SingleLine(true))
						ui.Text(a.Vendor).Style(small)
					})
					ui.Text(func() string { return humanBytes(a.Bytes.Get()) }).Style(small, s.Width(80))
					ui.Text(func() string { return fmt.Sprintf("拦截 %d", a.Blocked.Get()) }).Style(small, s.Width(60))
					ui.Switch(a.Allowed, "").Label(a.Name + " 允许联网")
				})
			}).RowHeight(52).RowLabel(func(a *app) string { return a.Name }).
				Label("应用列表").Style(listBox)
		})
	})
}

// ---------------- 记录 ----------------

func (st *state) logPage() {
	items := ui.NewMemoFunc(func() []logEntry {
		if st.logFilter.Get() == 0 {
			return st.log
		}
		out := []logEntry{}
		for _, e := range st.log {
			if e.Blocked {
				out = append(out, e)
			}
		}
		return out
	}, nil)
	ui.Column().Style(pageBody).Children(func() {
		ui.Text("记录").Style(title)
		ui.Segmented(st.logFilter, "全部", "仅拦截").Label("筛选记录")
		ui.List(items, func(e logEntry) int { return e.ID }, func(e logEntry, _ ui.ListRow) {
			ui.Box().Style(s.Padding(0, 16), s.Height(s.Fill), s.Justify(s.Center)).Children(func() { logRow(e) })
		}).RowHeight(40).RowLabel(func(e logEntry) string { return e.App + " " + e.Domain }).
			Label("连接记录").Style(listBox)
	})
}

// ---------------- 设置 ----------------

// applyTheme 按「外观」「强调色」「圆角」三个设置生成主题。
func (st *state) applyTheme(c *ui.Context) {
	ui.Effect(func() {
		p := c.Preferences()
		build := func(base *ui.Theme) *ui.Theme {
			t := base.WithPreferences(p)
			if a := accents[st.accent.Get()].color; a.IsSet() {
				t = t.WithAccent(a)
			}
			u := *t
			if st.rounded.Get() == 1 {
				u.Radius = 10
			}
			return &u
		}
		light, dark := build(ui.LightTheme()), build(ui.DarkTheme())
		switch st.appearance.Get() {
		case 1:
			c.SetTheme(light)
		case 2:
			c.SetTheme(dark)
		default:
			c.SetThemes(light, dark)
		}
	})
}

func (st *state) settingsPage() {
	ui.ScrollView().Style(pageBody).Children(func() {
		ui.Text("设置").Style(title)
		card("外观", func() {
			settingRow("外观", func() {
				ui.Segmented(st.appearance, "跟随系统", "浅色", "深色").Label("外观")
			})
			ui.Divider()
			settingRow("强调色", func() {
				ui.Text(func() string { return accents[st.accent.Get()].name }).Style(small)
				ui.Row().Style(row, s.Gap(10)).Children(func() {
					for i, a := range accents {
						st.swatch(i, a.name, a.color)
					}
				})
			})
			ui.Divider()
			settingRow("圆角", func() {
				ui.Segmented(st.rounded, "标准", "圆润").Label("圆角")
			})
		})
		card("预览", func() {
			ui.Row().Style(row, s.Gap(12)).Children(func() {
				ui.PrimaryButton("主要按钮")
				ui.Button("普通按钮")
				ui.Switch(ui.NewSignal(true), "开关")
				ui.Checkbox(ui.NewSignal(true), "复选框")
			})
			ui.ProgressBar(0.62)
		})
	})
}

func settingRow(label string, control func()) {
	ui.Row().Style(row, s.Gap(16), s.Padding(4, 0)).Children(func() {
		ui.Text(label).Style(s.Width(80))
		ui.Spacer()
		control()
	})
}

// swatch 是一个强调色的圆点，选中时外面有一圈环。
func (st *state) swatch(i int, name string, col s.Color) {
	ui.Box().Style(s.Dynamic(func() s.Attr {
		ring := s.Transparent
		if st.accent.Get() == i {
			ring = s.Palette.Text
		}
		return s.Of(s.Width(26), s.Height(26), s.Radius(13), s.Padding(3), s.BorderWidth(2), s.BorderColor(ring))
	})).Role(ui.RoleRadio).Focusable().Label(name).Tooltip(name).
		OnClick(func() { st.accent.Set(i) }).Children(func() {
		dot := s.Of(s.Width(s.Fill), s.Height(s.Fill), s.Radius(10))
		if col.IsSet() {
			ui.Box().Style(dot, s.Background(col))
			return
		}
		// 跟随系统：彩虹色圆点，和 macOS 的「多彩」一样
		var stops []ui.GradientStop
		for k, a := range accents[1 : len(accents)-1] {
			stops = append(stops, ui.GradientStop{Color: a.color, At: float32(k) / float32(len(accents)-3)})
		}
		ui.Box().Style(dot, ui.GradientFill(ui.ConicGradient{Stops: stops}))
	})
}

// ---------------- 验证项 ----------------

func (st *state) labPage() {
	ui.ScrollView().Style(pageBody).Children(func() {
		ui.Text("验证项").Style(title)
		card("压测", func() {
			ui.Switch(st.live, "模拟实时流量（每秒更新全部应用的流量和拦截数）")
		})
		card("检查清单", func() {
			for _, t := range []string{
				"V9  整体观感（浅色、深色模式都看一下）",
				"V9  应用页 1000 行快速滚动；开启「模拟实时流量」后是否仍流畅",
				"V9  任务管理器里的 CPU、GPU、内存（前台 / 最小化）",
				"V11 应用页搜索框用中文输入法：候选框位置、组字显示、上屏",
				"V12 读屏软件（讲述人 / VoiceOver）操作开关和列表",
			} {
				ui.Checkbox(ui.NewSignal(false), t)
			}
		})
	})
}

// ---------------- 汇总与实时模拟 ----------------

func (st *state) totalBlocked() int {
	n := 0
	for _, a := range st.apps {
		n += a.Blocked.Get()
	}
	return n
}

func (st *state) totalBytes() int64 {
	var n int64
	for _, a := range st.apps {
		n += a.Bytes.Get()
	}
	return n
}

func (st *state) top(n int) []*app {
	out := make([]*app, 0, n+1)
	for _, a := range st.apps {
		out = append(out, a)
		for i := len(out) - 1; i > 0 && out[i].Bytes.Peek() > out[i-1].Bytes.Peek(); i-- {
			out[i], out[i-1] = out[i-1], out[i]
		}
		if len(out) > n {
			out = out[:n]
		}
	}
	return out
}

// startLive 每秒检查一次「模拟实时流量」开关，开着就更新所有应用。
func (st *state) startLive(c *ui.Context) {
	tick := 0
	var step func()
	step = func() {
		if st.live.Peek() {
			tick++
			for i, a := range st.apps {
				a.Bytes.Update(func(b int64) int64 { return b + int64((i*7919+tick*104729)%200_000) })
				if (i+tick)%17 == 0 {
					a.Blocked.Update(func(n int) int { return n + 1 })
				}
			}
		}
		c.After(time.Second, step)
	}
	c.After(time.Second, step)
}
