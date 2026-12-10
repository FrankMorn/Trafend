// ui-lobe：用 lobe-mygo 组件重做的界面原型。全部用 lobe 默认的黑白配色，不设品牌色。
// 页面布局照 lobe-mygo 的 examples/desktop：内容卡片顶部一条细标题栏，正文居中限宽，
// 小号分组标题 + 无边框列表行，设置页用 form 分组。
// 各页面之间可以点击下钻：概览 → 应用详情 / 带筛选的记录，应用详情 → 带筛选的记录。
package main

import (
	"log"
	"os"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/form"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/nav"
	"github.com/lobehub/lobe-mygo/pkg/theme"
)

// ---------------- 状态 ----------------

// prefs 是设置页的内容。
type prefs struct {
	Appearance int  // 0 跟随系统 1 浅色 2 深色
	AskNew     bool // 新应用第一次联网时先问我
	AutoStart  bool // 开机自动启动
	Notify     bool // 拦截时发系统通知
}

// route 是当前看的页面；page 为 "app" 时 appID 是哪个应用。
type route struct {
	page  string
	appID int
}

// appQuery 是应用页的筛选和排序。
type appQuery struct {
	tab  int    // 0 全部 1 已允许 2 已阻止
	sort string // traffic / blocked / conns / name
	text string
}

// logQuery 是记录页的筛选和排序。从别的页面点进来时会带上 app、domain、hour、reason。
type logQuery struct {
	kind   int // 0 全部 1 仅拦截 2 已放行
	appID  int
	domain string
	hour   int    // -1 表示不限
	reason string // "" 表示全部原因
	text   string
	order  string // new / old
}

func allLogs() logQuery { return logQuery{hour: -1, order: "new"} }

type state struct {
	route      route
	history    []route
	protecting bool
	live       bool
	navOpen    bool
	navWidth   float32
	checks     [4]bool
	settings   *form.Form[prefs]
	lab        *form.Form[struct{}]
	aq         appQuery
	icons      iconCache // 应用图标（原型：取自本机已安装的应用）
	allDomains bool      // 应用详情里“连过的网站”是否展开全部
	lq         logQuery

	apps    []*app
	byID    map[int]*app
	log     []logEntry
	nextID  int
	appList ui.ListState
	logList ui.ListState
	appRows []*app     // 本帧筛选排序后的应用
	logRows []logEntry // 本帧筛选排序后的记录
}

func newState(n int) *state {
	apps := makeApps(n)
	st := &state{
		route: route{page: "home"}, protecting: true, navOpen: true, navWidth: 220,
		settings: form.New(prefs{AskNew: true, AutoStart: true}),
		lab:      form.New(struct{}{}),
		aq:       appQuery{sort: "traffic"},
		lq:       allLogs(),
		apps:     apps,
		byID:     map[int]*app{},
		log:      makeLog(apps, 20000),
	}
	for _, a := range apps {
		st.byID[a.ID] = a
	}
	st.nextID = len(st.log) + 1
	st.appList.Key = func(i int) any { return st.appRows[i].ID }
	st.logList.Key = func(i int) any { return st.logRows[i].ID }
	return st
}

// goTo 跳到 r，把当前页面记进历史，供“返回”用。
func (st *state) goTo(r route) {
	if r == st.route {
		return
	}
	st.history = append(st.history, st.route)
	if len(st.history) > 50 {
		st.history = st.history[1:]
	}
	st.route = r
}

func (st *state) back() {
	if n := len(st.history); n > 0 {
		st.route, st.history = st.history[n-1], st.history[:n-1]
	}
}

func (st *state) openApp(id int) {
	st.allDomains = false
	st.goTo(route{page: "app", appID: id})
}

// openLog 带着筛选条件打开记录页。
func (st *state) openLog(q logQuery) {
	st.lq = q
	st.logList = ui.ListState{Key: st.logList.Key}
	st.goTo(route{page: "log"})
}

// openApps 带着排序打开应用页。
func (st *state) openApps(q appQuery) {
	st.aq = q
	st.goTo(route{page: "apps"})
}

// tick 模拟实时数据：每秒流量增加，并新增两条“刚刚”的记录。
func (st *state) tick(n int) {
	for i, a := range st.apps {
		a.Bytes += int64((i*7919+n*104729)%300) << 10
	}
	fresh := make([]logEntry, 0, 2)
	for k := range 2 {
		a := st.apps[(n*7+k*13)%40]
		e := logEntry{ID: st.nextID, AppID: a.ID, App: a.Name, Minute: nowMinute, Domain: plainDomains[(n+k)%len(plainDomains)]}
		if !a.Allowed {
			e.Blocked, e.Reason = true, reasonApp
		} else if (n+k)%3 == 0 {
			e.Domain, e.Blocked, e.Reason = adDomains[(n+k)%len(adDomains)], true, reasonAds
		}
		st.nextID++
		a.Conns++
		if e.Blocked {
			a.Blocked++
		}
		fresh = append(fresh, e)
	}
	st.log = append(fresh, st.log...)
}

// ---------------- 外壳 ----------------

// uiLang 是界面文字的语言。以后做多语言时，跟着界面语言一起切换。
const uiLang = "zh-Hans"

type navEntry struct {
	key, label string
	icon       func() *ui.SVG
}

var navItems = []navEntry{
	{"home", "概览", lucide.House},
	{"apps", "应用", lucide.LayoutGrid},
	{"log", "记录", lucide.ScrollText},
	{"settings", "设置", lucide.Settings},
}

func (st *state) applyAppearance(c *ui.Context) {
	switch st.settings.Values.Appearance {
	case 1:
		c.SetTheme(theme.Default().Theme(false))
	case 2:
		c.SetTheme(theme.Default().Theme(true))
	default:
		theme.Apply(c)
	}
}

func (st *state) view(c *ui.Context) {
	st.applyAppearance(c)
	tk := theme.TokensOf(c)
	// 界面文字是简体中文：标明语言，系统才会统一用中文字体画汉字。
	// 不标的话，日语系统会用日文字体画，日文字体里没有的简体字（记、动、换……）
	// 再回退到别的字体，同一行里粗细不一。
	root := ui.Column(c).Fill().Lang(uiLang)
	if !c.Vibrancy() {
		root.Background(tk.BgLayout)
	}
	root.Children(func() {
		st.titleBar(c)
		ui.Row(c).Grow(1).Basis(0).MinHeight(0).AlignItems(ui.Stretch).Children(func() {
			st.sidebar(c, tk)
			st.content(c, tk)
		})
		feedback.ToastHost(c, feedback.ToastHostProps{})
	})
}

// titleBar 是可拖动窗口的顶栏：折叠侧边栏、返回。
func (st *state) titleBar(c *ui.Context) {
	bar := c.TitleBar()
	h := float32(38)
	if bar.Height > 0 {
		h = bar.Height
	}
	left := float32(12)
	if bar.Left > 0 {
		left = max(bar.Left+8, 80)
	}
	ui.Row(c).Height(h).Shrink(0).Gap(4).AlignItems(ui.Center).Padding(0, bar.Right+12, 0, left).DragWindow().Children(func() {
		icon, title := lucide.PanelLeftClose(), "收起侧边栏"
		if !st.navOpen {
			icon, title = lucide.PanelLeftOpen(), "展开侧边栏"
		}
		if action.ActionIcon(c, icon, action.ActionIconProps{Size: theme.Small, Title: title}).Clicked() {
			st.navOpen = !st.navOpen
		}
		if action.ActionIcon(c, lucide.ArrowLeft(), action.ActionIconProps{Size: theme.Small, Title: "返回"}).
			Disabled(len(st.history) == 0).Clicked() {
			st.back()
		}
	})
}

// sidebar 用 lobe 的 DraggableSideNav：拖右边缘调宽，拖窄到一定程度或点按钮折叠成图标栏。
func (st *state) sidebar(c *ui.Context, tk *theme.Tokens) {
	items := make([]display.ListItem, 0, len(navItems)+2)
	for _, n := range navItems {
		items = append(items, display.ListItem{Key: n.key, Label: n.label, Icon: n.icon()})
	}
	items = append(items, display.ListItem{Divider: true}, display.ListItem{Key: "lab", Label: "验证项", Icon: lucide.FlaskConical()})
	active := st.route.page
	if active == "app" {
		active = "apps"
	}
	layout.DraggableSideNav(c, &st.navWidth, &st.navOpen, layout.DraggableSideNavProps{
		MinWidth: 56,
		MaxWidth: 320,
		NoBorder: true,
		Header: func(n layout.SideNavState) {
			ui.Row(c).Height(40).Padding(0, 8, 4, 12).Gap(10).AlignItems(ui.Center).Children(func() {
				logo(c, tk.Dark, 26)
				if n.Expanded {
					ui.Row(c).Grow(1).Basis(0).MinWidth(0).Opacity(1 - n.Collapse).TextColor(tk.Text).Children(func() {
						wordmark(c, 15)
					})
				}
			})
		},
		Footer: func(n layout.SideNavState) {
			// 底部一行显示保护状态
			ui.Row(c).Padding(8, 8, 12, 20).Gap(10).AlignItems(ui.Center).Children(func() {
				dot, label := tk.Success, "保护中"
				if !st.protecting {
					dot, label = tk.TextQuaternary, "已暂停"
				}
				ui.Box(c).Size(8, 8).Radius(4).Shrink(0).Background(dot)
				if n.Expanded {
					ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary).SingleLine().Opacity(1 - n.Collapse)
				}
			})
		},
	}, func(n layout.SideNavState) {
		ui.Column(c).Padding(0, 8).Children(func() {
			if k := display.List(c, display.ListProps{Items: items, Active: active, Collapse: n.Collapse, RailWidth: n.RailWidth - 16}); k != "" {
				st.goTo(route{page: k})
			}
		})
	})
}

// content 是右侧的圆角内容卡片：顶部一条 46px 的标题栏，下面是页面。
func (st *state) content(c *ui.Context, tk *theme.Tokens) {
	edge := tk.Border
	if tk.Dark {
		edge = tk.BorderSecondary
	}
	ui.Column(c).Grow(1).Basis(0).MinWidth(0).Margin(0, 8, 8, 0).
		Radius(tk.BorderRadiusLG).Background(tk.BgContainer).Border(1, edge).Clip().
		Children(func() {
			ui.Row(c).Height(46).Shrink(0).Padding(8, 12).Gap(4).AlignItems(ui.Center).Justify(ui.SpaceBetween).Children(func() {
				ui.Row(c).Gap(2).AlignItems(ui.Center).Children(func() { st.header(c, tk) })
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() { st.headerActions(c, tk) })
			})
			switch st.route.page {
			case "apps":
				st.appsPage(c, tk)
			case "log":
				st.logPage(c, tk)
			default:
				ui.Scroll(c.Key(st.route)).Grow(1).Basis(0).Children(func() {
					switch st.route.page {
					case "app":
						st.appPage(c, tk)
					case "settings":
						st.settingsPage(c, tk)
					case "lab":
						st.labPage(c, tk)
					default:
						st.homePage(c, tk)
					}
				})
			}
		})
}

// header 是标题栏左边：普通页面显示标题，应用和记录页显示筛选标签，详情页显示面包屑。
func (st *state) header(c *ui.Context, tk *theme.Tokens) {
	switch st.route.page {
	case "apps":
		dotTabs(c, tk, &st.aq.tab, "全部", "已允许", "已阻止")
	case "log":
		dotTabs(c, tk, &st.lq.kind, "全部", "仅拦截", "已放行")
	case "app":
		a := st.byID[st.route.appID]
		nav.Breadcrumb(c, nav.BreadcrumbProps{Items: []nav.BreadcrumbItem{
			{Title: "应用", OnClick: func() { st.goTo(route{page: "apps"}) }},
			{Title: a.Name},
		}}).PaddingX(4)
	default:
		title := "验证项"
		for _, n := range navItems {
			if n.key == st.route.page {
				title = n.label
			}
		}
		ui.Text(c, title).FontWeight(500).PaddingX(4)
	}
}

// headerActions 是标题栏右边的操作；目前没有页面需要。
func (st *state) headerActions(c *ui.Context, tk *theme.Tokens) {}

func (st *state) toggleProtection(c *ui.Context) {
	st.protecting = !st.protecting
	if !st.protecting {
		feedback.ShowToast(c, feedback.ToastProps{Title: "已暂停保护", Description: "1 小时后自动恢复"})
	}
}

// ---------------- 通用小部件（照 lobe examples/desktop 的写法） ----------------

// dotTabs 是标题栏里的文字标签，选中的加粗，下面一个小圆点。
func dotTabs(c *ui.Context, tk *theme.Tokens, selected *int, labels ...string) {
	ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
		for i, label := range labels {
			active := *selected == i
			b := ui.ButtonBase(c.Key(i)).Role(ui.RoleTab).AccessSelected(active).Label(label).
				Padding(4, 8).Cursor(ui.CursorPointer)
			color, weight := tk.TextTertiary, 400
			switch {
			case active:
				color, weight = tk.Text, 600
			case b.Hovered():
				color = tk.TextSecondary
			}
			b.Children(func() {
				ui.Text(c, label).FontSize(14).LineHeight(22.0 / 14).FontWeight(weight).TextColor(color)
				if active {
					ui.Box(c).Absolute().Bottom(-2).Left(0).Right(0).Children(func() {
						ui.Box(c).Size(4, 4).Radius(2).Background(tk.Text).AlignSelf(ui.Center)
					}).Column().AlignItems(ui.Center)
				}
			})
			if b.Clicked() {
				*selected = i
			}
		}
	})
}

// page 是居中限宽的正文。
func page(c *ui.Context, width, top float32, body func()) {
	ui.Column(c).AlignItems(ui.Center).Padding(top, 24, 48, 24).Children(func() {
		ui.Column(c).Width(width).MaxWidthPercent(100).Children(body)
	})
}

// section 是小号灰色分组标题，后面跟一个计数小标签，右边可放操作。
func section(c *ui.Context, tk *theme.Tokens, title, count string, extra func()) {
	ui.Row(c).Gap(6).Height(24).AlignItems(ui.Center).Children(func() {
		ui.Text(c, title).FontSize(12).LineHeight(18.0 / 12).FontWeight(600).LetterSpacing(0.48).TextColor(tk.TextSecondary)
		if count != "" {
			ui.Row(c).MinWidth(20).Height(18).PaddingX(5).Radius(5).Background(tk.FillTertiary).Center().Children(func() {
				ui.Text(c, count).FontSize(12).LineHeight(1).FontWeight(500).FontFeatures("tnum").TextColor(tk.TextTertiary)
			})
		}
		ui.Box(c).Grow(1)
		if extra != nil {
			extra()
		}
	})
}

// more 是分组标题右边的文字按钮，如“查看全部”。
func more(c *ui.Context, label string, onClick func()) {
	if action.Button(c, label, action.ButtonProps{Variant: action.Text, Size: theme.Small}).Margin(0, -8, 0, 0).Clicked() {
		onClick()
	}
}

// span 是列表行标题里的一段文字：应用名加粗，连接词用浅灰，其余常规。
type span struct {
	text string
	kind int // spanPlain / spanStrong / spanMuted
}

const (
	spanPlain = iota
	spanStrong
	spanMuted
)

func plain(s string) []span  { return []span{{s, spanPlain}} }
func strong(s string) []span { return []span{{s, spanStrong}} }

// connectTitle 是记录行的标题：「**应用** 想连接 网址」。
func connectTitle(app, domain string) []span {
	return []span{{app, spanStrong}, {" 想连接 ", spanMuted}, {domain, spanPlain}}
}

func spanText(title []span) string {
	var b strings.Builder
	for _, s := range title {
		b.WriteString(s.text)
	}
	return b.String()
}

// item 是无边框的列表行：左边小图标，标题 + 灰色说明，右边附加内容；悬停时浅灰底。
// onClick 不为空时整行可点，右边出现一个小箭头。行高约 50。
func item(c *ui.Context, tk *theme.Tokens, lead func(), title []span, desc string, trail func(), onClick func()) {
	label := spanText(title)
	var row ui.Element
	if onClick != nil {
		row = ui.ButtonBase(c).Label(label).Row().Justify(ui.Start).Cursor(ui.CursorPointer)
	} else {
		row = ui.Row(c)
	}
	row.Gap(12).Padding(6, 10).Margin(0, -10).Radius(tk.BorderRadiusLG).AlignItems(ui.Center)
	hovered := row.Hovered()
	if hovered {
		row.Background(tk.FillQuaternary)
	}
	row.Children(func() {
		ui.Row(c).Size(28, 28).Shrink(0).Center().Children(lead)
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(1).Children(func() {
			ui.Row(c).MinWidth(0).AlignItems(ui.Baseline).Children(func() {
				for i, s := range title {
					txt := ui.Text(c.Key(i), s.text).FontSize(14).LineHeight(20.0 / 14).SingleLine().PreserveSpaces()
					switch s.kind {
					case spanStrong:
						txt.FontWeight(600).TextColor(tk.Text).Shrink(0)
					case spanMuted:
						txt.TextColor(tk.TextTertiary).Shrink(0)
					default:
						weight := 500
						if len(title) > 1 {
							weight = 400 // 和加粗的应用名同行时用常规，拉开层次
						}
						txt.FontWeight(weight).TextColor(tk.Text).Shrink(1).MinWidth(0)
					}
				}
			})
			if desc != "" {
				ui.Text(c, desc).FontSize(12).LineHeight(18.0 / 12).TextColor(tk.TextTertiary).SingleLine()
			}
		})
		if trail != nil {
			trail()
		}
		if onClick != nil {
			chevron := tk.TextQuaternary
			if hovered {
				chevron = tk.TextSecondary
			}
			ui.Icon(c, lucide.ChevronRight()).FontSize(16).TextColor(chevron).Shrink(0)
		}
	})
	if onClick != nil && row.Clicked() {
		onClick()
	}
}

func small(c *ui.Context, tk *theme.Tokens, s string) ui.Element {
	return ui.Text(c, s).FontSize(12).LineHeight(18.0 / 12).TextColor(tk.TextTertiary).FontFeatures("tnum").NoWrap()
}

// initial 是应用的首字小方块。
func initial(c *ui.Context, tk *theme.Tokens, name string, size float32) {
	ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
		ui.Text(c, string([]rune(name)[:1])).FontSize(size * 0.46).FontWeight(600).TextColor(tk.TextSecondary)
	})
}

func blockedIcon(c *ui.Context, tk *theme.Tokens, blocked bool) func() {
	return func() {
		if blocked {
			ui.Icon(c, lucide.Ban()).FontSize(18).TextColor(tk.Error)
		} else {
			ui.Icon(c, lucide.Globe()).FontSize(18).TextColor(tk.TextQuaternary)
		}
	}
}

// statCard 是一排可点的数字，放在一张带阴影的卡片里，中间竖线分隔。
type stat struct {
	label, value, sub string
	onClick           func()
}

func statCard(c *ui.Context, tk *theme.Tokens, stats ...stat) {
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Row().Padding(6).Gap(6).Children(func() {
		for i, s := range stats {
			if i > 0 {
				ui.Box(c.Key(-i)).Width(1).Margin(10, 0).Background(tk.BorderSecondary)
			}
			var col ui.Element
			if s.onClick != nil {
				col = ui.ButtonBase(c.Key(i)).Label(s.label).Column().AlignItems(ui.Start).Cursor(ui.CursorPointer)
			} else {
				col = ui.Column(c.Key(i))
			}
			col.Grow(1).Basis(0).Gap(4).Padding(10, 14).Radius(tk.BorderRadius)
			if s.onClick != nil && col.Hovered() {
				col.Background(tk.FillQuaternary)
			}
			col.Children(func() {
				ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
					ui.Text(c, s.label).FontSize(12).TextColor(tk.TextTertiary)
					if s.onClick != nil {
						ui.Icon(c, lucide.ChevronRight()).FontSize(12).TextColor(tk.TextQuaternary)
					}
				})
				ui.Text(c, s.value).FontSize(24).FontWeight(600).FontFeatures("tnum")
				ui.Text(c, s.sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
			})
			if s.onClick != nil && col.Clicked() {
				s.onClick()
			}
		}
	})
}

// ---------------- 启动 ----------------

func main() {
	st := newState(1000)
	if p := os.Getenv("UI_PAGE"); p != "" { // 调试用：启动时直接打开某页
		st.route.page = p
	}
	mygo.App.WhenReady(func() {
		win := mygo.NewWindow(mygo.WindowOptions{
			Title:                appName,
			Width:                1120,
			Height:               760,
			MinWidth:             900,
			MinHeight:            600,
			TitleBarStyle:        mygo.TitleBarHidden,
			TrafficLightPosition: &mygo.Point{X: 12, Y: 12},
			Vibrancy:             mygo.VibrancySidebar,
			BackgroundColor:      "light-dark(#f8f8f8, #000000)",
			Content:              ui.View(st.view),
		})
		go st.loadIcons(win)
		go func() {
			n := 0
			for range time.Tick(time.Second) {
				win.Update(func() {
					if st.live {
						n++
						st.tick(n)
					}
				})
			}
		}()
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
