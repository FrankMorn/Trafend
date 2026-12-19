package main

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/nav"
	"github.com/lobehub/lobe-mygo/pkg/theme"
	"trafend.local/core/pkg/l10n"
)

type navEntry struct {
	key, label string
	icon       func() *ui.SVG
}

var navItems = []navEntry{
	{"home", l10n.N("概览"), lucide.House},
	{"apps", l10n.N("应用"), lucide.LayoutGrid},
	{"log", l10n.N("网络活动"), lucide.ScrollText},
	{"agents", l10n.N("智能体网控"), lucide.SquareTerminal},
	{"privacy", l10n.N("安全体检"), lucide.ScanEye},
	{"settings", l10n.N("设置"), lucide.Settings},
}

func (st *state) view(c *ui.Context) {
	st.applyAppearance(c)
	tk := theme.TokensOf(c)
	// 标明界面文字的语言，系统才会用这种语言的字形画汉字。
	root := ui.Column(c).Fill().Lang(uiLang())
	if !c.Vibrancy() {
		root.Background(tk.BgLayout)
	}
	root.Children(func() {
		st.titleBar(c)
		ui.Row(c).Grow(1).Basis(0).MinHeight(0).AlignItems(ui.Stretch).Children(func() {
			if st.prefs.Onboarded {
				st.sidebar(c, tk)
			}
			st.content(c, tk)
		})
		st.dialogs(c, tk)
		st.toastHost(c)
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
		if !st.prefs.Onboarded {
			return
		}
		icon, title := lucide.PanelLeftClose(), l10n.T("收起侧边栏")
		if !st.navOpen {
			icon, title = lucide.PanelLeftOpen(), l10n.T("展开侧边栏")
		}
		if action.ActionIcon(c, icon, action.ActionIconProps{Size: theme.Small, Title: title}).Clicked() {
			st.navOpen = !st.navOpen
		}
		if action.ActionIcon(c, lucide.ArrowLeft(), action.ActionIconProps{Size: theme.Small, Title: l10n.T("返回")}).
			Disabled(len(st.history) == 0).Clicked() {
			st.back()
		}
	})
}

// statusDot is the colour of the traffic light.
func (st *state) statusDot(tk *theme.Tokens) (ui.Color, string) {
	s := st.r.status
	switch {
	case !st.r.connected:
		return tk.TextQuaternary, l10n.T("未连接")
	case s.Paused:
		return tk.Warning, l10n.T("已暂停")
	case s.Level == "red":
		return tk.Error, l10n.T("异常")
	case s.Level == "yellow":
		return tk.Warning, l10n.T("需要注意")
	}
	return tk.Success, l10n.T("保护中")
}

// sidebar 用 lobe 的 DraggableSideNav：拖右边缘调宽，拖窄到一定程度或点按钮折叠成图标栏。
func (st *state) sidebar(c *ui.Context, tk *theme.Tokens) {
	navItems := func(collapse float32) []display.ListItem {
		items := make([]display.ListItem, 0, len(navItems))
		for _, n := range navItems {
			if n.key == "agents" && !st.r.agentsSeen && st.route.page != "agents" {
				continue // shown once an AI agent connected this week
			}
			it := display.ListItem{Key: n.key, Label: l10n.T(n.label), Icon: n.icon()}
			pending := 0
			switch n.key {
			case "apps":
				pending = len(st.r.prompts)
			case "privacy":
				pending = st.privacyAlerts()
			}
			if pending > 0 {
				if collapse > 0 {
					// icon rail: a red dot on the icon
					icon := it.Icon
					it.Avatar = func() {
						feedback.Badge(c, feedback.BadgeProps{Dot: true}, func() { ui.Icon(c, icon).FontSize(16) })
					}
				} else {
					// red count bubble at the end of the row
					it.ShowAction = true
					it.Actions = func() { countBubble(c, tk, pending) }
				}
			}
			items = append(items, it)
		}
		return items
	}
	active := st.route.page
	if active == "app" {
		active = "apps"
	}
	if active == "diagnose" {
		active = "log"
	}
	layout.DraggableSideNav(c, &st.navW, &st.navOpen, layout.DraggableSideNavProps{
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
			ui.Row(c).Padding(8, 8, 12, 20).Gap(10).AlignItems(ui.Center).Children(func() {
				dot, label := st.statusDot(tk)
				if st.r.embedded {
					label = l10n.Tf("%s · 开发模式", label)
				}
				ui.Box(c).Size(8, 8).Radius(4).Shrink(0).Background(dot)
				if n.Expanded {
					ui.Text(c, label).FontSize(12).TextColor(tk.TextTertiary).SingleLine().Opacity(1 - n.Collapse)
				}
			})
		},
	}, func(n layout.SideNavState) {
		ui.Column(c).Padding(0, 8).Children(func() {
			if k := display.List(c, display.ListProps{Items: navItems(n.Collapse), Active: active, Collapse: n.Collapse, RailWidth: n.RailWidth - 16}); k != "" {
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
	margin := float32(0)
	if !st.prefs.Onboarded {
		margin = 8
	}
	ui.Column(c).Grow(1).Basis(0).MinWidth(0).Margin(0, 8, 8, margin).
		Radius(tk.BorderRadiusLG).Background(tk.BgContainer).Border(1, edge).Clip().
		Children(func() {
			if !st.prefs.Onboarded {
				ui.Scroll(c).Grow(1).Basis(0).Children(func() { st.welcomePage(c, tk) })
				st.welcomeFooter(c, tk)
				return
			}
			ui.Row(c).Height(46).Shrink(0).Padding(8, 12).Gap(4).AlignItems(ui.Center).Justify(ui.SpaceBetween).Children(func() {
				ui.Row(c).Gap(2).AlignItems(ui.Center).Children(func() { st.header(c, tk) })
			})
			if !st.r.connected {
				st.disconnected(c, tk)
				return
			}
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
					case "privacy":
						st.privacyPage(c, tk)
					case "agents":
						st.agentsPage(c, tk)
					case "diagnose":
						st.diagnosePage(c, tk)
					default:
						st.homePage(c, tk)
					}
				})
			}
		})
}

// disconnected is shown while the core is not reachable.
func (st *state) disconnected(c *ui.Context, tk *theme.Tokens) {
	ui.Column(c).Grow(1).Center().Gap(12).Padding(24).Children(func() {
		desc := st.r.connErr
		if desc == "" {
			desc = l10n.T("正在连接…")
		}
		display.Empty(c, display.EmptyProps{Icon: lucide.Unplug(), Title: l10n.T("未连接 Trafend 核心"), Description: desc})
		ui.Text(c, l10n.T("核心未运行时网络照常可用，但不受保护。")).FontSize(13).TextColor(tk.TextTertiary)
		if action.Button(c, l10n.T("重新连接"), action.ButtonProps{Variant: action.Filled, Size: theme.Small}).Clicked() {
			st.r.connErr = l10n.T("正在连接…")
			go st.connect(false, 0)
		}
	})
}

// header 是标题栏左边：普通页面显示标题，应用和记录页显示筛选标签，详情页显示面包屑。
func (st *state) header(c *ui.Context, tk *theme.Tokens) {
	switch st.route.page {
	case "apps":
		dotTabs(c, tk, &st.aq.tab, map[int]int{3: len(st.r.prompts)}, l10n.T("全部"), l10n.T("已允许"), l10n.T("已拒绝"), l10n.T("待决定"))
	case "log":
		dotTabs(c, tk, &st.lq.kind, nil, l10n.T("全部"), l10n.T("仅拦截"), l10n.T("已放行"), l10n.T("值得留意"))
	case "agents":
		before := st.agRange
		dotTabs(c, tk, &st.agRange, nil, l10n.T("今天"), l10n.T("最近 7 天"))
		if st.agRange != before {
			st.loadAgents()
		}
	case "diagnose":
		nav.Breadcrumb(c, nav.BreadcrumbProps{Items: []nav.BreadcrumbItem{
			{Title: navLabel("log"), OnClick: func() { st.goTo(route{page: "log"}) }},
			{Title: l10n.T("网络诊断")},
		}}).PaddingX(4)
	case "app":
		name := st.r.detail.Name
		if name == "" {
			name = "…"
		}
		nav.Breadcrumb(c, nav.BreadcrumbProps{Items: []nav.BreadcrumbItem{
			{Title: l10n.T("应用"), OnClick: func() { st.goTo(route{page: "apps"}) }},
			{Title: name},
		}}).PaddingX(4)
	default:
		title := ""
		for _, n := range navItems {
			if n.key == st.route.page {
				title = l10n.T(n.label)
			}
		}
		ui.Text(c, title).FontWeight(500).PaddingX(4)
	}
}

// ---------------- 通用小部件（照 lobe examples/desktop 的写法） ----------------

// dotTabs 是标题栏里的文字标签，选中的加粗，下面一个小圆点。
// badges puts a red count after a tab's label (待决定 like the side nav).
func dotTabs(c *ui.Context, tk *theme.Tokens, selected *int, badges map[int]int, labels ...string) {
	ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
		for i, label := range labels {
			active := *selected == i
			b := ui.ButtonBase(c.Key(i)).Role(ui.RoleTab).AccessSelected(active).Label(label).
				Padding(4, 8).Cursor(ui.CursorPointer).Row().Gap(5).AlignItems(ui.Center)
			color, weight := tk.TextTertiary, 400
			switch {
			case active:
				color, weight = tk.Text, 600
			case b.Hovered():
				color = tk.TextSecondary
			}
			b.Children(func() {
				ui.Text(c, label).FontSize(14).LineHeight(22.0 / 14).FontWeight(weight).TextColor(color)
				if n := badges[i]; n > 0 {
					countBubble(c, tk, n)
				}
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
		helpMark(c, tk, title)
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

// connectTitle 是记录行的标题：「**应用** 想连接 网址」。The words come
// from a format, so a language can put the app and the address in its own
// order: each %s (or %[1]s, %[2]s) becomes the app or the address, the rest
// muted.
func connectTitle(app, domain string) []span {
	f := l10n.T("%s 想连接 %s")
	var out []span
	next := 0
	for f != "" {
		i := strings.IndexByte(f, '%')
		if i < 0 {
			out = append(out, span{f, spanMuted})
			break
		}
		arg, n := -1, 0
		switch {
		case strings.HasPrefix(f[i:], "%s"):
			arg, n = next, 2
		case strings.HasPrefix(f[i:], "%[1]s"):
			arg, n = 0, 5
		case strings.HasPrefix(f[i:], "%[2]s"):
			arg, n = 1, 5
		}
		if arg < 0 {
			out = append(out, span{f[:i+1], spanMuted})
			f = f[i+1:]
			continue
		}
		if i > 0 {
			out = append(out, span{f[:i], spanMuted})
		}
		if arg == 0 {
			out = append(out, span{app, spanStrong})
		} else {
			out = append(out, span{domain, spanPlain})
		}
		next = arg + 1
		f = f[i+n:]
	}
	return out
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
	r := []rune(name)
	if len(r) == 0 {
		r = []rune("?")
	}
	ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
		ui.Text(c, strings.ToUpper(string(r[:1]))).FontSize(size * 0.46).FontWeight(600).TextColor(tk.TextSecondary)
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
				ui.Text(c, s.value).FontSize(28).FontWeight(600).FontFeatures("tnum")
				ui.Text(c, s.sub).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
			})
			if s.onClick != nil && col.Clicked() {
				s.onClick()
			}
		}
	})
}

// countBubble is a red pill with a count, as feedback.Badge draws it, for
// places where it stands on its own.
func countBubble(c *ui.Context, tk *theme.Tokens, n int) {
	text := fmt.Sprint(n)
	if n > 99 {
		text = "99+"
	}
	ui.Row(c).Height(18).MinWidth(18).PaddingX(5).Radius(9).Center().Background(tk.Error).IgnoreInput(true).
		TextColor(ui.RGB(255, 255, 255)).FontSize(11).FontWeight(500).Font("monospace").FontFeatures("tnum").
		Children(func() { ui.Text(c, text).SingleLine().LineHeight(1) })
}
