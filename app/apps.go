package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// ---------------- 列表页的共用骨架 ----------------

// listPage 是长列表页：顶部（工具栏、分组标题）居中限宽，列表占满剩余高度，行也居中限宽。
func listPage(c *ui.Context, top func(), list func(row func(func())) ui.Element) {
	ui.Column(c).AlignItems(ui.Center).Padding(20, 24, 8, 24).Shrink(0).Children(func() {
		ui.Column(c).Width(760).MaxWidthPercent(100).Gap(12).Children(top)
	})
	list(func(body func()) {
		ui.Column(c).AlignItems(ui.Center).PaddingX(24).Children(func() {
			ui.Column(c).Width(760).MaxWidthPercent(100).Children(body)
		})
	}).Grow(1).Basis(0)
}

// toolbar 是搜索框 + 若干下拉框。
func toolbar(c *ui.Context, query *string, placeholder string, selects func()) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Column(c).Grow(1).Basis(0).AlignItems(ui.Stretch).Children(func() {
			field.SearchBar(c, query, field.SearchBarProps{Placeholder: placeholder})
		})
		selects()
	})
}

func selectBox(c *ui.Context, value *string, width float32, opts ...string) bool {
	options := make([]field.SelectOption, 0, len(opts)/2)
	for i := 0; i+1 < len(opts); i += 2 {
		options = append(options, field.SelectOption{Value: opts[i], Label: opts[i+1]})
	}
	before := *value
	ui.Column(c).Width(width).AlignItems(ui.Stretch).Children(func() {
		field.Select(c, value, field.SelectProps{Options: options})
	})
	return *value != before
}

func emptyState(c *ui.Context, title, desc string) ui.Element {
	return ui.Column(c).Center().Children(func() {
		display.Empty(c, display.EmptyProps{Icon: lucide.Search(), Title: title, Description: desc})
	})
}

// ---------------- 应用 ----------------

func (st *state) filterApps() {
	q := strings.ToLower(strings.TrimSpace(st.aq.text))
	if k := fmt.Sprint(st.aq.tab, st.aq.sort, st.aq.text); k != st.aq.keptFor {
		st.aq.kept, st.aq.keptFor = nil, k
	}
	st.appRows = st.appRows[:0]
	for _, a := range st.r.apps {
		switch {
		case st.aq.kept[a.ID]:
		case st.aq.tab == 1:
			if a.State != apitypes.Allowed {
				continue
			}
		case st.aq.tab == 2:
			if a.State != apitypes.Denied {
				continue
			}
		case st.aq.tab == 3:
			// 待决定: every app without a lasting decision; those with a
			// question open first (the badge counts only them)
			if a.State != apitypes.Undecided {
				continue
			}
		}
		if q != "" && !contains(a.Name, q) && !contains(a.Vendor, q) && !contains(a.Path, q) {
			continue
		}
		st.appRows = append(st.appRows, a)
	}
	st.aq.asking, st.aq.rest = 0, 0
	if st.aq.tab == 3 {
		for _, a := range st.appRows {
			if a.Pending {
				st.aq.asking++
			} else {
				st.aq.rest++
			}
		}
		if st.aq.asking > 0 && !st.aq.restAll {
			st.appRows = slices.DeleteFunc(st.appRows, func(a apitypes.AppStats) bool { return !a.Pending && !st.aq.kept[a.ID] })
		}
	}
	slices.SortStableFunc(st.appRows, func(a, b apitypes.AppStats) int {
		if a.Pending != b.Pending && st.aq.tab == 3 {
			if a.Pending {
				return -1
			}
			return 1
		}
		switch st.aq.sort {
		case "blocked":
			return b.Blocked - a.Blocked
		case "conns":
			return b.Conns - a.Conns
		case "name":
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		}
		switch {
		case a.Bytes() > b.Bytes():
			return -1
		case a.Bytes() < b.Bytes():
			return 1
		}
		return 0
	})
}

// promptOf is the question open for an app.
func (st *state) promptOf(appID string) (apitypes.Prompt, bool) {
	for _, p := range st.r.prompts {
		if p.AppID == appID {
			return p, true
		}
	}
	return apitypes.Prompt{}, false
}

func appDesc(a apitypes.AppStats) string {
	state := ""
	switch {
	case a.Pending:
		state = l10n.T("待决定")
	case a.State == apitypes.Denied:
		state = l10n.T("已拒绝")
	case a.RunChoice == "allow":
		state = l10n.T("这次运行已允许")
	case a.RunChoice == "deny":
		state = l10n.T("这次运行已拒绝")
	case a.State == apitypes.Undecided:
		state = l10n.T("未决定")
	case a.Kind == "vpn":
		state = l10n.T("VPN / 代理")
	case a.Kind == "dev":
		state = l10n.T("开发工具")
	case a.Learned && a.State == apitypes.Allowed:
		state = l10n.T("熟悉期内自动允许")
	case a.Auto != "" && a.State == apitypes.Allowed:
		state = l10n.T("自动允许")
	}
	return joinDesc(state, vendorOf(a.App), humanBytes(a.Bytes()), l10n.Tn(a.Blocked, "拦截 %s 次", num(a.Blocked)))
}

func (st *state) appsPage(c *ui.Context, tk *theme.Tokens) {
	st.filterApps()
	listPage(c, func() {
		toolbar(c, &st.aq.text, l10n.T("搜索应用或开发者"), func() {
			selectBox(c, &st.aq.sort, 140, "traffic", l10n.T("按流量排序"), "blocked", l10n.T("按拦截次数"), "conns", l10n.T("按连接次数"), "name", l10n.T("按名称"))
		})
		if st.aq.tab == 3 && st.aq.asking > 0 {
			section(c, tk, l10n.T("需要你决定"), num(st.aq.asking), nil)
		} else {
			section(c, tk, l10n.T([4]string{l10n.N("全部应用"), l10n.N("已允许的应用"), l10n.N("已拒绝的应用"), l10n.N("待决定的应用")}[st.aq.tab]), num(len(st.appRows)), nil)
		}
	}, func(row func(func())) ui.Element {
		if len(st.appRows) == 0 {
			if st.r.apps == nil {
				return emptyState(c, l10n.T("正在读取…"), "")
			}
			if st.aq.tab == 3 && st.aq.text == "" {
				return emptyState(c, l10n.T("没有待决定的应用"), l10n.T("应用首次联网时，会在这里和弹窗中询问。"))
			}
			return emptyState(c, l10n.T("没有找到应用"), l10n.T("尝试其他关键词或筛选"))
		}
		return ui.List(c, &st.appList, len(st.appRows), func(i int) {
			a := st.appRows[i]
			row(func() {
				// 待决定 with apps asked about: the rest under a heading of
				// their own, folded by default
				split := st.aq.tab == 3 && st.aq.asking > 0 && st.aq.rest > 0
				restHead := func() {
					label := l10n.T("展开")
					if st.aq.restAll {
						label = l10n.T("收起")
					}
					ui.Column(c).Margin(16, 0, 4, 0).Children(func() {
						section(c, tk, l10n.T("还没长期决定"), num(st.aq.rest), func() {
							if action.Button(c.Key("rest"), label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
								st.aq.restAll = !st.aq.restAll
							}
						})
					})
				}
				if split && st.aq.restAll && !a.Pending && i > 0 && st.appRows[i-1].Pending {
					restHead()
				}
				p, asking := st.promptOf(a.ID)
				item(c, tk, func() { st.appIcon(c, a.App, 28) }, strong(a.Name), appDesc(a),
					func() {
						if asking {
							st.decideButtons(c, p)
							return
						}
						on := st.appOn(a)
						before := on
						choice.Switch(c, &on, choice.SwitchProps{Size: theme.Small}).Label(l10n.Tf("允许 %s 联网", a.Name))
						if on != before {
							st.switchApp(a, on)
						}
					},
					func() { st.openApp(a.ID) })
				if split && !st.aq.restAll && i == len(st.appRows)-1 {
					restHead()
				}
			})
		})
	})
}

// ---------------- 应用详情 ----------------

func (st *state) appPage(c *ui.Context, tk *theme.Tokens) {
	d := st.r.detail
	a := d.AppStats
	page(c, 760, 32, func() {
		ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
			st.appIcon(c, a.App, 44)
			ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
				ui.Text(c, a.Name).FontSize(22).LineHeight(1.4).FontWeight(600).SingleLine()
				if v := vendorOf(a.App); v != "" {
					ui.Text(c, v).FontSize(13).TextColor(tk.TextTertiary)
				}
				st.pathLink(c, tk, a.Path, 12)
				if a.ID == "system:delivery" {
					ui.Text(c, l10n.T("Windows 的系统服务，经 7680 端口与局域网（以及可选的互联网）中的电脑互相分享系统更新。不想分享可在 Windows「设置 → Windows 更新 → 高级选项 → 传递优化」中关闭。")).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				} else if a.Kind == "vpn" {
					ui.Text(c, l10n.T("VPN 或代理软件：已自动允许联网，不接管它的 DNS 查询。经它转发的流量都计入它名下，无法显示最终去向。")).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				} else if proj := a.Meta["project"]; a.Kind == "dev" && proj != "" {
					ui.Text(c, l10n.Tf("项目 %s 中的脚本：此开发工具在该文件夹内运行的程序都计入这里，与其他项目分开允许或拒绝。", proj)).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				} else if a.Kind == "dev" {
					ui.Text(c, l10n.T("包括它的各个版本及通过它临时运行的程序（如 go run、cargo run）。开启「设置 → 开发者模式」后，下载依赖不再询问。")).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				} else if a.Learned && a.State == apitypes.Allowed {
					ui.Text(c, l10n.T("在熟悉期内自动允许。如需禁止，关闭右侧开关。")).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				} else if a.Auto != "" && a.State == apitypes.Allowed {
					ui.Text(c, l10n.Tf("已自动允许：%s。如需禁止，关闭右侧开关。", a.Auto)).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				}
				if a.TeamID != "" && !a.System {
					label, trust := l10n.T("信任这个开发者"), true
					if st.trusts(a.TeamID) {
						label, trust = l10n.T("不再信任这个开发者"), false
					}
					ui.Row(c).Children(func() { // a row: the link as wide as its text, on the left
						if action.Button(c.Key("trust"), label, action.ButtonProps{Variant: action.Link, Size: theme.Small}).
							Tooltip(l10n.Tf("%s 的程序第一次联网时直接允许，不再询问", signerShort(a.TeamID))).Clicked() {
							if trust {
								st.trustAsk = a.TeamID // it reaches further than this app: ask first
							} else {
								st.trustDeveloper(a.TeamID, false)
							}
						}
					})
				}
				if a.ID == "unknown" {
					ui.Text(c, l10n.T("无法识别来源程序，通常是已退出的程序或系统组件。不弹窗询问，按「设置 → 保护」中的规则放行或拦截。")).
						FontSize(12).TextColor(tk.TextTertiary).MinWidth(0)
				}
			})
			label := l10n.T("允许联网")
			switch a.State {
			case apitypes.Denied:
				label = l10n.T("已拒绝联网")
			case apitypes.Undecided:
				label = l10n.T("未决定")
			}
			ui.Text(c, label).FontSize(13).TextColor(tk.TextSecondary)
			on := st.appOn(a)
			if switchChanged(c, &on, l10n.Tf("允许 %s 联网", a.Name)) {
				st.setAppState(a.ID, on)
			}
		})
		hint := l10n.T("允许联网。广告、追踪和恶意网站仍会按列表拦截。")
		switch {
		case a.State == apitypes.Denied:
			hint = l10n.T("已拒绝联网，所有连接都会被拦截。")
		case a.Pending:
			hint = l10n.T("正在等待你决定是否允许联网。")
		case a.State == apitypes.Undecided:
			hint = l10n.T("尚未决定，下次联网时会询问你。")
		case a.System:
			hint = l10n.T("系统组件，默认允许联网。广告、追踪和恶意网站仍会按列表拦截。")
		}
		ui.Row(c).Margin(8, 0, 24, 0).Gap(12).AlignItems(ui.Center).Children(func() {
			ui.Text(c, hint).FontSize(14).TextColor(tk.TextTertiary).Grow(1).Basis(0).MinWidth(0)
			if a.ID != "" && action.Button(c, l10n.T("连不上？诊断联网"), action.ButtonProps{Variant: action.Link, Size: theme.Small}).Shrink(0).Clicked() {
				st.diagnoseApp(a.ID)
			}
		})

		statCard(c, tk,
			stat{l10n.T("今日流量"), humanBytes(a.Bytes()), l10n.Tf("本周 %s", humanBytes(d.WeekBytes)), nil},
			stat{l10n.T("今日连接"), num(a.Conns), l10n.Tn(len(d.Domains), "连接过 %d 个网站", len(d.Domains)),
				func() { q := allLogs(); q.appID = a.ID; st.openLog(q) }},
			stat{l10n.T("今日拦截"), num(a.Blocked), l10n.Tf("占连接的 %d%%", a.Blocked*100/max(a.Conns, 1)),
				func() { q := allLogs(); q.appID, q.kind = a.ID, 1; st.openLog(q) }},
		)

		ui.Column(c).Margin(32, 0, 0, 0).Gap(32).Children(func() {
			ui.Column(c).Gap(12).Children(func() {
				section(c, tk, l10n.T("每小时连接"), "", func() { chartLegend(c, tk) })
				barChart(c, tk, d.Hourly, func(h int) {
					q := allLogs()
					q.appID, q.hour = a.ID, h
					st.openLog(q)
				})
			})
			st.behaviorSection(c, tk)
			ui.Column(c).Gap(8).Children(func() {
				shown := d.Domains
				if !st.allDomains && len(shown) > 6 {
					shown = shown[:6]
				}
				section(c, tk, l10n.T("连过的网站"), fmt.Sprint(len(d.Domains)), func() {
					if len(d.Domains) > 6 {
						label := l10n.T("显示全部")
						if st.allDomains {
							label = l10n.T("收起")
						}
						more(c, label, func() { st.allDomains = !st.allDomains })
					}
				})
				if isBrowser(a.App) {
					ui.Text(c, l10n.T("浏览器整体算作一个应用。要限制某个网站，点它右侧的「拦截」，仅对此浏览器生效。")).
						FontSize(12).TextColor(tk.TextTertiary)
				}
				ui.Column(c).Gap(2).Children(func() {
					for _, dm := range shown {
						desc := l10n.Tn(dm.Count, "连接 %s 次", num(dm.Count))
						if dm.Blocked > 0 {
							desc += " · " + l10n.Tn(dm.Blocked, "拦截 %s 次", num(dm.Blocked))
						}
						blocked := slices.Contains(a.BlockedSites, dm.Domain)
						item(c.Key(dm.Domain), tk, blockedIcon(c, tk, dm.Blocked == dm.Count), plain(dm.Domain), desc,
							func() {
								ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
									small(c, tk, l10n.Tf("最近 %s", clock(dm.Last)))
									label := l10n.T("拦截")
									if blocked {
										label = l10n.T("取消拦截")
									}
									if action.Button(c.Key("site:"+dm.Domain), label, action.ButtonProps{Size: theme.Small}).Clicked() {
										st.blockSite(a.ID, dm.Domain, !blocked)
									}
								})
							},
							func() { q := allLogs(); q.appID, q.domain = a.ID, dm.Domain; st.openLog(q) })
					}
				})
				if len(a.BlockedSites) > 0 {
					ui.Column(c).Gap(2).Margin(8, 0, 0, 0).Children(func() {
						small(c, tk, l10n.T("已拦截的网站（含子域名）"))
						for _, site := range a.BlockedSites {
							item(c.Key("blocked:"+site), tk, blockedIcon(c, tk, true), plain(site), "",
								func() {
									if action.Button(c.Key("unblock:"+site), l10n.T("取消拦截"), action.ButtonProps{Size: theme.Small}).Clicked() {
										st.blockSite(a.ID, site, false)
									}
								}, nil)
						}
					})
				}
			})
			ui.Column(c).Gap(8).Children(func() {
				section(c, tk, l10n.T("最近记录"), "", func() {
					more(c, l10n.T("查看全部"), func() { q := allLogs(); q.appID = a.ID; st.openLog(q) })
				})
				ui.Column(c).Gap(2).Children(func() {
					for i, e := range d.Recent {
						if i == 5 {
							break
						}
						target := e.Domain
						if target == "" {
							target = e.RemoteIP
						}
						item(c.Key(e.ID), tk, blockedIcon(c, tk, e.Verdict == apitypes.Block), plain(target), logDesc(e),
							func() { small(c, tk, clock(e.Start)) },
							func() { rec := e; st.record, st.moreInfo = &rec, false })
					}
				})
			})
			st.timedSection(c, tk, a.App)
			if len(st.r.appSet) > 0 {
				ui.Column(c).Gap(8).Children(func() {
					section(c, tk, l10n.T("仅此应用"), "", nil)
					for _, s := range st.r.appSet {
						if s.Type != "bool" {
							continue
						}
						on, _ := s.Value.(bool)
						key := s.Key
						item(c.Key(key), tk, func() { ui.Icon(c, lucide.SlidersHorizontal()).FontSize(18).TextColor(tk.TextTertiary) },
							plain(s.Label), s.Help, func() {
								before := on
								choice.Switch(c, &on, choice.SwitchProps{Size: theme.Small}).Label(s.Label)
								if on != before {
									st.setAppSetting(a.ID, key, on)
								}
							}, nil)
					}
				})
			}
			if !a.System && a.ID != "" {
				ui.Row(c).Children(func() {
					if action.Button(c, l10n.T("忘记此应用"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.forgetOpen = true
					}
				})
			}
		})
	})
}

// contains 不区分大小写地查找。
func contains(s, lowerQuery string) bool { return strings.Contains(strings.ToLower(s), lowerQuery) }

// vendorOf 返回开发者名；和应用名相同时返回空，避免 “Zoom · Zoom”。
func vendorOf(a apitypes.App) string {
	if strings.EqualFold(a.Vendor, a.Name) {
		return ""
	}
	return a.Vendor
}

// isBrowser: the app is a web browser, which users think of per site.
func isBrowser(a apitypes.App) bool {
	n := strings.ToLower(a.Name + " " + a.Path)
	for _, b := range []string{"chrome", "msedge", "microsoft edge", "firefox", "brave", "opera", "vivaldi", "safari", "browser"} {
		if strings.Contains(n, b) {
			return true
		}
	}
	return false
}

// blockSite blocks or unblocks one site for one app.
func (st *state) blockSite(appID, domain string, block bool) {
	call(st, apitypes.MAppBlockSite, map[string]any{"id": appID, "domain": domain, "block": block}, func(a apitypes.App) {
		if st.r.detail.ID == a.ID {
			st.r.detail.App = a
		}
		if st.r.appsByID == nil {
			st.r.appsByID = map[string]apitypes.AppStats{}
		}
		x := st.r.appsByID[a.ID]
		x.App = a
		st.r.appsByID[a.ID] = x
		for i := range st.r.apps {
			if st.r.apps[i].ID == a.ID {
				st.r.apps[i].App = a
			}
		}
		if block {
			st.toast(l10n.Tf("已拦截 %s", domain), l10n.Tf("仅对 %s 生效，含子域名", a.Name))
		} else {
			st.toast(l10n.Tf("已取消拦截 %s", domain), "")
		}
	})
}

// appOn is what the app's switch shows: whether it may go online now. An
// undecided app is asked first (and blocked when the question times out),
// so it shows off unless new apps are allowed or it is a system component;
// switching it on allows it.
func (st *state) appOn(a apitypes.AppStats) bool {
	switch a.State {
	case apitypes.Allowed:
		return true
	case apitypes.Denied:
		return false
	}
	m := st.settingString("filter.newApps")
	return a.System || (m != "ask" && m != "verified")
}
