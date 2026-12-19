package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// 遥测：近 7 天哪些应用向名单里的遥测地址上报，可一键或按厂商拦截。只拦
// 名单里的地址；名字像遥测、但不在名单里的只列出来，不拦。设置里的
// 「拦截遥测」是同一组开关。

func (st *state) loadTelemetry() {
	call(st, apitypes.MTelemetryGet, nil, func(r apitypes.TelemetryReport) { st.r.telemetry = r })
}

// setTelemetry turns vendors on or off; none named: every detected one.
func (st *state) setTelemetry(vendors []string, on bool) {
	call(st, apitypes.MTelemetrySet, map[string]any{"vendors": vendors, "on": on}, func(r apitypes.TelemetryReport) {
		st.r.telemetry = r
		if len(vendors) == 0 && on {
			st.toast("已拦截遥测", "之后的遥测上报会被拦截，不影响更新和登录。")
		}
	})
}

// telemetryOpen is how many detected apps still send telemetry.
func telemetryOpen(r apitypes.TelemetryReport) (apps, conns int) {
	for _, a := range r.Apps {
		if !a.Blocked {
			apps++
			conns += a.Conns
		}
	}
	return
}

func (st *state) telemetryGroup(c *ui.Context, tk *theme.Tokens, title, desc string) {
	r := st.r.telemetry
	open, conns := telemetryOpen(r)
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		count := ""
		if open > 0 {
			count = fmt.Sprint(open)
		}
		st.head(c, tk, title, count)
		if len(r.Apps) == 0 {
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
				icon, color, text := lucide.CircleCheck(), tk.Success, "近 7 天未发现已知遥测"
				if r.At.IsZero() {
					icon, color, text = lucide.Clock(), tk.TextTertiary, "正在读取…"
				}
				ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
					ui.Text(c, text).FontSize(14)
					ui.Text(c, desc).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
				})
			})
		} else {
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Children(func() {
				ui.Row(c).Padding(14, 16).Gap(12).AlignItems(ui.Center).Children(func() {
					ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
						if open > 0 {
							ui.Text(c, fmt.Sprintf("%d 个应用在发送遥测 · 7 天 %s 次", open, num(conns))).FontSize(14).FontWeight(600)
						} else {
							ui.Text(c, "已拦截发现的全部遥测").FontSize(14).FontWeight(600)
						}
						sub := "按厂商拦截名单中的上报地址，不影响更新和登录"
						if r.BlockedToday > 0 {
							sub = fmt.Sprintf("今日已拦截 %s 次 · ", num(r.BlockedToday)) + sub
						}
						ui.Text(c, sub).FontSize(12).TextColor(tk.TextTertiary)
					})
					if open > 0 {
						if action.Button(c, "全部关闭", action.ButtonProps{Variant: action.Primary, Size: theme.Small}).
							Tooltip("拦截已发现厂商的遥测地址").Clicked() {
							st.setTelemetry(nil, true)
						}
					}
				})
				for _, a := range r.Apps {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
					st.telemetryRow(c.Key(a.AppID+"|"+a.Vendor), tk, a)
				}
			})
		}
		for _, g := range r.Guesses[:min(len(r.Guesses), 5)] {
			ui.Text(c, fmt.Sprintf("可能是遥测，未在名单中：%s（%s · 7 天 %s 次）", g.Host, g.AppName, num(g.Conns))).
				FontSize(12).TextColor(tk.TextTertiary).SingleLine()
		}
	})
}

// telemetryRow is one app and vendor: where it reports, how often, and
// the vendor's switch.
func (st *state) telemetryRow(c *ui.Context, tk *theme.Tokens, a apitypes.TelemetryApp) {
	row := ui.Row(c).Padding(10, 16).Gap(10).AlignItems(ui.Center)
	if a.Path != "" {
		row.Tooltip(a.Path)
	}
	row.Children(func() {
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, a.AppName).FontSize(14).SingleLine().Shrink(1).MinWidth(0)
				ui.Row(c).Height(20).PaddingX(6).Radius(5).Background(tk.FillTertiary).Center().Shrink(0).Children(func() {
					ui.Text(c, a.VendorName).FontSize(12).TextColor(tk.TextSecondary)
				})
			})
			dests := a.Domains[0]
			if len(a.Domains) > 1 {
				dests += fmt.Sprintf(" 等 %d 个", len(a.Domains))
			}
			ui.Text(c, dests).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
		})
		ui.Column(c).Width(150).Shrink(0).AlignItems(ui.End).Gap(2).Children(func() {
			if a.Blocked {
				ui.Text(c, fmt.Sprintf("今日已拦截 %s 次", num(a.BlockedToday))).FontSize(12).FontFeatures("tnum")
			} else {
				ui.Text(c, fmt.Sprintf("7 天 %s 次 · %s", num(a.Conns), humanBytes(a.Out))).FontSize(12).FontFeatures("tnum")
			}
			if !a.Last.IsZero() {
				ui.Text(c, "最近 "+ago(a.Last)).FontSize(12).TextColor(tk.TextTertiary)
			}
		})
		on := a.Blocked
		before := on
		choice.Switch(c, &on, choice.SwitchProps{}).Label("拦截 " + a.VendorName + " 遥测")
		if on != before {
			st.setTelemetry([]string{a.Vendor}, on)
		}
	})
}

// telemetrySetting is 设置 → 拦截 → 拦截遥测: what is blocked, and the
// vendors' switches on request.
func (st *state) telemetrySetting(c *ui.Context, fld func(string, string, string, any, func())) {
	r := st.r.telemetry
	var on []string
	for _, v := range r.Vendors {
		if v.On {
			on = append(on, v.Name)
		}
	}
	desc := "按厂商拦截使用统计、诊断数据和崩溃报告，不影响更新和登录"
	if len(on) > 0 {
		names := strings.Join(on, "、")
		if len(on) > 3 {
			names = strings.Join(on[:3], "、") + fmt.Sprintf(" 等 %d 家", len(on))
		}
		desc = "已拦截 " + names
		if r.BlockedToday > 0 {
			desc += fmt.Sprintf(" · 今日 %s 次", num(r.BlockedToday))
		}
	}
	fld("telemetry", "拦截遥测", desc, "", func() {
		ui.Row(c).Gap(8).Children(func() {
			if action.Button(c, "检测结果", action.ButtonProps{Size: theme.Small, Variant: action.Text}).Clicked() {
				st.goTo(route{page: "privacy"})
			}
			label := "选择厂商"
			if st.px.telOpen {
				label = "收起"
			}
			if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() {
				st.px.telOpen = !st.px.telOpen
			}
		})
	})
	if !st.px.telOpen {
		return
	}
	// the ones found here or turned on first, then the list's order
	vs := slices.Clone(r.Vendors)
	slices.SortStableFunc(vs, func(a, b apitypes.TelemetryVendor) int {
		return cmpBool(!(a.Detected || a.On), !(b.Detected || b.On))
	})
	for _, v := range vs {
		note := v.Note
		if v.Detected {
			note = "本机已发现 · " + note
		}
		fld("tel:"+v.ID, v.Name, note, v.On, func() {
			x := v.On
			if switchChanged(c.Key(v.ID), &x, "拦截 "+v.Name+" 遥测") {
				st.setTelemetry([]string{v.ID}, x)
			}
		})
	}
}
