package main

import (
	"fmt"
	"runtime"
	"slices"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 摄像头与麦克风：近 7 天哪些应用用过摄像头、麦克风和位置（Windows 自己
// 记的账；macOS 上是核心跟着菜单栏的隐私指示器记下的，还有屏幕录制），
// 正在用的排在最前。不寻常的用法（无签名、从下载文件夹运行、
// 边录边大量上传）作为发现列在上面。

// extrasUI is the security check's own state for the camera and
// microphone and the telemetry groups.
type extrasUI struct {
	capAll  bool // every app, not the first few
	telOpen bool // settings: the vendors' switches shown
}

func (st *state) loadCapAccess() {
	call(st, apitypes.MCapAccess, nil, func(r apitypes.CapReport) { st.r.capaccess = r })
}

// capturing reports a finding about the camera or microphone.
func capturing(f apitypes.RiskFinding) bool { return f.Kind == "capture" }

// capLabel is what an app used, in the language in use.
func capLabel(c string) string {
	switch c {
	case "webcam":
		return l10n.T("摄像头")
	case "microphone":
		return l10n.T("麦克风")
	case "location":
		return l10n.C("cap", "位置")
	case "screen":
		return l10n.T("屏幕录制")
	}
	return c
}

const capFirst = 6 // apps shown before 显示全部

func (st *state) capGroup(c *ui.Context, tk *theme.Tokens, title, desc string) {
	r := st.r.capaccess
	if runtime.GOOS == "darwin" {
		desc = l10n.T("近 7 天使用过摄像头、麦克风、屏幕录制或位置的应用")
	}
	var fs []apitypes.RiskFinding
	open := 0
	for _, f := range st.r.risk.Findings {
		if capturing(f) {
			fs = append(fs, f)
			if !f.Acked {
				open++
			}
		}
	}
	slices.SortStableFunc(fs, func(a, b apitypes.RiskFinding) int { return cmpBool(a.Acked, b.Acked) })
	ui.Column(c).Margin(28, 0, 0, 0).Gap(10).Children(func() {
		count := ""
		if open > 0 {
			count = fmt.Sprint(open)
		}
		st.head(c, tk, title, count)
		for _, f := range fs {
			st.riskFinding(c.Key(f.ID), tk, f)
		}
		if len(r.Apps) == 0 {
			layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Row().Gap(10).Padding(14, 16).AlignItems(ui.Start).Children(func() {
				icon, color, text := lucide.CircleCheck(), tk.Success, l10n.T("近 7 天无应用使用")
				switch {
				case r.At.IsZero():
					icon, color, text = lucide.Clock(), tk.TextTertiary, l10n.T("正在读取…")
				case !r.Supported:
					icon, color, text = lucide.Info(), tk.TextTertiary, l10n.T("此系统暂不支持")
				}
				ui.Icon(c, icon).FontSize(16).TextColor(color).Shrink(0).Margin(1, 0, 0, 0)
				ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
					ui.Text(c, text).FontSize(14)
					ui.Text(c, desc).FontSize(12).LineHeight(1.6).TextColor(tk.TextTertiary)
				})
			})
			return
		}
		apps := r.Apps
		if !st.px.capAll && len(apps) > capFirst {
			apps = apps[:capFirst]
		}
		layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined}).Column().Padding(4, 0).Children(func() {
			for i, a := range apps {
				if i > 0 {
					ui.Box(c).Height(1).Margin(0, 16).Background(tk.BorderSecondary)
				}
				st.capRow(c.Key(fmt.Sprint(i, a.Path, a.Package)), tk, a)
			}
		})
		ui.Row(c).AlignItems(ui.Center).Children(func() {
			source := l10n.T("数据来自 Windows 的隐私记录，Trafend 只读取，不更改权限")
			if runtime.GOOS == "darwin" {
				source = l10n.T("数据来自 macOS 菜单栏的隐私指示器，在 Trafend 运行时记录，Trafend 不更改权限")
			}
			ui.Text(c, source).FontSize(12).TextColor(tk.TextQuaternary).Grow(1)
			if len(r.Apps) > capFirst {
				label := l10n.Tf("显示全部（%d）", len(r.Apps))
				if st.px.capAll {
					label = l10n.T("收起")
				}
				more(c, label, func() { st.px.capAll = !st.px.capAll })
			}
		})
	})
}

// capRow is one app: name, what it used, when, in use now.
func (st *state) capRow(c *ui.Context, tk *theme.Tokens, a apitypes.CapApp) {
	active := false
	for _, u := range a.Uses {
		active = active || u.Active
	}
	row := ui.Row(c).Padding(10, 16).Gap(10).AlignItems(ui.Center)
	if a.Path != "" {
		row.Tooltip(a.Path)
	}
	row.Children(func() {
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Gap(2).Children(func() {
			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, a.Name).FontSize(14).SingleLine().Shrink(1).MinWidth(0)
				if a.Unsigned {
					ui.Text(c, l10n.T("无签名")).FontSize(12).TextColor(tk.TextTertiary).Shrink(0)
				}
			})
			where := a.Path
			switch {
			case a.Package != "" && runtime.GOOS == "windows":
				where = l10n.T("Microsoft Store 应用")
			case where == "":
				where = a.Package // macOS: the bundle ID, when the app was not found
			}
			ui.Text(c, where).FontSize(12).TextColor(tk.TextTertiary).SingleLine()
		})
		ui.Row(c).Gap(4).Shrink(0).Children(func() {
			for _, u := range a.Uses {
				chip := ui.Row(c).Height(20).PaddingX(6).Radius(5).Center()
				if u.Active {
					chip.Background(tk.Text).Children(func() {
						ui.Text(c, capLabel(u.Cap)).FontSize(12).TextColor(tk.BgContainer)
					})
				} else {
					chip.Background(tk.FillTertiary).Children(func() {
						ui.Text(c, capLabel(u.Cap)).FontSize(12).TextColor(tk.TextSecondary)
					})
				}
			}
		})
		ui.Row(c).Width(84).Shrink(0).Justify(ui.End).Gap(6).AlignItems(ui.Center).Children(func() {
			if active {
				ui.Box(c).Size(6, 6).Radius(3).Background(tk.Text).Shrink(0)
				ui.Text(c, l10n.T("正在使用")).FontSize(12).FontWeight(500)
				return
			}
			ui.Text(c, ago(a.Last)).FontSize(12).TextColor(tk.TextTertiary).FontFeatures("tnum")
		})
		// the same room with or without the button, so the columns line up
		ui.Row(c).Width(60).Shrink(0).Justify(ui.End).Children(func() {
			if a.AppID != "" {
				if action.Button(c, l10n.T("查看应用"), action.ButtonProps{Size: theme.Small, Variant: action.Text}).Margin(0, -8, 0, 0).Clicked() {
					st.openApp(a.AppID)
				}
			}
		})
	})
}
