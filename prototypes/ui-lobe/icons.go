package main

import (
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"
)

// 应用图标。
//
// 正式版里，核心（系统扩展 / Windows 服务）认出一个联网的进程后，把它的可执行文件路径
// （macOS 上还有所在 .app 包和 Bundle ID）随应用信息一起发给界面；界面进程在用户会话里
// 调 mygo.Shell.FileIcon(路径, 像素) 取系统显示的那个图标，按路径缓存。
// 核心以 root / SYSTEM 运行，没有用户会话，取图标是界面的事。
//
// 原型里没有核心，于是用 mygo.Shell.InstalledApps() 列出本机装的应用，按名字对上假数据里的
// 应用，用真实图标演示。对不上的（没装、命令行程序、系统服务）显示首字方块。

const iconDIP = 28

// iconCache 是原型里应用名到本机应用路径的对应，由 loadIcons 在后台填好。
type iconCache struct {
	paths   map[string]string     // 假数据里的基础名 → 本机应用路径
	bitmaps map[string]*ui.Bitmap // 路径 → 图标；nil 表示取过但没取到
}

// baseName 把 “微信 Helper 21” 还原成 “微信”：同一个应用的辅助进程用主程序的图标。
func baseName(name string) string {
	if i := strings.Index(name, " Helper "); i > 0 {
		return name[:i]
	}
	return name
}

// matchApp 在已安装应用里找名字对得上的：先完全相同，再前缀，再包含。
func matchApp(name string, installed []mygo.InstalledApp) string {
	n := strings.ToLower(name)
	for _, pass := range []func(string) bool{
		func(s string) bool { return s == n },
		func(s string) bool { return strings.HasPrefix(s, n) },
		func(s string) bool { return len(n) >= 3 && strings.Contains(s, n) },
	} {
		for _, a := range installed {
			if pass(strings.ToLower(a.Name)) {
				return a.Path
			}
		}
	}
	return ""
}

// loadIcons 在后台读本机已安装的应用、取图标，取到后交给界面线程。
func (st *state) loadIcons(win *mygo.Window) {
	installed, err := mygo.Shell.InstalledApps()
	if err != nil {
		return
	}
	scale := 1.0
	for _, d := range mygo.Screen.Displays() {
		scale = max(scale, d.ScaleFactor)
	}
	paths := map[string]string{}
	bitmaps := map[string]*ui.Bitmap{}
	for _, name := range baseNames {
		p := matchApp(name, installed)
		if p == "" {
			continue
		}
		paths[name] = p
		if _, ok := bitmaps[p]; ok {
			continue
		}
		var bm *ui.Bitmap
		if data, err := mygo.Shell.FileIcon(p, int(iconDIP*scale)); err == nil {
			bm, _ = ui.DecodeBitmap(data)
		}
		bitmaps[p] = bm
	}
	win.Update(func() { st.icons = iconCache{paths: paths, bitmaps: bitmaps} })
}

// appIcon 画应用图标：有真实图标用真实的，没有就用首字方块。
func (st *state) appIcon(c *ui.Context, name string, size float32) {
	if p, ok := st.icons.paths[baseName(name)]; ok {
		if bm := st.icons.bitmaps[p]; bm != nil {
			ui.Image(c, bm).Size(size, size).Shrink(0)
			return
		}
	}
	initial(c, theme.TokensOf(c), name, size)
}

// appBadge 是记录行左边的图标：应用图标，被拦截时右下角加一个红色禁止角标。
func (st *state) appBadge(c *ui.Context, tk *theme.Tokens, name string, blocked bool) {
	ui.Box(c).Size(iconDIP, iconDIP).Shrink(0).Children(func() {
		st.appIcon(c, name, iconDIP)
		if blocked {
			ui.Row(c).Absolute().Right(-4).Bottom(-4).Size(16, 16).Radius(8).Center().
				Background(tk.BgContainer).Children(func() {
				ui.Icon(c, lucide.Ban()).FontSize(13).TextColor(tk.Error)
			})
		}
	})
}
