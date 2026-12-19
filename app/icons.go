package main

import (
	"embed"
	goruntime "runtime"
	"strings"
	"sync"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/app/internal/sysicon"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// 应用图标：核心随应用信息给出可执行文件路径（macOS 上是 .app 包里的程序），
// 界面进程在用户会话里调 mygo.Shell.FileIcon 取系统显示的图标，按路径缓存。
// 核心以 root / SYSTEM 运行，没有用户会话，取图标是界面的事。
// 路径取不到图标时（命令行程序、别的机器上的路径），按名字在本机已安装的应用里找；
// 都没有就显示首字方块。

const iconDIP = 28

//go:embed devlogos/*.svg
var devLogoFS embed.FS

var (
	devLogoMu sync.Mutex
	devLogos  = map[string]*ui.SVG{}
)

// devLogo is a developer toolchain's mark (Simple Icons, CC0) for an app
// ID dev:python or dev:python:/project, or nil.
func devLogo(id string) *ui.SVG {
	key, ok := strings.CutPrefix(id, "dev:")
	if !ok {
		return nil
	}
	key, _, _ = strings.Cut(key, ":")
	devLogoMu.Lock()
	defer devLogoMu.Unlock()
	if svg, ok := devLogos[key]; ok {
		return svg
	}
	var svg *ui.SVG
	if b, err := devLogoFS.ReadFile("devlogos/" + key + ".svg"); err == nil {
		svg, _ = ui.ParseSVG(b)
	}
	devLogos[key] = svg
	return svg
}

type iconCache struct {
	mu        sync.Mutex
	bitmaps   map[string]*ui.Bitmap // 路径 → 图标；nil 表示取过但没取到
	pending   map[string]bool
	installed []mygo.InstalledApp
	listed    bool
}

func (st *state) iconFor(a apitypes.App) *ui.Bitmap {
	if a.ID == "" {
		return nil // placeholders
	}
	key := a.Path
	if key == "" {
		key = "name:" + a.Name
	}
	ic := &st.icons
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if bm, ok := ic.bitmaps[key]; ok {
		return bm
	}
	if st.win == nil {
		return nil // tests: only the icons they put in the cache
	}
	if ic.pending[key] {
		return nil
	}
	if ic.pending == nil {
		ic.pending, ic.bitmaps = map[string]bool{}, map[string]*ui.Bitmap{}
	}
	ic.pending[key] = true
	go st.fetchIcon(key, a)
	return nil
}

func (st *state) fetchIcon(key string, a apitypes.App) {
	scale := 1.0
	for _, d := range mygo.Screen.Displays() {
		scale = max(scale, d.ScaleFactor)
	}
	px := int(44 * scale)
	var bm *ui.Bitmap
	path := bundlePath(a.Path)
	// macOS gives a plain executable the generic "exec" icon, so for one
	// outside a regular .app bundle (a temporary copy, as Chrome runs from
	// /var/folders/…/Google Chrome.app.bundle) the installed app of that
	// name comes first. Command-line tools have none and keep "exec".
	cli := goruntime.GOOS == "darwin" && strings.HasPrefix(a.Path, "/") && !strings.Contains(a.Path, ".app")
	if cli {
		// a command-line program: matching it by name finds the wrong app
		// (claude → a placeholder), and its own icon is the generic exec
		st.postUI(func() {
			ic := &st.icons
			ic.mu.Lock()
			ic.bitmaps[key] = nil
			delete(ic.pending, key)
			ic.mu.Unlock()
		})
		return
	}
	if goruntime.GOOS == "darwin" && !inAppBundle(a.Path) {
		if p := st.installedMatch(a.Name); p != "" {
			if data, err := mygo.Shell.FileIcon(p, px); err == nil {
				bm, _ = ui.DecodeBitmap(data)
			}
		}
	}
	if bm == nil && path != "" {
		path = sysicon.Source(path)
		if data, err := mygo.Shell.FileIcon(path, px); err == nil {
			bm, _ = ui.DecodeBitmap(data)
		}
	}
	if bm == nil {
		if p := st.installedMatch(a.Name); p != "" {
			if data, err := mygo.Shell.FileIcon(p, px); err == nil {
				bm, _ = ui.DecodeBitmap(data)
			}
		}
	}
	st.postUI(func() {
		ic := &st.icons
		ic.mu.Lock()
		ic.bitmaps[key] = bm
		delete(ic.pending, key)
		ic.mu.Unlock()
	})
}

// bundlePath turns /Applications/Zoom.app/Contents/MacOS/zoom.us into the
// bundle, whose icon the Finder shows.
func bundlePath(p string) string {
	if i := strings.Index(p, ".app/"); i > 0 {
		return p[:i+4]
	}
	return p
}

// inAppBundle: the path is inside a regular .app bundle (not a temporary copy).
func inAppBundle(p string) bool {
	return strings.Contains(p, ".app/") && !strings.Contains(p, "/var/folders/")
}

func (st *state) installedMatch(name string) string {
	ic := &st.icons
	ic.mu.Lock()
	listed := ic.listed
	ic.mu.Unlock()
	if !listed {
		apps, _ := mygo.Shell.InstalledApps()
		ic.mu.Lock()
		ic.installed, ic.listed = apps, true
		ic.mu.Unlock()
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	names := make([]string, len(ic.installed))
	for i, a := range ic.installed {
		names[i] = a.Name
	}
	if i := matchApp(name, names); i >= 0 {
		return ic.installed[i].Path
	}
	return ""
}

// appAliases are other names the same app is installed under (another
// language, another platform's naming).
var appAliases = map[string][]string{
	"wechat":       {"微信", "weixin"}, // l10n:keep
	"zoom.us":      {"zoom", "zoom workplace"},
	"qq":           {"腾讯qq"},           // l10n:keep
	"dingtalk":     {"钉钉"},             // l10n:keep
	"lark":         {"飞书", "feishu"},   // l10n:keep
	"wecom":        {"企业微信", "wxwork"}, // l10n:keep
	"neteasemusic": {"网易云音乐"},          // l10n:keep
}

// matchApp finds name among installed app names: exact, alias, then
// normalized equality, then one name starting with the other (at least
// 3 letters, so "C" does not match "Calculator").
func matchApp(name string, installed []string) int {
	lower := strings.ToLower(strings.TrimSpace(name))
	if len(lower) < 2 {
		return -1
	}
	want := []string{lower}
	want = append(want, appAliases[lower]...)
	for _, w := range want {
		for i, n := range installed {
			if strings.ToLower(n) == w {
				return i
			}
		}
	}
	nn := sysicon.NormName(name)
	for i, n := range installed {
		if sysicon.NormName(n) == nn {
			return i
		}
	}
	if len([]rune(nn)) < 3 {
		return -1
	}
	for i, n := range installed {
		in := sysicon.NormName(n)
		if len([]rune(in)) >= 3 && (strings.HasPrefix(in, nn) || strings.HasPrefix(nn, in)) {
			return i
		}
	}
	return -1
}

// appIcon 画应用图标：开发工具用语言的标志；有真实图标用真实的；
// 命令行程序用终端图标；都没有就用首字方块。
func (st *state) appIcon(c *ui.Context, a apitypes.App, size float32) {
	tk := theme.TokensOf(c)
	if logo := devLogo(a.ID); logo != nil {
		ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
			ui.Icon(c, logo).FontSize(size * 0.55).TextColor(tk.Text)
		})
		return
	}
	// an AI coding agent's command-line program: its logo
	if isCommandLine(a.Path) {
		if logo := agentLogo(strings.ToLower(a.Name)); logo != nil {
			ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
				ui.Icon(c, logo).FontSize(size * 0.55).TextColor(tk.Text)
			})
			return
		}
	}
	if bm := st.iconFor(a); bm != nil {
		ui.Image(c, bm).Size(size, size).Shrink(0)
		return
	}
	if isCommandLine(a.Path) {
		ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
			ui.Icon(c, lucide.SquareTerminal()).FontSize(size * 0.55).TextColor(tk.TextSecondary)
		})
		return
	}
	if a.ID == "system" || a.ID == "system:delivery" {
		icon := lucide.Cpu()
		if a.ID == "system:delivery" {
			icon = lucide.Share2()
		}
		ui.Row(c).Size(size, size).Shrink(0).Center().Radius(tk.BorderRadius).Background(tk.FillTertiary).Children(func() {
			ui.Icon(c, icon).FontSize(size * 0.55).TextColor(tk.TextSecondary)
		})
		return
	}
	initial(c, tk, a.Name, size)
}

// appBadge 是记录行左边的图标：应用图标，被拦截时右下角加一个红色禁止角标。
func (st *state) appBadge(c *ui.Context, tk *theme.Tokens, a apitypes.App, blocked bool) {
	ui.Box(c).Size(iconDIP, iconDIP).Shrink(0).Children(func() {
		st.appIcon(c, a, iconDIP)
		if blocked {
			ui.Row(c).Absolute().Right(-4).Bottom(-4).Size(16, 16).Radius(8).Center().
				Background(tk.BgContainer).Children(func() {
				ui.Icon(c, lucide.Ban()).FontSize(13).TextColor(tk.Error)
			})
		}
	})
}

// revealLabel 是“在文件夹里显示”在各系统上的叫法。
func revealLabel() string {
	switch goruntime.GOOS {
	case "darwin":
		return l10n.T("在访达中显示")
	case "windows":
		return l10n.T("在资源管理器中显示")
	}
	return l10n.T("打开所在文件夹")
}

// reveal 在访达 / 资源管理器里选中这个程序（macOS 上选中 .app 包）。
func (st *state) reveal(path string) {
	st.revealed = path
	if st.win == nil || path == "" {
		return // tests
	}
	mygo.Shell.ShowItemInFolder(bundlePath(path))
}

// pathLink 显示程序所在的位置，点它跳到文件夹里。
func (st *state) pathLink(c *ui.Context, tk *theme.Tokens, path string, size float32) {
	if path == "" {
		return
	}
	if !strings.ContainsAny(path, `/\`) {
		// a bare name (protected system process): nothing to open
		ui.Text(c, l10n.Tf("程序：%s", path)).FontSize(size).TextColor(tk.TextTertiary).MinWidth(0)
		return
	}
	ui.Row(c.Key("reveal:" + path)).MinWidth(0).Children(func() {
		b := ui.ButtonBase(c).Label(l10n.Tf("%s：%s", revealLabel(), path)).Row().Gap(4).AlignItems(ui.Center).
			MinWidth(0).Shrink(1).Cursor(ui.CursorPointer).Tooltip(revealLabel())
		color := tk.TextTertiary
		if b.Hovered() {
			color = tk.Text
		}
		b.Children(func() {
			ui.Icon(c, lucide.FolderOpen()).FontSize(size + 1).TextColor(color).Shrink(0)
			ui.Text(c, bundlePath(path)).FontSize(size).TextColor(color).SingleLine().Shrink(1).MinWidth(0)
		})
		if b.Clicked() {
			st.reveal(path)
		}
	})
}

// isCommandLine reports whether path is a command-line program (not inside
// an app bundle, in a bin directory; on macOS anywhere outside a bundle
// but Downloads and temporary folders), which has no icon of its own.
func isCommandLine(path string) bool {
	if goruntime.GOOS == "darwin" && strings.HasPrefix(path, "/") && !strings.Contains(path, ".app/") {
		// not one from Downloads or a temporary folder: it should not
		// look like the tools the user installed
		for _, m := range []string{"/Downloads/", "/var/folders/", "/tmp/", "/.Trash/"} {
			if strings.Contains(path, m) {
				return false
			}
		}
		return true
	}
	if path == "" || strings.Contains(path, ".app/") || strings.HasSuffix(strings.ToLower(path), ".exe") && !strings.Contains(strings.ToLower(path), `\system32\`) {
		return false
	}
	p := strings.ReplaceAll(path, `\`, "/")
	return strings.Contains(p, "/bin/") || strings.Contains(p, "/sbin/") || strings.Contains(strings.ToLower(p), "/system32/")
}
