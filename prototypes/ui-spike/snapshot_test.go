package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// TestSnapshots 把每个页面渲染成 PNG（CPU 渲染，没有窗口材质和系统玻璃）。
// 只在设置了 SNAP=<目录> 时运行：
//
//	SNAP=./snap go test -run Snapshots .
func TestSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("设置 SNAP=<目录> 才导出截图")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, dark := range []bool{false, true} {
		mode := "light"
		if dark {
			mode = "dark"
		}
		for _, p := range []string{"home", "apps", "log", "lab", "settings"} {
			st := newState(1000)
			st.page.Set(p)
			tt := ui.NewTester(st.view, 1120, 760)
			if dark {
				tt.SetDark(true)
			}
			tt.Frame()
			tt.Frame()
			save(t, tt, filepath.Join(dir, mode+"-"+p+".png"))
			if p == "apps" || p == "lab" {
				tt.Scroll(ui.Point{X: 700, Y: 400}, 0, 260)
				tt.Advance(time.Second)
				save(t, tt, filepath.Join(dir, mode+"-"+p+"-scrolled.png"))
			}
			tt.Close()
		}
	}
}

func save(t *testing.T, tt *ui.Tester, path string) {
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatal(err)
	}
}

// TestThemeSnapshots 渲染几种强调色与圆角组合下的设置页和概览页。
func TestThemeSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("设置 SNAP=<目录> 才导出截图")
	}
	for _, c := range []struct {
		name            string
		dark            bool
		accent, rounded int
		page            string
	}{
		{"purple-rounded", false, 2, 1, "settings"},
		{"green-dark", true, 6, 0, "home"},
		{"graphite", false, 8, 1, "home"},
	} {
		st := newState(1000)
		st.page.Set(c.page)
		st.accent.Set(c.accent)
		st.rounded.Set(c.rounded)
		tt := ui.NewTester(st.view, 1120, 760)
		tt.SetDark(c.dark)
		tt.Frame()
		tt.Frame()
		save(t, tt, filepath.Join(dir, "theme-"+c.name+".png"))
		tt.Close()
	}
}
