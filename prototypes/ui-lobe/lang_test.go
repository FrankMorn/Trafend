package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// TestJapaneseLocale 在日语环境下渲染验证项页，看汉字粗细是否一致（SNAP=<目录> TAG=<名字>）。
func TestJapaneseLocale(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip()
	}
	st := newState(1000)
	st.route.page = "lab"
	tt := ui.NewTester(st.view, 760, 560)
	tt.SetLocale("ja-JP")
	tt.Advance(time.Second)
	f, _ := os.Create(filepath.Join(dir, "lang-"+os.Getenv("TAG")+".png"))
	png.Encode(f, tt.Image())
	f.Close()
}
