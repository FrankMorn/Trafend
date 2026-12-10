package main

import (
	"image"
	"image/draw"
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// TestBrandSnapshots 把侧边栏顶部放大两倍导出：浅色/深色 × Bold/Black × 展开/折叠，拼成一张图。
func TestBrandSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("设置 SNAP=<目录> 才导出截图")
	}
	defer func() { wordmarkWeight = "bold" }()
	const cw, ch = 520, 220 // 每格（2 倍像素）
	sheet := image.NewRGBA(image.Rect(0, 0, cw*4, ch*2))
	col := 0
	for _, weight := range []string{"bold", "black"} {
		for _, dark := range []bool{false, true} {
			for row, open := range []bool{true, false} {
				wordmarkWeight = weight
				st := newState(100)
				st.navOpen = open
				tt := ui.NewTester(st.view, 600, 300)
				tt.SetScale(2)
				tt.SetDark(dark)
				tt.Advance(time.Second)
				img := tt.Image()
				draw.Draw(sheet, image.Rect(col*cw, row*ch, (col+1)*cw, (row+1)*ch), img, image.Point{}, draw.Src)
			}
			col++
		}
	}
	f, err := os.Create(filepath.Join(dir, "brand-sheet.png"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, sheet); err != nil {
		t.Fatal(err)
	}
}
