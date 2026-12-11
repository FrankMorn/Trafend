package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// TestReadmeMedia renders the animation in the README: the overview's data
// flow, live, as it moves on a working computer. README_MEDIA=<dir> writes
// flow-light.gif and flow-dark.gif there.
func TestReadmeMedia(t *testing.T) {
	dir := os.Getenv("README_MEDIA")
	if dir == "" {
		t.Skip("set README_MEDIA=<dir>")
	}
	h := newHarness(t, true)
	st := h.st
	h.tt.SetSize(1120, 940)
	for _, dark := range []bool{false, true} {
		h.tt.SetDark(dark)
		st.goTo(route{page: "home"})
		h.settle()
		st.r.status.Level, st.r.status.Protecting, st.r.status.ListsReady = apitypes.Green, true, true
		st.r.status.Text = "一切正常。新应用第一次联网时，会先问你。"
		st.r.summary.DNS = apitypes.DNSSummary{Provider: "Cloudflare", Encrypted: true, Healthy: true, SelfCheck: "ok", Queries: 18342, Blocked: 2107}
		st.r.prompts, st.r.apps = nil, nil
		// traffic as it flows now: the simulator's connections are over by
		// this time, so give the allowed apps and their sites some speed
		// (the queue is not run while recording, so no reload resets it)
		speeds := []float64{3.2e6, 1.4e6, 620e3, 240e3, 96e3, 40e3}
		st.fl.rate = map[string][2]float64{}
		i := 0
		for _, n := range st.r.flow.Apps {
			if n.Conns > n.Blocked {
				v := speeds[min(i, len(speeds)-1)]
				st.fl.rate["a:"+n.Key] = [2]float64{v, v / 18}
				i++
			}
		}
		for j, n := range st.r.flow.Dests {
			v := speeds[min(j, len(speeds)-1)]
			st.fl.rate["d:"+n.Key] = [2]float64{v, v / 18}
		}
		h.tt.Frame()
		// the flow card, with a little room around it
		crop := image.Rect(276, 298, 1056, 768)
		var frames []*image.RGBA
		for range 40 {
			time.Sleep(90 * time.Millisecond)
			h.tt.Advance(90 * time.Millisecond)
			h.tt.Frame()
			src := h.tt.Image()
			f := image.NewRGBA(image.Rect(0, 0, crop.Dx(), crop.Dy()))
			draw.Draw(f, f.Bounds(), src, crop.Min, draw.Src)
			frames = append(frames, f)
		}
		name := map[bool]string{false: "flow-light.gif", true: "flow-dark.gif"}[dark]
		if err := writeGIF(filepath.Join(dir, name), frames, 9); err != nil {
			t.Fatal(err)
		}
	}
}

// writeGIF encodes frames with one palette made of their most common
// colors, delay in hundredths of a second.
func writeGIF(path string, frames []*image.RGBA, delay int) error {
	count := map[color.RGBA]int{}
	for _, f := range frames {
		for i := 0; i < len(f.Pix); i += 4 {
			// 5 bits a channel: close shades count together
			c := color.RGBA{f.Pix[i] &^ 7, f.Pix[i+1] &^ 7, f.Pix[i+2] &^ 7, 255}
			count[c]++
		}
	}
	cs := make([]color.RGBA, 0, len(count))
	for c := range count {
		cs = append(cs, c)
	}
	sort.Slice(cs, func(i, j int) bool { return count[cs[i]] > count[cs[j]] })
	pal := color.Palette{}
	for _, c := range cs[:min(256, len(cs))] {
		pal = append(pal, color.RGBA{c.R | c.R>>5, c.G | c.G>>5, c.B | c.B>>5, 255})
	}
	out := &gif.GIF{LoopCount: 0}
	for _, f := range frames {
		p := image.NewPaletted(f.Bounds(), pal)
		draw.Draw(p, p.Bounds(), f, image.Point{}, draw.Src)
		out.Image = append(out.Image, p)
		out.Delay = append(out.Delay, delay)
	}
	w, err := os.Create(path)
	if err != nil {
		return err
	}
	defer w.Close()
	return gif.EncodeAll(w, out)
}
