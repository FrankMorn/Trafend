package main

import (
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/engine"
	"trafend.local/core/pkg/l10n"
)

// readmeApps are apps installed on the Mac that renders the README's
// pictures, so they show with their real icons.
var readmeApps = []engine.SimApp{
	{Path: "/Applications/Safari.app/Contents/MacOS/Safari", SigningID: "com.apple.Safari", Platform: true, Weight: 8,
		Domains: []string{"www.apple.com", "www.google.com", "www.youtube.com", "i.ytimg.com", "www.google-analytics.com"}},
	{Path: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", SigningID: "com.google.Chrome", TeamID: "EQHXZ8M8AV", Weight: 10,
		Domains: []string{"www.google.com", "github.com", "api.github.com", "stackoverflow.com", "connect.facebook.net"}},
	{Path: "/Applications/WeChat.app/Contents/MacOS/WeChat", SigningID: "com.tencent.xinWeChat", TeamID: "5A4RE8SF68", Weight: 6,
		Domains: []string{"weixin.qq.com", "long.weixin.qq.com", "res.wx.qq.com"}},
	{Path: "/Applications/TencentMeeting.app/Contents/MacOS/TencentMeeting", SigningID: "com.tencent.meeting", TeamID: "FN2V63AD2J", Weight: 3,
		Domains: []string{"meeting.tencent.com", "report.meeting.qq.com"}},
	{Path: "/Applications/Visual Studio Code.app/Contents/MacOS/Code", SigningID: "com.microsoft.VSCode", TeamID: "UBF8T346G9", Weight: 3,
		Domains: []string{"update.code.visualstudio.com", "marketplace.visualstudio.com", "mobile.events.data.microsoft.com"}},
	{Path: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", SigningID: "com.microsoft.edgemac", TeamID: "UBF8T346G9", Weight: 4,
		Domains: []string{"www.bing.com", "edge.microsoft.com", "ntp.msn.com"}},
	{Path: "/System/Applications/Music.app/Contents/MacOS/Music", SigningID: "com.apple.Music", Platform: true, Weight: 3,
		Domains: []string{"amp-api.music.apple.com", "aod.itunes.apple.com"}},
	{Path: "/Applications/Docker.app/Contents/MacOS/com.docker.backend", SigningID: "com.docker.docker", TeamID: "9BNSXJN65R", Weight: 2,
		Domains: []string{"registry-1.docker.io", "production.cloudflare.docker.com"}},
	{Path: "/Users/me/Downloads/FreeVPNHelper", Weight: 1, Domains: []string{"malware.wicar.org", "8.8.8.8"}},
}

// readmeCountries is roughly where these companies' servers answer a
// user in Japan: the big ones from nearby edges, the rest from the US.
var readmeCountries = map[string]string{
	"Google": "JP", "Apple": "JP", "Microsoft": "JP", "Meta": "JP", "腾讯": "CN", "Cloudflare": "JP", "Akamai": "JP",
}

// TestReadmeMedia renders the README's pictures from apps installed on
// this Mac: README_MEDIA=<dir> writes home-, prompt- (PNG) and flow- (GIF)
// in light and dark.
func TestReadmeMedia(t *testing.T) {
	dir := os.Getenv("README_MEDIA")
	if dir == "" {
		t.Skip("set README_MEDIA=<dir>")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("needs the Mac's app icons")
	}
	// README_LANG=en|ja renders them in that language (default Chinese)
	if lang := os.Getenv("README_LANG"); lang != "" {
		l10n.SetLang(lang)
		defer l10n.SetLang(l10n.Chinese)
	}
	// every app asks, as the pictures show (the standard preset would
	// allow the verified ones on its own)
	h := newHarnessWith(t, true, readmeApps, map[string]any{"filter.newApps": "ask"})
	st := h.st
	st.icons.bitmaps, st.icons.pending = map[string]*ui.Bitmap{}, map[string]bool{}
	for _, a := range readmeApps {
		if bm := bundleIcon(t, a.Path); bm != nil {
			st.icons.bitmaps[a.Path] = bm
		}
	}
	// the user has answered everyone but Docker, which asks now
	h.until(5*time.Second, func() bool { return len(st.r.prompts) >= len(readmeApps)-2 })
	var docker apitypes.Prompt
	for _, p := range st.r.prompts {
		switch {
		case strings.Contains(p.AppPath, "Docker"):
			docker = p
		case strings.Contains(p.AppPath, "FreeVPN"):
			st.answer(p, apitypes.DecideDeny)
		default:
			st.answer(p, apitypes.DecideAllow)
		}
	}
	h.settle()
	time.Sleep(time.Second)
	st.refreshAll()
	h.settle()
	if docker.ID == "" {
		t.Fatalf("Docker did not ask: %+v", st.r.prompts)
	}

	for _, dark := range []bool{false, true} {
		mode := map[bool]string{false: "light", true: "dark"}[dark]
		h.tt.SetDark(dark)
		h.tt.SetSize(1120, 1000)
		st.goTo(route{page: "home"})
		st.fl.rng = 0
		st.loadFlow()
		h.settle()
		st.r.status.Level, st.r.status.Protecting, st.r.status.ListsReady = apitypes.Green, true, true
		st.r.status.Text = l10n.T("一切正常。新应用首次联网时询问。")
		st.r.status.Pending = 0
		st.r.summary.DNS = apitypes.DNSSummary{Provider: "Cloudflare", Encrypted: true, Healthy: true, SelfCheck: "ok", Queries: 18342, Blocked: 2107}
		st.r.prompts = nil
		for i, n := range st.r.flow.Dests {
			code := readmeCountries[n.Name]
			if code == "" {
				code = "US"
			}
			st.r.flow.Dests[i].CountryCode, st.r.flow.Dests[i].Country = code, code
		}
		// traffic as it flows now: the simulator is done by this time, so
		// give the allowed apps and the sites some speed (the queue is not
		// run while recording, so no reload resets it)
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
		for range 10 { // let the lines grow to their width
			time.Sleep(60 * time.Millisecond)
			h.tt.Advance(60 * time.Millisecond)
			h.tt.Frame()
		}
		writePNG(t, filepath.Join(dir, "home-"+mode+".png"), h.tt.Image())

		crop := image.Rect(276, 298, 1056, 768) // the flow card, with room around it
		var frames []*image.RGBA
		for range 40 {
			time.Sleep(90 * time.Millisecond)
			h.tt.Advance(90 * time.Millisecond)
			h.tt.Frame()
			f := image.NewRGBA(image.Rect(0, 0, crop.Dx(), crop.Dy()))
			draw.Draw(f, f.Bounds(), h.tt.Image(), crop.Min, draw.Src)
			frames = append(frames, f)
		}
		if err := writeGIF(filepath.Join(dir, "flow-"+mode+".gif"), frames, 9); err != nil {
			t.Fatal(err)
		}

		p := docker
		p.Expired, p.Created, p.Expires = false, time.Now(), time.Now().Add(15*time.Second)
		st.r.prompts = []apitypes.Prompt{p}
		pt := ui.NewTester(st.panelView, panelW, st.panelHeight(p))
		pt.SetDark(dark)
		pt.Advance(400 * time.Millisecond)
		writePNG(t, filepath.Join(dir, "prompt-"+mode+".png"), pt.Image())
		st.r.prompts = nil
	}
}

// bundleIcon is the icon of the app bundle holding exe, from its .icns.
func bundleIcon(t *testing.T, exe string) *ui.Bitmap {
	i := strings.Index(exe, ".app/")
	if i < 0 {
		return nil
	}
	app := exe[:i+4]
	name, err := exec.Command("defaults", "read", app+"/Contents/Info", "CFBundleIconFile").Output()
	if err != nil {
		t.Logf("%s: no icon file", app)
		return nil
	}
	icns := app + "/Contents/Resources/" + strings.TrimSuffix(strings.TrimSpace(string(name)), ".icns") + ".icns"
	out := filepath.Join(t.TempDir(), "icon.png")
	if err := exec.Command("sips", "-s", "format", "png", "-Z", "88", icns, "--out", out).Run(); err != nil {
		t.Logf("%s: %v", icns, err)
		return nil
	}
	data, err := os.ReadFile(out)
	if err != nil {
		return nil
	}
	bm, err := ui.DecodeBitmap(data)
	if err != nil {
		t.Logf("%s: %v", icns, err)
		return nil
	}
	return bm
}

func writePNG(t *testing.T, path string, img image.Image) {
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		t.Fatal(err)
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
