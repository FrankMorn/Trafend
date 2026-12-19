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
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// TestReadmeMedia renders the real views with the same offline sample in
// each language. Set README_MEDIA to an output folder and README_LANG to en,
// ja or zh-Hans. Only the app icons come from the host Mac.
func TestReadmeMedia(t *testing.T) {
	dir := os.Getenv("README_MEDIA")
	if dir == "" || runtime.GOOS != "darwin" {
		t.Skip("set README_MEDIA on macOS")
	}
	old := l10n.Lang()
	if lang := os.Getenv("README_LANG"); lang != "" {
		l10n.SetLang(lang)
	} else {
		l10n.SetLang(l10n.Chinese)
	}
	defer l10n.SetLang(old)
	st := newState()
	st.prefs.Onboarded, st.r.connected, st.r.agentsSeen = true, true, true
	st.icons.bitmaps, st.icons.pending = map[string]*ui.Bitmap{}, map[string]bool{}
	st.r.status.Level, st.r.status.Protecting, st.r.status.ListsReady = apitypes.Green, true, true
	st.r.status.Text = l10n.T("一切正常。新应用首次联网时询问。")
	st.r.summary = apitypes.Summary{BlockedSitesToday: 24, BlockedSitesYesterday: 19,
		TopApps: []apitypes.AppStats{{App: apitypes.App{Name: "Safari"}}},
		DNS:     apitypes.DNSSummary{Provider: "Cloudflare", Encrypted: true, Healthy: true, SelfCheck: "ok", Queries: 18342, Blocked: 284}}
	readmeFlow(t, st)
	now := time.Now()
	st.r.agents = readmeAgents(now)
	readmeActivity(st, now)
	docker := apitypes.Prompt{ID: "docker", AppID: "Docker", AppName: "Docker", AppPath: st.r.appsByID["Docker"].Path,
		Domain: "production.cloudflare.docker.com", Advice: "allow", AdviceWhy: l10n.T("常见应用，已数字签名")}

	for _, dark := range []bool{false, true} {
		mode := map[bool]string{false: "light", true: "dark"}[dark]
		readmePrivacy(t, dir, mode, dark, now)
		for _, shot := range []struct {
			page, name string
			height     int
		}{
			{"apps", "apps", 630}, {"log", "activity", 736},
		} {
			st.route = route{page: shot.page}
			list := ui.NewTester(st.view, 1080, shot.height)
			list.SetDark(dark)
			list.Advance(400 * time.Millisecond)
			list.Frame()
			writePNG(t, filepath.Join(dir, shot.name+"-"+mode+".png"), list.Image())
		}
		st.route = route{page: "home"}
		homeHeight := 886
		if l10n.Lang() == l10n.Chinese {
			homeHeight = 866
		}
		tt := ui.NewTester(st.view, 1120, homeHeight)
		tt.SetDark(dark)
		for range 10 { // let the lines grow to their width
			time.Sleep(60 * time.Millisecond)
			tt.Advance(60 * time.Millisecond)
			tt.Frame()
		}
		writePNG(t, filepath.Join(dir, "home-"+mode+".png"), tt.Image())

		crop := image.Rect(276, 305, 1056, 685) // the flow card, with room around it
		var frames []*image.RGBA
		for range 40 {
			time.Sleep(90 * time.Millisecond)
			tt.Advance(90 * time.Millisecond)
			tt.Frame()
			f := image.NewRGBA(image.Rect(0, 0, crop.Dx(), crop.Dy()))
			draw.Draw(f, f.Bounds(), tt.Image(), crop.Min, draw.Src)
			frames = append(frames, f)
		}
		if err := writeGIF(filepath.Join(dir, "flow-"+mode+".gif"), frames, 9); err != nil {
			t.Fatal(err)
		}

		p := docker
		p.Expired, p.Created, p.Expires = false, time.Now(), time.Now().Add(15*time.Second)
		st.r.prompts = []apitypes.Prompt{p}
		pt := ui.NewTester(st.panelView, panelWidth(), st.panelHeight(p))
		pt.SetDark(dark)
		pt.Advance(400 * time.Millisecond)
		writePNG(t, filepath.Join(dir, "prompt-"+mode+".png"), pt.Image())
		st.r.prompts = nil

		st.route = route{page: "agents"}
		at := ui.NewTester(st.view, 1040, 898)
		at.SetDark(dark)
		at.Advance(400 * time.Millisecond)
		writePNG(t, filepath.Join(dir, "agents-"+mode+".png"), at.Image())

	}
}

// The overview, apps and activity log use a single offline traffic sample.
func readmeFlow(t *testing.T, st *state) {
	m := apitypes.FlowMap{Live: true, Blocked: 12, BlockedBy: []apitypes.ReasonCount{{Key: apitypes.ListAds, Count: 9}, {Key: apitypes.DeciderAppOff, Count: 3}}}
	st.fl.rate = map[string][2]float64{}
	st.r.appsByID = make(map[string]apitypes.AppStats)
	for _, row := range []struct {
		name, vendor, path string
		mb, blocked        int
		state              apitypes.AppState
		dest, country      string
		down, up           float64
	}{
		{"Safari", "Apple", "/Applications/Safari.app/Contents/MacOS/Safari", 1024, 86, apitypes.Allowed, "Apple", "JP", 4096, 96},
		{"Google Chrome", "Google", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", 645, 124, apitypes.Allowed, "Google", "JP", 2048, 64},
		{"Visual Studio Code", "Microsoft", "/Applications/Visual Studio Code.app/Contents/MacOS/Code", 326, 32, apitypes.Allowed, "GitHub", "US", 1024, 32},
		{"WeChat", "Tencent", "/Applications/WeChat.app/Contents/MacOS/WeChat", 98, 8, apitypes.Allowed, "Tencent", "CN", 96, 8},
		{"Microsoft Edge", "Microsoft", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", 54, 42, apitypes.Allowed, "Microsoft", "JP", 48, 4},
		{"Music", "Apple", "/System/Applications/Music.app/Contents/MacOS/Music", 182, 0, apitypes.Allowed, "", "", 0, 0},
		{"Docker", "Docker Inc.", "/Applications/Docker.app/Contents/MacOS/com.docker.backend", 76, 0, apitypes.Allowed, "", "", 0, 0},
		{"TencentMeeting", "Tencent", "/Applications/TencentMeeting.app/Contents/MacOS/TencentMeeting", 32, 24, apitypes.Denied, "", "", 0, 0},
	} {
		st.icons.bitmaps[row.path] = bundleIcon(t, row.path)
		a := apitypes.App{ID: row.name, Name: row.name, Path: row.path, State: row.state, Vendor: row.vendor}
		stats := apitypes.AppStats{App: a, BytesIn: int64(row.mb) << 20, Blocked: row.blocked}
		st.r.apps = append(st.r.apps, stats)
		st.r.appsByID[a.ID] = stats
		st.r.summary.BytesToday += stats.Bytes()
		st.r.summary.BlockedToday += stats.Blocked
		if a.State == apitypes.Denied {
			st.r.summary.DeniedApps++
		}
		if row.dest == "" {
			continue
		}
		m.Apps = append(m.Apps, apitypes.FlowNode{Key: a.ID, Name: a.Name, App: &a, Conns: 4})
		m.Dests = append(m.Dests, apitypes.FlowNode{Key: row.dest, Name: row.dest, Country: row.country, CountryCode: row.country, Conns: 4})
		m.Links = append(m.Links, apitypes.FlowLink{App: a.ID, Dest: row.dest, Conns: 4})
		m.Conns += 4
		rate := [2]float64{row.down * 1024, row.up * 1024}
		st.fl.rate["a:"+a.ID], st.fl.rate["d:"+row.dest] = rate, rate
	}
	st.r.summary.TotalApps, st.r.summary.AppsToday = len(st.r.apps), len(st.r.apps)
	st.r.flow = m
}

func readmeActivity(st *state, now time.Time) {
	st.prefs.LogStatsOpen = true
	st.noteLogQuery()
	st.r.logPage = apitypes.LogPage{Total: 2486, Stats: &apitypes.LogStats{
		Apps: st.r.summary.AppsToday, Blocked: st.r.summary.BlockedToday, BlockedSites: st.r.summary.BlockedSitesToday, Allowed: 2170, Notable: 3,
		Reasons:  []apitypes.LogCount{{Key: apitypes.ListAds, Count: 292}, {Key: apitypes.DeciderAppOff, Count: 24}},
		TopApps:  []apitypes.LogCount{{Key: "Google Chrome", Name: "Google Chrome", Count: 124}, {Key: "Safari", Name: "Safari", Count: 86}, {Key: "Microsoft Edge", Name: "Microsoft Edge", Count: 42}},
		TopSites: []apitypes.LogCount{{Key: "doubleclick.net", Count: 92}, {Key: "google-analytics.com", Count: 68}, {Key: "connect.facebook.net", Count: 31}},
	}}
	for i, row := range []struct {
		app, domain string
		kb          int
	}{
		{"Safari", "developer.apple.com", 864},
		{"Google Chrome", "doubleclick.net", 0},
		{"Visual Studio Code", "api.github.com", 128},
		{"Docker", "registry-1.docker.io", 2432},
		{"Microsoft Edge", "connect.facebook.net", 0},
		{"WeChat", "weixin.qq.com", 56},
		{"Music", "amp-api.music.apple.com", 512},
	} {
		e := apitypes.Connection{ID: int64(100 - i), Kind: "flow", AppID: row.app, AppName: row.app, Domain: row.domain, Start: now.Add(-time.Duration(i) * time.Minute), Verdict: apitypes.Allow, BytesIn: int64(row.kb) << 10, BytesOut: 4096}
		if row.kb == 0 {
			e.Verdict, e.BytesOut = apitypes.Block, 0
			e.Reason = apitypes.Reason{Decider: apitypes.DeciderList, List: apitypes.ListAds}
		}
		if row.app == "Docker" {
			e.Flags = []string{apitypes.FlagNew}
		}
		st.r.logPage.Items = append(st.r.logPage.Items, e)
	}
}

func readmeAgents(now time.Time) []apitypes.AgentSession {
	sessions := []apitypes.AgentSession{}
	for i, a := range []struct {
		kind, name, project, host string
		count                     int
	}{
		{"claude", "Claude Code", "storefront", "api.anthropic.com", 32},
		{"codex", "Codex", "payments-api", "api.openai.com", 18},
		{"cursor", "Cursor", "storefront", "api2.cursor.sh", 12},
	} {
		started := now.Add(-time.Duration(12+i*9) * time.Minute)
		s := apitypes.AgentSession{ID: a.kind, Agent: a.kind, Name: a.name, Dir: "/Users/demo/Projects/" + a.project, Via: "Terminal", Started: started, Last: now.Add(-time.Duration(i) * time.Minute), Conns: a.count,
			Places: []apitypes.AgentPlace{{Place: "model", Vendor: "official", Dest: a.host, Conns: a.count, First: started}}}
		if a.kind == "claude" {
			s.Places = append(s.Places, apitypes.AgentPlace{Place: "other", Programs: []string{"curl"}, Dest: "paste.example.net", First: now, Conns: 1},
				apitypes.AgentPlace{Place: "report", AppID: "claude", Dest: "http-intake.logs.us5.datadoghq.com", First: started, Conns: 3})
			s.Conns += 4
		}
		sessions = append(sessions, s)
	}
	return sessions
}

func readmePrivacy(t *testing.T, dir, mode string, dark bool, now time.Time) {
	// Keep the checkup findings out of the overview and sidebar of other shots.
	st := newState()
	st.prefs.Onboarded, st.r.connected, st.r.agentsSeen = true, true, true
	st.r.status.Level, st.r.status.Protecting = apitypes.Green, true
	st.route = route{page: "privacy"}
	st.r.privacy = apitypes.PrivacyReport{At: now.Add(-5 * time.Minute)}
	st.r.netenv = sampleHomeEnv()
	st.r.capaccess, st.r.telemetry = sampleCapAccess(), sampleTelemetry(false)
	st.r.exposure = sampleExposure()
	st.r.exposure.Findings = nil
	st.r.exposure.Ports = st.r.exposure.Ports[1:]
	st.r.exposure.Router = apitypes.RouterInfo{At: now, State: "noupnp"}
	st.r.risk = apitypes.RiskReport{Updated: now, Days: 9}
	// Leave room for the translated checklist and notes underneath it.
	overviewHeight := map[string]int{l10n.Chinese: 1210, l10n.English: 1348, l10n.Japanese: 1280}
	overview := ui.NewTester(st.view, 1080, overviewHeight[l10n.Lang()])
	overview.SetDark(dark)
	overview.Advance(400 * time.Millisecond)
	overview.Frame()
	writePNG(t, filepath.Join(dir, "checkup-"+mode+".png"), overview.Image())

	// A separate expanded finding illustrates how to review the evidence.
	f := sampleRisk().Findings[0]
	f.Domain = "report.example-cdn.net"
	f.Since = now.Add(-8 * 24 * time.Hour)
	for i := range f.Series {
		f.Series[i] = 12
	}
	page := &apitypes.LogPage{Total: 7 * 288}
	for i := range 4 {
		page.Items = append(page.Items, apitypes.Connection{ID: int64(10 - i), AppID: f.AppID, Domain: f.Domain, Start: now.Add(-time.Duration(i) * 5 * time.Minute), BytesOut: int64(940+i*86) * 1024, BytesIn: 7168})
	}
	st.privOpen = map[string]bool{f.ID: true}
	st.riskConns = map[string]*apitypes.LogPage{f.ID: page}
	height := 450
	if l10n.Lang() == l10n.Chinese {
		height = 429
	}
	rt := ui.NewTester(func(c *ui.Context) {
		st.applyAppearance(c)
		tk := theme.TokensOf(c)
		ui.Column(c).Fill().Lang(uiLang()).Background(tk.BgContainer).Padding(10).Children(func() { st.riskFinding(c, tk, f) })
	}, 780, height)
	rt.SetDark(dark)
	rt.Advance(400 * time.Millisecond)
	writePNG(t, filepath.Join(dir, "privacy-"+mode+".png"), rt.Image())
}

// bundleIcon is the icon of the app bundle holding exe, from its .icns.
func bundleIcon(t *testing.T, exe string) *ui.Bitmap {
	i := strings.Index(exe, ".app/")
	if i < 0 {
		return nil
	}
	app := exe[:i+4]
	name, err := exec.Command("plutil", "-extract", "CFBundleIconFile", "raw", "-o", "-", app+"/Contents/Info.plist").Output()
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
	out := &gif.GIF{LoopCount: 0, Config: image.Config{ColorModel: pal, Width: frames[0].Bounds().Dx(), Height: frames[0].Bounds().Dy()}}
	var prev *image.Paletted
	for _, f := range frames {
		p := image.NewPaletted(f.Bounds(), pal)
		draw.Draw(p, p.Bounds(), f, image.Point{}, draw.Src)
		// Only the moving dots and lines change between frames.
		frame := p
		if prev != nil {
			bounds := image.Rectangle{}
			for i, v := range p.Pix {
				if v != prev.Pix[i] {
					x, y := i%p.Stride, i/p.Stride
					bounds = bounds.Union(image.Rect(x, y, x+1, y+1))
				}
			}
			if bounds.Empty() {
				bounds = image.Rect(0, 0, 1, 1)
			}
			frame = p.SubImage(bounds).(*image.Paletted)
		}
		prev = p
		out.Image = append(out.Image, frame)
		out.Delay = append(out.Delay, delay)
	}
	w, err := os.Create(path)
	if err != nil {
		return err
	}
	defer w.Close()
	return gif.EncodeAll(w, out)
}
