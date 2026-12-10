package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
)

// The home page's flow picture: apps on the left, Trafend in the middle,
// where they connect on the right.
//
//   - Lines are as thick as the traffic: the speed right now when live,
//     the amount otherwise. Dots run along them: filled ones down (to the
//     app), hollow ones up (from it).
//   - Blocked connections fly into Trafend and burst there; the piles
//     under it count them by reason.
//   - New lines grow in; with nothing going on Trafend breathes.
//   - "今天" replays the day hour by hour.

const (
	flowRowH   = 40
	flowRowGap = 6
	flowHub    = 52 // Trafend's square

	flowGrow   = 700 * time.Millisecond  // a new line growing in
	flowTravel = 650 * time.Millisecond  // a blocked dot flying in
	flowBurst  = 550 * time.Millisecond  // and bursting
	flowLap    = 3000 * time.Millisecond // a dot along a line
	flowDay    = 12.0                    // seconds to replay a day
)

// flowUI is the picture's own state.
type flowUI struct {
	rng   int    // 0 正在联网, 1 今天
	hover string // "a:<key>", "d:<key>", "block", or ""

	prev     map[string][2]int64 // node → bytes down, up at the last fetch
	prevAt   time.Time
	prevLive bool
	rate     map[string][2]float64 // node → bytes/s down, up
	born     map[string]time.Time  // node → when it appeared (zero: was there from the start)

	hits []flowHit

	t       float64 // replay: hours into the day; 24 is the whole day
	play    bool
	playAt  time.Time
	playT   float64
	spawned int // the hour whose blocks were last thrown in
	// eased values drawn frame by frame (line widths, dot amounts), so a
	// new sample every two seconds glides in instead of jumping
	ease   map[string]float32
	easeAt time.Time
}

type flowHit struct {
	app  string // app node key
	pile string
	at   time.Time
}

// loadFlow fetches the picture for the chosen range. With nothing online
// right now it shows today instead, so the picture is never empty.
func (st *state) loadFlow() {
	live := st.fl.rng == 0
	call(st, apitypes.MFlow, map[string]bool{"live": live, "replay": !live}, func(m apitypes.FlowMap) {
		if live && len(m.Apps) == 0 {
			call(st, apitypes.MFlow, map[string]bool{"live": false}, func(t apitypes.FlowMap) { st.setFlow(t, true) })
			return
		}
		st.setFlow(m, false)
	})
}

func (st *state) setFlow(m apitypes.FlowMap, idle bool) {
	fl := &st.fl
	now := time.Now()
	first := fl.born == nil
	if first {
		fl.born, fl.rate = map[string]time.Time{}, map[string][2]float64{}
	}
	cur := map[string][2]int64{}
	for _, n := range m.Apps {
		cur["a:"+n.Key] = [2]int64{n.BytesIn, n.BytesOut}
	}
	for _, n := range m.Dests {
		cur["d:"+n.Key] = [2]int64{n.BytesIn, n.BytesOut}
	}
	live := m.Live && !idle
	if dt := now.Sub(fl.prevAt).Seconds(); live && fl.prevLive && dt > 0.5 && dt < 10 {
		for k, v := range cur {
			var r [2]float64
			if p, ok := fl.prev[k]; ok {
				r = [2]float64{max(0, float64(v[0]-p[0])/dt), max(0, float64(v[1]-p[1])/dt)}
			}
			if o, ok := fl.rate[k]; ok {
				r = [2]float64{(o[0] + r[0]) / 2, (o[1] + r[1]) / 2} // smooth from the second sample on
			}
			fl.rate[k] = r
		}
	} else {
		clear(fl.rate)
	}
	// the first live sample (or the first after a while away): no speeds yet
	quick := live && (!fl.prevLive || now.Sub(fl.prevAt) >= 10*time.Second)
	fl.prev, fl.prevAt, fl.prevLive = cur, now, live
	if quick && st.post != nil {
		// take the second sample soon instead of at the next 2-second
		// reload, so speeds show at once instead of totals
		time.AfterFunc(600*time.Millisecond, func() { st.postUI(st.loadFlow) })
	}
	for k := range cur {
		if _, ok := fl.born[k]; !ok {
			if first {
				fl.born[k] = time.Time{}
			} else {
				fl.born[k] = now
			}
		}
	}
	for k := range fl.born {
		if _, ok := cur[k]; !ok {
			delete(fl.born, k)
		}
	}
	if m.Hours == nil {
		fl.t, fl.play = 24, false
	}
	st.r.flow, st.r.flowIdle = m, idle
}

// flowBlocked throws the blocks the core just reported into the picture.
func (st *state) flowBlocked(cs []apitypes.Connection) {
	if st.route.page != "home" || st.fl.play {
		return
	}
	keys := map[string]bool{}
	for _, n := range st.r.flow.Apps {
		keys[n.Key] = true
	}
	now := time.Now()
	for _, c := range cs {
		if c.Verdict != apitypes.Block || len(st.fl.hits) >= 16 {
			continue
		}
		k := c.AppID
		if !keys[k] {
			if !keys["*"] {
				continue
			}
			k = "*"
		}
		r := c.Reason.List
		if r == "" {
			r = c.Reason.Decider
		}
		st.fl.hits = append(st.fl.hits, flowHit{app: k, pile: pileOf(r), at: now.Add(time.Duration(len(st.fl.hits)) * 140 * time.Millisecond)})
	}
}

// pileOf sorts a block reason into the piles under Trafend.
func pileOf(reason string) string {
	switch reason {
	case apitypes.ListAds:
		return "广告追踪"
	case apitypes.ListMalware:
		return "恶意网站"
	case apitypes.ListAdult:
		return "成人内容"
	case apitypes.DeciderAppOff, apitypes.DeciderRules, apitypes.DeciderUnknown, apitypes.DeciderScope:
		return "你禁止的"
	case apitypes.DeciderPrompt, apitypes.DeciderPromptMiss:
		return "等你决定"
	case apitypes.DeciderUpstream:
		return "DNS 拦截"
	}
	return "其他"
}

func pileIcon(p string) *ui.SVG {
	switch p {
	case "广告追踪", "成人内容":
		return lucide.EyeOff()
	case "恶意网站":
		return lucide.ShieldAlert()
	case "你禁止的":
		return lucide.Ban()
	case "等你决定":
		return lucide.Clock()
	case "DNS 拦截":
		return lucide.Server()
	}
	return lucide.CircleSlash()
}

// view is what one node looks like in this frame.
type flowView struct {
	w        float64 // line weight
	down, up float64 // dot speed share, 0–1
	dim      bool    // nothing in this hour
}

func (st *state) flowSection(c *ui.Context, tk *theme.Tokens) {
	m := st.r.flow
	fl := &st.fl
	layout.Block(c, layout.BlockProps{Variant: layout.BlockOutlined, Shadow: true}).Column().Margin(16, 0, 0, 0).
		Padding(14, 20, 16, 20).Gap(10).Children(func() {
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "数据流").FontSize(15).FontWeight(600)
			ui.Text(c, "应用经过 Trafend 连到哪里").FontSize(13).TextColor(tk.TextTertiary).Grow(1)
			prev := fl.rng
			dotTabs(c, tk, &fl.rng, nil, "正在联网", "今天")
			if fl.rng != prev {
				fl.hover, fl.born, fl.hits, fl.play, fl.t = "", nil, nil, false, 24
				st.loadFlow()
			}
		})
		if len(m.Apps) == 0 {
			ui.Text(c, "今天还没有应用联网。").FontSize(13).TextColor(tk.TextTertiary).Padding(24, 0)
			return
		}
		if m.Hours != nil {
			st.flowReplay(c, tk, m)
		}
		st.flowGraph(c, tk, m)
		ui.Text(c, st.flowCaption(m)).FontSize(13).LineHeight(1.6).TextColor(tk.TextSecondary).MinHeight(21)
		flowLegend(c, tk, m, fl)
	})
}

// flowReplay is the day's timeline: play it, or drag to an hour.
func (st *state) flowReplay(c *ui.Context, tk *theme.Tokens, m apitypes.FlowMap) {
	fl := &st.fl
	now := time.Now()
	if fl.play {
		fl.t = fl.playT + now.Sub(fl.playAt).Seconds()*24/flowDay
		for h := fl.spawned + 1; h <= min(int(fl.t), 23); h++ { // the hour's blocks fly in
			fl.spawned = h
			i := 0
			for app, n := range m.Hours[h].Blocked {
				for range min(n, 2) {
					if len(fl.hits) < 16 {
						fl.hits = append(fl.hits, flowHit{app: app, at: now.Add(time.Duration(i) * 90 * time.Millisecond)})
						i++
					}
				}
			}
		}
		if fl.t >= 24 {
			fl.t, fl.play = 24, false
		}
		c.After(100 * time.Millisecond) // the dots move on their own; the rest at 10 a second
	}
	ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
		icon, label := lucide.Play(), "回放今天"
		if fl.play {
			icon, label = lucide.Pause(), "暂停"
		}
		b := ui.ButtonBase(c).Label(label).Size(28, 28).Radius(14).Center().Cursor(ui.CursorPointer).Background(tk.FillTertiary)
		if b.Hovered() {
			b.Background(tk.FillSecondary)
		}
		b.Children(func() { ui.Icon(c, icon).FontSize(14) })
		if b.Clicked() {
			if fl.play {
				fl.play = false
			} else {
				if fl.t >= 24 {
					fl.t = 0
				}
				fl.play, fl.playAt, fl.playT, fl.spawned, fl.hits = true, now, fl.t, int(fl.t)-1, nil
			}
		}
		set := fl.t
		ui.Box(c).Grow(1).Children(func() { choice.Slider(c, &fl.t, choice.SliderProps{Min: 0, Max: 24}) })
		if fl.t != set { // dragged
			fl.play = false
		}
		when := "全天"
		if fl.t < 24 {
			when = fmt.Sprintf("%02d:00", int(fl.t))
		}
		ui.Text(c, when).FontSize(12).FontFeatures("tnum").TextColor(tk.TextSecondary).Width(36)
	})
}

// flowY is the middle of row i of n, in a column h tall.
func flowY(i, n int, h float32) float32 {
	block := float32(n)*(flowRowH+flowRowGap) - flowRowGap
	return (h-block)/2 + float32(i)*(flowRowH+flowRowGap) + flowRowH/2
}

// views works out each node's weight and dots for this frame: the live
// speed, an hour of the replay, or the whole range.
func (st *state) flowViews(m apitypes.FlowMap) map[string]flowView {
	fl := &st.fl
	out := map[string]flowView{}
	hour := -1
	if m.Hours != nil && fl.t < 24 {
		hour = min(int(fl.t), 23)
	}
	switch {
	case hour >= 0:
		sums := map[string][2]int64{}
		for _, l := range m.Hours[hour].Links {
			for _, k := range []string{"a:" + l.App, "d:" + l.Dest} {
				s := sums[k]
				sums[k] = [2]int64{s[0] + l.BytesIn + int64(l.Conns)*1024, s[1] + l.BytesOut}
			}
		}
		var top float64 // the day's busiest hour sets the scale
		for _, h := range m.Hours {
			for _, l := range h.Links {
				top = max(top, float64(l.Bytes+int64(l.Conns)*1024))
			}
		}
		for _, n := range m.Apps {
			out["a:"+n.Key] = hourView(sums["a:"+n.Key], top, m.Hours[hour].Blocked[n.Key] > 0)
		}
		for _, n := range m.Dests {
			out["d:"+n.Key] = hourView(sums["d:"+n.Key], top, false)
		}
	case len(fl.rate) > 0:
		top := 64 * 1024.0 // a trickle stays thin
		for _, r := range fl.rate {
			top = max(top, r[0]+r[1])
		}
		for k, r := range fl.rate {
			out[k] = flowView{w: (r[0] + r[1]) / top, down: dotShare(r[0], top), up: dotShare(r[1], top)}
		}
	default:
		var top float64
		weight := func(n apitypes.FlowNode) float64 { return float64(n.Bytes) + float64(n.Conns)*2048 }
		for _, n := range append(append([]apitypes.FlowNode{}, m.Apps...), m.Dests...) {
			top = max(top, weight(n))
		}
		live := m.Live && !st.r.flowIdle
		for _, n := range m.Apps {
			out["a:"+n.Key] = staticView(n, weight(n), top, live)
		}
		for _, n := range m.Dests {
			out["d:"+n.Key] = staticView(n, weight(n), top, live)
		}
	}
	return out
}

func hourView(s [2]int64, top float64, blocked bool) flowView {
	if top <= 0 {
		top = 1
	}
	v := float64(s[0] + s[1])
	return flowView{w: v / top, down: dotShare(float64(s[0]), top), up: dotShare(float64(s[1]), top), dim: v == 0 && !blocked}
}

// staticView: before speeds are known, live dots still run, by amount.
func staticView(n apitypes.FlowNode, w, top float64, live bool) flowView {
	v := flowView{w: w / max(top, 1)}
	if live && n.Conns > 0 {
		v.down = max(0.2, float64(n.BytesIn)/max(float64(n.Bytes), 1))
		v.up = 0.2 * float64(n.BytesOut) / max(float64(n.Bytes), 1)
	}
	return v
}

func dotShare(v, top float64) float64 {
	if v <= 0 {
		return 0
	}
	return max(0.2, math.Sqrt(v/top))
}

// mix is fg over bg, opaque: opaque lines draw on the GPU without masks.
func mix(fg, bg ui.Color) ui.Color {
	a := float32(fg.A) / 255
	ch := func(f, b uint8) uint8 { return uint8(float32(f)*a + float32(b)*(1-a) + 0.5) }
	return ui.Color{R: ch(fg.R, bg.R), G: ch(fg.G, bg.G), B: ch(fg.B, bg.B), A: 255}
}

// flowSeg is a curve from (x0,y0) to (x1,y1), level at both ends.
type flowSeg struct{ x0, y0, x1, y1 float32 }

func (s flowSeg) at(u float32) (float32, float32) {
	mx, v := (s.x0+s.x1)/2, 1-u
	return v*v*v*s.x0 + 3*v*v*u*mx + 3*v*u*u*mx + u*u*u*s.x1,
		v*v*v*s.y0 + 3*v*v*u*s.y0 + 3*v*u*u*s.y1 + u*u*u*s.y1
}

// points samples the curve up to grow (0–1), with gaps when dashed.
func (s flowSeg) points(grow float32, dashed bool, buf [][2]float32) [][2]float32 {
	const n = 36
	nan := float32(math.NaN())
	buf = buf[:0]
	last := int(math.Ceil(float64(grow * n)))
	for i := 0; i <= last; i++ {
		if dashed && (i/2)%2 == 1 {
			if len(buf) > 0 && !math.IsNaN(float64(buf[len(buf)-1][0])) {
				buf = append(buf, [2]float32{nan, nan})
			}
			continue
		}
		x, y := s.at(min(float32(i)/n, grow))
		buf = append(buf, [2]float32{x, y})
	}
	return buf
}

func (st *state) flowGraph(c *ui.Context, tk *theme.Tokens, m apitypes.FlowMap) {
	fl := &st.fl
	rows := max(len(m.Apps), len(m.Dests), 3)
	h := float32(rows)*(flowRowH+flowRowGap) - flowRowGap + 8
	views := st.flowViews(m)
	width := func(key string) float32 { return 1.5 + 7*float32(math.Sqrt(min(views[key].w, 1))) }

	// What the pointer is on lights up with what it connects to.
	hover := fl.hover
	lit := map[string]bool{}
	links := m.Links
	if m.Hours != nil && fl.t < 24 {
		links = m.Hours[min(int(fl.t), 23)].Links
	}
	if k, ok := strings.CutPrefix(hover, "a:"); ok {
		lit["a:"+k] = true
		for _, l := range links {
			if l.App == k {
				lit["d:"+l.Dest] = true
			}
		}
	} else if k, ok := strings.CutPrefix(hover, "d:"); ok {
		lit["d:"+k] = true
		for _, l := range links {
			if l.Dest == k {
				lit["a:"+l.App] = true
			}
		}
	}
	bg := tk.BgContainer
	normal, faint, strong := mix(tk.TextQuaternary, bg), mix(tk.BorderSecondary, bg), mix(tk.Text, bg)
	lineColor := func(key string) ui.Color {
		switch {
		case hover != "" && lit[key]:
			return strong
		case hover != "" || views[key].dim:
			return faint
		}
		return normal
	}

	yA, yD := map[string]float32{}, map[string]float32{}
	newHover := ""
	moving := m.Live && !st.r.flowIdle || fl.play
	var total float64
	for _, v := range views {
		total += v.down + v.up
	}

	ui.Row(c).Height(h).Children(func() {
		// apps
		ui.Box(c).Width(176).Height(h).Shrink(0).Children(func() {
			for i, n := range m.Apps {
				key := "a:" + n.Key
				b, y := st.flowNode(c.Key(key), tk, n, flowY(i, len(m.Apps), h), false, lit[key], views[key].dim)
				yA[n.Key] = y
				if b.Hovered() {
					newHover = key
				}
				if b.Clicked() {
					if n.Key == "*" {
						st.openApps(appQuery{sort: "traffic"})
					} else {
						st.openApp(n.Key)
					}
				}
			}
		})
		// the lines, and Trafend. Everything that moves is painted here,
		// frame by frame, without building the page again.
		mid := ui.Box(c).Grow(1).Basis(0).Height(h).MinWidth(140)
		var buf [][2]float32
		mid.Draw(func(p *ui.Painter, r ui.Rect) {
			now := p.Now()
			still := p.Preferences().ReduceMotion
			cx, cy := r.X+r.W/2, r.Y+h/2
			lap := float32(float64(now.UnixMilli()%int64(flowLap/time.Millisecond)) / float64(flowLap/time.Millisecond))
			fps := float32(0)
			want := func(f float32) { fps = max(fps, f) }
			if moving && !still {
				want(60)
			}
			// ease toward this sample's values: about a quarter second
			dt := now.Sub(fl.easeAt)
			if fl.easeAt.IsZero() || dt > 100*time.Millisecond {
				dt = 100 * time.Millisecond
			}
			if dt > 0 {
				fl.easeAt = now
			}
			k := float32(1 - math.Exp(-float64(dt)/float64(120*time.Millisecond)))
			if fl.ease == nil || len(fl.ease) > 400 {
				fl.ease = map[string]float32{}
			}
			ease := func(id string, target float32) float32 {
				v, ok := fl.ease[id]
				if !ok || still {
					fl.ease[id] = target
					return target
				}
				v += (target - v) * k
				if d := v - target; d > 0.005 || d < -0.005 {
					want(60)
				} else {
					v = target
				}
				fl.ease[id] = v
				return v
			}
			grown := func(key string) float32 {
				b := fl.born[key]
				if b.IsZero() || still {
					return 1
				}
				if g := float32(now.Sub(b)) / float32(flowGrow); g < 1 {
					want(60)
					return max(g, 0.02)
				}
				return 1
			}
			spread := func(i, n int) float32 { return (float32(i) - float32(n-1)/2) * 5 }
			line := func(s flowSeg, w float32, col ui.Color, dashed bool, grow float32) {
				buf = s.points(grow, dashed, buf)
				p.StrokePolyline(buf, w, col)
			}
			// dots: down ones run toward the app (s=0), up ones away
			dots := func(key string, s1, s2 flowSeg, v flowView, w float32, col ui.Color, seed float32) {
				at := func(u float32) (float32, float32) { // along both halves
					if u < 0.5 {
						return s1.at(2 * u)
					}
					return s2.at(2*u - 1)
				}
				if !moving || still {
					return
				}
				rad := max(3.2, w/2+1.8)
				for d, share := range []float32{ease("dn:"+key, float32(v.down)), ease("up:"+key, float32(v.up))} {
					// three fixed places on the line; each fades in as the
					// amount grows, so none jumps when another appears
					for i := range 3 {
						a := min(max(share*3-float32(i), 0), 1)
						if a <= 0.02 {
							continue
						}
						u := lap + float32(i)/3 + seed + float32(d)*0.37
						u -= float32(math.Floor(float64(u)))
						if d == 0 {
							u = 1 - u
						}
						x, y := at(u)
						r := rad * (0.55 + 0.45*a)
						dot := ui.Rect{X: x - r, Y: y - r, W: 2 * r, H: 2 * r}
						if d == 0 {
							p.Fill(dot, col.Alpha(a), r)
						} else {
							p.Fill(dot, bg.Alpha(a), r)
							p.Stroke(dot, col.Alpha(a), r, 1.6)
						}
					}
				}
			}
			// Each app → destination pair is one line through Trafend, in and
			// out at the same height, so it can be followed across. Pairs
			// are stacked by where they come from and go to, which shares
			// the crossings between both sides.
			appIdx, destIdx := map[string]int{}, map[string]int{}
			for i, n := range m.Apps {
				appIdx[n.Key] = i
			}
			for j, n := range m.Dests {
				destIdx[n.Key] = j
			}
			type pair struct {
				l    apitypes.FlowLink
				i, j int
				w    float64
			}
			var pairs []pair
			appSum := map[string]float64{}
			hasLink := map[string]bool{}
			for _, l := range links {
				i, ok1 := appIdx[l.App]
				j, ok2 := destIdx[l.Dest]
				if !ok1 || !ok2 {
					continue
				}
				w := float64(l.Bytes) + float64(l.Conns)*1024
				pairs = append(pairs, pair{l, i, j, w})
				appSum[l.App] += w
				hasLink["a:"+l.App], hasLink["d:"+l.Dest] = true, true
			}
			nA, nD := float32(max(len(m.Apps)-1, 1)), float32(max(len(m.Dests)-1, 1))
			sort.SliceStable(pairs, func(x, y int) bool {
				bx := float32(pairs[x].i)/nA + float32(pairs[x].j)/nD
				by := float32(pairs[y].i)/nA + float32(pairs[y].j)/nD
				if bx != by {
					return bx < by
				}
				return pairs[x].i < pairs[y].i
			})
			gate := min(max(float32(len(pairs))*10, 24), h-24)
			slot := func(k int) float32 {
				if len(pairs) < 2 {
					return cy
				}
				return cy - gate/2 + gate*float32(k)/float32(len(pairs)-1)
			}
			linkColor := func(l apitypes.FlowLink) ui.Color {
				a, d := "a:"+l.App, "d:"+l.Dest
				switch {
				case hover != "" && (hover == a || hover == d):
					return strong
				case hover != "" || views[a].dim || views[d].dim:
					return faint
				}
				return normal
			}
			// drawn faint first, lit last, so a highlighted line is on top
			for pass := range 2 {
				for k, pr := range pairs {
					col := linkColor(pr.l)
					if (col == strong) != (pass == 1) {
						continue
					}
					a, d := "a:"+pr.l.App, "d:"+pr.l.Dest
					y := slot(k)
					s1 := flowSeg{r.X, r.Y + yA[pr.l.App], cx, y}
					s2 := flowSeg{cx, y, r.X + r.W, r.Y + yD[pr.l.Dest]}
					// this pair's share of its app's traffic
					frac := pr.w / max(appSum[pr.l.App], 1)
					av := views[a]
					v := flowView{w: av.w * frac, down: av.down * math.Sqrt(frac), up: av.up * math.Sqrt(frac)}
					key := "l:" + pr.l.App + ">" + pr.l.Dest
					w := ease("w:"+key, 1.5+7*float32(math.Sqrt(min(v.w, 1))))
					g := min(grown(a), grown(d))
					dashed := pr.l.Plain > 0 && pr.l.Plain == pr.l.Conns
					line(s1, w, col, dashed, min(1, 2*g))
					if g > 0.5 {
						line(s2, w, col, dashed, 2*g-1)
					}
					dots(key, s1, s2, v, w, col, float32(k)*0.19)
				}
			}
			// apps with nothing let through end at Trafend; destinations
			// without a pair start there
			appSeg := map[string]flowSeg{}
			for i, n := range m.Apps {
				key := "a:" + n.Key
				s := flowSeg{r.X, r.Y + yA[n.Key], cx - flowHub/2, cy + spread(i, len(m.Apps))}
				appSeg[n.Key] = s
				if !hasLink[key] {
					line(s, ease("w:"+key, width(key)), lineColor(key), n.Conns == 0, grown(key))
				}
			}
			for j, n := range m.Dests {
				key := "d:" + n.Key
				if hasLink[key] {
					continue
				}
				s := flowSeg{cx + flowHub/2, cy + spread(j, len(m.Dests)), r.X + r.W, r.Y + yD[n.Key]}
				line(s, ease("w:"+key, width(key)), lineColor(key), n.Plain > 0 && n.Plain == n.Conns, grown(key))
			}
			hub := ui.Rect{X: cx - flowHub/2, Y: cy - flowHub/2, W: flowHub, H: flowHub}
			grow := func(g float32) ui.Rect { return ui.Rect{X: hub.X - g, Y: hub.Y - g, W: hub.W + 2*g, H: hub.H + 2*g} }
			// blocked dots fly in and burst on Trafend, which flashes
			var flash time.Time
			for _, hit := range fl.hits {
				s, ok := appSeg[hit.app]
				e := now.Sub(hit.at)
				if !ok || still || e < 0 || e >= flowTravel+flowBurst {
					if e < 0 {
						want(60)
					}
					continue
				}
				want(60)
				if e < flowTravel {
					u := float32(e) / float32(flowTravel)
					x, y := s.at(u * u)
					p.Fill(ui.Rect{X: x - 3.5, Y: y - 3.5, W: 7, H: 7}, strong, 3.5)
					continue
				}
				if t := hit.at.Add(flowTravel); t.After(flash) {
					flash = t
				}
				k := float32(e-flowTravel) / float32(flowBurst)
				for f := range 6 {
					a := float64(f)/6*2*math.Pi + 0.4
					d := 4 + 16*k
					rad := 2.2*(1-k) + 0.3
					x := s.x1 - 2 + float32(math.Cos(a))*d - 6*k
					y := s.y1 + float32(math.Sin(a))*d
					p.Fill(ui.Rect{X: x - rad, Y: y - rad, W: 2 * rad, H: 2 * rad}, tk.Text.Alpha(1-k), rad)
				}
			}
			if since := now.Sub(flash); !flash.IsZero() && since < flowBurst {
				k := float32(since) / float32(flowBurst)
				p.Stroke(grow(4+14*k), tk.Text.Alpha(0.5*(1-k)), 18+14*k, 2)
				p.Text(cx+flowHub/2-6, hub.Y-10-16*k, "+1", 12, tk.Text.Alpha(1-k))
			}
			// Trafend breathes while nothing goes on
			if m.Live && !st.r.flowIdle && total == 0 && len(fl.hits) == 0 && !still {
				b := float32(0.5 + 0.5*math.Sin(float64(now.UnixMilli())/3000*2*math.Pi))
				p.Stroke(grow(4+6*b), tk.Text.Alpha(0.18*(1-b)+0.04), 18+6*b, 2)
				want(20)
			}
			if fps > 0 {
				p.AnimationFrameRate(fps)
			}
		})
		mid.Children(func() {
			ui.Column(c).Absolute().Top(0).Bottom(0).Left(0).Right(0).AlignItems(ui.Center).Justify(ui.Center).Children(func() {
				ui.Column(c).Size(flowHub, flowHub).Radius(14).Background(tk.Text).Center().Children(func() {
					ui.Icon(c, lucide.ShieldCheck()).FontSize(24).TextColor(tk.BgContainer)
				})
			})
			if m.Blocked > 0 {
				st.flowPiles(c, tk, m, h, &newHover)
			}
		})
		// destinations
		ui.Box(c).Width(196).Height(h).Shrink(0).Children(func() {
			for j, n := range m.Dests {
				key := "d:" + n.Key
				b, y := st.flowNode(c.Key(key), tk, n, flowY(j, len(m.Dests), h), true, lit[key], views[key].dim)
				yD[n.Key] = y
				if b.Hovered() {
					newHover = key
				}
				if b.Clicked() && n.Key != "*" && !strings.HasPrefix(n.Key, "@") {
					q := allLogs()
					q.text = n.Key
					if strings.HasPrefix(n.Key, "org:") && len(n.Domains) > 0 {
						q.text = n.Domains[0]
					}
					st.openLog(q)
				}
			}
		})
	})
	fl.hover = newHover
	// forget hits that are done
	kept := fl.hits[:0]
	for _, hit := range fl.hits {
		if time.Since(hit.at) < flowTravel+flowBurst {
			kept = append(kept, hit)
		}
	}
	fl.hits = kept
}

// flowPiles are the blocked connections under Trafend, by reason.
func (st *state) flowPiles(c *ui.Context, tk *theme.Tokens, m apitypes.FlowMap, h float32, hover *string) {
	piles := map[string]int{}
	var order []string
	for _, r := range m.BlockedBy {
		p := pileOf(r.Key)
		if piles[p] == 0 {
			order = append(order, p)
		}
		piles[p] += r.Count
	}
	if len(order) > 3 { // three by name, the rest together
		for _, p := range order[3:] {
			piles["其他"] += piles[p]
		}
		order = append(order[:3:3], "其他")
	}
	ui.Row(c).Absolute().Top(h/2 + flowHub/2 + 12).Left(0).Right(0).Justify(ui.Center).Gap(4).Wrap().Children(func() {
		for _, p := range order {
			b := ui.ButtonBase(c.Key(p)).Label("拦下的连接："+p).Row().Gap(3).AlignItems(ui.Center).Padding(2, 6).
				Radius(tk.BorderRadius).Cursor(ui.CursorPointer).Background(tk.BgContainer)
			if b.Hovered() {
				b.Background(tk.FillTertiary)
				*hover = "block"
			}
			b.Children(func() {
				ui.Icon(c, pileIcon(p)).FontSize(12).TextColor(tk.TextSecondary)
				ui.Text(c, p+" "+num(piles[p])).FontSize(12).FontFeatures("tnum").TextColor(tk.TextSecondary)
			})
			if b.Clicked() {
				q := allLogs()
				q.kind = 1
				st.openLog(q)
			}
		}
	})
}

// flowNode is one app or destination row, its middle at y (gliding there
// when the order changes); it returns the row and where it is now.
func (st *state) flowNode(c *ui.Context, tk *theme.Tokens, n apitypes.FlowNode, y float32, dest, lit, dim bool) (ui.Element, float32) {
	b := ui.ButtonBase(c).Label(n.Name)
	y = b.Animate("y", y, 350*time.Millisecond)
	b.Absolute().Top(y-flowRowH/2).Left(0).Right(0).Height(flowRowH).
		Row().Gap(8).AlignItems(ui.Center).Padding(0, 8).Radius(tk.BorderRadius).Cursor(ui.CursorPointer)
	if dim {
		b.Opacity(0.4)
	}
	if b.Hovered() || lit {
		b.Background(tk.FillQuaternary)
	}
	b.Children(func() {
		if !dest && n.App != nil {
			st.appIcon(c, *n.App, 22)
		} else {
			icon := lucide.Globe()
			switch n.Key {
			case "*":
				icon = lucide.Ellipsis()
			case "@lan":
				icon = lucide.House()
			case "@ip":
				icon = lucide.Hash()
			}
			ui.Column(c).Size(22, 22).Radius(6).Background(tk.FillTertiary).Center().Shrink(0).Children(func() {
				ui.Icon(c, icon).FontSize(13).TextColor(tk.TextSecondary)
			})
		}
		ui.Column(c).Grow(1).Basis(0).MinWidth(0).Children(func() {
			ui.Row(c).Gap(4).AlignItems(ui.Center).Children(func() {
				ui.Text(c, n.Name).FontSize(13).FontWeight(500).SingleLine().Shrink(1).MinWidth(0)
				if dest && n.New {
					ui.Text(c, "新").FontSize(10).FontWeight(600).Padding(0, 4).Radius(4).Border(1, tk.Text).Shrink(0)
				}
				if dest && n.CountryCode != "" {
					countryFlag(c, tk, n.CountryCode, n.Country)
				}
				if dest && n.Plain > 0 {
					ui.Icon(c, lucide.LockOpen()).FontSize(11).TextColor(tk.TextTertiary).Shrink(0)
				}
			})
			ui.Text(c, st.flowSub(n, dest)).FontSize(11).TextColor(tk.TextTertiary).SingleLine()
		})
	})
	return b, y
}

// flowSub is a row's second line: where it is, how much went which way.
func (st *state) flowSub(n apitypes.FlowNode, dest bool) string {
	if n.Conns == 0 && n.Blocked > 0 {
		return "全被拦下 · " + num(n.Blocked) + " 次"
	}
	var parts []string
	if dest && n.Country != "" && flagOf(n.CountryCode) == nil {
		parts = append(parts, n.Country) // no flag for it: the name instead
	}
	key := "a:" + n.Key
	if dest {
		key = "d:" + n.Key
	}
	if r, ok := st.fl.rate[key]; ok && r[0]+r[1] > 0 {
		parts = append(parts, "↓"+humanBytes(int64(r[0]))+"/s ↑"+humanBytes(int64(r[1]))+"/s")
	} else if n.Bytes > 0 {
		parts = append(parts, "↓"+humanBytes(n.BytesIn)+" ↑"+humanBytes(n.BytesOut))
	} else {
		parts = append(parts, num(n.Conns)+" 个连接")
	}
	if !dest && n.Blocked > 0 {
		parts = append(parts, "拦下 "+num(n.Blocked))
	}
	return strings.Join(parts, " · ")
}

// flowLegend explains the marks that are on screen.
func flowLegend(c *ui.Context, tk *theme.Tokens, m apitypes.FlowMap, fl *flowUI) {
	var newOnes, plain bool
	for _, n := range m.Dests {
		newOnes = newOnes || n.New
		plain = plain || n.Plain > 0
	}
	ui.Row(c).Gap(14).AlignItems(ui.Center).Wrap().Children(func() {
		item := func(mark func(), text string) {
			ui.Row(c).Gap(5).AlignItems(ui.Center).Children(func() {
				mark()
				ui.Text(c, text).FontSize(12).TextColor(tk.TextTertiary)
			})
		}
		if m.Live || fl.play {
			item(func() { ui.Box(c).Size(7, 7).Radius(4).Background(tk.TextSecondary) }, "下载")
			item(func() { ui.Box(c).Size(7, 7).Radius(4).Border(1.2, tk.TextSecondary) }, "上传")
		}
		lineText := "线越粗，流量越大"
		if len(fl.rate) > 0 {
			lineText = "线越粗，网速越快"
		}
		item(func() { ui.Box(c).Size(14, 3).Radius(2).Background(tk.TextQuaternary) }, lineText)
		if newOnes {
			item(func() {
				ui.Text(c, "新").FontSize(10).FontWeight(600).Padding(0, 4).Radius(4).Border(1, tk.Text)
			}, "今天第一次去")
		}
		if plain {
			item(func() { ui.Icon(c, lucide.LockOpen()).FontSize(11).TextColor(tk.TextTertiary) }, "没加密，别人能看到内容")
		}
		if m.Geo != "" {
			ui.Box(c).Grow(1)
			ui.Text(c, "国家/地区："+m.Geo).FontSize(11).TextColor(tk.TextQuaternary)
		}
	})
}

// flowCaption says the picture in a sentence, or what the pointer is on.
func (st *state) flowCaption(m apitypes.FlowMap) string {
	fl := &st.fl
	count := func(ns []apitypes.FlowNode) int {
		n := 0
		for _, x := range ns {
			n += max(x.Others, 1)
		}
		return n
	}
	find := func(ns []apitypes.FlowNode, key string) (apitypes.FlowNode, bool) {
		for _, x := range ns {
			if x.Key == key {
				return x, true
			}
		}
		return apitypes.FlowNode{}, false
	}
	names := func(keys []string, ns []apitypes.FlowNode) string {
		var out []string
		for _, k := range keys {
			if n, ok := find(ns, k); ok && k != "*" {
				out = append(out, n.Name)
			}
		}
		s := strings.Join(out[:min(len(out), 3)], "、")
		if len(keys) > 3 || (len(keys) > len(out) && len(out) > 0) {
			s += " 等 " + fmt.Sprint(len(keys)) + " 处"
		}
		return s
	}
	switch h := fl.hover; {
	case h == "block":
		return "这些连接到了 Trafend 就被拦下了：广告追踪、恶意网站，或你不许联网的应用。点开看详情。"
	case strings.HasPrefix(h, "a:"):
		k := h[2:]
		if n, ok := find(m.Apps, k); ok {
			var to []string
			for _, l := range m.Links {
				if l.App == k {
					to = append(to, l.Dest)
				}
			}
			s := n.Name
			if len(to) > 0 {
				s += "：连向 " + names(to, m.Dests) + " · 下载 " + humanBytes(n.BytesIn) + "，上传 " + humanBytes(n.BytesOut)
			}
			if n.Blocked > 0 {
				s += " · 拦下 " + num(n.Blocked) + " 次"
			}
			return s
		}
	case strings.HasPrefix(h, "d:"):
		k := h[2:]
		if n, ok := find(m.Dests, k); ok {
			s := n.Name
			if len(n.Domains) > 0 && n.Domains[0] != n.Name {
				s += "（" + strings.Join(n.Domains, "、") + "）"
			}
			if n.Country != "" {
				s += "，在" + n.Country
			}
			var who []string
			for _, l := range m.Links {
				if l.Dest == k {
					if x, ok := find(m.Apps, l.App); ok {
						who = append(who, x.Name)
					}
				}
			}
			if len(who) > 0 {
				s += "：" + strings.Join(who[:min(len(who), 3)], "、") + " 在连"
			}
			s += " · " + humanBytes(n.Bytes)
			if n.New {
				s += " · 今天第一次去"
			}
			if n.Plain > 0 {
				s += " · " + num(n.Plain) + " 个连接没加密，内容别人看得到"
			}
			return s
		}
	}
	blocked := ""
	if m.Blocked > 0 {
		blocked = "，Trafend 拦下了 " + num(m.Blocked) + " 次"
	}
	if m.Hours != nil && fl.t < 24 {
		hr := min(int(fl.t), 23)
		var bytes int64
		apps, dests := map[string]bool{}, map[string]bool{}
		for _, l := range m.Hours[hr].Links {
			bytes += l.Bytes
			apps[l.App], dests[l.Dest] = true, true
		}
		nb := 0
		for _, n := range m.Hours[hr].Blocked {
			nb += n
		}
		s := fmt.Sprintf("%02d:00–%02d:00：", hr, hr+1)
		if len(apps) == 0 && nb == 0 {
			return s + "没有应用联网。"
		}
		s += fmt.Sprintf("%d 个应用连向 %d 处，共 %s", len(apps), len(dests), humanBytes(bytes))
		if nb > 0 {
			s += "，拦下 " + num(nb) + " 次"
		}
		return s + "。"
	}
	switch {
	case len(m.Dests) == 0 && m.Live && !st.r.flowIdle:
		return fmt.Sprintf("现在有 %d 个应用想联网，全被 Trafend 拦下了。", count(m.Apps))
	case len(m.Dests) == 0:
		return fmt.Sprintf("今天 %d 个应用想联网，全被 Trafend 拦下了。", count(m.Apps))
	case st.r.flowIdle:
		return "现在没有应用在联网，上面是今天的：" + fmt.Sprintf("%d 个应用连向 %d 处", count(m.Apps), count(m.Dests)) + blocked + "。"
	case m.Live:
		return fmt.Sprintf("现在有 %d 个应用在联网，连向 %d 处", count(m.Apps), count(m.Dests)) + blocked + "。鼠标移到上面看细节。"
	}
	return fmt.Sprintf("今天 %d 个应用连向 %d 处，共 %s", count(m.Apps), count(m.Dests), humanBytes(m.Bytes)) + blocked + "。点 ▶ 回放今天。"
}
