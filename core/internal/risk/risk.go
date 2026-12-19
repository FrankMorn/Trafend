// Package risk looks at how apps use the network, without decrypting
// anything, and says in plain words what is worth a look: a steady beat
// reporting somewhere, an upload far above an app's usual, a day of new
// places, data hidden in DNS names, lookups that skip the system DNS, a
// program that speaks TLS exactly like a browser. It only tells; it never
// blocks. Each app is compared with itself: what is usual is learnt on
// this computer, from its own history.
package risk

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/netlog"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// HistoryDays is how far back baselines look (today is one more).
const HistoryDays = 14

// MinDays is how many earlier days an app needs before "usual" means
// anything.
const MinDays = 3

// Inputs is what one analysis looks at.
type Inputs struct {
	Now  time.Time
	Apps map[string]apitypes.App
	// DailyOut: bytes up per app per day, HistoryDays+1 entries, today last.
	DailyOut map[string][]int64
	// Places: per app and day (0 = HistoryDays days ago, HistoryDays = today).
	Places []netlog.Place
	Habits []netlog.Habit // the last 24 hours
	DNS    []DNSBurst
	// JA4 counts each app's TLS fingerprints over the last 24 hours.
	JA4 map[string]map[string]int
	// NoDNS counts each app's connections today named in TLS but not
	// looked up, with some of the names.
	NoDNS      map[string]int
	NoDNSNames map[string][]string
	// Embedded reports an app that carries a browser engine (Electron,
	// CEF): it speaks TLS like a browser for plain reasons.
	Embedded func(path string) bool
	// Alerts is the setting: "few", "normal" or "many".
	Alerts string

	// Conns sums each app's outgoing connections of the last 24 hours by
	// place and port.
	Conns []netlog.Summary
	// Listeners are programs accepting connections from other devices,
	// with when each was first seen doing so.
	Listeners []Listener
	// Regions are the countries each app reached, before and today.
	Regions map[string]Regions
	// Fails are apps looking up many names that do not exist.
	Fails []FailBurst
	// Attacks are scans and login guessing from outside.
	Attacks []Attack
	// Country names an address's country or region.
	Country func(ip string) string
}

// Flag asks for an app's connections to be flagged: to these places
// (all when Dests is nil), or made with these TLS fingerprints.
type Flag struct {
	App    string
	Remote string // connections that came in from this address
	Dests  []string
	JA4s   []string
	Flag   string
	From   time.Time
}

// Output is what an analysis found.
type Output struct {
	Days     int
	Findings []apitypes.RiskFinding
	Flags    []Flag
	Behavior map[string]apitypes.AppBehavior
}

const mb = 1 << 20

// Analyze looks at in and says what is worth a look.
func Analyze(in Inputs) Output {
	out := Output{Behavior: map[string]apitypes.AppBehavior{}}
	m := 1.0 // thresholds scale with the setting
	switch in.Alerts {
	case "few":
		m = 2
	case "many":
		m = 0.5
	}
	today := dayStart(in.Now)
	app := func(id string) apitypes.App {
		if a, ok := in.Apps[id]; ok {
			return a
		}
		return apitypes.App{ID: id, Name: id}
	}
	quiet := func(a apitypes.App) bool { return a.System || a.Kind == "vpn" }

	// what each app usually does
	days := 0
	for _, d := range in.DailyOut {
		for i, b := range d {
			if b > 0 {
				days = max(days, len(d)-i)
				break
			}
		}
	}
	out.Days = days
	places := map[string]map[int]map[string][]string{} // app → day → site → dests
	for _, p := range in.Places {
		if p.Day < 0 || p.Day > HistoryDays {
			continue
		}
		if places[p.App] == nil {
			places[p.App] = map[int]map[string][]string{}
		}
		if places[p.App][p.Day] == nil {
			places[p.App][p.Day] = map[string][]string{}
		}
		s := site(p.Dest)
		places[p.App][p.Day][s] = append(places[p.App][p.Day][s], p.Dest)
	}
	behavior := func(id string) apitypes.AppBehavior {
		b, ok := out.Behavior[id]
		if !ok {
			b = apitypes.AppBehavior{AppID: id}
		}
		return b
	}
	ids := map[string]bool{}
	for id := range in.DailyOut {
		ids[id] = true
	}
	for id := range places {
		ids[id] = true
	}
	for id := range ids {
		b := behavior(id)
		d := in.DailyOut[id]
		active := map[int]bool{}
		for i, v := range d {
			if v > 0 {
				active[i] = true
			}
		}
		for day := range places[id] {
			active[day] = true
		}
		b.Days = len(active)
		if len(d) > 0 {
			b.DailyOut = slices.Clone(d[max(0, len(d)-7):])
			var prior []int64
			for i := 0; i < len(d)-1; i++ {
				if active[i] {
					prior = append(prior, d[i])
				}
			}
			b.TypicalOut = median(prior)
		}
		var counts []int64
		seen := map[string]bool{}
		for day := 0; day < HistoryDays; day++ {
			if ps := places[id][day]; len(ps) > 0 {
				counts = append(counts, int64(len(ps)))
				for s := range ps {
					seen[s] = true
				}
			}
		}
		b.Places = int(median(counts))
		b.PlacesToday = len(places[id][HistoryDays])
		if len(counts) >= MinDays {
			for s := range places[id][HistoryDays] {
				if !seen[s] {
					b.NewPlaces = append(b.NewPlaces, s)
				}
			}
			slices.Sort(b.NewPlaces)
		}
		b.NoDNS = in.NoDNS[id]
		out.Behavior[id] = b
	}

	add := func(f apitypes.RiskFinding) {
		if f.Level == "info" && in.Alerts == "few" {
			return
		}
		out.Findings = append(out.Findings, f)
	}
	unsigned := func(a apitypes.App) bool { return a.TeamID == "" && a.SigningID == "" }

	// ① a steady beat
	night := map[string]int64{}
	for _, h := range in.Habits {
		a := app(h.App.ID)
		night[a.ID] = h.NightOut
		if h.Beacon != "" {
			b := behavior(a.ID)
			b.BeatGap, b.BeatDest = h.BeaconGap, h.Beacon
			out.Behavior[a.ID] = b
		}
		if quiet(a) || known.Ordinary(a.Name, a.Path) {
			continue
		}
		// what the beat itself sent, not all the app's traffic: a busy app
		// with one tiny regular call is not uploading on a beat
		if !(float64(h.BeaconN) >= 24*m && h.BeaconOut >= mb && h.BeaconOut > h.BeaconIn) {
			continue
		}
		if agentsOwn(h, a) {
			continue
		}
		level := "info"
		ev := []string{l10n.Tf("去向：%s", h.Beacon),
			l10n.Tf("这些连接 24 小时内上传 %s，下载 %s", Size(h.BeaconOut), Size(h.BeaconIn))}
		if h.NightOut >= 20*mb {
			ev = append(ev, l10n.Tf("深夜 0–6 点上传 %s", Size(h.NightOut)))
			level = "notice"
		}
		if unsigned(a) {
			ev = append(ev, l10n.T("无数字签名"))
			level = "notice"
		}
		add(apitypes.RiskFinding{ID: "beacon:" + a.ID, Kind: "beacon", Level: level, AppID: a.ID, AppName: a.Name, Path: a.Path, Domain: h.Beacon,
			Title:  l10n.Tf("每 %s向同一地址发送数据", Every(h.BeaconGap)),
			Detail: l10n.Tn(h.BeaconN, "%s · 24 小时内 %d 次", h.Beacon, h.BeaconN), Evidence: ev, Chart: "hours", Series: hourly(h.BeaconHours),
			Advice: l10n.T("常见于检查更新或同步数据。如不熟悉此应用，请先核实来源，再决定是否限制联网。")})
		out.Flags = append(out.Flags, Flag{App: a.ID, Dests: []string{h.Beacon}, Flag: apitypes.FlagBeat, From: in.Now.Add(-24 * time.Hour)})
	}

	// ② uploads far above usual
	flagUploads := false
	for id, b := range out.Behavior {
		a := app(id)
		if quiet(a) || len(b.DailyOut) == 0 {
			continue
		}
		up := b.DailyOut[len(b.DailyOut)-1]
		usual := max(b.TypicalOut, mb)
		var level string
		switch {
		case b.Days-1 < MinDays:
			// no usual yet: only a plain lopsided upload by an unknown program
			if h := habitOf(in.Habits, id); unsigned(a) && !known.Ordinary(a.Name, a.Path) && float64(h.Out) >= 50*mb*m && h.Out >= 3*h.In {
				add(apitypes.RiskFinding{ID: "upload:" + id, Kind: "upload", Level: "info", AppID: id, AppName: a.Name, Path: a.Path,
					Title:    l10n.Tf("24 小时内上传 %s", Size(h.Out)),
					Detail:   l10n.Tf("仅下载 %s，尚无历史数据可比", Size(h.In)),
					Evidence: []string{l10n.T("无数字签名")}, Chart: "series", Series: series(b.DailyOut),
					Advice: l10n.T("常见于备份、同步或上传视频。如不熟悉此应用，请先核实来源，再决定是否限制联网。")})
				flagUploads = true
			}
			continue
		case float64(up) >= 200*mb*m && up >= 10*usual:
			level = "notice"
		case float64(up) >= 50*mb*m && up >= 5*max(usual, 5*mb):
			level = "info"
		default:
			continue
		}
		if known.Ordinary(a.Name, a.Path) {
			level = "info" // a sync or a video call: big, and usually the user's doing
		}
		ev := []string{l10n.Tf("今天上传 %s，平时一天约 %s", Size(up), Size(b.TypicalOut))}
		if n := night[id]; n >= 20*mb {
			ev = append(ev, l10n.Tf("其中深夜 0–6 点上传 %s", Size(n)))
		}
		add(apitypes.RiskFinding{ID: "upload:" + id, Kind: "upload", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
			Title:  l10n.Tf("今日上传 %s", Size(up)),
			Detail: l10n.Tf("平时每天约 %s", Size(b.TypicalOut)), Evidence: ev, Chart: "series", Series: series(b.DailyOut),
			Advice: l10n.T("如今天用它备份、同步或传输大文件，属正常情况；否则请查看它最近连接的地址。")})
		flagUploads = true
	}
	if flagUploads {
		out.Flags = append(out.Flags, Flag{Flag: apitypes.FlagUpload, From: today})
	}

	// ③ a day of new places
	for id, b := range out.Behavior {
		a := app(id)
		if quiet(a) || known.Ordinary(a.Name, a.Path) || known.Browser(a.Path) {
			continue
		}
		n := len(b.NewPlaces)
		if float64(n) < 5*m || n*2 < b.Places {
			continue
		}
		level := "info"
		if unsigned(a) && n >= 10 {
			level = "notice"
		}
		add(apitypes.RiskFinding{ID: "newplaces:" + id, Kind: "newplaces", Level: level, AppID: id, AppName: a.Name, Path: a.Path,
			Title:    l10n.Tn(n, "今日连接了 %d 个新去向", n),
			Detail:   l10n.Tn(b.Places, "平时每天 %d 个", b.Places),
			Evidence: b.NewPlaces[:min(n, 8)],
			Advice:   l10n.T("可能是更新后启用了新服务。地址陌生时，可先限制联网再观察。")})
		var dests []string
		for _, s := range b.NewPlaces {
			dests = append(dests, places[id][HistoryDays][s]...)
		}
		out.Flags = append(out.Flags, Flag{App: id, Dests: dests, Flag: apitypes.FlagNew, From: today})
	}

	// ④ data hidden in DNS names
	for _, d := range in.DNS {
		a := app(d.AppID)
		if d.AppName != "" && a.Name == a.ID {
			a.Name = d.AppName
		}
		add(apitypes.RiskFinding{ID: "dnsdata:" + d.AppID + ":" + d.Domain, Kind: "dnsdata", Level: "notice",
			AppID: d.AppID, AppName: a.Name, Path: a.Path,
			Title:    l10n.Tf("大量异常 DNS 查询发往 %s", d.Domain),
			Detail:   l10n.Tn(d.Count, "1 小时内查询了 %d 个冗长、随机的域名", d.Count),
			Evidence: d.Examples,
			Advice:   l10n.T("部分安全软件会这样查询，但此方式也可用于经 DNS 外传数据。认识该网站可确认正常。")})
	}

	// ⑤ connections that skip the system DNS: browsers and well-known
	// apps do it on purpose (their own secure DNS, HTTPDNS)
	for id, n := range in.NoDNS {
		a := app(id)
		if quiet(a) || known.Browser(a.Path) || known.Ordinary(a.Name, a.Path) || float64(n) < 5*m {
			continue
		}
		add(apitypes.RiskFinding{ID: "nodns:" + id, Kind: "nodns", Level: "info", AppID: id, AppName: a.Name, Path: a.Path,
			Title:    l10n.Tn(n, "今日 %d 次绕过系统 DNS 联网", n),
			Detail:   l10n.T("使用自带的加密 DNS 或内置地址"),
			Evidence: in.NoDNSNames[id],
			Advice:   l10n.T("域名规则对这类连接无效，只能按应用管理。认识此应用一般无需处理。")})
		out.Flags = append(out.Flags, Flag{App: id, Flag: apitypes.FlagNoDNS, From: dayStart(in.Now)})
	}

	// ⑥ an unsigned program that speaks TLS exactly like a browser: signed
	// apps built on a browser engine (Electron, CEF) or the same TLS stack
	// do so for plain reasons
	browserJA4 := map[string]bool{}
	for id, js := range in.JA4 {
		if known.Browser(app(id).Path) {
			for j := range js {
				browserJA4[j] = true
			}
		}
	}
	for id, js := range in.JA4 {
		a := app(id)
		if quiet(a) || a.TeamID != "" || known.Browser(a.Path) || (in.Embedded != nil && in.Embedded(a.Path)) {
			continue
		}
		var same []string
		n := 0
		for j, c := range js {
			if browserJA4[j] {
				same = append(same, j)
				n += c
			}
		}
		if n < 3 {
			continue
		}
		slices.Sort(same)
		b := behavior(id)
		b.BrowserLike = true
		out.Behavior[id] = b
		add(apitypes.RiskFinding{ID: "browserlike:" + id, Kind: "browserlike", Level: "info", AppID: id, AppName: a.Name, Path: a.Path,
			Title:    l10n.T("无签名程序模仿浏览器联网"),
			Detail:   l10n.Tn(n, "24 小时内 %d 次连接的 TLS 握手与本机浏览器相同", n),
			Evidence: []string{l10n.Tf("TLS 指纹（JA4）：%s", strings.Join(same, l10n.T("、")))},
			Advice:   l10n.T("基于浏览器内核的工具也会如此。如不熟悉此应用需留意：此方式也可用于混入正常网页流量。")})
		out.Flags = append(out.Flags, Flag{App: id, JA4s: same, Flag: apitypes.FlagBrowserLike, From: in.Now.Add(-24 * time.Hour)})
	}

	more(in, &out, add, app, m)

	// the app's own findings, for its page
	for _, f := range out.Findings {
		if f.AppID != "" {
			b := behavior(f.AppID)
			b.Findings = append(b.Findings, f)
			out.Behavior[f.AppID] = b
		}
	}
	slices.SortStableFunc(out.Findings, func(x, y apitypes.RiskFinding) int {
		if x.Level != y.Level {
			if x.Level == "notice" {
				return -1
			}
			return 1
		}
		return strings.Compare(x.ID, y.ID)
	})
	return out
}

func habitOf(hs []netlog.Habit, id string) netlog.Habit {
	for _, h := range hs {
		if h.App.ID == id {
			return h
		}
	}
	return netlog.Habit{}
}

// site is the registrable domain of a destination; addresses stay as they are.
func site(dest string) string {
	if dest == "" || strings.ContainsAny(dest, ":") || isIPv4(dest) {
		return dest
	}
	if s, err := publicsuffix.EffectiveTLDPlusOne(dest); err == nil {
		return s
	}
	return dest
}

func isIPv4(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	return s[len(s)/2]
}

// series is bytes per day in megabytes, for a sparkline.
func series(d []int64) []float64 {
	out := make([]float64, len(d))
	for i, v := range d {
		out[i] = float64(v) / mb
	}
	return out
}

func dayStart(t time.Time) time.Time {
	t = t.Local()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local)
}

// Size is a byte count in plain units.
func Size(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 10*mb:
		return fmt.Sprintf("%d MB", b/mb)
	case b >= mb:
		return fmt.Sprintf("%.1f MB", float64(b)/mb)
	case b >= 1<<10:
		return fmt.Sprintf("%d KB", b>>10)
	}
	return fmt.Sprintf("%d B", b)
}

// Every says an interval the way people do, in the language in use:
// "5 分钟", "1 小时".
func Every(d time.Duration) string {
	switch {
	case d >= time.Hour:
		h := int(d.Hours())
		if m := int(d.Minutes()) % 60; m >= 5 {
			return l10n.Tn(h, "%d 小时", h) + " " + l10n.Tn(m, "%d 分钟", m)
		}
		return l10n.Tn(h, "%d 小时", h)
	case d >= time.Minute:
		m := int((d + 30*time.Second) / time.Minute)
		return l10n.Tn(m, "%d 分钟", m)
	}
	s := int(d.Seconds())
	return l10n.Tn(s, "%d 秒", s)
}

// agentsOwn: a coding agent calling its model API or its own services
// (Claude Code → api.anthropic.com) is how it works, not a report home.
// The agent is the session's, or the app's own program.
func agentsOwn(h netlog.Habit, a apitypes.App) bool {
	kind := h.BeaconAgent
	if kind == "" {
		kind, _ = known.AgentOf(a.Path, "")
	}
	if kind == "" {
		return false
	}
	switch known.PlaceOf(kind, h.Beacon) {
	case known.PlaceModel, known.PlaceOwn:
		return true
	}
	return false
}

// hourly is a beat's connections per hour, for its chart.
func hourly(hours [24]int) []float64 {
	out := make([]float64, len(hours))
	for i, n := range hours {
		out[i] = float64(n)
	}
	return out
}
