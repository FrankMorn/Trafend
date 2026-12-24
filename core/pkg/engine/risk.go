package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/netenv"
	"trafend.local/core/internal/netlog"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// riskState is the behaviour analysis's last report and what the user
// said about it.
type riskState struct {
	mu       sync.Mutex
	report   apitypes.RiskReport
	acks     map[string]bool      // finding IDs the user called fine
	since    map[string]time.Time // when each finding was first seen
	behavior map[string]apitypes.AppBehavior
	loaded   bool
	embedded map[string]bool // app path → carries a browser engine
	watch    *risk.DNSWatch
	inbound  *risk.InboundWatch
	kick     chan struct{} // analyse now: an attack was seen
	// listen: app|port → when first seen listening (0: before Trafend
	// looked, not new)
	listen map[string]int64
	// countries each app reached before today, read once a day
	regionDay  string
	regionHist map[string]map[string]bool
	regionDays map[string]int
}

// riskScale is the setting as a factor on thresholds (2: fewer alerts).
func (e *Engine) riskScale() float64 {
	switch e.cfg.String(config.RiskAlerts, nil) {
	case "few":
		return 2
	case "many":
		return 0.5
	}
	return 1
}

// inboundSeen counts a connection coming in for the scan and password
// guessing watch.
func (e *Engine) inboundSeen(remote, local netip.AddrPort, proto, app string, blocked bool) {
	if w := e.risk.inbound; w != nil && e.riskOn() {
		w.Observe(remote, local, proto, app, blocked)
	}
}

// discoverySent notes an app sending UDP to everyone nearby (multicast or
// broadcast): the devices' answers that follow are not a scan.
func (e *Engine) discoverySent(f platform.Flow, app string) {
	a := f.Remote.Addr().Unmap()
	if w := e.risk.inbound; w != nil && !f.Inbound && f.Protocol == "udp" &&
		(a.IsMulticast() || a.Is4() && a.As4()[3] == 255) {
		w.Discovery(app)
	}
}

// reportsDrops: the platform tells of the connections coming in that a
// firewall stopped, so the core counts only those it let in.
func (e *Engine) reportsDrops() bool {
	d, ok := e.interceptor().(platform.DropReporter)
	return ok && d.ReportsInboundDrops()
}

// listeners notes which programs wait for connections from other
// devices, and since when.
func (e *Engine) listeners(now time.Time) []risk.Listener {
	l, ok := e.interceptor().(platform.ListenerLister)
	if !ok {
		return nil
	}
	r := &e.risk
	first := r.listen == nil
	if first {
		r.listen = map[string]int64{}
		if s := e.apps.KV("riskListen"); s != "" {
			json.Unmarshal([]byte(s), &r.listen)
			first = false
		}
	}
	var out []risk.Listener
	changed := false
	done := map[string]bool{} // IPv4 and IPv6 sockets on one port are one
	for _, s := range l.Listening() {
		a, _ := e.apps.Resolve(s.Proc)
		if a.ID == "" || a.ID == apps.SelfID {
			continue
		}
		k := fmt.Sprintf("%s|%d", a.ID, s.Local.Port())
		if done[k] {
			continue
		}
		done[k] = true
		t, ok := r.listen[k]
		if !ok {
			t = now.Unix()
			if first {
				t = 0 // listening before Trafend first looked: not new
			}
			r.listen[k] = t
			changed = true
		}
		if t > 0 {
			out = append(out, risk.Listener{App: a.ID, Port: int(s.Local.Port()), First: time.Unix(t, 0)})
		}
	}
	if changed {
		if b, err := json.Marshal(r.listen); err == nil {
			e.apps.SetKV("riskListen", string(b))
		}
	}
	return out
}

// regions are the countries each app reached before today (read once a
// day) and today.
func (e *Engine) regions(now time.Time, conns []netlog.Summary) map[string]risk.Regions {
	if e.geo == nil || !e.geo.Ready() {
		return nil
	}
	r := &e.risk
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	if day := today.Format("2006-01-02"); r.regionDay != day {
		hist, err := e.netlog.AppIPs(today.AddDate(0, 0, -risk.HistoryDays), today)
		if err != nil {
			e.log.Warn("risk: regions", "err", err)
			return nil
		}
		days, err := e.netlog.Places(today.AddDate(0, 0, -risk.HistoryDays))
		if err != nil {
			return nil
		}
		r.regionHist, r.regionDays = map[string]map[string]bool{}, map[string]int{}
		for app, ips := range hist {
			set := map[string]bool{}
			for _, ip := range ips {
				if c := e.geo.Lookup(ip); c.Name != "" {
					set[c.Name] = true
				}
			}
			r.regionHist[app] = set
		}
		seen := map[string]map[int]bool{}
		for _, p := range days {
			if p.Day < risk.HistoryDays {
				if seen[p.App] == nil {
					seen[p.App] = map[int]bool{}
				}
				seen[p.App][p.Day] = true
			}
		}
		for app, d := range seen {
			r.regionDays[app] = len(d)
		}
		r.regionDay = day
	}
	out := map[string]risk.Regions{}
	for _, s := range conns {
		if s.Conns <= s.Blocked || s.IP == "" {
			continue
		}
		c := e.geo.Lookup(s.IP)
		if c.Name == "" {
			continue
		}
		g, ok := out[s.App]
		if !ok {
			g = risk.Regions{Days: r.regionDays[s.App], Known: r.regionHist[s.App], Today: map[string][]string{}}
		}
		if ds := g.Today[c.Name]; len(ds) < 8 && !slices.Contains(ds, s.Dest) {
			g.Today[c.Name] = append(ds, s.Dest)
		}
		out[s.App] = g
	}
	return out
}

func (e *Engine) riskOn() bool { return e.cfg.Bool(config.RiskEnabled, nil) }

func (e *Engine) riskLoad() {
	r := &e.risk
	if r.loaded || e.apps == nil {
		return
	}
	r.loaded = true
	json.Unmarshal([]byte(e.apps.KV("risk")), &r.report)
	json.Unmarshal([]byte(e.apps.KV("riskAck")), &r.acks)
	json.Unmarshal([]byte(e.apps.KV("riskSince")), &r.since)
}

// riskReport is the last report with the user's acknowledgements marked.
func (e *Engine) riskReport() apitypes.RiskReport {
	r := &e.risk
	r.mu.Lock()
	defer r.mu.Unlock()
	e.riskLoad()
	if !e.riskOn() {
		return apitypes.RiskReport{}
	}
	return e.riskMarked(r.report)
}

func (e *Engine) riskMarked(rep apitypes.RiskReport) apitypes.RiskReport {
	rep.Findings = slices.Clone(rep.Findings)
	for i, f := range rep.Findings {
		rep.Findings[i].Acked = e.risk.acks[f.ID]
	}
	return rep
}

// ackRisk records that the user looked at a finding and it is fine: the
// same kind of thing from the same app is not mentioned again (ok=false
// takes that back).
func (e *Engine) ackRisk(id string, ok bool) apitypes.RiskReport {
	r := &e.risk
	r.mu.Lock()
	e.riskLoad()
	if r.acks == nil {
		r.acks = map[string]bool{}
	}
	if ok {
		r.acks[id] = true
	} else {
		delete(r.acks, id)
	}
	b, _ := json.Marshal(r.acks)
	rep := e.riskMarked(r.report)
	r.mu.Unlock()
	e.apps.SetKV("riskAck", string(b))
	e.bus.Publish(apitypes.TRisk, "ack", rep)
	if ok {
		e.netKnown(id)
	}
	return rep
}

// appBehavior is how an app usually uses the network, from the last
// analysis.
func (e *Engine) appBehavior(id string) apitypes.AppBehavior {
	r := &e.risk
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.behavior[id]
	if !ok {
		return apitypes.AppBehavior{AppID: id}
	}
	b.Findings = slices.Clone(b.Findings)
	for i, f := range b.Findings {
		b.Findings[i].Acked = r.acks[f.ID]
	}
	return b
}

// runRisk analyses the history, flags the connections it speaks of and
// publishes the report when it changed.
func (e *Engine) runRisk(ctx context.Context) {
	if !e.riskOn() || e.netlog == nil {
		return
	}
	now := time.Now()
	from := now.AddDate(0, 0, -risk.HistoryDays)
	in := risk.Inputs{Now: now, Apps: map[string]apitypes.App{}, Alerts: e.cfg.String(config.RiskAlerts, nil), Embedded: e.embedded}
	for _, a := range e.apps.List() {
		in.Apps[a.ID] = a
	}
	var err error
	fail := func(what string, err error) bool {
		if err != nil {
			e.log.Warn("risk: "+what, "err", err)
			return true
		}
		return false
	}
	if in.DailyOut, err = e.netlog.DailyOut(from, risk.HistoryDays+1); fail("daily", err) {
		return
	}
	if in.Places, err = e.netlog.Places(from); fail("places", err) {
		return
	}
	if in.Habits, err = e.netlog.Habits(now.Add(-24 * time.Hour)); fail("habits", err) {
		return
	}
	if in.JA4, err = e.netlog.Fingerprints(now.Add(-24 * time.Hour)); fail("fingerprints", err) {
		return
	}
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.Local)
	if in.NoDNS, in.NoDNSNames, err = e.netlog.NoDNS(today); fail("nodns", err) {
		return
	}
	if e.risk.watch != nil {
		in.DNS = e.risk.watch.Bursts()
		in.Fails = e.risk.watch.Fails()
	}
	if e.risk.inbound != nil {
		in.Attacks = e.risk.inbound.Attacks()
	}
	if in.Conns, err = e.netlog.Summaries(now.Add(-24 * time.Hour)); fail("summaries", err) {
		return
	}
	in.Listeners = e.listeners(now)
	in.Regions = e.regions(now, in.Conns)
	if e.geo != nil {
		in.Country = func(ip string) string { return e.geo.Lookup(ip).Name }
	}
	if ctx.Err() != nil {
		return
	}
	out := risk.Analyze(in)
	out.Findings = withPersist(out.Findings, e.persistFindings(now, in))
	out.Findings = append(out.Findings, e.netFindings(in.Alerts)...)
	out.Findings = append(out.Findings, e.trafficFindings(ctx, in.Alerts)...)
	https := e.httpsSignals()
	e.extraFindings(ctx, in, &out)
	for _, f := range out.Flags {
		var err error
		switch {
		case f.Remote != "":
			_, err = e.netlog.FlagRemote(f.Remote, f.Flag, f.From)
		case f.Flag == apitypes.FlagUpload:
			_, err = e.netlog.FlagUploads(f.From, 5<<20)
		case f.Flag == apitypes.FlagNoDNS:
			_, err = e.netlog.FlagNoDNS(f.App, f.From)
		case len(f.JA4s) > 0:
			_, err = e.netlog.FlagFingerprints(f.App, f.JA4s, f.Flag, f.From)
		default:
			_, err = e.netlog.AddFlag(f.App, f.Dests, f.Flag, f.From)
		}
		fail("flag", err)
	}

	r := &e.risk
	r.mu.Lock()
	e.riskLoad()
	if r.since == nil {
		r.since = map[string]time.Time{}
	}
	sigs := append(netenv.Signals(out.Findings, func(id string) bool { return r.acks[id] }), https...)
	if f, ok := netenv.Correlate(sigs); ok {
		out.Findings = append(out.Findings, f)
	}
	live := map[string]bool{}
	for i, f := range out.Findings {
		live[f.ID] = true
		if _, ok := r.since[f.ID]; !ok {
			r.since[f.ID] = now
		}
		out.Findings[i].Since = r.since[f.ID]
	}
	for id := range r.since { // gone for a day: a new start next time
		if !live[id] && now.Sub(r.since[id]) > 24*time.Hour {
			delete(r.since, id)
		}
	}
	for id, b := range out.Behavior {
		for i, f := range b.Findings {
			b.Findings[i].Since = r.since[f.ID]
		}
		out.Behavior[id] = b
	}
	rep := apitypes.RiskReport{Updated: now, Days: out.Days, Findings: out.Findings}
	changed := !reflect.DeepEqual(stripUpdated(rep), stripUpdated(r.report))
	r.report, r.behavior = rep, out.Behavior
	marked := e.riskMarked(rep)
	since, _ := json.Marshal(r.since)
	r.mu.Unlock()
	if b, err := json.Marshal(rep); err == nil {
		e.apps.SetKV("risk", string(b))
	}
	e.apps.SetKV("riskSince", string(since))
	if changed {
		e.bus.Publish(apitypes.TRisk, "report", marked)
	}
	e.log.Info("risk analysis", "findings", len(rep.Findings), "days", rep.Days)
}

func stripUpdated(r apitypes.RiskReport) apitypes.RiskReport {
	r.Updated = time.Time{}
	if len(r.Findings) == 0 {
		r.Findings = nil
	}
	return r
}

// startRisk analyses a minute after start, then every 15 minutes, and
// at once (at most every half minute) when someone probes from outside.
func (e *Engine) startRisk() {
	e.risk.kick = make(chan struct{}, 1)
	e.risk.inbound = risk.NewInboundWatch(e.riskScale)
	e.risk.inbound.OnAttack = func(a risk.Attack) {
		e.log.Info("risk: inbound probe", "kind", a.Kind, "remote", a.Remote, "tries", a.Tries, "ports", a.NPorts)
		select {
		case e.risk.kick <- struct{}{}:
		default:
		}
	}
	e.tasks.Go("risk", func(ctx context.Context) error {
		wait := time.Minute
		last := time.Time{}
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			case <-e.risk.kick:
				if d := 30*time.Second - time.Since(last); d > 0 {
					select {
					case <-ctx.Done():
						return nil
					case <-time.After(d):
					}
				}
			}
			last = time.Now()
			e.runRisk(ctx)
			wait = 15 * time.Minute
		}
	})
}

// embedded reports an app that carries a browser engine (Electron, CEF,
// Qt WebEngine, NW.js): it speaks TLS like a browser for plain reasons.
func (e *Engine) embedded(path string) bool {
	if path == "" {
		return false
	}
	r := &e.risk
	r.mu.Lock()
	v, ok := r.embedded[path]
	r.mu.Unlock()
	if ok {
		return v
	}
	dir := filepath.Dir(path)
	for _, f := range []string{`resources\app.asar`, "resources/app.asar", `resources\app`, "resources/app",
		"v8_context_snapshot.bin", "snapshot_blob.bin", "libcef.dll", "chrome_elf.dll", "nw.dll",
		"QtWebEngineProcess.exe", "Qt5WebEngineCore.dll", "Qt6WebEngineCore.dll", "CefSharp.dll",
		// macOS: Contents/MacOS/<exe> next to Contents/Frameworks
		"../Frameworks/Electron Framework.framework", "../Frameworks/Chromium Embedded Framework.framework",
		"../Frameworks/QtWebEngineCore.framework", "../Frameworks/nwjs Framework.framework"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			v = true
			break
		}
	}
	r.mu.Lock()
	if r.embedded == nil {
		r.embedded = map[string]bool{}
	}
	r.embedded[path] = v
	r.mu.Unlock()
	return v
}
