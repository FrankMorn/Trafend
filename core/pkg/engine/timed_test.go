package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"sync"
	"testing"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/metered"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/verdict"
	"trafend.local/core/pkg/apitypes"
)

// waitDrop waits for a live flow to be cut.
func waitDrop(t *testing.T, fp *fakePlatform, id uint64, what string) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if d, ok := fp.get(fp.updated, id); ok && d == platform.Drop {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: live flow %d not cut", what, id)
		}
	}
}

var pub = netip.MustParseAddrPort("93.184.216.34:443")

func TestScheduleCutsAndStops(t *testing.T) {
	e, fp, c := start(t)
	ctx := context.Background()
	app, _ := e.apps.Resolve(zoom)
	e.apps.SetState(app.ID, apitypes.Allowed) // 始终允许
	if d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("allowed app: %v", d)
	}
	// a period that covers now, every day
	var list []apitypes.AppSchedule
	rules := []apitypes.ScheduleRule{{From: "00:00", To: "00:00"}}
	if err := c.Call(ctx, apitypes.MScheduleSet, map[string]any{"appId": app.ID, "rules": rules}, &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || !list[0].Blocked || list[0].Texts[0] != "每天全天禁止联网" {
		t.Fatalf("list: %+v", list)
	}
	waitDrop(t, fp, 1, "schedule set")
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Drop {
		t.Fatalf("new connection in the period: %v", d)
	}
	s := subjectOf(e, app)
	if r := e.pipe.Decide(&s); r.Reason.Decider != apitypes.DeciderSchedule || r.Reason.Text != "按定时规则禁止（全天）" {
		t.Fatalf("reason: %+v", r.Reason)
	}
	// it survives a restart of the schedule store
	e.sched.rules = nil
	e.startSchedules()
	if _, b := e.scheduleBlocks(app.ID, time.Now()); !b {
		t.Fatal("schedule not saved")
	}
	// removed: allowed again
	if err := c.Call(ctx, apitypes.MScheduleSet, map[string]any{"appId": app.ID, "rules": nil}, &list); err != nil || len(list) != 0 {
		t.Fatalf("remove: %+v %v", list, err)
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 3, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("after removing: %v", d)
	}
	// bad times and system components are refused
	if err := c.Call(ctx, apitypes.MScheduleSet, map[string]any{"appId": app.ID, "rules": []apitypes.ScheduleRule{{From: "25:00", To: "01:00"}}}, &list); err == nil {
		t.Error("bad time accepted")
	}
	sys, _ := e.apps.Resolve(safari)
	if err := c.Call(ctx, apitypes.MScheduleSet, map[string]any{"appId": sys.ID, "rules": rules}, &list); err == nil {
		t.Error("schedule on a system component accepted")
	}
}

// A period that starts while the app is online cuts it at the next tick.
func TestScheduleTickCuts(t *testing.T) {
	e, fp, _ := start(t)
	app, _ := e.apps.Resolve(zoom)
	e.apps.SetState(app.ID, apitypes.Allowed)
	now := time.Now()
	from := now.Add(2 * time.Minute)
	e.sched.mu.Lock()
	e.sched.rules = map[string][]apitypes.ScheduleRule{app.ID: {{From: from.Format("15:04"), To: from.Add(time.Hour).Format("15:04")}}}
	e.sched.mu.Unlock()
	if d := e.Handler().NewFlow(platform.Flow{ID: 7, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Skipf("the period already covers now (%s): %v", now.Format("15:04"), d)
	}
	e.scheduleTick(now)
	if _, ok := fp.get(fp.updated, 7); ok {
		t.Fatal("cut before the period")
	}
	// the tick inside the period judges again with the real clock; make
	// the period cover now instead of waiting for it
	e.sched.mu.Lock()
	e.sched.rules[app.ID] = []apitypes.ScheduleRule{{From: now.Add(-time.Minute).Format("15:04"), To: now.Add(time.Hour).Format("15:04")}}
	e.sched.mu.Unlock()
	e.scheduleTick(now.Add(3 * time.Minute))
	waitDrop(t, fp, 7, "period began")
}

func subjectOf(e *Engine, a apitypes.App) (s verdict.Subject) {
	s.App, s.Kind, s.Protocol, s.IP, s.Port, s.Domain = a, "flow", "tcp", pub.Addr(), 443, "zoom.us"
	return
}

func TestMeteredPausing(t *testing.T) {
	e, fp, c := start(t)
	ctx := context.Background()
	app, _ := e.apps.Resolve(zoom)
	e.apps.SetState(app.ID, apitypes.Allowed)
	if d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("before: %v", d)
	}
	var st apitypes.MeteredState
	if err := c.Call(ctx, apitypes.MMeteredSetApp, map[string]any{"appId": app.ID, "pause": true}, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Apps) != 1 || !st.Apps[0].Paused || st.Pausing {
		t.Fatalf("state: %+v", st)
	}
	// metered, but pausing is off: only listed
	e.setMetered(metered.State{Metered: true, Why: metered.WhyHotspot})
	if !e.Status().Metered {
		t.Fatal("status does not say metered")
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("pausing off: %v", d)
	}
	// the user turns pausing on: open connections are cut, new ones stopped
	if err := e.cfg.Set(config.MeteredPause, true); err != nil {
		t.Fatal(err)
	}
	waitDrop(t, fp, 1, "pausing on")
	if d := e.Handler().NewFlow(platform.Flow{ID: 3, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Drop {
		t.Fatalf("paused app: %v", d)
	}
	if err := c.Call(ctx, apitypes.MMeteredGet, nil, &st); err != nil || !st.Pausing || st.Text != "手机热点" {
		t.Fatalf("get: %+v %v", st, err)
	}
	// back on home Wi‑Fi: allowed again
	e.setMetered(metered.State{})
	if d := e.Handler().NewFlow(platform.Flow{ID: 4, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("unmetered: %v", d)
	}
	// taken off the list
	e.setMetered(metered.State{Metered: true, Why: metered.WhyWindows})
	if err := c.Call(ctx, apitypes.MMeteredSetApp, map[string]any{"appId": app.ID, "pause": false}, &st); err != nil {
		t.Fatal(err)
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 5, Protocol: "tcp", Remote: pub, Proc: zoom}); d != platform.Allow {
		t.Fatalf("taken off the list: %v", d)
	}
}

func TestMeteredHeavyUse(t *testing.T) {
	e, _, c := start(t)
	ctx := context.Background()
	var heavy []apitypes.MeteredUsage
	got := make(chan struct{}, 4)
	if err := c.Subscribe(ctx, apitypes.TMetered, func(ev string, data json.RawMessage) {
		var u apitypes.MeteredUsage
		if ev == "heavy" && json.Unmarshal(data, &u) == nil {
			heavy = append(heavy, u)
			got <- struct{}{}
		}
	}); err != nil {
		t.Fatal(err)
	}
	app, _ := e.apps.Resolve(zoom)
	e.apps.SetState(app.ID, apitypes.Allowed)
	e.setMetered(metered.State{Metered: true, Why: metered.WhyHotspot})
	e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: pub, Proc: zoom})
	e.Handler().FlowStats(1, 1<<20, 0)
	now := time.Now()
	e.meteredUsage(now) // the base
	e.Handler().FlowStats(1, 300<<20, 20<<20)
	e.meteredUsage(now.Add(time.Minute))
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("no heavy-use event")
	}
	if heavy[0].AppID != app.ID || heavy[0].Bytes != 319<<20 || heavy[0].AppName == "" {
		t.Fatalf("heavy: %+v", heavy[0])
	}
	// once only
	e.Handler().FlowStats(1, 600<<20, 20<<20)
	e.meteredUsage(now.Add(2 * time.Minute))
	select {
	case <-got:
		t.Fatal("told twice")
	case <-time.After(200 * time.Millisecond):
	}
}

// releasePlatform stops apps ahead, as WFP does, and records releases.
type releasePlatform struct {
	fakePlatform
	mu       sync.Mutex
	released []string
}

func (r *releasePlatform) ReleaseApp(path string) {
	r.mu.Lock()
	r.released = append(r.released, path)
	r.mu.Unlock()
}

func (r *releasePlatform) count(path string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, p := range r.released {
		if p == path {
			n++
		}
	}
	return n
}

// When a period ends or pausing stops, a platform that stops apps ahead
// is told the app may connect again; while it lasts, a program starting
// is stopped ahead.
func TestTimedRelease(t *testing.T) {
	rp := &releasePlatform{fakePlatform: fakePlatform{resumed: map[uint64]platform.Decision{}, updated: map[uint64]platform.Decision{}}}
	e := newModesEngine(t, Options{Interceptor: rp})
	app, _ := e.apps.Resolve(zoom)
	e.apps.SetState(app.ID, apitypes.Allowed)
	if e.prejudge(zoom) {
		t.Fatal("stopped ahead without a rule")
	}
	if _, err := e.setSchedule(app.ID, []apitypes.ScheduleRule{{From: "00:00", To: "00:00"}}); err != nil {
		t.Fatal(err)
	}
	if !e.prejudge(zoom) {
		t.Fatal("not stopped ahead in its period")
	}
	if _, err := e.setSchedule(app.ID, nil); err != nil {
		t.Fatal(err)
	}
	if rp.count(zoom.Path) == 0 {
		t.Fatal("not released when the schedule went")
	}
	before := rp.count(zoom.Path)
	e.cfg.Set(config.MeteredPause, true)
	e.setMeteredApp(app.ID, true)
	e.setMetered(metered.State{Metered: true, Why: metered.WhyMobile})
	if !e.prejudge(zoom) {
		t.Fatal("not stopped ahead while paused")
	}
	e.setMetered(metered.State{})
	if rp.count(zoom.Path) != before+1 {
		t.Fatalf("not released when the network stopped being metered: %v", rp.released)
	}
}
