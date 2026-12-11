package netlog

import (
	"slices"
	"testing"
	"time"

	"trafend.local/core/internal/store"
	"trafend.local/core/pkg/apitypes"
)

func TestBehavior(t *testing.T) {
	db, err := store.Open(t.TempDir()+"/h.db", Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := New(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	day := dayStart(now)
	at := now
	l.now = func() time.Time { return at }
	flow := func(id uint64, when time.Time, c apitypes.Connection) {
		at = when
		c.Kind, c.AppID, c.AppName, c.Verdict = "flow", "a", "A", apitypes.Allow
		l.Start(id, c)
	}
	// yesterday: one place; today: that place, an address named only in
	// TLS, and a big upload
	flow(1, day.Add(-12*time.Hour), apitypes.Connection{Domain: "old.example"})
	flow(2, day.Add(time.Minute), apitypes.Connection{Domain: "old.example"})
	flow(3, day.Add(2*time.Minute), apitypes.Connection{RemoteIP: "203.0.113.9"})
	l.SetTLS(3, "c2.example", "t13d0000h2_x_y")
	flow(4, day.Add(3*time.Minute), apitypes.Connection{Domain: "up.example"})
	l.Bytes(4, 1<<20, 50<<20)
	at = now
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}

	ps, err := l.Places(day.AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]int{}
	for _, p := range ps {
		got[p.Dest] = append(got[p.Dest], p.Day)
	}
	if !slices.Equal(got["old.example"], []int{0, 1}) && !slices.Equal(got["old.example"], []int{1, 0}) || len(got["c2.example"]) != 1 {
		t.Errorf("places: %v", got)
	}
	daily, err := l.DailyOut(day.AddDate(0, 0, -1), 2)
	if err != nil || len(daily["a"]) != 2 || daily["a"][1] != 50<<20 {
		t.Errorf("daily: %v %v", daily, err)
	}
	fp, _ := l.Fingerprints(day)
	if fp["a"]["t13d0000h2_x_y"] != 1 {
		t.Errorf("fingerprints: %v", fp)
	}
	n, names, _ := l.NoDNS(day)
	if n["a"] != 1 || names["a"][0] != "c2.example" {
		t.Errorf("nodns: %v %v", n, names)
	}

	// the analysis tags what skipped the DNS
	if k, _ := l.FlagNoDNS("a", day); k != 1 {
		t.Errorf("nodns flagged %d", k)
	}
	if k, _ := l.FlagNoDNS("a", day); k != 0 {
		t.Errorf("nodns flagged again: %d", k)
	}
	// flags add up, never twice
	if k, _ := l.AddFlag("a", []string{"old.example"}, apitypes.FlagBeat, day); k != 1 {
		t.Errorf("beat flagged %d", k)
	}
	if k, _ := l.AddFlag("a", []string{"old.example"}, apitypes.FlagBeat, day); k != 0 {
		t.Errorf("flagged again: %d", k)
	}
	l.AddFlag("a", []string{"old.example"}, apitypes.FlagNew, day)
	if k, _ := l.FlagUploads(day, 5<<20); k != 1 {
		t.Errorf("uploads flagged %d", k)
	}
	page, err := l.Query(apitypes.LogQuery{Notable: true})
	if err != nil {
		t.Fatal(err)
	}
	flags := map[string][]string{}
	for _, c := range page.Items {
		flags[c.Domain+c.SNI] = c.Flags
	}
	if !slices.Equal(flags["old.example"], []string{"beat", "new"}) || !slices.Equal(flags["c2.example"], []string{"nodns"}) ||
		!slices.Equal(flags["up.example"], []string{"upload"}) || len(page.Items) != 3 {
		t.Errorf("notable: %v", flags)
	}
	if page.Stats == nil || page.Stats.Notable != 3 {
		t.Errorf("stats: %+v", page.Stats)
	}
	// a later write of a live flow keeps the flags the analysis added
	l.Bytes(2, 10, 10)
	l.Flush()
	page, _ = l.Query(apitypes.LogQuery{Notable: true, Search: "old.example"})
	if len(page.Items) != 1 || !slices.Equal(page.Items[0].Flags, []string{"beat", "new"}) {
		t.Errorf("after a live update: %+v", page.Items)
	}
	// and a live flow's own flag is not added again on every write
	l.AddFlag("a", []string{"c2.example"}, apitypes.FlagNew, day)
	for range 3 {
		l.Bytes(3, 100, 100)
		l.sync()
	}
	page, _ = l.Query(apitypes.LogQuery{Notable: true, Search: "c2.example"})
	if len(page.Items) != 1 || !slices.Equal(page.Items[0].Flags, []string{"nodns", "new"}) {
		t.Errorf("live flow's flags: %+v", page.Items)
	}
}

// TestHabitsBeat: a beat is looked for per destination and per agent
// session, without DNS lookups, and keeps its own bytes and hours.
func TestHabitsBeat(t *testing.T) {
	db, err := store.Open(t.TempDir()+"/h.db", Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := New(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Now().Add(-24 * time.Hour).Truncate(time.Hour)
	at := from
	l.now = func() time.Time { return at }
	id := uint64(0)
	add := func(app, dest string, port int, session string, when time.Time, out int64) {
		id++
		at = when
		c := apitypes.Connection{Kind: "flow", AppID: app, AppName: app, Verdict: apitypes.Allow, Domain: dest, RemotePort: port, Session: session}
		if session != "" {
			c.Agent = "claude"
		}
		l.Start(id, c)
		l.Bytes(id, 0, out)
		l.End(id)
	}
	// "dns" looks it up every 40 s and calls irregularly
	for i := range 60 {
		add("dns", "api.example", 53, "", from.Add(time.Duration(i)*40*time.Second), 40)
		add("dns", "api.example", 443, "", from.Add(time.Duration(i*i)*7*time.Second), 1000)
	}
	// "agent": two sessions with a 5 min beat each, offset so that
	// together they would look like one every 2.5 min
	for i := range 20 {
		add("agent", "report.example", 443, "claude-1-1", from.Add(time.Duration(i)*5*time.Minute), 100<<10)
		add("agent", "report.example", 443, "claude-2-2", from.Add(time.Duration(i)*5*time.Minute+150*time.Second), 1)
	}
	at = time.Now()
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	hs, err := l.Habits(from)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Habit{}
	for _, h := range hs {
		got[h.App.ID] = h
	}
	if h := got["dns"]; h.Beacon != "" || h.Conns != 120 {
		t.Errorf("DNS lookups made a beat: %+v", h)
	}
	h := got["agent"]
	if h.Beacon != "report.example" || h.BeaconGap < 4*time.Minute || h.BeaconGap > 6*time.Minute || h.BeaconAgent != "claude" {
		t.Fatalf("session beat: %q %v %q", h.Beacon, h.BeaconGap, h.BeaconAgent)
	}
	if h.BeaconOut != 20*100<<10 || h.Out != 20*100<<10+20 {
		t.Errorf("beat bytes %d of %d", h.BeaconOut, h.Out)
	}
	sum := 0
	for _, n := range h.BeaconHours {
		sum += n
	}
	if sum != 20 || h.BeaconHours[0] != 12 || h.BeaconHours[1] != 8 {
		t.Errorf("hours: %v", h.BeaconHours)
	}
}
