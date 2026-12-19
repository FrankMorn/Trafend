package netlog

import (
	"testing"
	"time"

	"trafend.local/core/internal/store"
	"trafend.local/core/pkg/apitypes"
)

func TestDestRows(t *testing.T) {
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
	at = day.Add(-24 * time.Hour)
	l.Start(1, apitypes.Connection{Kind: "flow", AppID: "a", Domain: "t.example", Verdict: apitypes.Allow, Direction: "out"})
	l.Bytes(1, 10, 500)
	at = day.Add(time.Minute)
	l.Start(2, apitypes.Connection{Kind: "flow", AppID: "a", Domain: "t.example", Verdict: apitypes.Allow, Direction: "out"})
	l.Bytes(2, 10, 300)
	// blocked today: a lookup by the telemetry switch, one by an ad list
	// (only the first counts as stopped telemetry)
	l.Add(apitypes.Connection{Kind: "dns", AppID: "a", Domain: "t.example", Verdict: apitypes.Block, Direction: "out",
		Reason: apitypes.Reason{Decider: apitypes.DeciderList, List: apitypes.ListTelemetry}})
	at = day.Add(30 * time.Minute) // a repeat soon after is one record
	l.Add(apitypes.Connection{Kind: "dns", AppID: "a", Domain: "t.example", Verdict: apitypes.Block, Direction: "out",
		Reason: apitypes.Reason{Decider: apitypes.DeciderList, List: apitypes.ListAds}})
	// allowed lookups are not contacts
	at = now
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	rows, err := l.DestRows(day.AddDate(0, 0, -7), day)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %+v %v", rows, err)
	}
	r := rows[0]
	if r.App != "a" || r.Conns != 2 || r.Out != 800 || r.Blocked != 2 || r.BlockedToday != 1 || r.Last.Before(day) {
		t.Errorf("row: %+v", r)
	}
	last, err := l.LastAllowed("a")
	if err != nil || !last.Equal(time.UnixMilli(day.Add(time.Minute).UnixMilli())) {
		t.Errorf("last allowed: %v %v", last, err)
	}
	if last, _ := l.LastAllowed("none"); !last.IsZero() {
		t.Error("never")
	}
}
