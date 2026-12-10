package netlog

import (
	"testing"
	"time"

	"trafend.local/core/internal/store"
	"trafend.local/core/pkg/apitypes"
)

func TestDedupeCleanupAndBytes(t *testing.T) {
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
	l.now = func() time.Time { return now }
	blk := apitypes.Connection{Kind: "dns", AppID: "a", AppName: "A", Domain: "ads.x", Verdict: apitypes.Block}
	l.Add(blk)
	if _, kept := l.Add(blk); kept {
		t.Fatal("same block within a minute kept twice")
	}
	l.Start(1, apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", Domain: "ok.x", Verdict: apitypes.Allow})
	l.Bytes(1, 100, 10)
	l.Bytes(1, 300, 20)
	l.Bytes(1, 50, 5) // counter reset: no negative growth
	l.End(1)
	s, err := l.Summary([]apitypes.App{{ID: "a", Name: "A"}})
	if err != nil {
		t.Fatal(err)
	}
	if s.ConnsToday != 2 || s.BlockedToday != 1 || s.BytesToday != 320 {
		t.Fatalf("summary %+v", s)
	}
	// an old row is cleaned up
	old := apitypes.Connection{Kind: "dns", AppID: "a", AppName: "A", Domain: "old.x", Verdict: apitypes.Block, Start: now.AddDate(0, 0, -40)}
	l.Add(old)
	l.Flush()
	if err := l.Cleanup(); err != nil {
		t.Fatal(err)
	}
	u, _ := l.Usage()
	if u.Rows != 2 {
		t.Fatalf("rows after cleanup: %d", u.Rows)
	}
}
