package netlog

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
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

// TestBlockedSites: one address retried counts once.
func TestBlockedSites(t *testing.T) {
	l := newTestLog(t)
	for i := range 5 {
		l.Start(uint64(i+1), apitypes.Connection{Kind: "dns", AppID: "a", AppName: "A", Domain: "telemetry.example.com",
			Verdict: apitypes.Block, Reason: apitypes.Reason{Decider: apitypes.DeciderList, Text: "广告与追踪列表"}})
	}
	l.Start(9, apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", RemoteIP: "1.2.3.4",
		Verdict: apitypes.Block, Reason: apitypes.Reason{Decider: apitypes.DeciderAppOff, Text: "你关闭了它的联网"}})
	l.Flush()
	s, err := l.Summary(nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.BlockedSitesToday != 2 {
		t.Fatalf("sites today: %d", s.BlockedSitesToday)
	}
	page, err := l.Query(apitypes.LogQuery{Filter: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Stats == nil || page.Stats.BlockedSites != 2 || page.Stats.Blocked < 2 {
		t.Fatalf("log stats: %+v", page.Stats)
	}
}

// TestOpenLeftOver: connections still open when Trafend stopped end at
// the next start, so "正在联网" does not show them forever.
func TestOpenLeftOver(t *testing.T) {
	db, err := store.Open(t.TempDir()+"/h.db", Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, _ := New(db, nil, nil, nil)
	l.Start(1, apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", Domain: "ok.x", Verdict: apitypes.Allow,
		Start: time.Now().Add(-time.Hour)})
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	if m, _ := l.Flow(true, false); len(m.Apps) != 1 {
		t.Fatalf("open connection not live: %+v", m.Apps)
	}
	// a crash: a new log over the same history
	l, err = New(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := l.Flow(true, false); len(m.Apps) != 0 {
		t.Fatalf("left-over connection still live: %+v", m.Apps)
	}
}

// TestRedactOld: secrets already in the log are hidden, and gone from the
// files, not only from the rows.
func TestRedactOld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.db")
	db, err := store.Open(path, Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := New(db, nil, func(string) (apitypes.App, bool) { return apitypes.App{}, false }, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		cmd := "curl https://a.example/plain"
		if i%2 == 0 {
			cmd = "curl https://a.example/?token=hunter2hunter2"
		}
		l.Add(apitypes.Connection{Kind: "flow", AppID: "curl", AppName: "curl", Verdict: apitypes.Allow, Cmdline: cmd})
	}
	if err := l.Flush(); err != nil {
		t.Fatal(err)
	}
	hide := func(s string) string { return strings.ReplaceAll(s, "hunter2hunter2", "…") }
	if n, err := l.Redact(context.Background(), hide); n != 1 || err != nil {
		t.Fatalf("changed %d, %v", n, err)
	}
	var left, plain int
	db.QueryRow(`SELECT SUM(cmdline LIKE '%hunter2%'), SUM(cmdline LIKE '%plain') FROM connections`).Scan(&left, &plain)
	if left != 0 || plain != 150 {
		t.Errorf("left %d, plain %d", left, plain)
	}
	for _, f := range []string{path, path + "-wal"} {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("hunter2")) {
			t.Errorf("%s still holds the secret", filepath.Base(f))
		}
	}
}
