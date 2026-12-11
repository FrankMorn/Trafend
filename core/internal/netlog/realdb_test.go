package netlog

import (
	"os"
	"testing"
	"time"

	"trafend.local/core/internal/store"
	"trafend.local/core/pkg/apitypes"
)

// TestRealDB times the log queries on a copy of a real history
// (HISTORY_DB=path); skipped without one.
func TestRealDB(t *testing.T) {
	path := os.Getenv("HISTORY_DB")
	if path == "" {
		t.Skip("set HISTORY_DB")
	}
	db, err := store.Open(path, Migrations)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := New(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []apitypes.LogQuery{{}, {Filter: "blocked"}, {Filter: "allowed"}, {Notable: true}, {Range: "7d"}, {Range: "7d", Filter: "blocked"}} {
		q.Limit = 200
		start := time.Now()
		p, err := l.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%-40v %6d rows  %v", q, p.Total, time.Since(start).Round(time.Millisecond))
	}
}
