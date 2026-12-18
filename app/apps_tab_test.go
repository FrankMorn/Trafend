package main

import (
	"testing"

	"trafend.local/core/pkg/apitypes"
)

// TestPendingTab: 待决定 lists every app without a lasting decision, the
// ones with a question open first; the tabs split 全部 with no overlap.
func TestPendingTab(t *testing.T) {
	st := newState()
	app := func(id string, s apitypes.AppState, pending bool) apitypes.AppStats {
		return apitypes.AppStats{App: apitypes.App{ID: id, Name: id, State: s}, Pending: pending}
	}
	st.r.apps = []apitypes.AppStats{
		app("let-through", apitypes.Undecided, false),
		app("asking", apitypes.Undecided, true),
		app("allowed", apitypes.Allowed, false),
		app("denied", apitypes.Denied, false),
	}
	st.aq.restAll = true // 还没长期决定 unfolded
	n := 0
	for tab := 1; tab <= 3; tab++ {
		st.aq.tab = tab
		st.filterApps()
		n += len(st.appRows)
	}
	if n != len(st.r.apps) {
		t.Fatalf("the tabs hold %d of %d apps", n, len(st.r.apps))
	}
	st.aq.tab = 3
	st.filterApps()
	if len(st.appRows) != 2 || st.appRows[0].ID != "asking" {
		t.Fatalf("待决定: %v", st.appRows)
	}
	st.aq.restAll = false
	st.filterApps()
	if len(st.appRows) != 1 || st.aq.rest != 1 {
		t.Fatalf("folded: %d rows, %d under 还没长期决定", len(st.appRows), st.aq.rest)
	}
}

// TestKeptRow: a row switched off under 已允许 stays until the view changes.
func TestKeptRow(t *testing.T) {
	st := newState()
	st.r.apps = []apitypes.AppStats{{App: apitypes.App{ID: "a", Name: "a", State: apitypes.Allowed}}}
	st.aq.tab = 1
	st.filterApps()
	st.switchApp(st.appRows[0], false)
	st.filterApps()
	if len(st.appRows) != 1 || st.appRows[0].State != apitypes.Denied {
		t.Fatalf("switched off, the row went: %v", st.appRows)
	}
	st.aq.tab = 2
	st.filterApps()
	st.aq.tab = 1
	st.filterApps()
	if len(st.appRows) != 0 {
		t.Fatalf("back on 已允许, the denied app is still there")
	}
}
