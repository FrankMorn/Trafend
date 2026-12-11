package main

import (
	"testing"

	"trafend.local/core/pkg/apitypes"
)

// TestPendingTab: 待决定 lists the apps with a question open, no others.
func TestPendingTab(t *testing.T) {
	st := newState()
	app := func(id string, s apitypes.AppState, pending bool) apitypes.AppStats {
		return apitypes.AppStats{App: apitypes.App{ID: id, Name: id, State: s}, Pending: pending}
	}
	st.r.apps = []apitypes.AppStats{
		app("asking", apitypes.Undecided, true),
		app("unknown", apitypes.Undecided, false), // 认不出来的程序
		app("let-through", apitypes.Undecided, false),
		app("allowed", apitypes.Allowed, false),
	}
	st.aq.tab = 3
	st.filterApps()
	if len(st.appRows) != 1 || st.appRows[0].ID != "asking" {
		t.Fatalf("待决定: %v", st.appRows)
	}
	st.aq.tab = 0
	st.filterApps()
	if len(st.appRows) != 4 {
		t.Fatalf("全部: %d", len(st.appRows))
	}
}
