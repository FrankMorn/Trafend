package main

import (
	"fmt"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// TestSignedGroups: pending apps are grouped by a verified signer, two or
// more to a group; unsigned ones never are.
func TestSignedGroups(t *testing.T) {
	st := newState()
	st.r.appsByID = map[string]apitypes.AppStats{"sig:ABCDE12345:com.adobe.a": {App: apitypes.App{Vendor: "Adobe"}}}
	st.r.prompts = []apitypes.Prompt{
		{ID: "1", AppID: "sig:ABCDE12345:com.adobe.a"},
		{ID: "2", AppID: "path:c:/tools/x.exe"},
		{ID: "3", AppID: "sig:ABCDE12345:com.adobe.b"},
		{ID: "4", AppID: "sig:Webetter K.K.:dir:c:/x"},
		{ID: "5", AppID: "path:c:/tools/y.exe"},
	}
	gs := st.signedGroups()
	if len(gs) != 1 || gs[0].vendor != "Adobe" || len(gs[0].prompts) != 2 || gs[0].allowLabel() != "始终允许 Adobe 的 2 个应用" {
		t.Fatalf("%+v", gs)
	}
	if _, ok := st.groupOf(st.r.prompts[1]); ok {
		t.Fatal("an unsigned app is in a group")
	}
	if signerOf("sig:Webetter K.K.:dir:c:/x") != "Webetter K.K." || signerOf("dev:go") != "" {
		t.Fatal("signerOf")
	}
}

// TestDenyAll: 全部拒绝 on the overview answers every pending app.
func TestDenyAll(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	for _, k := range []string{"telegram", "notion", "new-app"} {
		st.simulate(k)
	}
	h.until(5*time.Second, func() bool { st.loadPrompts(); h.settle(); return len(st.r.prompts) >= 2 })
	n := len(st.r.prompts)
	if n < 2 {
		t.Fatalf("%d apps waiting, want 2 or more", n)
	}
	h.settle()
	asked := map[string]bool{}
	for _, p := range st.r.prompts {
		asked[p.AppID] = true
	}
	h.click(fmt.Sprintf("全部拒绝（%d 个）", n))
	h.until(5*time.Second, func() bool { st.loadPrompts(); h.settle(); return len(st.r.prompts) == 0 })
	if len(st.r.prompts) != 0 {
		t.Fatalf("%d still waiting after 全部拒绝", len(st.r.prompts))
	}
	// for this run only: nobody is denied for good by one click
	st.r.apps = nil
	st.loadApps()
	h.until(5*time.Second, func() bool { h.settle(); return st.r.apps != nil })
	for _, a := range st.r.apps {
		if asked[a.ID] && a.State == apitypes.Denied {
			t.Fatalf("%s denied for good by 全部拒绝", a.Name)
		}
	}
}
