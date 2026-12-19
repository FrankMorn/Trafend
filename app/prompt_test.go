package main

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
)

// TestPromptPanel drives the floating prompt window's content.
func TestPromptPanel(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	pt := ui.NewTester(st.panelView, panelWidth(), panelH)
	h.waitFor(func() bool { _, ok := st.currentPrompt(); return ok })
	p, ok := st.currentPrompt()
	if !ok {
		t.Fatal("no prompt to ask")
	}
	if total := p.Expires.Sub(p.Created); total != 15*time.Second {
		t.Fatalf("countdown %v, want 15 s", total)
	}
	pt.Frame()
	texts := strings.Join(pt.Texts(), " | ")
	if !strings.Contains(texts, p.AppName) || !strings.Contains(texts, "秒后自动拒绝这次") {
		t.Fatalf("panel texts: %s", texts)
	}
	// the path is a detail
	if err := pt.Click("详情"); err != nil {
		t.Fatal(err)
	}
	pt.Frame()
	texts = strings.Join(pt.Texts(), " | ")
	if p.AppPath == "" || !strings.Contains(texts, bundlePath(p.AppPath)) {
		t.Fatalf("panel shows no program location (%q): %s", p.AppPath, texts)
	}
	if err := pt.Click(revealLabel() + "：" + p.AppPath); err != nil || st.revealed != p.AppPath {
		t.Fatalf("reveal from panel: %v %q", err, st.revealed)
	}
	// 稍后决定 moves on to the next app
	if err := pt.Click("稍后决定"); err != nil {
		t.Fatal(err)
	}
	if q, ok := st.currentPrompt(); ok && q.ID == p.ID {
		t.Fatal("put-off prompt still asked")
	}
	// unticked by default: 这次拒绝 denies for this run, the app stays undecided
	r, ok := st.currentPrompt()
	if !ok {
		t.Skip("only one prompt")
	}
	pt.Frame()
	if err := pt.Click("这次拒绝"); err != nil {
		t.Fatal(err)
	}
	h.settle()
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == r.AppID && a.State != apitypes.Undecided {
			t.Fatalf("deny-once remembered: %s is %s", a.Name, a.State)
		}
	}
	// 记住这个选择 + 始终允许 answers the shown prompt and remembers it
	q, ok := st.currentPrompt()
	if !ok {
		t.Skip("only one prompt")
	}
	pt.Frame()
	if err := pt.Click("记住这个选择"); err != nil || st.rememberFor != q.ID {
		t.Fatalf("tick remember: %v", err)
	}
	pt.Frame()
	if err := pt.Click("始终允许"); err != nil {
		t.Fatal(err)
	}
	h.settle()
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == q.AppID && a.State != apitypes.Allowed {
			t.Fatalf("%s is %s after 允许", a.Name, a.State)
		}
	}
	// an expired prompt is not asked any more
	st.r.prompts = []apitypes.Prompt{{ID: "x", AppName: "Old", Created: time.Now().Add(-time.Minute), Expires: time.Now().Add(-time.Second)}}
	if _, ok := st.currentPrompt(); ok {
		t.Fatal("expired prompt asked")
	}
}

func TestTrayApproval(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	if len(st.r.prompts) == 0 {
		t.Fatal("no prompts")
	}
	items := st.trayPrompts()
	if len(items) == 0 || len(items) > trayMaxPrompts+1 {
		t.Fatalf("%d tray items for %d prompts", len(items), len(st.r.prompts))
	}
	p := st.r.prompts[0]
	first := items[0]
	if !strings.HasPrefix(first.Label, p.AppName) || len(first.Submenu) != 5 {
		t.Fatalf("item %q with %d choices", first.Label, len(first.Submenu))
	}
	first.Submenu[1].Click(first.Submenu[1], nil) // 始终拒绝
	h.settle()
	for _, q := range st.r.prompts {
		if q.ID == p.ID {
			t.Fatal("prompt still pending after answering from the tray")
		}
	}
	var apps []apitypes.AppStats
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) { apps = a })
	h.settle()
	for _, a := range apps {
		if a.ID == p.AppID && a.State != apitypes.Denied {
			t.Fatalf("%s is %s after denying from the tray", a.Name, a.State)
		}
	}
}

func TestQuietTimeHoldsThePanel(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	if _, ok := st.currentPrompt(); !ok {
		t.Fatal("no prompt")
	}
	st.quietTest = "fullscreen"
	if st.quiet() != "fullscreen" {
		t.Fatal("quiet override")
	}
	st.quietTest = ""
}

// TestMissedWhileAway: a question that runs out while nobody is there
// comes back once someone is; one that ran out in front of the user
// stays in 待决定 only.
func TestMissedWhileAway(t *testing.T) {
	st := newState()
	st.prefs.Onboarded = true
	now := time.Now()
	ask := func(id string, expired bool) apitypes.Prompt {
		return apitypes.Prompt{ID: id, AppID: id, AppName: id, Created: now.Add(-time.Minute), Expires: now.Add(-30 * time.Second), Expired: expired}
	}
	st.r.prompts = []apitypes.Prompt{ask("night", false)}
	st.noteExpired()
	st.quietTest = "away"
	st.r.prompts = []apitypes.Prompt{ask("night", true)}
	st.noteExpired()
	st.quietTest = ""
	st.r.prompts = append(st.r.prompts, ask("ignored", true))
	st.noteExpired()
	p, ok := st.currentPrompt()
	if !ok || p.ID != "night" {
		t.Fatalf("on return: %v %v", p.ID, ok)
	}
	st.r.prompts = st.r.prompts[1:] // answered
	st.noteExpired()
	if p, ok := st.currentPrompt(); ok {
		t.Fatalf("asked again about one that ran out in front of the user: %v", p.ID)
	}
	if background(apitypes.Prompt{StartedBy: "launchd", AppPath: "/w/btlab/.venv/bin/python"}) == false ||
		background(apitypes.Prompt{StartedBy: "launchd", AppPath: "/Applications/X.app/Contents/MacOS/X"}) {
		t.Fatal("background")
	}
}
