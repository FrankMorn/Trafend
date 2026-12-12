package main

import (
	"testing"
	"time"
)

// A core started after the welcome page (the Windows service, installed
// later with a store of its own) takes on the learning period chosen
// there, not its own first 15 minutes; ending it by hand sticks.
func TestLearnChoiceReachesALaterCore(t *testing.T) {
	h := newHarness(t, true)
	h.queue <- func() {
		h.st.prefs.LearnChosen, h.st.prefs.LearnUntil = true, time.Now().Add(24*time.Hour)
		h.st.refreshAll()
	}
	h.settle()
	if d := time.Until(h.e.Status().LearningUntil); d < 23*time.Hour {
		t.Fatalf("core learns for %v, want about a day", d)
	}
	h.queue <- func() {
		h.st.prefs.LearnUntil = time.Time{}
		h.st.refreshAll()
	}
	h.settle()
	if u := h.e.Status().LearningUntil; !u.IsZero() {
		t.Fatalf("core still learns until %v", u)
	}
}
