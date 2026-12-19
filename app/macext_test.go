package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/egoist/mygo/native"
)

func TestSysextProgress(t *testing.T) {
	for _, c := range []struct {
		step, err, failed string
		cur, bad          int
	}{
		{"", "", "", -1, -1},
		{"activating", "", "", 0, -1},
		{"approval", "", "", 0, -1},
		{"configuring", "", "", 1, -1},
		{"waiting", "", "", 2, -1},
		{"restarting", "", "", 3, -1},
		{"", "denied", "configuring", -1, 1},
		{"", "not in Applications", "approval", -1, 0},
		{"", "", "configuring", -1, -1},           // retried: no error any more
		{"approval", "old", "configuring", 0, -1}, // under way again
	} {
		cur, bad := sysextProgress(c.step, c.err, c.failed)
		if cur != c.cur || bad != c.bad {
			t.Errorf("%q %q %q: %d %d, want %d %d", c.step, c.err, c.failed, cur, bad, c.cur, c.bad)
		}
	}
}

// skipping the setup screen ends the first run on the simulator
func TestSkipSysext(t *testing.T) {
	h := newHarness(t, false)
	st := h.st
	st.setup = setupUI{on: true, failed: "configuring"}
	st.r.sysextErr = "denied"
	st.skipSysext()
	if !st.prefs.Onboarded || st.setup.on || st.r.sysextErr != "" || st.route.page != "home" {
		t.Fatalf("after skip: onboarded %v, setup %+v, err %q, page %q", st.prefs.Onboarded, st.setup, st.r.sysextErr, st.route.page)
	}
}

func TestErrNeedsReboot(t *testing.T) {
	if !errNeedsReboot(fmt.Errorf("activate: %w", &native.Error{Domain: "TrafendSysext", Number: 1})) {
		t.Error("the Swift module's reboot error is not recognised")
	}
	if errNeedsReboot(&native.Error{Domain: "OSSystemExtensionErrorDomain", Number: 1}) || errNeedsReboot(errors.New("x")) {
		t.Error("other errors taken for a reboot")
	}
}

// a setup begun before the last quit comes back at launch, and waits for
// the extension's bundle ID before going on
func TestResumeSetup(t *testing.T) {
	h := newHarness(t, false)
	st := h.st
	st.prefs.Setup = &welcomeSetup{Preset: "strict"}
	h.settle()
	if !st.setup.on || !st.setup.resume {
		t.Fatalf("setup screen not back: %+v", st.setup)
	}
	st.skipSysext()
	if st.prefs.Setup != nil || !st.prefs.Onboarded || st.setup.on {
		t.Fatalf("skip left the setup: %+v %+v", st.prefs.Setup, st.setup)
	}
}
