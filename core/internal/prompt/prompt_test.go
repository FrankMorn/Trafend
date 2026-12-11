package prompt

import (
	"testing"
	"time"
	"trafend.local/core/pkg/apitypes"
)

func TestAskAnswerTimeout(t *testing.T) {
	m := New(nil)
	m.HasUI = func() bool { return true }
	remembered := map[string]bool{}
	m.Remember = func(id string, allow bool) { remembered[id] = allow }
	got := make(chan Outcome, 4)
	p := m.Ask(apitypes.App{ID: "a", Name: "A", Path: "/p/A"}, "x.com", time.Hour, func(o Outcome) { got <- o })
	m.Ask(apitypes.App{ID: "a", Name: "A", Path: "/p/A"}, "y.com", time.Hour, func(o Outcome) { got <- o })
	if l := m.List(); len(l) != 1 || l[0].Waiting != 2 || l[0].AppPath != "/p/A" {
		t.Fatalf("dedupe: %+v", l)
	}
	if err := m.Answer(p.ID, "allow"); err != nil {
		t.Fatal(err)
	}
	if o := <-got; !o.Allow || !(<-got).Allow || !remembered["a"] {
		t.Fatal("answer not delivered")
	}
	// timeout: deny once, prompt stays answerable
	m.Ask(apitypes.App{ID: "b", Name: "B", Path: "/p/B"}, "", 10*time.Millisecond, func(o Outcome) { got <- o })
	if o := <-got; o.Allow || o.Decision != "" {
		t.Fatalf("timeout outcome %+v", o)
	}
	l := m.List()
	if len(l) != 1 || !l[0].Expired {
		t.Fatalf("expired prompt: %+v", l)
	}
	if err := m.Answer(l[0].ID, "once"); err != nil || len(remembered) != 1 {
		t.Fatal("once must not be remembered")
	}
	pc := m.Ask(apitypes.App{ID: "c", Name: "C"}, "", time.Hour, func(o Outcome) { got <- o })
	if err := m.Answer(pc.ID, apitypes.DecideDenyOnce); err != nil {
		t.Fatal(err)
	}
	if o := <-got; o.Allow || o.Decision != apitypes.DecideDenyOnce || len(remembered) != 1 {
		t.Fatalf("deny-once: %+v, remembered %v", o, remembered)
	}
	if m.Answer("nope", "allow") != ErrNotFound {
		t.Fatal("unknown prompt")
	}
}

func TestCaution(t *testing.T) {
	for _, c := range []struct {
		app  apitypes.App
		want bool
	}{
		{apitypes.App{Path: `C:\Users\a\Downloads\setup.exe`}, true},
		{apitypes.App{Path: `C:\Users\a\AppData\Local\Temp\x\run.exe`}, true},
		{apitypes.App{Path: `C:\Users\a\Downloads\setup.exe`, TeamID: "Vendor Inc"}, false},
		{apitypes.App{Path: `C:\Program Files\X\x.exe`}, false},
		{apitypes.App{Path: `C:\Users\a\Downloads\clash.exe`, Kind: "vpn"}, false},
	} {
		if got := caution(c.app) != ""; got != c.want {
			t.Errorf("%+v: %v", c.app, got)
		}
	}
}
