package verdict

import (
	"net/netip"
	"path/filepath"
	"testing"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
)

// The user's own periods and metered pausing come right after the app's
// switch: a period the user forbade holds even for an app set to 始终允许.
func TestTimedPrecedence(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg, lists.New(t.TempDir(), nil, nil, nil))
	forbidden, paused := map[string]bool{}, map[string]bool{}
	p.Schedule = func(a apitypes.App) (string, bool) {
		return "按定时规则禁止（22:00–07:00）", forbidden[a.ID]
	}
	p.Metered = func(a apitypes.App) bool { return paused[a.ID] }
	pub := netip.MustParseAddr("93.184.216.34")
	flow := func(a apitypes.App) Result {
		return p.Decide(&Subject{App: a, Kind: "flow", IP: pub, Domain: "example.com", Port: 443})
	}

	game := apitypes.App{ID: "game", Name: "Game", State: apitypes.Allowed}
	if r := flow(game); r.Verdict != apitypes.Allow {
		t.Fatalf("no rule: %+v", r)
	}
	forbidden["game"] = true
	if r := flow(game); r.Verdict != apitypes.Block || r.Reason.Decider != apitypes.DeciderSchedule || r.Reason.Text != "按定时规则禁止（22:00–07:00）" {
		t.Fatalf("始终允许 inside its forbidden period: %+v", r)
	}
	// lookups pass: the connection that follows is what is stopped
	if r := p.Decide(&Subject{App: game, Kind: "dns", Domain: "example.com"}); r.Verdict != apitypes.Allow {
		t.Errorf("DNS stopped by the schedule: %+v", r)
	}
	// the app's own switch still says it first
	denied := game
	denied.State = apitypes.Denied
	if r := flow(denied); r.Reason.Decider != apitypes.DeciderAppOff {
		t.Errorf("switched-off app: %+v", r)
	}
	// the emergency cut and Trafend's own connections come before
	p.Kill.Store(true)
	if r := flow(game); r.Reason.Decider != apitypes.DeciderKill {
		t.Errorf("kill switch: %+v", r)
	}
	p.Kill.Store(false)
	if r := p.Decide(&Subject{App: game, Kind: "flow", IP: netip.MustParseAddr("127.0.0.1"), Port: 80}); r.Verdict != apitypes.Allow {
		t.Errorf("loopback: %+v", r)
	}
	// system components are left alone
	sys := apitypes.App{ID: "svc", System: true, State: apitypes.Allowed}
	forbidden["svc"], paused["svc"] = true, true
	if r := flow(sys); r.Verdict != apitypes.Allow {
		t.Errorf("system component stopped: %+v", r)
	}

	// metered pausing
	sync := apitypes.App{ID: "sync", Name: "OneDrive", State: apitypes.Allowed}
	paused["sync"] = true
	if r := flow(sync); r.Verdict != apitypes.Block || r.Reason.Decider != apitypes.DeciderMetered || r.Reason.Text != "计费网络，已暂停" {
		t.Fatalf("paused app: %+v", r)
	}
	// a schedule says why before the network does
	forbidden["sync"] = true
	if r := flow(sync); r.Reason.Decider != apitypes.DeciderSchedule {
		t.Errorf("both: %+v", r)
	}
}
