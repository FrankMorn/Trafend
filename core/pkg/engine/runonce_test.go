package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// TestOnceForTheRun: "仅允许一次" holds while the program runs, then it
// is asked about again.
func TestOnceForTheRun(t *testing.T) {
	e, _, c := start(t)
	// someone is there to answer
	if err := c.Subscribe(context.Background(), apitypes.TPrompts, func(string, json.RawMessage) {}); err != nil {
		t.Fatal(err)
	}
	running := true
	e.runs.alive = func(pid int, _ int64) bool { return running || pid != zoom.PID }
	clock := time.Now()
	e.runs.now = func() time.Time { return clock }
	ip := firstA(query(e, zoom, "zoom.us"))
	if d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Pause {
		t.Fatalf("new app: %v", d)
	}
	p := e.prompts.List()[0]
	if err := e.prompts.Answer(p.ID, apitypes.DecideOnce); err != nil {
		t.Fatal(err)
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Allow {
		t.Fatalf("same run, after allow once: %v", d)
	}
	running = false
	clock = clock.Add(2 * time.Second)
	if d := e.Handler().NewFlow(platform.Flow{ID: 3, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Pause {
		t.Fatalf("after it quit: %v (should ask again)", d)
	}
}

// TestPrejudge: an undecided app is stopped as it starts; an allowed one,
// or one allowed for this run, is not.
func TestPrejudge(t *testing.T) {
	e, _, _ := start(t)
	if !e.prejudge(zoom) {
		t.Fatal("a new app is not stopped ahead")
	}
	if e.prejudge(safari) {
		t.Fatal("an Apple app (allowed) is stopped ahead")
	}
	a, _ := e.apps.Resolve(zoom)
	e.runs.alive = func(int, int64) bool { return true }
	e.runs.set(a.ID, true, zoom)
	if e.prejudge(zoom) {
		t.Fatal("allowed for this run, still stopped ahead")
	}
	e.runs.clear(a.ID)
	e.apps.SetState(a.ID, apitypes.Allowed)
	if e.prejudge(zoom) {
		t.Fatal("an allowed app is stopped ahead")
	}
}

func TestPrejudgeDenied(t *testing.T) {
	e, _, _ := start(t)
	a, _ := e.apps.Resolve(zoom)
	e.apps.SetState(a.ID, apitypes.Denied)
	if !e.prejudge(zoom) {
		t.Fatal("a denied app is not stopped ahead")
	}
}

// TestBlockInbound: inbound is stopped ahead by the setting, for denied
// apps, never for system components.
func TestBlockInbound(t *testing.T) {
	e, _, _ := start(t)
	if e.blockInbound(zoom) {
		t.Fatal("blocked with the setting off")
	}
	e.cfg.Set(config.BlockInbound, true)
	if !e.blockInbound(zoom) {
		t.Fatal("not blocked with the setting on")
	}
	sys := &platform.Process{PID: 900, Path: `C:\Windows\System32\svchost.exe`, Platform: true, SigningID: "svchost.exe"}
	if e.blockInbound(sys) {
		t.Fatal("a system service blocked")
	}
	e.cfg.Set(config.BlockInbound, false)
	a, _ := e.apps.Resolve(zoom)
	e.apps.SetState(a.ID, apitypes.Denied)
	if !e.blockInbound(zoom) {
		t.Fatal("a denied app is reachable")
	}
}
