package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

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
