package engine

import (
	"context"
	"net/netip"
	"testing"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// TestTelemetry: an app reaching listed telemetry is detected; 全部关闭
// turns its vendor on and the next lookup is blocked and counted.
func TestTelemetry(t *testing.T) {
	e, _, c := start(t)
	ctx := context.Background()
	m := query(e, safari, "v10.events.data.microsoft.com")
	ip := firstA(m)
	if !ip.IsValid() {
		t.Fatal("no answer")
	}
	e.Handler().NewFlow(platform.Flow{ID: 7, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: safari})
	var r apitypes.TelemetryReport
	if err := c.Call(ctx, apitypes.MTelemetryGet, nil, &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Apps) != 1 || r.Apps[0].Vendor != "microsoft" || r.Apps[0].Conns != 1 || r.Apps[0].Blocked {
		t.Fatalf("detected: %+v", r.Apps)
	}
	if err := c.Call(ctx, apitypes.MTelemetrySet, map[string]any{"on": true}, &r); err != nil {
		t.Fatal(err)
	}
	if !r.Apps[0].Blocked || !r.Vendors[0].On || r.Vendors[1].On {
		t.Fatalf("all detected on: %+v %+v", r.Apps, r.Vendors)
	}
	if ip := firstA(query(e, safari, "v10.events.data.microsoft.com")); ip.IsValid() && !ip.IsUnspecified() {
		t.Errorf("not blocked: %v", ip)
	}
	r, _ = e.telemetryReport(true)
	// the lookup, and the open connection when the new setting cut it
	if r.BlockedToday < 1 || r.Vendors[0].BlockedToday != r.BlockedToday {
		t.Errorf("counted: %+v", r)
	}
	if err := c.Call(ctx, apitypes.MTelemetrySet, map[string]any{"vendors": []string{"nope"}, "on": true}, &r); err == nil {
		t.Error("an unknown vendor")
	}
	var cr apitypes.CapReport
	if err := c.Call(ctx, apitypes.MCapAccess, nil, &cr); err != nil || cr.Apps == nil {
		t.Errorf("capaccess: %+v %v", cr, err)
	}
}
