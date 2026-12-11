package engine

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"net/netip"
	"strings"
	"testing"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// TestRisk: names carrying data and connections that skip the DNS end up
// in the report, are flagged in the log, and can be called fine.
func TestRisk(t *testing.T) {
	e, _, c := start(t)
	ctx := context.Background()
	tool := &platform.Process{PID: 60, StartTime: 1, Path: "/usr/local/bin/tool"}
	for range 45 {
		b := make([]byte, 20)
		rand.Read(b)
		query(e, tool, strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))+".tunnel.example")
	}
	// allowed by the user, then connecting to an address no lookup gave
	if err := c.Call(ctx, apitypes.MSettingSet, map[string]any{"key": "filter.newApps", "value": "allow"}, nil); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		id := uint64(100 + i)
		e.Handler().NewFlow(platform.Flow{ID: id, Protocol: "tcp", Remote: netip.MustParseAddrPort("203.0.113.9:443"), Proc: tool})
		e.Handler().(platform.TLSObserver).FlowTLS(id, "c2.example", "t13d0000h2_x_y")
	}
	e.runRisk(ctx)

	var r apitypes.RiskReport
	if err := c.Call(ctx, apitypes.MRiskGet, nil, &r); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]apitypes.RiskFinding{}
	for _, f := range r.Findings {
		kinds[f.Kind] = f
	}
	dns, ok := kinds["dnsdata"]
	if !ok || dns.Level != "notice" || dns.Since.IsZero() {
		t.Fatalf("dnsdata: %+v (report %+v)", dns, r)
	}
	if f, ok := kinds["nodns"]; !ok || f.AppName == "" {
		t.Errorf("nodns: %+v", f)
	}
	var page apitypes.LogPage
	if err := c.Call(ctx, apitypes.MLog, apitypes.LogQuery{Notable: true}, &page); err != nil || len(page.Items) != 6 || page.Items[0].SNI != "c2.example" {
		t.Errorf("notable log: %d items %v", len(page.Items), err)
	}
	var b apitypes.AppBehavior
	if err := c.Call(ctx, apitypes.MAppBehavior, map[string]string{"appId": kinds["nodns"].AppID}, &b); err != nil || b.NoDNS != 6 || len(b.Findings) == 0 {
		t.Errorf("behavior: %+v %v", b, err)
	}

	if err := c.Call(ctx, apitypes.MRiskAck, map[string]any{"id": dns.ID, "ok": true}, &r); err != nil {
		t.Fatal(err)
	}
	e.runRisk(ctx) // still there, still acknowledged
	if err := c.Call(ctx, apitypes.MRiskGet, nil, &r); err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.ID == dns.ID && !f.Acked {
			t.Error("acknowledgement lost")
		}
	}

	// switched off: nothing to show
	if err := c.Call(ctx, apitypes.MSettingSet, map[string]any{"key": "risk.enabled", "value": false}, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, apitypes.MRiskGet, nil, &r); err != nil || len(r.Findings) != 0 {
		t.Errorf("off: %+v %v", r, err)
	}
}
