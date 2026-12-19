package verdict

import (
	"path/filepath"
	"testing"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
)

func TestTelemetry(t *testing.T) {
	cfg, err := config.Load(filepath.Join(t.TempDir(), "s.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	l := lists.New(t.TempDir(), nil, nil, nil)
	p := New(cfg, l)
	svc := apitypes.App{ID: "svchost", Name: "svchost", State: apitypes.Allowed, System: true}
	ask := func(domain string, cnames ...string) Result {
		return p.Decide(&Subject{App: svc, Kind: "dns", Domain: domain, CNAMEs: cnames})
	}
	if r := ask("v10.events.data.microsoft.com"); r.Verdict != apitypes.Allow {
		t.Fatalf("off by default: %+v", r)
	}
	cfg.Set(config.TelemetryBlock, "microsoft")
	r := ask("v10.events.data.microsoft.com")
	if r.Verdict != apitypes.Block || r.Reason.List != apitypes.ListTelemetry || r.Reason.Text != "遥测（Microsoft）" {
		t.Errorf("chosen: %+v", r)
	}
	if r := ask("cdn.example", "us-v10c.events.data.microsoft.com"); r.Verdict != apitypes.Block {
		t.Errorf("through a CNAME: %+v", r)
	}
	for _, d := range []string{"settings-win.data.microsoft.com", "login.live.com", "telemetry.gfe.nvidia.com"} {
		if r := ask(d); r.Verdict != apitypes.Allow {
			t.Errorf("%s: %+v", d, r)
		}
	}
	// a site the user let through stays allowed
	l.AllowDomain("v10.events.data.microsoft.com", true)
	if r := ask("v10.events.data.microsoft.com"); r.Verdict != apitypes.Allow {
		t.Errorf("user allowed: %+v", r)
	}
}
