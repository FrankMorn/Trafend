package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// verifiedApp is signed by a known publisher and installed where only
// administrators install.
var verifiedApp = &platform.Process{PID: 77, StartTime: 1, Path: `C:\Program Files\Zoom\bin\Zoom.exe`,
	TeamID: "Zoom Video Communications, Inc.", SigningID: "dir:c:/program files/zoom"}

// TestAutoAllowVerified: with 已验证的自动允许, a verified app connects
// without a question and is marked; unknown ones are still asked.
func TestAutoAllowVerified(t *testing.T) {
	e, _, c := start(t)
	if err := c.Subscribe(context.Background(), apitypes.TPrompts, func(string, json.RawMessage) {}); err != nil {
		t.Fatal(err)
	}
	e.cfg.Set(config.NewApps, "verified")
	ip := firstA(query(e, zoom, "zoom.us"))
	if d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: verifiedApp}); d != platform.Allow {
		t.Fatalf("verified app: %v", d)
	}
	a, _ := e.apps.Resolve(verifiedApp)
	if a.State != apitypes.Allowed || a.Auto == "" {
		t.Fatalf("verified app not marked: %+v", a)
	}
	if e.prejudge(verifiedApp) {
		t.Fatal("a verified app is stopped ahead")
	}
	// zoom here is signed by a team ID, no publisher name: asked
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom}); d != platform.Pause {
		t.Fatalf("unverified app: %v", d)
	}
}

// TestTrustDeveloper: trusting a developer answers its open question and
// lets its other programs in without asking.
func TestTrustDeveloper(t *testing.T) {
	e, _, c := start(t)
	if err := c.Subscribe(context.Background(), apitypes.TPrompts, func(string, json.RawMessage) {}); err != nil {
		t.Fatal(err)
	}
	ip := firstA(query(e, zoom, "zoom.us"))
	e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: zoom})
	if len(e.prompts.List()) != 1 {
		t.Fatal("no question")
	}
	if l := e.setTrust(zoom.TeamID, true); len(l) != 1 {
		t.Fatalf("list %v", l)
	}
	if len(e.prompts.List()) != 0 {
		t.Fatal("the question stays open")
	}
	helper := &platform.Process{PID: 43, StartTime: 1, Path: "/Applications/zoom.us.app/Contents/Frameworks/x.app/Contents/MacOS/helper", SigningID: "us.zoom.helper2", TeamID: zoom.TeamID}
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.AddrPortFrom(ip, 443), Proc: helper}); d != platform.Allow {
		t.Fatalf("trusted developer's other program: %v", d)
	}
	e.setTrust(zoom.TeamID, false)
	if e.trusted(zoom.TeamID) {
		t.Fatal("still trusted")
	}
}
