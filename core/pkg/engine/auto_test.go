package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	goruntime "runtime"
	"testing"

	"trafend.local/core/internal/apps"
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

// TestDeliveryOptimization: the system's connections on port 7680 are
// Delivery Optimization's, shown as their own app.
func TestDeliveryOptimization(t *testing.T) {
	if goruntime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	e, _, _ := start(t)
	svc := &platform.Process{PID: 900, StartTime: 1, Path: `C:\Windows\System32\svchost.exe`, Platform: true, SigningID: "svchost.exe"}
	peer := netip.MustParseAddr("192.168.0.196")
	if d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.AddrPortFrom(peer, 7680), Proc: svc}); d != platform.Allow {
		t.Fatalf("decision %v", d)
	}
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.AddrPortFrom(peer, 443), Proc: svc}); d != platform.Allow {
		t.Fatalf("decision %v", d)
	}
	e.netlog.Flush()
	p, err := e.netlog.Query(apitypes.LogQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, c := range p.Items {
		got[c.RemotePort] = c.AppID
	}
	if got[7680] != apps.DeliveryID || got[443] != apps.SystemID {
		t.Fatalf("apps %v", got)
	}
}
