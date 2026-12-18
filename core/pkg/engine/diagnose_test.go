package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

func TestDiagnoseBlockedApp(t *testing.T) {
	e, err := New(Options{DataDir: t.TempDir(), NoDownload: true, NoNetwork: true, Upstreams: []dnsUpstream{fakeUp{}}, Sources: []lists.Source{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	a, _ := e.apps.Resolve(zoom)
	e.apps.SetState(a.ID, apitypes.Denied)
	e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: zoom})
	ch, _ := e.bus.Subscribe(apitypes.TDiagnose, 64)
	out, err := e.Handle(ctx, apitypes.MDiagnose, json.RawMessage(`{"id":"t1","query":"`+a.Name+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	r := out.(apitypes.DiagnoseReport)
	if !r.Done || r.ID != "t1" {
		t.Fatalf("report %+v", r)
	}
	var tf, dns apitypes.DiagnoseStep
	for _, s := range r.Steps {
		switch s.Key {
		case "trafend":
			tf = s
		case "dns":
			dns = s
		}
	}
	// offline in tests: the verdict is about the network; Trafend's part still shows
	if tf.State != apitypes.DiagWarn || !strings.Contains(tf.Line, "被你关掉了") {
		t.Fatalf("trafend %+v / %q", tf, r.Title)
	}
	found := false
	for _, it := range tf.Items {
		if strings.Contains(it.Text, "被拦截：应用已拒绝联网") && it.Action != nil && it.Action.Kind == "allowApp" && it.Action.AppID == a.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("no blocked item: %+v", tf.Items)
	}
	// names resolve through Trafend with the fake provider
	if dns.Items[0].State != apitypes.DiagOK || !strings.Contains(dns.Items[len(dns.Items)-1].Text, "fake") {
		t.Fatalf("dns %+v", dns)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no progress published")
	}
}
