package engine

import (
	"context"
	"net/netip"
	goruntime "runtime"
	"testing"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/netenv"
	"trafend.local/core/pkg/apitypes"
)

// TestNetEnv: a public network blocks connections coming in while the
// setting is on; the user can call it home; its findings join the
// behaviour analysis's report.
func TestNetEnv(t *testing.T) {
	defer func(u string) { netenv.UnknownType = u }(netenv.UnknownType)
	netenv.UnknownType = netenv.Public // as on Windows
	e, _, c := start(t)
	ctx := context.Background()
	s := netenv.Snapshot{Interface: "WLAN", Wireless: true, SSID: "Cafe", Local: netip.MustParsePrefix("10.0.0.5/24"),
		Gateway: netip.MustParseAddr("10.0.0.1"), GatewayMAC: "a0:00:00:00:00:01", Category: "public",
		DNS:       []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		Neighbors: []netenv.Neighbor{{IP: netip.MustParseAddr("10.0.0.1"), MAC: "a0:00:00:00:00:01", Reachable: true}}}
	e.net.book = netenv.NewBook()
	e.net.read = func() (netenv.Snapshot, error) { return s, nil }
	e.readNetwork(ctx)

	var env apitypes.NetEnv
	if err := c.Call(ctx, apitypes.MNetEnv, nil, &env); err != nil || env.Network == nil {
		t.Fatalf("netenv.get: %+v %v", env, err)
	}
	if env.Network.Type != apitypes.NetPublic || !env.Tightened || len(env.Devices) != 1 || !env.Devices[0].Gateway {
		t.Fatalf("public network: %+v", env)
	}
	if !e.blockInbound(zoom) {
		t.Fatal("inbound not blocked on a public network")
	}
	za, _ := e.apps.Resolve(zoom)
	if _, ok := e.tightFlow(true, false, za); ok != (goruntime.GOOS == "darwin") {
		t.Fatalf("tightFlow on %s: %v", goruntime.GOOS, ok)
	}
	if _, ok := e.tightFlow(false, false, za); ok {
		t.Fatal("an outgoing connection tightened")
	}
	e.cfg.Set(config.NetPublicTighten, false)
	if e.blockInbound(zoom) {
		t.Fatal("blocked with the setting off")
	}
	e.cfg.Set(config.NetPublicTighten, true)
	if err := c.Call(ctx, apitypes.MNetEnvSetType, map[string]string{"id": env.Network.ID, "type": apitypes.NetHome}, &env); err != nil {
		t.Fatal(err)
	}
	if env.Tightened || env.Network.Type != apitypes.NetHome || !env.Network.TypeSet || e.blockInbound(zoom) {
		t.Fatalf("home: %+v", env)
	}
	if err := c.Call(ctx, apitypes.MNetEnvSetType, map[string]string{"id": env.Network.ID, "type": "x"}, nil); err == nil {
		t.Fatal("a bad type accepted")
	}

	// the router's DNS is replaced by an odd one: reported
	s.DNS = []netip.Addr{netip.MustParseAddr("203.0.113.53")}
	e.readNetwork(ctx)
	e.runRisk(ctx)
	var r apitypes.RiskReport
	if err := c.Call(ctx, apitypes.MRiskGet, nil, &r); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range r.Findings {
		found = found || f.Kind == "dnschange"
	}
	if !found {
		t.Fatalf("no dnschange in %+v", r.Findings)
	}
	// remembered across a restart of the watch
	if b := netenv.LoadBook([]byte(e.apps.KV("netenv"))); len(b.Profiles) != 1 {
		t.Fatalf("saved: %d profiles", len(b.Profiles))
	}
}

// TestTraffic: a proxy out on the internet and a hosts entry sending a
// payment site elsewhere are told; together they raise the traffic
// hijack alarm, which goes once the user calls one of them theirs.
func TestTraffic(t *testing.T) {
	e, _, c := start(t)
	ctx := context.Background()
	e.traffic.mu.Lock()
	e.traffic.readProxy = func() []netenv.Proxy { return []netenv.Proxy{{Server: "203.0.113.9:3128"}} }
	e.traffic.hostsPath = "hosts"
	e.traffic.readFile = func(string) ([]byte, error) { return []byte("10.9.9.9 www.alipay.com\n"), nil }
	e.traffic.mu.Unlock()
	e.net.book = netenv.NewBook()
	s := netenv.Snapshot{Interface: "WLAN", Local: netip.MustParsePrefix("10.0.0.5/24"),
		Gateway: netip.MustParseAddr("10.0.0.1"), GatewayMAC: "a0:00:00:00:00:01"}
	e.net.read = func() (netenv.Snapshot, error) { return s, nil }
	e.readNetwork(ctx)

	var env apitypes.NetEnv
	if err := c.Call(ctx, apitypes.MNetEnv, nil, &env); err != nil || env.Proxy != "203.0.113.9:3128" || env.Hosts != 1 {
		t.Fatalf("netenv.get: proxy %q hosts %d %v", env.Proxy, env.Hosts, err)
	}
	report := func() map[string]apitypes.RiskFinding {
		e.runRisk(ctx)
		var r apitypes.RiskReport
		if err := c.Call(ctx, apitypes.MRiskGet, nil, &r); err != nil {
			t.Fatal(err)
		}
		m := map[string]apitypes.RiskFinding{}
		for _, f := range r.Findings {
			m[f.Kind] = f
		}
		return m
	}
	m := report()
	if m["proxy"].Level != "notice" || m["hosts"].Level != "notice" || m["hijack"].ID == "" {
		t.Fatalf("findings %+v", m)
	}
	if err := c.Call(ctx, apitypes.MRiskAck, map[string]any{"id": m["proxy"].ID, "ok": true}, nil); err != nil {
		t.Fatal(err)
	}
	if m := report(); m["hijack"].ID != "" {
		t.Fatalf("the proxy is the user's: no alarm, got %+v", m["hijack"])
	}
}
