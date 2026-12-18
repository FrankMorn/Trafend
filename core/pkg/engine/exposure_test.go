package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// portsPlatform lists open ports as a platform would.
type portsPlatform struct {
	fakePlatform
	ports []platform.Listening
}

func (p *portsPlatform) OpenPorts() []platform.Listening { return p.ports }

func TestExposure(t *testing.T) {
	rdp := &platform.Process{PID: 900, Path: `C:\Tools\rdpwrap\RDPHelper.exe`, Name: "RDPHelper.exe"}
	pp := &portsPlatform{ports: []platform.Listening{
		{Proc: rdp, Local: netip.MustParseAddrPort("0.0.0.0:3389"), Protocol: "tcp"},
		{Proc: rdp, Local: netip.MustParseAddrPort("[::]:3389"), Protocol: "tcp"},
	}}
	e, err := New(Options{DataDir: t.TempDir(), Interceptor: pp, NoDownload: true, NoNetwork: true,
		Upstreams: []dnsUpstream{fakeUp{}}, Sources: []lists.Source{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	get := func(method string, params string) apitypes.ExposureReport {
		t.Helper()
		r, err := e.Handle(ctx, method, json.RawMessage(params))
		if err != nil {
			t.Fatal(err)
		}
		return r.(apitypes.ExposureReport)
	}

	rep := get(apitypes.MExposureGet, "")
	if !rep.Supported || len(rep.Ports) != 1 || rep.Ports[0].Port != 3389 || rep.Ports[0].Blocked {
		t.Fatalf("ports %+v", rep.Ports)
	}
	if rep.Router.Running {
		t.Fatal("read the router without network")
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Level != "info" {
		t.Fatalf("findings %+v", rep.Findings)
	}

	// 阻止入站连接 on: the port is stopped and nothing is said about it
	e.cfg.Set(config.BlockInbound, true)
	rep = get(apitypes.MExposureGet, "")
	if !rep.Ports[0].Blocked || len(rep.Findings) != 0 {
		t.Fatalf("blocked %+v %+v", rep.Ports, rep.Findings)
	}

	// the router forwards it: worth a look, and can be called fine
	e.expo.mu.Lock()
	e.expo.router = apitypes.RouterInfo{At: time.Now(), State: "upnp", Mappings: []apitypes.PortMapping{
		{Protocol: "tcp", ExternalPort: 3389, InternalPort: 3389, Client: "192.168.1.9", Enabled: true}}}
	e.expo.mu.Unlock()
	rep = get(apitypes.MExposureGet, "")
	if len(rep.Findings) != 1 || rep.Findings[0].Level != "notice" || !strings.Contains(rep.Findings[0].Title, "远程桌面") {
		t.Fatalf("forwarded %+v", rep.Findings)
	}
	id := rep.Findings[0].ID
	rep = get(apitypes.MExposureAck, `{"id":"`+id+`","ok":true}`)
	if !rep.Findings[0].Acked {
		t.Fatal("not acked")
	}
	rep = get(apitypes.MExposureAck, `{"id":"`+id+`","ok":false}`)
	if rep.Findings[0].Acked {
		t.Fatal("ack not taken back")
	}
}

// Without a platform that lists ports the report says it does not know.
func TestExposureUnsupported(t *testing.T) {
	e, _, _ := start(t)
	r, err := e.Handle(context.Background(), apitypes.MExposureScan, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep := r.(apitypes.ExposureReport); rep.Supported || len(rep.Ports) != 0 {
		t.Fatalf("%+v", rep)
	}
}
