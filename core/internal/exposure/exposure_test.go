package exposure

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"trafend.local/core/pkg/apitypes"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSSDPLocation(t *testing.T) {
	// an answer's lines end in CRLF, whatever git did to the file
	ssdp := strings.ReplaceAll(strings.ReplaceAll(string(fixture(t, "ssdp.txt")), "\r\n", "\n"), "\n", "\r\n")
	if got := ssdpLocation([]byte(ssdp)); got != "http://192.168.1.1:1900/igd.xml" {
		t.Fatalf("location %q", got)
	}
	// a device that is not a gateway, and a gateway pointing off the LAN
	other := strings.Replace(ssdp, "device:InternetGatewayDevice:1\r\nUSN", "device:MediaRenderer:1\r\nUSN", 1)
	if got := ssdpLocation([]byte(other)); got != "" {
		t.Fatalf("media renderer: %q", got)
	}
	far := strings.Replace(ssdp, "192.168.1.1", "203.0.113.5", 1)
	if got := ssdpLocation([]byte(far)); got != "" {
		t.Fatalf("public address followed: %q", got)
	}
	if ssdpLocation([]byte("garbage")) != "" {
		t.Fatal("garbage")
	}
}

func TestParseDescription(t *testing.T) {
	name, svcs, err := parseDescription(fixture(t, "igd.xml"), "http://192.168.1.1:1900/igd.xml")
	if err != nil {
		t.Fatal(err)
	}
	if name != "TP-LINK Wireless Router WR842N" {
		t.Errorf("name %q", name)
	}
	// the nested WANIPConnection; the one on another host is dropped
	if len(svcs) != 1 || svcs[0].control != "http://192.168.1.1:1900/ipc" || svcs[0].typ != "urn:schemas-upnp-org:service:WANIPConnection:1" {
		t.Fatalf("services %+v", svcs)
	}
	if _, _, err := parseDescription([]byte("<root><device>"), "http://192.168.1.1/"); err == nil {
		t.Fatal("broken XML accepted")
	}
}

func TestParseSOAP(t *testing.T) {
	r, err := parseSOAP(fixture(t, "mapping.xml"))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := mapping(r)
	want := apitypes.PortMapping{Protocol: "tcp", ExternalPort: 13389, InternalPort: 3389, Client: "192.168.1.23",
		Description: "RDP & me", Enabled: true}
	if !ok || m != want {
		t.Fatalf("mapping %+v", m)
	}
	r, err = parseSOAP(fixture(t, "externalip.xml"))
	if err != nil || r["NewExternalIPAddress"] != "198.51.100.7" {
		t.Fatalf("external IP %v %v", r, err)
	}
	_, err = parseSOAP(fixture(t, "fault.xml"))
	var f soapFault
	if !errors.As(err, &f) || f.code != 713 || f.desc != "SpecifiedArrayIndexInvalid" {
		t.Fatalf("fault %v", err)
	}
	if _, ok := mapping(map[string]string{"NewExternalPort": "x", "NewInternalPort": "1", "NewProtocol": "TCP"}); ok {
		t.Fatal("bad port accepted")
	}
	if _, ok := mapping(map[string]string{"NewExternalPort": "1", "NewInternalPort": "1", "NewProtocol": "GRE"}); ok {
		t.Fatal("bad protocol accepted")
	}
}

// fakeRouter answers like a router on loopback: two mappings, one to this
// computer, then error 713.
func fakeRouter(t *testing.T) (*httptest.Server, *[]string) {
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/igd.xml":
			w.Write(fixture(t, "igd.xml"))
			return
		case "/ipc":
		default:
			http.NotFound(w, r)
			return
		}
		action := r.Header.Get("SOAPAction")
		actions = append(actions, action)
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(action, `#GetExternalIPAddress"`):
			w.Write(fixture(t, "externalip.xml"))
		case strings.Contains(string(body), "<NewPortMappingIndex>0<"):
			w.Write(fixture(t, "mapping.xml"))
		case strings.Contains(string(body), "<NewPortMappingIndex>1<"):
			w.Write([]byte(strings.Replace(string(fixture(t, "mapping.xml")), "192.168.1.23", "192.168.1.50", 1)))
		default:
			w.WriteHeader(500)
			w.Write(fixture(t, "fault.xml"))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &actions
}

func TestReadRouter(t *testing.T) {
	srv, actions := fakeRouter(t)
	local := []netip.Addr{netip.MustParseAddr("192.168.1.23")}
	info, err := readRouter(context.Background(), srv.Client(), srv.URL+"/igd.xml", local)
	if err != nil {
		t.Fatal(err)
	}
	if info.State != "upnp" || info.ExternalIP != "198.51.100.7" || info.Others != 1 || len(info.Mappings) != 1 {
		t.Fatalf("info %+v", info)
	}
	if m := info.Mappings[0]; m.InternalPort != 3389 || m.ExternalPort != 13389 {
		t.Fatalf("mapping %+v", m)
	}
	for _, a := range *actions {
		if !strings.Contains(a, "#Get") {
			t.Fatalf("not read only: %s", a)
		}
	}
}

func TestRouterOffline(t *testing.T) {
	if s := Router(context.Background(), nil, time.Millisecond).State; s != "offline" {
		t.Fatalf("state %q", s)
	}
}

func sock(app apitypes.App, proto, addr string, blocked bool) Socket {
	return Socket{App: app, Protocol: proto, Local: netip.MustParseAddrPort(addr), Blocked: blocked}
}

func TestBuild(t *testing.T) {
	sys := apitypes.App{ID: "system", Name: "系统服务", System: true}
	rdp := apitypes.App{ID: "rdp", Name: "远程助手"}
	game := apitypes.App{ID: "game", Name: "联机游戏"}
	chrome := apitypes.App{ID: "chrome", Name: "Chrome"}
	socks := []Socket{
		sock(sys, "tcp", "0.0.0.0:445", false),
		sock(sys, "tcp", "[::]:445", false),
		sock(sys, "udp", "0.0.0.0:5353", false),
		sock(rdp, "tcp", "0.0.0.0:3389", false),
		sock(game, "tcp", "192.168.1.23:27015", true),
		sock(game, "tcp", "[fe80::1]:27015", true),
		sock(chrome, "udp", "0.0.0.0:51234", false), // its own QUIC: not a service
		sock(chrome, "tcp", "0.0.0.0:5432", true),   // blocked: no finding
	}
	router := apitypes.RouterInfo{State: "upnp", ExternalIP: "198.51.100.7", Mappings: []apitypes.PortMapping{
		{Protocol: "tcp", ExternalPort: 13389, InternalPort: 3389, Client: "192.168.1.23", Enabled: true, Description: "RDP"},
		{Protocol: "udp", ExternalPort: 9999, InternalPort: 9999, Client: "192.168.1.23", Enabled: false},
	}}
	rep := Build(time.Now(), socks, router, true)
	if len(rep.Ports) != 5 {
		t.Fatalf("ports %+v", rep.Ports)
	}
	first := rep.Ports[0]
	if first.Port != 3389 || !first.Forwarded || first.Service != "远程桌面" {
		t.Fatalf("forwarded first: %+v", first)
	}
	if last := rep.Ports[len(rep.Ports)-1]; !last.Quiet || last.Port != 5353 {
		t.Fatalf("quiet last: %+v", last)
	}
	for _, p := range rep.Ports {
		switch p.AppID {
		case "game":
			if p.Addr != "192.168.1.23、fe80::1" || !p.Blocked {
				t.Errorf("game %+v", p)
			}
		case "system":
			if p.Port == 445 && (p.Addr != "" || p.Service != "文件共享（SMB）") {
				t.Errorf("smb %+v", p)
			}
		}
	}
	if m := rep.Router.Mappings[0]; m.AppName != "远程助手" || m.Service != "远程桌面" {
		t.Fatalf("mapping not matched: %+v", m)
	}
	// one notice for the enabled mapping; one info for SMB on every
	// address. RDP is forwarded already; Postgres is blocked.
	if len(rep.Findings) != 2 {
		t.Fatalf("findings %+v", rep.Findings)
	}
	n, i := rep.Findings[0], rep.Findings[1]
	if n.Level != "notice" || n.Title != "路由器把本机的 3389（远程桌面）开放到了互联网" || !strings.Contains(n.Detail, "198.51.100.7:13389") {
		t.Errorf("notice %+v", n)
	}
	if i.Level != "info" || i.ID != "login:system:445" || !strings.Contains(i.Advice, "系统服务") {
		t.Errorf("info %+v", i)
	}
}

// TestDoubleNAT: a router whose outside is itself a private network
// forwards to that network, not the internet: said so, for reference.
func TestDoubleNAT(t *testing.T) {
	for ip, want := range map[string]bool{"192.168.151.12": true, "10.1.2.3": true, "172.20.0.1": true, "100.64.0.1": true,
		"100.127.255.254": true, "100.128.0.1": false, "198.51.100.7": false, "": false, "2001:db8::1": false, "fd00::1": true} {
		if BehindNAT(ip) != want {
			t.Errorf("BehindNAT(%q) = %v", ip, !want)
		}
	}
	rdp := apitypes.App{ID: "rdp", Name: "远程助手"}
	router := apitypes.RouterInfo{State: "upnp", ExternalIP: "192.168.151.12", Mappings: []apitypes.PortMapping{
		{Protocol: "tcp", ExternalPort: 13389, InternalPort: 3389, Client: "192.168.1.23", Enabled: true}}}
	rep := Build(time.Now(), []Socket{sock(rdp, "tcp", "0.0.0.0:3389", false)}, router, true)
	if len(rep.Findings) != 1 {
		t.Fatalf("findings %+v", rep.Findings)
	}
	f := rep.Findings[0]
	if f.Level != "info" || strings.Contains(f.Title, "互联网") || !strings.Contains(f.Advice, "192.168.151.12") {
		t.Fatalf("double NAT %+v", f)
	}
}

func TestBuildNothing(t *testing.T) {
	rep := Build(time.Now(), nil, apitypes.RouterInfo{State: "noupnp"}, false)
	if len(rep.Ports) != 0 || len(rep.Findings) != 0 || rep.Supported {
		t.Fatalf("%+v", rep)
	}
}

// TestSystemNamesAndPorts: Windows components by file name; their
// dynamic RPC ports folded away, an app's not.
func TestSystemNamesAndPorts(t *testing.T) {
	spool := apitypes.App{ID: "platform:spoolsv.exe", Name: "スプーラー サブシステム アプリケーション", Path: `C:\Windows\System32\spoolsv.exe`, System: true}
	logi := apitypes.App{ID: "sig:logi", Name: "Logi Options+ Agent", Path: `C:\Program Files\Logi\agent.exe`}
	sock := func(a apitypes.App, port uint16) Socket {
		return Socket{App: a, Protocol: "tcp", Local: netip.AddrPortFrom(netip.IPv4Unspecified(), port)}
	}
	r := Build(time.Now(), []Socket{sock(spool, 49668), sock(logi, 59869)}, apitypes.RouterInfo{}, true)
	got := map[int]apitypes.OpenPort{}
	for _, p := range r.Ports {
		got[p.Port] = p
	}
	if p := got[49668]; p.AppName != "系统组件 · spoolsv.exe" || !p.Quiet {
		t.Fatalf("system component: %+v", p)
	}
	if p := got[59869]; p.AppName != "Logi Options+ Agent" || p.Quiet {
		t.Fatalf("app: %+v", p)
	}
}
