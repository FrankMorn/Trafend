package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/internal/verdict"
	"trafend.local/core/pkg/apitypes"
)

type countingUp struct {
	n    atomic.Int32
	fail bool
}

func (u *countingUp) Name() string       { return "count" }
func (u *countingUp) ZeroIPBlocks() bool { return false }
func (u *countingUp) Exchange(_ context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	u.n.Add(1)
	if u.fail {
		return nil, errors.New("down")
	}
	r := new(mdns.Msg)
	r.SetReply(m)
	r.Answer = append(r.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: m.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: net.IPv4(93, 184, 216, 34)})
	return r, nil
}

func newTestResolver(up Upstream) *Resolver {
	r := NewResolver()
	g := NewGroup([]Upstream{up})
	r.Upstreams = func() *Group { return g }
	r.Judge = func(apitypes.App, string, []string) verdict.Result { return verdict.Result{Verdict: apitypes.Allow} }
	return r
}

func ask(r *Resolver, name string) *mdns.Msg {
	m := new(mdns.Msg)
	m.SetQuestion(name, mdns.TypeA)
	return r.Resolve(context.Background(), Query{Msg: m, App: apitypes.App{ID: "a"}})
}

func TestCacheAndRepeat(t *testing.T) {
	up := &countingUp{}
	r := newTestResolver(up)
	now := time.Unix(1000, 0)
	r.now = func() time.Time { return now }
	ask(r, "example.com.")
	now = now.Add(5 * time.Second)
	ask(r, "example.com.")
	if up.n.Load() != 1 {
		t.Fatalf("cache missed: %d upstream calls", up.n.Load())
	}
	// three queries within 2 s drop the cached answer
	ask(r, "example.com.")
	ask(r, "example.com.")
	ask(r, "example.com.")
	if up.n.Load() < 2 {
		t.Fatal("repeated queries did not refresh the answer")
	}
	if _, ok := r.IPs.Lookup("a", mustAddr("93.184.216.34")); !ok {
		t.Fatal("IP map not filled")
	}
}

func TestBreaker(t *testing.T) {
	up := &countingUp{fail: true}
	r := newTestResolver(up)
	for range 3 {
		if ask(r, "down.example.").Rcode != mdns.RcodeServerFailure {
			t.Fatal("want SERVFAIL")
		}
	}
	before := up.n.Load()
	ask(r, "down.example.")
	if up.n.Load() != before {
		t.Fatal("breaker did not open")
	}
}

func TestInvalidQueries(t *testing.T) {
	r := newTestResolver(&countingUp{})
	m := new(mdns.Msg)
	m.Question = []mdns.Question{{Name: "a.", Qtype: mdns.TypeA, Qclass: mdns.ClassCHAOS}}
	if r.Resolve(context.Background(), Query{Msg: m}).Rcode != mdns.RcodeRefused {
		t.Fatal("non-IN class accepted")
	}
}

func TestParseUpstream(t *testing.T) {
	for _, ok := range []string{"dot://dns.example?bootstrap=1.2.3.4", "doh://dns.example/q?bootstrap=1.2.3.4&name=X", "dns://9.9.9.9"} {
		if _, err := ParseUpstream(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"dot://dns.example", "doh://x?evil=1&bootstrap=1.2.3.4", "http://x", "dot://x?bootstrap=notip"} {
		if _, err := ParseUpstream(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestScutil(t *testing.T) {
	out := `DNS configuration

resolver #1
  search domain[0] : corp.example
  nameserver[0] : 192.168.1.1
  flags    : Request A records

resolver #2
  domain   : internal.corp
  nameserver[0] : 10.0.0.53

resolver #3
  domain   : local
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1
`
	servers, per, search := parseScutil(out)
	if len(servers) != 1 || servers[0] != "192.168.1.1" || per["internal.corp."][0] != "10.0.0.53" || search[0] != "corp.example." {
		t.Fatalf("%v %v %v", servers, per, search)
	}
}

type nxUp struct{}

func (nxUp) Name() string       { return "nx" }
func (nxUp) ZeroIPBlocks() bool { return false }
func (nxUp) Exchange(_ context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	r := new(mdns.Msg)
	r.SetRcode(m, mdns.RcodeNameError)
	return r, nil
}

// fakeNetworkDNS is the network's own DNS (a router, a company server):
// it knows intranet.corp. and everything else.
func fakeNetworkDNS(t *testing.T) *SystemDNS {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, m *mdns.Msg) {
		r := new(mdns.Msg)
		r.SetReply(m)
		r.Answer = append(r.Answer, &mdns.A{Hdr: mdns.RR_Header{Name: m.Question[0].Name, Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: net.IPv4(10, 1, 2, 3)})
		w.WriteMsg(r)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	return &SystemDNS{servers: []string{"127.0.0.1"}, Port: port}
}

func TestFallbackWhenEncryptedDNSIsDown(t *testing.T) {
	r := newTestResolver(&countingUp{fail: true})
	r.System = fakeNetworkDNS(t)
	ans := ask(r, "portal.hotel-wifi.com.")
	if ans.Rcode != mdns.RcodeSuccess || len(ans.Answer) != 1 {
		t.Fatalf("no answer through the network's DNS: %v", ans)
	}
	if !r.FallingBack() {
		t.Fatal("fallback not reported")
	}
	// blocking still applies
	r.Judge = func(apitypes.App, string, []string) verdict.Result {
		return verdict.Result{Verdict: apitypes.Block, Reason: apitypes.Reason{Decider: "list"}}
	}
	if ans := ask(r, "ads.example.com."); ans.Answer[0].(*mdns.A).A.String() != "0.0.0.0" {
		t.Fatalf("block bypassed during fallback: %v", ans)
	}
}

func TestIntranetNameFromNetworkDNS(t *testing.T) {
	r := newTestResolver(nxUp{})
	r.System = fakeNetworkDNS(t)
	r.Rebind = func() bool { return true } // private answers are expected here
	ans := ask(r, "intranet.corp-example.com.")
	if ans.Rcode != mdns.RcodeSuccess || len(ans.Answer) != 1 || ans.Answer[0].(*mdns.A).A.String() != "10.1.2.3" {
		t.Fatalf("intranet name: %v", ans)
	}
	if r.FallingBack() {
		t.Fatal("an NXDOMAIN retry is not a fallback")
	}
}

func TestTodayCounts(t *testing.T) {
	r := newTestResolver(&countingUp{})
	ask(r, "a.example.com.")
	r.Judge = func(apitypes.App, string, []string) verdict.Result {
		return verdict.Result{Verdict: apitypes.Block, Reason: apitypes.Reason{Decider: "list"}}
	}
	ask(r, "ads.example.com.")
	day, q, b := r.Today()
	if q != 2 || b != 1 {
		t.Fatalf("queries %d blocked %d", q, b)
	}
	r.RestoreToday(day, 10, 3)
	if _, q, b := r.Today(); q != 12 || b != 4 {
		t.Fatalf("after restore: %d %d", q, b)
	}
	r.RestoreToday(day.AddDate(0, 0, -1), 100, 100) // yesterday's: ignored
	if _, q, _ := r.Today(); q != 12 {
		t.Fatal("yesterday's counts restored")
	}
}
