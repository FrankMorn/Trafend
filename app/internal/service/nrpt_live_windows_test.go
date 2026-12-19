package service

import (
	"context"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// TestNRPTLive: with the rule, Windows asks the DNS server on DNSAddr;
// without it, as before. As administrator, with TRAFEND_NRPT_LIVE=1.
func TestNRPTLive(t *testing.T) {
	if os.Getenv("TRAFEND_NRPT_LIVE") != "1" {
		t.Skip("set TRAFEND_NRPT_LIVE=1 and run as administrator")
	}
	var asked atomic.Int32
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, m *mdns.Msg) {
		asked.Add(1)
		r := new(mdns.Msg)
		r.SetReply(m)
		if len(m.Question) == 1 && m.Question[0].Qtype == mdns.TypeA {
			rr, _ := mdns.NewRR(m.Question[0].Name + " 5 IN A 192.0.2.53")
			r.Answer = append(r.Answer, rr)
		}
		w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", DNSAddr)
	if err != nil {
		t.Fatal(err)
	}
	srv := &mdns.Server{PacketConn: pc, Handler: h}
	go srv.ActivateAndServe()
	defer srv.Shutdown()

	if err := setDNSRule(dnsIP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	lookup := func(name string) []string {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupHost(ctx, name)
		if err != nil {
			t.Logf("%s: %v", name, err)
		}
		return ips
	}
	got := lookup("trafend-nrpt-test.example.com")
	clearDNSRule()
	t.Logf("with the rule: %v (server asked %d times)", got, asked.Load())
	if len(got) == 0 || got[0] != "192.0.2.53" {
		t.Errorf("the rule did not send the lookup to %s", DNSAddr)
	}
	time.Sleep(300 * time.Millisecond)
	before := asked.Load()
	after := lookup("example.org")
	t.Logf("without the rule: %v (server asked %d more times)", after, asked.Load()-before)
	if asked.Load() != before {
		t.Errorf("lookups still went to %s after the rule was removed", DNSAddr)
	}
}
