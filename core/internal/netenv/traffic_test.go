package netenv

import (
	"strings"
	"testing"
)

func TestParseHosts(t *testing.T) {
	es := ParseHosts([]byte(`# comment
127.0.0.1 localhost
::1       localhost
0.0.0.0   ads.example.com  tracker.example.net # ad list
10.1.2.3  www.alipay.com
1.2.3.4   login.microsoftonline.com.
127.0.0.1 myapp.test
192.168.1.20 nas
0.0.0.0 update.microsoft.com
bad line here
# TailscaleHostsSectionStart
100.101.1.2 laptop.tail0de1e0.ts.net. laptop
# TailscaleHostsSectionEnd
192.168.65.2 host.docker.internal
`))
	if len(es) != 7 {
		t.Fatalf("%d entries: %+v", len(es), es)
	}
	fs := HostsFindings(es)
	if len(fs) != 3 {
		t.Fatalf("%d findings: %+v", len(fs), fs)
	}
	sites, other, blocked := fs[0], fs[1], fs[2]
	if sites.Level != "notice" || !strings.Contains(sites.Title, "www.alipay.com、login.microsoftonline.com") || sites.Kind != "hosts" {
		t.Fatalf("sites %+v", sites)
	}
	// a developer's own name on this computer and ad blocks are not told
	if other.Level != "info" || !strings.Contains(other.Title, "nas") || strings.Contains(other.Title, "myapp") {
		t.Fatalf("other %+v", other)
	}
	if blocked.Level != "info" || !strings.Contains(blocked.Title, "update.microsoft.com") || strings.Contains(blocked.Title, "ads") {
		t.Fatalf("blocked %+v", blocked)
	}
	// the same entries keep their finding; a new one asks again
	if HostsFindings(es)[0].ID != sites.ID {
		t.Fatal("ID not stable")
	}
	es = append(es, HostsEntry{IP: "6.6.6.6", Name: "www.icbc.com.cn"})
	if HostsFindings(es)[0].ID == sites.ID {
		t.Fatal("a new entry should be a new finding")
	}
}

func TestProxyTargets(t *testing.T) {
	ts := Proxy{Server: "http=127.0.0.1:7890;https=127.0.0.1:7890", PAC: "http://proxy.corp/proxy.pac"}.Targets()
	if len(ts) != 2 || ts[0].Addr != "127.0.0.1:7890" || !ts[0].Local || ts[0].Port != 7890 || !ts[1].PAC || !ts[1].Private {
		t.Fatalf("%+v", ts)
	}
	for s, want := range map[string]string{
		"127.0.0.1:7890":    "info",   // with its app
		"8.8.4.4:3128":      "notice", // out on the internet
		"10.0.0.5:8080":     "info",   // a company's
		"proxy.evil.com:80": "notice",
	} {
		tg := Proxy{Server: s}.Targets()[0]
		tg.App = "Clash Verge"
		if f := ProxyFinding(tg); f.Level != want || f.Kind != "proxy" {
			t.Errorf("%s: %+v", s, f)
		}
	}
	tg := Proxy{Server: "127.0.0.1:7890"}.Targets()[0]
	tg.Dead = true
	if f := ProxyFinding(tg); f.Level != "notice" || !strings.Contains(f.Title, "没有运行") {
		t.Fatalf("dead %+v", f)
	}
}

func TestCorrelate(t *testing.T) {
	one := []Signal{{ID: "arp:x", Kind: "arp", Text: "网关的硬件地址发生变化"}}
	if _, ok := Correlate(one); ok {
		t.Fatal("one sign alone has plain causes")
	}
	two := append(one, Signal{ID: "dnschange:y", Kind: "dnschange", Text: "DNS 服务器被更换"})
	f, ok := Correlate(two)
	if !ok || f.Kind != "hijack" || f.Level != "notice" || len(f.Evidence) != 2 || !strings.Contains(f.Title, "流量劫持") {
		t.Fatalf("%+v", f)
	}
	if g, _ := Correlate([]Signal{two[1], two[0]}); g.ID != f.ID {
		t.Fatal("ID depends on order")
	}
}
