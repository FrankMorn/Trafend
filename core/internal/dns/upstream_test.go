package dns

import (
	"context"
	"os"
	"testing"
	"time"

	"trafend.local/core/internal/catalog"
)

func TestPick(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		lat  map[string]time.Duration
		want string
	}{
		{map[string]time.Duration{"cloudflare": 20 * ms, "alidns": 15 * ms}, "cloudflare"}, // nearly as fast, and filters
		{map[string]time.Duration{"cloudflare": 400 * ms, "alidns": 20 * ms}, "alidns"},    // too slow
		{map[string]time.Duration{"alidns": 30 * ms, "dnspod": 25 * ms}, "dnspod"},         // mainland: neither filters
		{map[string]time.Duration{"quad9": 70 * ms, "dnspod": 25 * ms}, "quad9"},           // within +60 ms
		{map[string]time.Duration{}, ""},                                                   // nothing answers
	} {
		if got, _ := Pick(c.lat); got != c.want {
			t.Errorf("Pick(%v) = %q, want %q", c.lat, got, c.want)
		}
	}
}

// TestMeasureLive measures the real providers: TRAFEND_NET=1 go test -run MeasureLive ./internal/dns
func TestMeasureLive(t *testing.T) {
	if os.Getenv("TRAFEND_NET") == "" {
		t.Skip("set TRAFEND_NET=1")
	}
	lat := map[string]time.Duration{}
	for _, p := range AutoCandidates() {
		for _, raw := range Presets()[p] {
			u, _ := ParseUpstream(raw)
			d, err := Measure(context.Background(), u, 3)
			t.Logf("%-10s %-60s %v %v", p, raw[:min(len(raw), 60)], d, err)
			if err == nil && (lat[p] == 0 || d < lat[p]) {
				lat[p] = d
			}
		}
	}
	pick, _ := Pick(lat)
	t.Logf("pick: %s", pick)
}

func TestKeep(t *testing.T) {
	ms := time.Millisecond
	lat := map[string]time.Duration{"cloudflare": 15 * ms, "quad9": 10 * ms, "alidns": 17 * ms}
	if !Keep("cloudflare", "quad9", lat) {
		t.Error("switched for 5 ms")
	}
	if Keep("alidns", "quad9", lat) {
		t.Error("kept a non-filtering one over a filtering one")
	}
	if Keep("dnspod", "quad9", lat) {
		t.Error("kept one that did not answer")
	}
	if Keep("quad9", "alidns", map[string]time.Duration{"quad9": 300 * ms, "alidns": 20 * ms}) {
		t.Error("kept one far slower")
	}
}

// TestLoadCatalog: resolver presets from the catalog are checked: every
// provider settings offers stays, and every resolver parses.
func TestLoadCatalog(t *testing.T) {
	defer LoadCatalog(catalog.Builtin().Files["dns.json"])
	for _, bad := range []string{
		`{"presets":{"cloudflare":{"urls":["dot://x"]}},"auto":["cloudflare"]}`,
		`{"presets":{"cloudflare":{"urls":["ftp://x"]},"quad9":{"urls":["dot://x"]},"adguard":{"urls":["dot://x"]},"alidns":{"urls":["dot://x"]},"dnspod":{"urls":["dot://x"]}},"auto":["cloudflare"]}`,
		`{"presets":{"cloudflare":{"urls":["dot://x"]},"quad9":{"urls":["dot://x"]},"adguard":{"urls":["dot://x"]},"alidns":{"urls":["dot://x"]},"dnspod":{"urls":["dot://x"]}},"auto":["nope"]}`,
	} {
		if LoadCatalog([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if a := AutoCandidates(); len(a) != 4 || a[0] != "cloudflare" || !Filtering("quad9") || Filtering("alidns") {
		t.Fatalf("built-in presets replaced: %v", a)
	}
}
