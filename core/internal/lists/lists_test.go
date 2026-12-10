package lists

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trafend.local/core/pkg/apitypes"
)

func TestParseAndMatch(t *testing.T) {
	l := New(t.TempDir(), nil, nil, nil)
	err := l.Load(readerMap{
		apitypes.ListAds:     strings.NewReader("# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.net # x\n0.0.0.0 localhost\n||adblock.io^\n||withpath.io/x\n"),
		apitypes.ListMalware: strings.NewReader("evil.example.org\n1.2.3.4\n"),
	}.readers())
	if err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	cases := []struct {
		domain, cat, matched string
	}{
		{"ads.example.com", apitypes.ListAds, "ads.example.com"},
		{"x.y.ads.example.com.", apitypes.ListAds, "ads.example.com"},
		{"TRACKER.net", apitypes.ListAds, "tracker.net"},
		{"cdn.tracker.net", apitypes.ListAds, "tracker.net"},
		{"adblock.io", apitypes.ListAds, "adblock.io"},
		{"withpath.io", "", ""},
		{"example.com", "", ""},
		{"evil.example.org", apitypes.ListMalware, "evil.example.org"},
		{"localhost", "", ""},
	}
	for _, c := range cases {
		cat, m, ok := l.Match(c.domain, all)
		if (c.cat != "") != ok || cat != c.cat || m != c.matched {
			t.Errorf("Match(%q) = %q %q %v, want %q %q", c.domain, cat, m, ok, c.cat, c.matched)
		}
	}
	if _, _, ok := l.Match("ads.example.com", func(c string) bool { return c != apitypes.ListAds }); ok {
		t.Error("disabled category matched")
	}
	l.AllowDomain("example.com", true)
	if _, _, ok := l.Match("ads.example.com", all); ok {
		t.Error("user-allowed parent still matched")
	}
	// fixes are never blocked
	l.Load(readerMap{apitypes.ListAds: strings.NewReader("github.com\n")}.readers())
	if _, _, ok := l.Match("github.com", all); ok {
		t.Error("fix list domain matched")
	}
}

func TestParents(t *testing.T) {
	got := strings.Join(parents("a.b.example.co.uk"), ",")
	if got != "a.b.example.co.uk,b.example.co.uk,example.co.uk" {
		t.Fatal(got)
	}
}

// TestMirrorsLive downloads every built-in list: TRAFEND_NET=1 go test -run MirrorsLive ./internal/lists
func TestMirrorsLive(t *testing.T) {
	if os.Getenv("TRAFEND_NET") == "" {
		t.Skip("set TRAFEND_NET=1")
	}
	l := New(t.TempDir(), DefaultSources, nil, nil)
	for _, src := range DefaultSources {
		for _, u := range append([]string{src.URL}, src.Mirrors...) {
			err := l.fetchURL(context.Background(), u, filepath.Join(t.TempDir(), "x.txt"))
			t.Logf("%-24s %v  %s", src.Name, err == nil, u)
		}
	}
}
