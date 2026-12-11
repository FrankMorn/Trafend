package lists

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/catalog"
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
	// a shared host (a public suffix) on a list blocks only the subdomain
	// named, never the host itself: one bad bucket is not all of S3
	l.Load(readerMap{apitypes.ListMalware: strings.NewReader("s3-ap-northeast-1.amazonaws.com\nbad-bucket.s3-ap-northeast-1.amazonaws.com\n")}.readers())
	if _, _, ok := l.Match("s3-ap-northeast-1.amazonaws.com", all); ok {
		t.Error("shared S3 endpoint blocked")
	}
	if _, _, ok := l.Match("ok-bucket.s3-ap-northeast-1.amazonaws.com", all); ok {
		t.Error("another bucket blocked through the shared endpoint")
	}
	if _, m, ok := l.Match("bad-bucket.s3-ap-northeast-1.amazonaws.com", all); !ok || m != "bad-bucket.s3-ap-northeast-1.amazonaws.com" {
		t.Error("the bad bucket not blocked")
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
	l := New(t.TempDir(), DefaultSources(), nil, nil)
	for _, src := range DefaultSources() {
		for _, u := range append([]string{src.URL}, src.Mirrors...) {
			err := l.fetchURL(context.Background(), u, filepath.Join(t.TempDir(), "x.txt"), 0)
			t.Logf("%-24s %v  %s", src.Name, err == nil, u)
		}
	}
}

func TestGuardKeepsPopularSites(t *testing.T) {
	for d, want := range map[string]bool{
		"amazon.ie": true, "www.pastebin.com": true, "gravatar.com": true,
		"0-amazon.weebly.com": false, "login.example-bank.top": false,
	} {
		if got := popular(d); got != want {
			t.Errorf("popular(%q) = %v, want %v", d, got, want)
		}
	}
}

// TestUpdateGuards: a list that shrinks by more than half is refused and
// the copy in use kept; ETags are sent back; a week without a successful
// update shows as a problem, but only once an update has run.
func TestUpdateGuards(t *testing.T) {
	body := domains(100)
	var gotTag string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTag = r.Header.Get("If-None-Match")
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	src := []Source{{Category: apitypes.ListMalware, Name: "test", URL: srv.URL}}
	l := New(t.TempDir(), src, nil, nil)
	now := time.Now()
	if l.Problem(now) != "" {
		t.Fatal("problem before any update")
	}
	if err := l.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := l.Info()[0].Domains; got != 100 {
		t.Fatalf("domains = %d", got)
	}
	body = domains(30)
	if err := l.Update(context.Background()); err == nil {
		t.Fatal("a list shrunk to 30% was taken")
	}
	if gotTag != `"v1"` {
		t.Errorf("If-None-Match = %q", gotTag)
	}
	if got := l.Info()[0].Domains; got != 100 {
		t.Errorf("after the shrunken download: %d domains, want the old 100", got)
	}
	if _, _, ok := l.Match("d99.example", func(string) bool { return true }); !ok {
		t.Error("the old copy is no longer matched")
	}
	if p := l.Problem(now); !strings.Contains(p, "少了一大半") {
		t.Errorf("problem = %q", p)
	}
	body = domains(80) // a normal change
	if err := l.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := l.Problem(now); p != "" {
		t.Errorf("problem after a good update = %q", p)
	}
	if p := l.Problem(now.Add(8 * 24 * time.Hour)); !strings.Contains(p, "7 天没更新") {
		t.Errorf("stale problem = %q", p)
	}
}

func domains(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "d%d.example\n", i)
	}
	return b.String()
}

func TestParseBOM(t *testing.T) {
	var got []string
	Parse(strings.NewReader("\xef\xbb\xbfbom.example\r\nok.example\r\n"), func(d string) { got = append(got, d) })
	if strings.Join(got, ",") != "bom.example,ok.example" {
		t.Errorf("got %q", got)
	}
}

// TestPrune: a list no source downloads any more goes; the lists in use,
// their ETags and anything else in the folder stay.
func TestPrune(t *testing.T) {
	dir := t.TempDir()
	src := Source{Category: "ads", Name: "a", URL: "https://example.com/a.txt"}
	l := New(dir, []Source{src}, nil, nil)
	cur := fileName(src)
	for _, f := range []string{cur, cur + ".1234abcd.etag", "ads-00000000.txt", "ads-00000000.txt.00000000.etag", "notes.txt"} {
		os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644)
	}
	l.prune()
	for f, want := range map[string]bool{cur: true, cur + ".1234abcd.etag": true, "notes.txt": true,
		"ads-00000000.txt": false, "ads-00000000.txt.00000000.etag": false} {
		if _, err := os.Stat(filepath.Join(dir, f)); (err == nil) != want {
			t.Errorf("%s: kept %v, want %v", f, err == nil, want)
		}
	}
}

// TestLoadCatalog: list sources and fixes from the catalog are checked
// before use.
func TestLoadCatalog(t *testing.T) {
	defer LoadCatalog(catalog.Builtin().Files["lists.json"])
	for _, bad := range []string{
		`{"sources":[]}`,
		`{"sources":[{"category":"ads","name":"a","url":"http://x/a.txt","license":"MIT"}]}`,
		`{"sources":[{"category":"nope","name":"a","url":"https://x/a.txt","license":"MIT"}]}`,
		`{"sources":[{"category":"ads","name":"a","url":"https://x/a.txt","license":"MIT"}],"fixes":[{"domain":"https://x"}]}`,
	} {
		if LoadCatalog([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if len(DefaultSources()) < 5 || !slices.Contains(Fixes(), "github.com") {
		t.Fatalf("built-in lists replaced: %d sources", len(DefaultSources()))
	}
}

// TestMatchSources: a match names every list of its category it is on.
func TestMatchSources(t *testing.T) {
	dir := t.TempDir()
	srcs := []Source{
		{Category: apitypes.ListMalware, Name: "URLhaus", URL: "https://example.com/u"},
		{Category: apitypes.ListMalware, Name: "Phishing", URL: "https://example.com/p"},
		{Category: apitypes.ListAds, Name: "anti-AD", URL: "https://example.com/a"},
	}
	files := []string{"bad.example\nboth.example\n", "both.example\n", "ad.example\nbad.example\n"}
	for i, s := range srcs {
		os.WriteFile(filepath.Join(dir, fileName(s)), []byte(files[i]), 0o644)
	}
	l := New(dir, srcs, nil, nil)
	if err := l.compile(false, context.Background()); err != nil {
		t.Fatal(err)
	}
	all := func(string) bool { return true }
	for d, want := range map[string]string{
		"x.bad.example": "malware URLhaus", "both.example": "malware URLhaus,Phishing", "ad.example": "ads anti-AD",
	} {
		cat, _, srcs, ok := l.MatchSources(d, all)
		if got := cat + " " + strings.Join(srcs, ","); !ok || got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
	if cat, _, srcs, _ := l.MatchSources("bad.example", func(c string) bool { return c == apitypes.ListAds }); cat != apitypes.ListAds || len(srcs) != 1 || srcs[0] != "anti-AD" {
		t.Errorf("ads only: %s %v", cat, srcs)
	}
}
