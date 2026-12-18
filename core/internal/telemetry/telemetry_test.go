package telemetry

import (
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/catalog"
)

func TestBuiltin(t *testing.T) {
	if err := LoadCatalog(catalog.Builtin().Files["telemetry.json"]); err != nil {
		t.Fatal(err)
	}
	if _, ok := VendorByID("microsoft"); !ok {
		t.Error("Microsoft is listed")
	}
	for _, v := range Vendors() {
		for _, d := range v.Domains {
			// never what updates, sign-in or activation need
			for _, bad := range []string{"update", "login", "account", "activation", "licens", "settings-win", "download"} {
				if strings.Contains(d.Domain, bad) {
					t.Errorf("%s: %s looks like more than telemetry", v.ID, d.Domain)
				}
			}
		}
	}
}

func TestMatch(t *testing.T) {
	for in, want := range map[string]string{
		"v10.events.data.microsoft.com":     "microsoft",
		"us-v10c.events.data.microsoft.com": "microsoft", // with its subdomains
		"events.data.microsoft.com.":        "microsoft",
		"INCOMING.telemetry.mozilla.org":    "mozilla",
		"telemetry.gfe.nvidia.com":          "nvidia",
		"settings-win.data.microsoft.com":   "",
		"data.microsoft.com":                "",
		"x.incoming.telemetry.mozilla.org":  "", // listed alone, not its subdomains
		"oca.microsoft.com.evil.example":    "",
		"":                                  "",
	} {
		if got, _, _ := Match(in); got != want {
			t.Errorf("Match(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	defer LoadCatalog(catalog.Builtin().Files["telemetry.json"])
	for name, data := range map[string]string{
		"no evidence": `{"vendors":[{"id":"a","name":"A","domains":[{"domain":"t.a.com"}],"evidence":[]}]}`,
		"too wide":    `{"vendors":[{"id":"a","name":"A","domains":[{"domain":"a.com","suffix":true}],"evidence":["x"]}]}`,
		"twice":       `{"vendors":[{"id":"a","name":"A","domains":[{"domain":"t.a.com"}],"evidence":["x"]},{"id":"b","name":"B","domains":[{"domain":"t.a.com"}],"evidence":["x"]}]}`,
		"same id":     `{"vendors":[{"id":"a","name":"A","domains":[{"domain":"t.a.com"}],"evidence":["x"]},{"id":"a","name":"B","domains":[{"domain":"u.a.com"}],"evidence":["x"]}]}`,
		"upper case":  `{"vendors":[{"id":"a","name":"A","domains":[{"domain":"T.a.com"}],"evidence":["x"]}]}`,
	} {
		if err := LoadCatalog([]byte(data)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	if _, _, ok := Match("v10.events.data.microsoft.com"); !ok {
		t.Error("a rejected catalog replaced the one in use")
	}
}

func TestSetting(t *testing.T) {
	on := Parse(" nvidia, microsoft ,,future")
	if !on["nvidia"] || !on["microsoft"] || !on["future"] || len(on) != 3 {
		t.Fatalf("Parse: %v", on)
	}
	if got := Format(on); got != "microsoft,nvidia,future" {
		t.Errorf("Format: %q", got)
	}
	if Format(nil) != "" {
		t.Error("nothing on")
	}
}

func TestDetect(t *testing.T) {
	now := time.Now()
	rows := []Row{
		{App: "svchost", Dest: "v10.events.data.microsoft.com", Conns: 40, Out: 900_000, Last: now.Add(-time.Hour)},
		{App: "svchost", Dest: "v20.events.data.microsoft.com", Conns: 10, Out: 100_000, Last: now},
		{App: "svchost", Dest: "settings-win.data.microsoft.com", Conns: 99},
		{App: "nvcontainer", Dest: "telemetry.gfe.nvidia.com", Conns: 0, Blocked: 12, BlockedToday: 5, Last: now},
		{App: "app", Dest: "www.example.com", Conns: 500},
	}
	hits := Detect(rows)
	if len(hits) != 2 {
		t.Fatalf("hits: %+v", hits)
	}
	ms := hits[0]
	if ms.App != "svchost" || ms.Vendor != "microsoft" || ms.Conns != 50 || ms.Out != 1_000_000 || len(ms.Domains) != 2 || !ms.Last.Equal(now) {
		t.Errorf("Windows: %+v", ms)
	}
	if nv := hits[1]; nv.Vendor != "nvidia" || nv.Blocked != 12 || nv.BlockedToday != 5 {
		t.Errorf("NVIDIA, blocked: %+v", nv)
	}
}

func TestGuesses(t *testing.T) {
	rows := []Row{
		{App: "x", Dest: "telemetry.example-soft.com", Conns: 30, Out: 5000},
		{App: "x", Dest: "metrics-eu.example-soft.com", Conns: 25, Out: 100},
		{App: "y", Dest: "stats.example.org", Conns: 3, Out: 100},              // seldom: not a habit
		{App: "y", Dest: "statsig.com", Conns: 300, Out: 100},                  // the site's own name
		{App: "y", Dest: "api.statsig.com", Conns: 300, Out: 100},              // not one of the words
		{App: "z", Dest: "v10.events.data.microsoft.com", Conns: 99, Out: 100}, // listed: not a guess
		{App: "z", Dest: "beacon.example.net", Conns: 50, Out: 0},              // sends nothing
	}
	g := Guesses(rows)
	if len(g) != 2 || g[0].Host != "telemetry.example-soft.com" || g[1].Host != "metrics-eu.example-soft.com" {
		t.Errorf("guesses: %+v", g)
	}
}
