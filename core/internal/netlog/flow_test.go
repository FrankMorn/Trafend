package netlog

import (
	"fmt"
	"testing"
	"time"

	"trafend.local/core/internal/store"
	"trafend.local/core/pkg/apitypes"
)

func TestDestOf(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"www.youtube.com.", ""}:                 "Google",
		{"i.ytimg.com", ""}:                      "Google",
		{"open.feishu.cn", ""}:                   "字节跳动",
		{"news.example.co.jp", ""}:               "Example",
		{"", "192.168.1.10"}:                     "家里或公司的局域网",
		{"", "8.8.8.8"}:                          "没有网址的连接",
		{"login.microsoftonline.com", ""}:        "Microsoft",
		{"xjbqbutnycthfarqvwby.supabase.co", ""}: "Supabase",
		{"someone.github.io", ""}:                "GitHub",
	} {
		if _, got := destOf(in[0], in[1]); got != want {
			t.Errorf("destOf(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestFlow(t *testing.T) {
	l := newTestLog(t)
	add := func(app, domain string, v apitypes.Verdict, bytes int64) {
		c := apitypes.Connection{Kind: "flow", AppID: app, AppName: app, Domain: domain, RemoteIP: "1.2.3.4", Verdict: v, BytesIn: bytes}
		c.End = l.now()
		l.Add(c)
	}
	add("chrome", "www.google.com", apitypes.Allow, 3000)
	add("chrome", "i.ytimg.com", apitypes.Allow, 1000)
	add("chrome", "ads.tracker.net", apitypes.Block, 0)
	for i := range 9 {
		add(fmt.Sprintf("app%d", i), fmt.Sprintf("site%d.com", i), apitypes.Allow, int64(100-i))
	}
	m, err := l.Flow(false, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Apps) != flowApps+1 || m.Apps[0].Key != "chrome" || m.Apps[flowApps].Key != "*" || m.Apps[flowApps].Others != 4 {
		t.Fatalf("apps %+v", m.Apps)
	}
	if m.Apps[0].Blocked != 1 || m.Blocked != 1 {
		t.Fatalf("blocked %+v", m.Apps[0])
	}
	if m.Dests[0].Name != "Google" || m.Dests[0].Bytes != 4000 || len(m.Dests[0].Domains) != 2 {
		t.Fatalf("dests %+v", m.Dests[0])
	}
	var toOthers int
	for _, lk := range m.Links {
		if lk.App == "chrome" && lk.Dest == m.Dests[0].Key && lk.Bytes != 4000 {
			t.Fatalf("chrome → Google %+v", lk)
		}
		if lk.App == "*" {
			toOthers++
		}
	}
	if toOthers == 0 {
		t.Fatal("merged apps lost their links")
	}
	if len(m.BlockedBy) != 1 || m.BlockedBy[0].Count != 1 {
		t.Fatalf("blocked by %+v", m.BlockedBy)
	}
	if m.Dests[0].BytesIn != 4000 {
		t.Fatalf("direction %+v", m.Dests[0])
	}
	h := m.Hours[l.now().Hour()]
	if len(h.Links) == 0 || h.Blocked["chrome"] != 1 {
		t.Fatalf("this hour %+v", h)
	}
	for _, lk := range m.Links {
		if lk.New {
			t.Fatal("no history: nothing is new")
		}
	}
}

func TestFlowNewAndPlain(t *testing.T) {
	l := newTestLog(t)
	yesterday := l.now().AddDate(0, 0, -1)
	old := apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", Domain: "www.google.com", Verdict: apitypes.Allow, Start: yesterday, End: yesterday}
	l.Add(old)
	l.Add(apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", Domain: "mail.google.com", Verdict: apitypes.Allow})
	l.Add(apitypes.Connection{Kind: "flow", AppID: "a", AppName: "A", Domain: "odd.example", RemoteIP: "5.6.7.8", RemotePort: 80, Verdict: apitypes.Allow})
	l.SetGeo(func(string) (string, string) { return "JP", "日本" }, func() string { return "geo" })
	m, err := l.Flow(false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Dests {
		switch d.Key {
		case "org:Google":
			if d.New {
				t.Error("Google is not new")
			}
		case "odd.example":
			if !d.New || d.Plain != 1 {
				t.Errorf("odd.example %+v", d)
			}
		}
	}
	if m.Geo != "geo" {
		t.Error("no attribution")
	}
}

func newTestLog(t *testing.T) *Log {
	db, err := store.Open(t.TempDir()+"/h.db", Migrations)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	l, err := New(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestBeat(t *testing.T) {
	var s []int64
	for i := range 20 {
		s = append(s, int64(i)*300_000+int64(i%3)*1000) // every 5 min, give or take a second
	}
	if gap, n := beat(s); gap < 4*time.Minute || gap > 6*time.Minute || n < 13 {
		t.Fatalf("steady: %v %d", gap, n)
	}
	r := []int64{0, 10_000, 400_000, 420_000, 1_000_000, 1_900_000, 2_000_000, 2_050_000, 4_000_000, 4_100_000, 7_000_000, 7_500_000, 9_000_000, 9_300_000, 12_000_000}
	if _, n := beat(r); n != 0 {
		t.Fatal("irregular called steady")
	}
}

func TestLogStats(t *testing.T) {
	l := newTestLog(t)
	p, err := l.Query(apitypes.LogQuery{})
	if err != nil {
		t.Fatal(err)
	}
	s := p.Stats
	if s == nil || s.Blocked+s.Allowed != p.Total {
		t.Fatalf("stats: %+v total %d", s, p.Total)
	}
	if s.Blocked > 0 && (len(s.Reasons) == 0 || len(s.TopApps) == 0 || len(s.TopSites) == 0) {
		t.Fatalf("tops: %+v", s)
	}
	if p2, _ := l.Query(apitypes.LogQuery{Cursor: p.Next}); p.Next != "" && p2.Stats != nil {
		t.Fatal("stats on later pages")
	}
}
