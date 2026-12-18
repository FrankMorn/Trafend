// Package telemetry knows the addresses software reports usage and
// diagnostics to (telemetry.json in the catalog), finds which apps on this
// computer reached them, and tells the verdict which of them the user
// chose to block, vendor by vendor. Only listed addresses are ever
// blocked; a name that merely looks like telemetry is at most mentioned.
package telemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"trafend.local/core/internal/catalog"
)

// Domain is one listed address.
type Domain struct {
	Domain string `json:"domain"`
	Suffix bool   `json:"suffix,omitempty"` // its subdomains too
	Note   string `json:"note,omitempty"`
}

// Vendor is one maker's telemetry addresses.
type Vendor struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Note     string   `json:"note,omitempty"`
	Apps     []string `json:"apps,omitempty"` // programs that usually send it, for the report only
	Domains  []Domain `json:"domains"`
	Evidence []string `json:"evidence"`
	Keep     string   `json:"keep,omitempty"` // addresses deliberately left out, and why
}

type table struct {
	vendors []Vendor
	exact   map[string]string // domain → vendor ID
	suffix  map[string]string
}

var cur atomic.Pointer[table]

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["telemetry.json"]); err != nil {
		panic("telemetry: telemetry.json: " + err.Error())
	}
}

// LoadCatalog checks telemetry.json and, when it is sound, puts it in use.
func LoadCatalog(data []byte) error {
	var c struct {
		Vendors []Vendor `json:"vendors"`
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if len(c.Vendors) == 0 {
		return errors.New("no vendors")
	}
	t := &table{vendors: c.Vendors, exact: map[string]string{}, suffix: map[string]string{}}
	ids := map[string]bool{}
	for _, v := range c.Vendors {
		if ids[v.ID] {
			return fmt.Errorf("vendor %q twice", v.ID)
		}
		ids[v.ID] = true
		if v.ID == "" || v.ID != strings.ToLower(v.ID) || strings.ContainsAny(v.ID, ", ") || v.Name == "" {
			return fmt.Errorf("vendor %q: bad id or name", v.ID)
		}
		if len(v.Domains) == 0 || len(v.Evidence) == 0 {
			return fmt.Errorf("vendor %q: no domains or no evidence", v.ID)
		}
		for _, d := range v.Domains {
			n := d.Domain
			if n == "" || n != strings.ToLower(n) || strings.ContainsAny(n, ":/* ") || strings.Count(n, ".") < 1 {
				return fmt.Errorf("vendor %q: bad domain %q", v.ID, n)
			}
			// a suffix of a registrable domain alone would take the
			// whole site (updates, sign-in) with it
			if d.Suffix && strings.Count(n, ".") < 2 {
				return fmt.Errorf("vendor %q: %q is too wide to take with its subdomains", v.ID, n)
			}
			if _, ok := t.exact[n]; ok {
				return fmt.Errorf("%q listed twice", n)
			}
			if _, ok := t.suffix[n]; ok {
				return fmt.Errorf("%q listed twice", n)
			}
			if d.Suffix {
				t.suffix[n] = v.ID
			} else {
				t.exact[n] = v.ID
			}
		}
	}
	cur.Store(t)
	return nil
}

// Vendors are the listed vendors, in catalog order.
func Vendors() []Vendor { return slices.Clone(cur.Load().vendors) }

// VendorByID finds a vendor.
func VendorByID(id string) (Vendor, bool) {
	for _, v := range cur.Load().vendors {
		if v.ID == id {
			return v, true
		}
	}
	return Vendor{}, false
}

// Match reports the vendor of a listed telemetry address: the domain
// itself, or a parent listed with its subdomains.
func Match(domain string) (vendor, matched string, ok bool) {
	t := cur.Load()
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if d == "" {
		return "", "", false
	}
	if v, ok := t.exact[d]; ok {
		return v, d, true
	}
	for {
		if v, ok := t.suffix[d]; ok {
			return v, d, true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return "", "", false
		}
		d = d[i+1:]
	}
}

// Parse reads the setting: the vendors to block, comma separated.
func Parse(setting string) map[string]bool {
	out := map[string]bool{}
	for _, s := range strings.Split(setting, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out[s] = true
		}
	}
	return out
}

// Format writes the setting back, in catalog order (unknown IDs, from a
// newer catalog, are kept at the end).
func Format(on map[string]bool) string {
	var out []string
	seen := map[string]bool{}
	for _, v := range cur.Load().vendors {
		if on[v.ID] {
			out = append(out, v.ID)
			seen[v.ID] = true
		}
	}
	var rest []string
	for id, ok := range on {
		if ok && !seen[id] {
			rest = append(rest, id)
		}
	}
	slices.Sort(rest)
	return strings.Join(append(out, rest...), ",")
}

// Row is an app's traffic to one place over the days looked at (from the
// connection log).
type Row struct {
	App          string
	Dest         string // the domain or TLS name
	Conns        int    // connections let through
	Out          int64  // bytes sent on them
	Blocked      int    // attempts stopped (lookups and connections)
	BlockedToday int
	Last         time.Time
}

// Hit is an app seen reaching one vendor's telemetry.
type Hit struct {
	App          string
	Vendor       string
	Domains      []string
	Conns        int
	Out          int64
	Blocked      int
	BlockedToday int
	Last         time.Time
}

// Detect groups the rows that reach listed telemetry by app and vendor,
// the busiest first.
func Detect(rows []Row) []Hit {
	type key struct{ app, vendor string }
	hits := map[key]*Hit{}
	var order []key
	for _, r := range rows {
		v, _, ok := Match(r.Dest)
		if !ok {
			continue
		}
		k := key{r.App, v}
		h := hits[k]
		if h == nil {
			h = &Hit{App: r.App, Vendor: v}
			hits[k] = h
			order = append(order, k)
		}
		d := strings.ToLower(r.Dest)
		if !slices.Contains(h.Domains, d) {
			h.Domains = append(h.Domains, d)
		}
		h.Conns += r.Conns
		h.Out += r.Out
		h.Blocked += r.Blocked
		h.BlockedToday += r.BlockedToday
		if r.Last.After(h.Last) {
			h.Last = r.Last
		}
	}
	out := make([]Hit, 0, len(order))
	for _, k := range order {
		h := *hits[k]
		slices.Sort(h.Domains)
		out = append(out, h)
	}
	slices.SortStableFunc(out, func(a, b Hit) int {
		if x, y := a.Conns+a.Blocked, b.Conns+b.Blocked; x != y {
			return y - x
		}
		return strings.Compare(a.App+a.Vendor, b.App+b.Vendor)
	})
	return out
}

// Guess is a place not on the list whose name says it collects data,
// reached again and again by one app.
type Guess struct {
	App   string
	Host  string
	Conns int
	Out   int64
}

// GuessMin is how many connections over the days looked at make a guess:
// a report sent now and then, not one page that loaded a counter.
const GuessMin = 20

// words in a host's labels that say it collects data
var guessWords = []string{"telemetry", "metrics", "analytics", "collector", "beacon", "stats"}

// Guesses are the hosts a name suggests are telemetry, sent to often:
// only mentioned, never blocked, never part of a one-click block.
func Guesses(rows []Row) []Guess {
	type key struct{ app, host string }
	sum := map[key]*Guess{}
	var order []key
	for _, r := range rows {
		host := strings.ToLower(r.Dest)
		if _, _, ok := Match(host); ok || !looksLikeTelemetry(host) {
			continue
		}
		k := key{r.App, host}
		g := sum[k]
		if g == nil {
			g = &Guess{App: r.App, Host: host}
			sum[k] = g
			order = append(order, k)
		}
		g.Conns += r.Conns
		g.Out += r.Out
	}
	var out []Guess
	for _, k := range order {
		if g := sum[k]; g.Conns >= GuessMin && g.Out > 0 {
			out = append(out, *g)
		}
	}
	slices.SortStableFunc(out, func(a, b Guess) int { return b.Conns - a.Conns })
	return out
}

// looksLikeTelemetry: a label left of the site's own name is one of the
// words ("telemetry.example.com", "metrics-eu.example.com"), not the
// site itself ("statsig.com", "analytics.google.com" is a site's own
// product page only when it is the registrable name).
func looksLikeTelemetry(host string) bool {
	labels := strings.Split(host, ".")
	if len(labels) < 3 || isIP(host) {
		return false
	}
	for _, l := range labels[:len(labels)-2] {
		for _, part := range strings.FieldsFunc(l, func(r rune) bool { return r == '-' || r == '_' }) {
			if slices.Contains(guessWords, part) {
				return true
			}
		}
	}
	return false
}

func isIP(s string) bool {
	return strings.Trim(s, "0123456789.") == "" || strings.Contains(s, ":")
}
