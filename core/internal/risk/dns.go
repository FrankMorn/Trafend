package risk

import (
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"trafend.local/core/internal/lists"
	"trafend.local/core/pkg/apitypes"
)

// DNSBurst is many long, random-looking names under one site from one
// app within an hour: data carried out in the names themselves.
type DNSBurst struct {
	AppID, AppName string
	Domain         string
	Count          int
	Examples       []string
}

// BurstMin is how many distinct such names in an hour make a burst.
const BurstMin = 40

type burstKey struct{ app, site string }

type burst struct {
	name     string
	names    map[string]struct{}
	examples []string
}

// DNSWatch counts odd names per app and site, an hour at a time.
type DNSWatch struct {
	mu    sync.Mutex
	start time.Time
	cur   map[burstKey]*burst
	last  []DNSBurst // the previous hour's bursts
	now   func() time.Time
}

// NewDNSWatch makes an empty watch.
func NewDNSWatch() *DNSWatch {
	return &DNSWatch{cur: map[burstKey]*burst{}, now: time.Now}
}

// Observe notes a name an app looked up.
func (w *DNSWatch) Observe(app apitypes.App, domain string) {
	s, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil || s == domain || lists.Popular(s) {
		return
	}
	sub := strings.TrimSuffix(domain, "."+s)
	if !odd(sub) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.roll()
	k := burstKey{app.ID, s}
	b := w.cur[k]
	if b == nil {
		if len(w.cur) > 5000 { // bounded: drop, never grow without end
			return
		}
		b = &burst{name: app.Name, names: map[string]struct{}{}}
		w.cur[k] = b
	}
	if len(b.names) >= 500 {
		return
	}
	if _, ok := b.names[sub]; !ok {
		b.names[sub] = struct{}{}
		if len(b.examples) < 3 {
			b.examples = append(b.examples, domain)
		}
	}
}

// roll starts a new hour, keeping the bursts of the one that ended.
func (w *DNSWatch) roll() {
	now := w.now()
	if now.Sub(w.start) < time.Hour {
		return
	}
	w.last = w.bursts()
	w.start, w.cur = now, map[burstKey]*burst{}
}

func (w *DNSWatch) bursts() []DNSBurst {
	var out []DNSBurst
	for k, b := range w.cur {
		if len(b.names) >= BurstMin {
			out = append(out, DNSBurst{AppID: k.app, AppName: b.name, Domain: k.site, Count: len(b.names), Examples: b.examples})
		}
	}
	slices.SortFunc(out, func(a, b DNSBurst) int { return strings.Compare(a.AppID+a.Domain, b.AppID+b.Domain) })
	return out
}

// Bursts lists the bursts of this hour and the last.
func (w *DNSWatch) Bursts() []DNSBurst {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.roll()
	out := slices.Clone(w.last)
	for _, b := range w.bursts() {
		if !slices.ContainsFunc(out, func(x DNSBurst) bool { return x.AppID == b.AppID && x.Domain == b.Domain }) {
			out = append(out, b)
		}
	}
	return out
}

// odd reports a name part that looks like data: a label of 20 or more
// characters, or 40 in all, that reads as random: as varied as encoded
// data (English words stay under 4 bits a character), or nearly so and
// mixing in digits.
func odd(sub string) bool {
	long := len(sub) >= 40
	for l := range strings.SplitSeq(sub, ".") {
		if len(l) >= 20 {
			long = true
		}
	}
	if !long {
		return false
	}
	s := strings.ReplaceAll(sub, ".", "")
	e := entropy(s)
	return e >= 4 || e >= 3.5 && strings.ContainsAny(s, "0123456789")
}

// entropy is the Shannon entropy of s in bits per character.
func entropy(s string) float64 {
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	h := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}
