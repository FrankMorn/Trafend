// Package dns is the DNS engine (design §4.3): it judges every query,
// answers blocked ones itself and resolves the rest over encrypted
// upstreams, with cache, failover and a circuit breaker.
package dns

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/internal/ipmap"
	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/verdict"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// SelfCheckZone is answered by Trafend itself (design §4.10).
const SelfCheckZone = "check.trafend.invalid."

// Canary makes Firefox turn its own DoH off.
const canary = "use-application-dns.net."

// Query is one query to resolve, with the app that asked.
type Query struct {
	Msg *mdns.Msg
	App apitypes.App
}

// Judge decides about a domain (and its CNAMEs) for an app.
type Judge func(app apitypes.App, domain string, cnames []string) verdict.Result

// Record logs a query outcome (blocked queries only are kept).
type Record func(c apitypes.Connection)

// Resolver is the query pipeline.
type Resolver struct {
	Upstreams   func() *Group // current upstream group
	System      *SystemDNS    // the system's own resolvers (local domains, connectivity checks)
	Cache       *Cache
	IPs         *ipmap.Map
	Judge       Judge
	Record      Record
	Paused      func() bool
	BlockAnswer func() string // "zeroip" or "nxdomain"
	MaxTTL      func() uint32
	Rebind      func() bool
	OnSelfCheck func(token string)
	// OnQuery sees every name an app may look up (the behaviour analysis
	// looks for data hidden in names).
	OnQuery func(app apitypes.App, domain string)
	// OnNoName is told of a name an app looked up that does not exist
	// (as the DNS provider answered, not as Trafend blocked it).
	OnNoName func(app apitypes.App, domain string)
	Log      *slog.Logger

	mu       sync.Mutex
	fellBack time.Time // last time the network's DNS stood in
	day      time.Time // the day the counters are for
	queries  int
	blockedN int
	repeats  map[cacheKey][]time.Time
	fails    map[cacheKey]*breaker
	now      func() time.Time
}

type breaker struct {
	fails int
	first time.Time
	open  time.Time
}

// NewResolver makes a resolver; fill the function fields before use.
func NewResolver() *Resolver {
	return &Resolver{Cache: NewCache(10000), IPs: ipmap.New(), repeats: map[cacheKey][]time.Time{},
		fails: map[cacheKey]*breaker{}, now: time.Now, Log: slog.Default()}
}

func reply(q *mdns.Msg, rcode int) *mdns.Msg {
	r := new(mdns.Msg)
	r.SetRcode(q, rcode)
	r.RecursionAvailable = true
	return r
}

// Resolve answers one query. It never returns nil.
func (r *Resolver) Resolve(ctx context.Context, q Query) *mdns.Msg {
	m := q.Msg
	r.count(false)
	// ① invalid queries
	if len(m.Question) != 1 || m.Question[0].Qclass != mdns.ClassINET || m.Opcode != mdns.OpcodeQuery {
		return reply(m, mdns.RcodeRefused)
	}
	qn := m.Question[0]
	name := strings.ToLower(qn.Name)
	domain := strings.TrimSuffix(name, ".")

	// ② special names
	switch {
	case name == canary || strings.HasSuffix(name, "."+canary):
		return reply(m, mdns.RcodeNameError)
	case strings.HasSuffix(name, "."+SelfCheckZone) || name == SelfCheckZone:
		token := strings.TrimSuffix(strings.TrimSuffix(name, SelfCheckZone), ".")
		if r.OnSelfCheck != nil {
			r.OnSelfCheck(token)
		}
		a := reply(m, mdns.RcodeSuccess)
		a.Authoritative = true
		if qn.Qtype == mdns.TypeTXT {
			a.Answer = append(a.Answer, &mdns.TXT{Hdr: hdr(qn.Name, mdns.TypeTXT, 0), Txt: []string{"trafend"}})
		}
		return a
	case verdict.IsConnectivityCheck(domain):
		return r.viaSystem(ctx, m, q.App, domain, false)
	case r.System != nil && r.System.IsLocal(name):
		return r.viaSystem(ctx, m, q.App, domain, true)
	}
	paused := r.Paused != nil && r.Paused()

	// ③ judge the name
	if !paused {
		if res := r.Judge(q.App, domain, nil); res.Verdict == apitypes.Block {
			return r.blocked(m, q.App, domain, res)
		}
	}

	if r.OnQuery != nil {
		r.OnQuery(q.App, domain)
	}

	// ④ cache, then upstream
	key := keyOf(name, qn.Qtype)
	r.noteRepeat(key)
	ans, ok := r.Cache.Get(name, qn.Qtype)
	var up Upstream
	fromNetwork := false // an intranet name the network's DNS knew
	if !ok {
		if r.breakerOpen(key) {
			return reply(m, mdns.RcodeServerFailure)
		}
		out := m.Copy()
		out.Extra = nil
		out.SetEdns0(1232, false)
		out.RecursionDesired = true
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		var err error
		ans, up, err = r.upstreams().Exchange(cctx, out)
		cancel()
		if err != nil {
			// Encrypted DNS unreachable (hotel Wi-Fi before login, a
			// network that blocks it): the network's own DNS stands in,
			// still filtered.
			if fb := r.fallback(ctx, out); fb != nil {
				r.mu.Lock()
				r.fellBack = r.now()
				r.mu.Unlock()
				ans, err = fb, nil
			}
		} else if ans.Rcode == mdns.RcodeNameError {
			// Unknown on the internet: maybe a company or VPN name that
			// only the network's DNS knows.
			if fb := r.fallback(ctx, out); fb != nil && fb.Rcode == mdns.RcodeSuccess && len(fb.Answer) > 0 {
				ans, fromNetwork = fb, true
			}
		}
		if err != nil {
			r.breakerFail(key)
			r.Log.Debug("dns upstream failed", "name", name, "err", err)
			return reply(m, mdns.RcodeServerFailure)
		}
		r.breakerOK(key)
		// ⑤ blocked upstream?
		if upstreamBlocked(ans, up) && !paused {
			r.record(q.App, domain, apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderUpstream,
				Text: l10n.T("DNS 服务商已拦截")})
			r.Cache.Put(name, qn.Qtype, ans)
			return r.finish(m, ans)
		}
		if !fromNetwork { // not cached: the rebinding check below must know
			r.Cache.Put(name, qn.Qtype, ans)
		}
	}

	if ans.Rcode == mdns.RcodeNameError && r.OnNoName != nil {
		r.OnNoName(q.App, domain)
	}

	// ⑥ CNAME chain
	cnames := cnameChain(ans)
	if len(cnames) > 0 && !paused {
		if res := r.Judge(q.App, domain, cnames); res.Verdict == apitypes.Block {
			return r.blocked(m, q.App, domain, res)
		}
	}

	// rebinding protection
	if !paused && !fromNetwork && r.Rebind != nil && r.Rebind() && hasPrivate(ans) {
		res := verdict.Result{Verdict: apitypes.Block, Reason: apitypes.Reason{Decider: apitypes.DeciderRebind,
			Text: l10n.T("公网域名指向局域网地址")}}
		return r.blocked(m, q.App, domain, res)
	}

	// ⑦ IP → domain before answering
	r.remember(q.App.ID, domain, cnames, ans)
	return r.finish(m, ans)
}

// fallback asks the system's own resolvers; nil without them or on error.
func (r *Resolver) fallback(ctx context.Context, q *mdns.Msg) *mdns.Msg {
	if r.System == nil || len(r.System.Servers()) == 0 {
		return nil
	}
	g := r.System.GroupFor(q.Question[0].Name)
	if g == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	ans, _, err := g.Exchange(cctx, q)
	if err != nil {
		return nil
	}
	return ans
}

// count adds a query (or a blocked one) to today's numbers.
func (r *Resolver) count(blocked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rollDay()
	if blocked {
		r.blockedN++
	} else {
		r.queries++
	}
}

func (r *Resolver) rollDay() {
	now := r.now()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	if !day.Equal(r.day) {
		r.day, r.queries, r.blockedN = day, 0, 0
	}
}

// Today returns today's query and block counts.
func (r *Resolver) Today() (day time.Time, queries, blocked int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rollDay()
	return r.day, r.queries, r.blockedN
}

// RestoreToday adds counts saved earlier today (after a restart).
func (r *Resolver) RestoreToday(day time.Time, queries, blocked int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rollDay()
	if day.Equal(r.day) {
		r.queries += queries
		r.blockedN += blocked
	}
}

// FallingBack reports whether the network's DNS stood in for the
// encrypted resolvers within the last minute.
func (r *Resolver) FallingBack() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.fellBack.IsZero() && r.now().Sub(r.fellBack) < time.Minute
}

func (r *Resolver) upstreams() *Group {
	if r.Upstreams == nil {
		return NewGroup(nil)
	}
	return r.Upstreams()
}

// viaSystem resolves through the system's own DNS, unfiltered for
// connectivity checks.
func (r *Resolver) viaSystem(ctx context.Context, m *mdns.Msg, app apitypes.App, domain string, local bool) *mdns.Msg {
	var g *Group
	if r.System != nil {
		g = r.System.GroupFor(m.Question[0].Name)
	}
	if g == nil {
		g = r.upstreams()
	}
	out := m.Copy()
	out.RecursionDesired = true
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ans, _, err := g.Exchange(cctx, out)
	if err != nil {
		return reply(m, mdns.RcodeServerFailure)
	}
	r.remember(app.ID, domain, cnameChain(ans), ans)
	return r.finish(m, ans)
}

func (r *Resolver) finish(q, ans *mdns.Msg) *mdns.Msg {
	out := ans.Copy()
	out.Id = q.Id
	out.Question = q.Question
	out.Response = true
	out.RecursionAvailable = true
	out.RecursionDesired = q.RecursionDesired
	// ⑧ short TTLs keep the IP map fresh
	max := uint32(15)
	if r.MaxTTL != nil {
		max = r.MaxTTL()
	}
	for _, rr := range out.Answer {
		if rr.Header().Ttl > max {
			rr.Header().Ttl = max
		}
	}
	// keep EDNS only if the client used it
	out.Extra = nil
	if opt := q.IsEdns0(); opt != nil {
		out.SetEdns0(opt.UDPSize(), false)
	}
	return out
}

// blocked answers a blocked query: 0.0.0.0 / :: or NXDOMAIN, with the
// reason in a TXT record.
func (r *Resolver) blocked(m *mdns.Msg, app apitypes.App, domain string, res verdict.Result) *mdns.Msg {
	r.count(true)
	r.record(app, domain, apitypes.Block, res.Reason)
	qn := m.Question[0]
	mode := "zeroip"
	if r.BlockAnswer != nil {
		mode = r.BlockAnswer()
	}
	var a *mdns.Msg
	if mode == "nxdomain" {
		a = reply(m, mdns.RcodeNameError)
	} else {
		a = reply(m, mdns.RcodeSuccess)
		switch qn.Qtype {
		case mdns.TypeA:
			a.Answer = append(a.Answer, &mdns.A{Hdr: hdr(qn.Name, mdns.TypeA, 15), A: net.IPv4zero})
		case mdns.TypeAAAA:
			a.Answer = append(a.Answer, &mdns.AAAA{Hdr: hdr(qn.Name, mdns.TypeAAAA, 15), AAAA: net.IPv6zero})
		}
	}
	text := "blocked by Trafend: " + res.Reason.Decider
	if res.Reason.List != "" {
		text += " (" + res.Reason.List + ")"
	}
	a.Extra = append(a.Extra, &mdns.TXT{Hdr: hdr(qn.Name, mdns.TypeTXT, 15), Txt: []string{text}})
	return a
}

func (r *Resolver) record(app apitypes.App, domain string, v apitypes.Verdict, reason apitypes.Reason) {
	if r.Record == nil {
		return
	}
	r.Record(apitypes.Connection{Kind: "dns", AppID: app.ID, AppName: app.Name, Domain: domain,
		Protocol: "dns", Direction: "out", Verdict: v, Reason: reason, Start: r.now()})
}

func (r *Resolver) remember(appID, domain string, cnames []string, ans *mdns.Msg) {
	if r.IPs == nil || ans == nil {
		return
	}
	for _, rr := range ans.Answer {
		ttl := time.Duration(rr.Header().Ttl) * time.Second
		switch v := rr.(type) {
		case *mdns.A:
			if ip, ok := netip.AddrFromSlice(v.A); ok {
				r.IPs.Add(appID, ip, domain, cnames, ttl)
			}
		case *mdns.AAAA:
			if ip, ok := netip.AddrFromSlice(v.AAAA); ok {
				r.IPs.Add(appID, ip, domain, cnames, ttl)
			}
		case *mdns.HTTPS:
			r.hints(appID, domain, cnames, v.Value, ttl)
		case *mdns.SVCB:
			r.hints(appID, domain, cnames, v.Value, ttl)
		}
	}
}

func (r *Resolver) hints(appID, domain string, cnames []string, kvs []mdns.SVCBKeyValue, ttl time.Duration) {
	for _, kv := range kvs {
		switch h := kv.(type) {
		case *mdns.SVCBIPv4Hint:
			for _, ip := range h.Hint {
				if a, ok := netip.AddrFromSlice(ip); ok {
					r.IPs.Add(appID, a, domain, cnames, ttl)
				}
			}
		case *mdns.SVCBIPv6Hint:
			for _, ip := range h.Hint {
				if a, ok := netip.AddrFromSlice(ip); ok {
					r.IPs.Add(appID, a, domain, cnames, ttl)
				}
			}
		}
	}
}

// noteRepeat clears the cache entry when the same query comes three times
// within two seconds: the app hints the answer is wrong.
func (r *Resolver) noteRepeat(k cacheKey) {
	now := r.now()
	r.mu.Lock()
	ts := r.repeats[k]
	keep := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < 2*time.Second {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	r.repeats[k] = keep
	if len(r.repeats) > 5000 {
		r.repeats = map[cacheKey][]time.Time{}
	}
	r.mu.Unlock()
	if len(keep) >= 3 {
		r.Cache.Delete(k.name, k.qtype)
		r.mu.Lock()
		delete(r.repeats, k)
		r.mu.Unlock()
	}
}

// The breaker opens for 10 s after 3 failures of one query within 10 s.
func (r *Resolver) breakerOpen(k cacheKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.fails[k]
	return b != nil && !b.open.IsZero() && r.now().Before(b.open.Add(10*time.Second))
}

func (r *Resolver) breakerFail(k cacheKey) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.fails[k]
	if b == nil || now.Sub(b.first) > 10*time.Second {
		b = &breaker{first: now}
		r.fails[k] = b
	}
	b.fails++
	if b.fails >= 3 {
		b.open = now
	}
	if len(r.fails) > 5000 {
		r.fails = map[cacheKey]*breaker{k: b}
	}
}

func (r *Resolver) breakerOK(k cacheKey) {
	r.mu.Lock()
	delete(r.fails, k)
	r.mu.Unlock()
}

// Flush empties the cache (network change, settings change).
func (r *Resolver) Flush() { r.Cache.Flush() }

func hdr(name string, t uint16, ttl uint32) mdns.RR_Header {
	return mdns.RR_Header{Name: name, Rrtype: t, Class: mdns.ClassINET, Ttl: ttl}
}

func cnameChain(m *mdns.Msg) []string {
	if m == nil {
		return nil
	}
	var out []string
	for _, rr := range m.Answer {
		if c, ok := rr.(*mdns.CNAME); ok {
			out = append(out, lists.Normalize(c.Target))
		}
	}
	return out
}

// upstreamBlocked recognises an upstream's block page: REFUSED, or
// 0.0.0.0 / :: answers (no real site resolves there).
func upstreamBlocked(m *mdns.Msg, up Upstream) bool {
	if m == nil {
		return false
	}
	if m.Rcode == mdns.RcodeRefused {
		return true
	}
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *mdns.A:
			if v.A.IsUnspecified() {
				return true
			}
		case *mdns.AAAA:
			if v.AAAA.IsUnspecified() {
				return true
			}
		}
	}
	return false
}

func hasPrivate(m *mdns.Msg) bool {
	if m == nil {
		return false
	}
	for _, rr := range m.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *mdns.A:
			ip = v.A
		case *mdns.AAAA:
			ip = v.AAAA
		default:
			continue
		}
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}
