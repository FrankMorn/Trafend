package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/internal/catalog"
)

// Upstream answers DNS queries.
type Upstream interface {
	Name() string
	Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, error)
	// ZeroIPBlocks says the upstream blocks by answering 0.0.0.0.
	ZeroIPBlocks() bool
}

// The encrypted resolvers come from dns.json in the catalog (design §4.3).
type dnsCatalog struct {
	Presets map[string]struct {
		Name      string   `json:"name"`
		Filtering bool     `json:"filtering,omitempty"` // also blocks known malicious sites
		URLs      []string `json:"urls"`
	} `json:"presets"`
	Auto []string `json:"auto"` // what "auto" chooses from, in order
}

type presetSet struct {
	urls      map[string][]string
	auto      []string
	filtering map[string]bool
}

var presets atomic.Pointer[presetSet]

// requiredPresets are the providers settings offer: a catalog must keep them.
var requiredPresets = []string{"cloudflare", "quad9", "adguard", "alidns", "dnspod"}

func init() {
	if err := LoadCatalog(catalog.Builtin().Files["dns.json"]); err != nil {
		panic("dns: dns.json: " + err.Error())
	}
}

// LoadCatalog checks the resolver presets of a catalog and, when they are
// sound, puts them in use.
func LoadCatalog(data []byte) error {
	var c dnsCatalog
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	s := &presetSet{urls: map[string][]string{}, filtering: map[string]bool{}}
	for k, p := range c.Presets {
		if len(p.URLs) == 0 {
			return fmt.Errorf("preset %q has no resolvers", k)
		}
		for _, raw := range p.URLs {
			if _, err := ParseUpstream(raw); err != nil {
				return fmt.Errorf("preset %q: %w", k, err)
			}
		}
		s.urls[k] = p.URLs
		s.filtering[k] = p.Filtering
	}
	for _, k := range requiredPresets {
		if s.urls[k] == nil {
			return fmt.Errorf("preset %q is missing", k)
		}
	}
	if len(c.Auto) == 0 {
		return errors.New("auto chooses from nothing")
	}
	for _, k := range c.Auto {
		if s.urls[k] == nil {
			return fmt.Errorf("auto: no preset %q", k)
		}
	}
	s.auto = c.Auto
	presets.Store(s)
	return nil
}

// Presets are the resolvers of each provider settings offer.
func Presets() map[string][]string { return presets.Load().urls }

// AutoCandidates are what "auto" chooses from; Filtering ones also block
// known malicious sites, so they win unless clearly slower.
func AutoCandidates() []string { return slices.Clone(presets.Load().auto) }

// Filtering reports a provider that also blocks known malicious sites.
func Filtering(p string) bool { return presets.Load().filtering[p] }

// Measure is how fast u answers: the median of n lookups (each through a
// fresh name, so no cache answers), or an error when it does not answer.
func Measure(ctx context.Context, u Upstream, n int) (time.Duration, error) {
	var times []time.Duration
	var last error
	names := []string{"example.com.", "example.org.", "example.net.", "iana.org.", "wikipedia.org."}
	for i := range n {
		m := new(mdns.Msg)
		m.SetQuestion(names[i%len(names)], mdns.TypeA)
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		start := time.Now()
		r, err := u.Exchange(cctx, m)
		cancel()
		if err == nil && r != nil && r.Rcode != mdns.RcodeServerFailure {
			times = append(times, time.Since(start))
		} else if err != nil {
			last = err
		}
	}
	if len(times) == 0 {
		if last == nil {
			last = errors.New("no answer")
		}
		return 0, last
	}
	slices.Sort(times)
	return times[len(times)/2], nil
}

// Keep says whether to stay with cur rather than switch to pick: a few
// milliseconds are noise, and each switch empties the cache.
func Keep(cur, pick string, lat map[string]time.Duration) bool {
	t, ok := lat[cur]
	if !ok || cur == pick {
		return ok
	}
	if Filtering(pick) && !Filtering(cur) {
		return false // a filtering one has become usable
	}
	b := lat[pick]
	return t <= max(b*3/2, b+30*time.Millisecond)
}

// Pick chooses among measured providers (latency; missing = unreachable):
// the fastest, unless a filtering one is nearly as fast.
func Pick(lat map[string]time.Duration) (string, bool) {
	best, bestT := "", time.Duration(0)
	for _, p := range AutoCandidates() {
		if t, ok := lat[p]; ok && (best == "" || t < bestT) {
			best, bestT = p, t
		}
	}
	if best == "" {
		return "", false
	}
	if Filtering(best) {
		return best, true
	}
	limit := max(bestT*3/2, bestT+60*time.Millisecond)
	for _, p := range AutoCandidates() {
		if t, ok := lat[p]; ok && Filtering(p) && t <= limit {
			return p, true
		}
	}
	return best, true
}

// allowed query parameters of a resolver URL.
var allowedParams = map[string]bool{"bootstrap": true, "name": true, "blocked": true}

// ParseUpstream parses dot://host?bootstrap=IP&name=…&blocked=zeroip,
// doh://host/path?…, or dns://IP[:port] (plain, for the system's resolvers).
func ParseUpstream(raw string) (Upstream, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for k := range q {
		if !allowedParams[k] {
			return nil, fmt.Errorf("%s: unknown parameter %q", raw, k)
		}
	}
	name := q.Get("name")
	if name == "" {
		name = u.Hostname()
	}
	zero := q.Get("blocked") == "zeroip"
	host := u.Hostname()
	boot := q.Get("bootstrap")
	if boot != "" && net.ParseIP(boot) == nil {
		return nil, fmt.Errorf("%s: bootstrap must be an IP address", raw)
	}
	switch u.Scheme {
	case "dot":
		if boot == "" {
			if net.ParseIP(host) == nil {
				return nil, fmt.Errorf("%s: needs bootstrap=<IP>", raw)
			}
			boot = host
		}
		port := u.Port()
		if port == "" {
			port = "853"
		}
		return &dot{name: name, zero: zero, addr: net.JoinHostPort(boot, port),
			client: &mdns.Client{Net: "tcp-tls", Timeout: 4 * time.Second,
				TLSConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}}, nil
	case "doh":
		if boot == "" && net.ParseIP(host) == nil {
			return nil, fmt.Errorf("%s: needs bootstrap=<IP>", raw)
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		dialAddr := net.JoinHostPort(boot, port)
		if boot == "" {
			dialAddr = net.JoinHostPort(host, port)
		}
		d := &net.Dialer{Timeout: 4 * time.Second}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, dialAddr)
			},
			TLSClientConfig:     &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
		}
		ep := url.URL{Scheme: "https", Host: u.Host, Path: u.Path}
		if ep.Path == "" {
			ep.Path = "/dns-query"
		}
		return &doh{name: name, zero: zero, url: ep.String(), client: &http.Client{Transport: tr, Timeout: 5 * time.Second}}, nil
	case "dns":
		addr := u.Host
		if u.Port() == "" {
			addr = net.JoinHostPort(host, "53")
		}
		return &plain{name: name, addr: addr}, nil
	}
	return nil, fmt.Errorf("%s: scheme must be dot, doh or dns", raw)
}

type dot struct {
	name   string
	zero   bool
	addr   string
	client *mdns.Client
}

func (d *dot) Name() string       { return d.name }
func (d *dot) ZeroIPBlocks() bool { return d.zero }
func (d *dot) Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	r, _, err := d.client.ExchangeContext(ctx, m, d.addr)
	return r, err
}

type doh struct {
	name   string
	zero   bool
	url    string
	client *http.Client
}

func (d *doh) Name() string       { return d.name }
func (d *doh) ZeroIPBlocks() bool { return d.zero }
func (d *doh) Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	q := m.Copy()
	q.Id = 0 // RFC 8484: cache friendly
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, err
	}
	r := new(mdns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	r.Id = m.Id
	return r, nil
}

type plain struct {
	name string
	addr string
}

func (p *plain) Name() string       { return p.name }
func (p *plain) ZeroIPBlocks() bool { return false }
func (p *plain) Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, error) {
	c := &mdns.Client{Net: "udp", Timeout: 3 * time.Second}
	r, _, err := c.ExchangeContext(ctx, m, p.addr)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.ExchangeContext(ctx, m, p.addr)
	}
	return r, err
}

// Group tries upstreams in order. A failed one moves behind the healthy ones
// but is still tried; a background probe brings it back.
type Group struct {
	mu     sync.Mutex
	ups    []Upstream
	failed map[Upstream]time.Time
	now    func() time.Time
}

// NewGroup makes a failover group.
func NewGroup(ups []Upstream) *Group {
	return &Group{ups: ups, failed: map[Upstream]time.Time{}, now: time.Now}
}

// ErrNoUpstream means no resolver is configured.
var ErrNoUpstream = errors.New("no DNS resolver configured")

func (g *Group) order() []Upstream {
	g.mu.Lock()
	defer g.mu.Unlock()
	var ok, bad []Upstream
	for _, u := range g.ups {
		if _, f := g.failed[u]; f {
			bad = append(bad, u)
		} else {
			ok = append(ok, u)
		}
	}
	return append(ok, bad...)
}

// Exchange asks the upstreams in order until one answers.
func (g *Group) Exchange(ctx context.Context, m *mdns.Msg) (*mdns.Msg, Upstream, error) {
	ups := g.order()
	if len(ups) == 0 {
		return nil, nil, ErrNoUpstream
	}
	var errs []error
	for _, u := range ups {
		r, err := u.Exchange(ctx, m)
		if err == nil && r != nil && r.Rcode != mdns.RcodeServerFailure {
			g.mu.Lock()
			delete(g.failed, u)
			g.mu.Unlock()
			return r, u, nil
		}
		if err == nil {
			err = errors.New("server failure")
		}
		errs = append(errs, fmt.Errorf("%s: %w", u.Name(), err))
		g.mu.Lock()
		g.failed[u] = g.now()
		g.mu.Unlock()
		if ctx.Err() != nil {
			break
		}
	}
	return nil, nil, errors.Join(errs...)
}

// Probe re-checks failed upstreams.
func (g *Group) Probe(ctx context.Context) {
	g.mu.Lock()
	var bad []Upstream
	for u := range g.failed {
		bad = append(bad, u)
	}
	g.mu.Unlock()
	for _, u := range bad {
		m := new(mdns.Msg)
		m.SetQuestion("example.com.", mdns.TypeA)
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		if r, err := u.Exchange(cctx, m); err == nil && r != nil {
			g.mu.Lock()
			delete(g.failed, u)
			g.mu.Unlock()
		}
		cancel()
	}
}

// Healthy returns the name of the first healthy upstream and whether any
// is healthy.
func (g *Group) Healthy() (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, u := range g.ups {
		if _, f := g.failed[u]; !f {
			return u.Name(), true
		}
	}
	if len(g.ups) > 0 {
		return g.ups[0].Name(), false
	}
	return "", false
}
