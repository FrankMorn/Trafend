// Package diagnose answers "why does this not connect, why is the network
// slow": it looks at the link, DNS, the internet, Trafend itself and who
// uses the bandwidth, and says in plain words where the trouble is.
//
// Everything it touches from outside comes through Probes, so the verdict
// can be tested without a network. It only reads and connects out like
// any app would: no ICMP, no scanning, nothing changed.
package diagnose

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Link is a network adapter that is up.
type Link struct {
	Name    string // 以太网, WLAN
	Kind    string // wifi, ethernet, vpn, other
	Gateway string // default gateway, "" when none
	Default bool   // traffic to the internet leaves through it
}

// Adapter is a network adapter in Device Manager with a problem.
type Adapter struct {
	Name    string // its device name: Intel(R) Wi-Fi 6 AX201
	Problem int    // CM_PROB_…: ProblemDisabled, or a driver fault
	VPN     bool   // a VPN's virtual adapter
}

// ProblemDisabled is Device Manager's "disabled" (CM_PROB_DISABLED).
const ProblemDisabled = 22

// Probe is one thing tried: a name looked up, a site fetched, the gateway.
type Probe struct {
	Name    string
	Latency time.Duration
	Err     string // "" when it worked
}

func (p Probe) ok() bool { return p.Err == "" }

// DNSState is what the engine knows about its resolvers.
type DNSState struct {
	Provider  string // name shown, e.g. Cloudflare
	Encrypted bool
	Fallback  bool   // the network's own DNS stands in for the encrypted one
	SelfCheck string // ok, failed, pending: the system's DNS passes Trafend
}

// TrafendState is Trafend's side: is it in the way?
type TrafendState struct {
	Status  apitypes.Status
	Prompts []apitypes.Prompt
	// Blocks are the blocked connections of the last Window, newest first.
	Blocks []apitypes.Connection
	Window time.Duration
	Apps   []apitypes.App
}

// AppRate is an app's current throughput, bytes per second.
type AppRate struct {
	AppID, Name string
	In, Out     int64
}

// Facts is everything gathered; the …Done fields say what is in.
type Facts struct {
	LinksDone  bool
	LinksKnown bool // the platform can list adapters and gateways
	Links      []Link

	GatewayDone bool
	Gateway     Probe // Name is the gateway's address

	AdaptersDone bool
	Adapters     []Adapter // adapters with a problem

	DNSDone  bool
	Resolve  []Probe // names looked up through Trafend
	Upstream Probe   // a query straight to the DNS provider; Name is the provider
	DNS      DNSState

	WebDone   bool
	Web       []Probe // HTTPS sites
	Captive   bool
	PortalURL string

	TrafendDone bool
	Trafend     TrafendState

	RatesDone bool
	Rates     []AppRate
}

// Endpoint is a site fetched to see that the internet works.
type Endpoint struct {
	Host, URL string
	Expect    string // text the page must contain; "" any answer
}

// Endpoints are well known and up nearly always, one of them in China.
var Endpoints = []Endpoint{
	// not msftconnecttest.com: it answers plain HTTP only, over HTTPS it
	// shows Akamai's own certificate
	{"www.microsoft.com", "https://www.microsoft.com/favicon.ico", ""},
	{"www.apple.com", "https://www.apple.com/library/test/success.html", "Success"},
	{"www.baidu.com", "https://www.baidu.com/", ""},
}

// ResolveNames are looked up through Trafend's resolver.
var ResolveNames = []string{"www.baidu.com", "www.microsoft.com", "www.apple.com"}

// Probes reach the world; the engine fills them, tests fake them.
type Probes struct {
	// Links lists adapters that are up; known is false where the
	// platform cannot tell (then the internet decides).
	Links func() (links []Link, known bool)
	// Adapters lists the adapters Device Manager reports a problem with
	// (nil: the platform cannot tell).
	Adapters func() []Adapter
	// Dial connects (to the gateway).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Resolve looks a name up through Trafend's own resolver.
	Resolve func(ctx context.Context, name string) error
	// Upstream asks the DNS provider directly and says which one answered.
	Upstream func(ctx context.Context, name string) (provider string, err error)
	DNS      func() DNSState
	// Fetch gets a page: status and the start of the body.
	Fetch func(ctx context.Context, url string) (int, []byte, error)
	// Portal checks for a captive portal (a Wi‑Fi login page).
	Portal  func(ctx context.Context) (captive bool, url string)
	Trafend func(query string) TrafendState
	// Rates samples current throughput by app (takes about a second).
	Rates func(ctx context.Context) []AppRate
}

// Timeout bounds a whole run.
const Timeout = 10 * time.Second

// Run gathers the facts in parallel and composes the report; progress gets
// a report each time a part comes in.
func Run(ctx context.Context, p Probes, id, query string, progress func(apitypes.DiagnoseReport)) apitypes.DiagnoseReport {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	started := time.Now()
	query = strings.TrimSpace(query)
	var mu sync.Mutex
	var f Facts
	report := func(done bool) apitypes.DiagnoseReport {
		r := Compose(f, query)
		r.ID, r.Started, r.Done = id, started, done
		return r
	}
	update := func(fn func(*Facts)) {
		mu.Lock()
		fn(&f)
		r := report(false)
		mu.Unlock()
		if progress != nil {
			progress(r)
		}
	}
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	run(func() {
		links, known := p.Links()
		update(func(f *Facts) { f.LinksDone, f.LinksKnown, f.Links = true, known, links })
		gw := gatewayOf(links)
		g := Probe{Name: gw, Err: l10n.T("没有默认网关")}
		if gw != "" {
			g = reachGateway(ctx, p.Dial, gw)
		}
		update(func(f *Facts) { f.GatewayDone, f.Gateway = true, g })
	})
	run(func() {
		var as []Adapter
		if p.Adapters != nil {
			as = p.Adapters()
		}
		update(func(f *Facts) { f.AdaptersDone, f.Adapters = true, as })
	})
	run(func() {
		res := make([]Probe, len(ResolveNames))
		var w sync.WaitGroup
		for i, n := range ResolveNames {
			w.Go(func() { res[i] = timed(n, func() error { return p.Resolve(ctx, n) }) })
		}
		var up Probe
		w.Go(func() {
			var name string
			up = timed("", func() error { var err error; name, err = p.Upstream(ctx, ResolveNames[0]); return err })
			up.Name = name
		})
		w.Wait()
		st := p.DNS()
		if up.Name == "" {
			up.Name = st.Provider
		}
		update(func(f *Facts) { f.DNSDone, f.Resolve, f.Upstream, f.DNS = true, res, up, st })
	})
	run(func() {
		web := make([]Probe, len(Endpoints))
		var captive bool
		var portal string
		var w sync.WaitGroup
		for i, ep := range Endpoints {
			w.Go(func() { web[i] = fetch(ctx, p.Fetch, ep) })
		}
		w.Go(func() { captive, portal = p.Portal(ctx) })
		w.Wait()
		update(func(f *Facts) { f.WebDone, f.Web, f.Captive, f.PortalURL = true, web, captive, portal })
	})
	run(func() {
		t := p.Trafend(query)
		update(func(f *Facts) { f.TrafendDone, f.Trafend = true, t })
	})
	run(func() {
		r := p.Rates(ctx)
		update(func(f *Facts) { f.RatesDone, f.Rates = true, r })
	})
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	return report(true)
}

func timed(name string, fn func() error) Probe {
	t := time.Now()
	err := fn()
	p := Probe{Name: name, Latency: time.Since(t)}
	if err != nil {
		p.Err = shortErr(err)
	}
	return p
}

// gatewayOf is the first adapter's gateway, IPv4 first: the router, not
// a VPN's far end.
func gatewayOf(links []Link) string {
	for _, v4 := range []bool{true, false} {
		for _, l := range links {
			if l.Gateway != "" && l.Kind != "vpn" && strings.Contains(l.Gateway, ".") == v4 {
				return l.Gateway
			}
		}
	}
	return ""
}

// reachGateway connects to the router's DNS and web ports. Any answer,
// a refusal included, shows the router is there; only silence does not.
func reachGateway(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), gw string) Probe {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	type res struct {
		d   time.Duration
		err error
	}
	ch := make(chan res, 2)
	start := time.Now()
	for _, port := range []string{"53", "80"} {
		go func() {
			c, err := dial(ctx, "tcp", net.JoinHostPort(gw, port))
			if c != nil {
				c.Close()
			}
			if refused(err) {
				err = nil
			}
			ch <- res{time.Since(start), err}
		}()
	}
	p := Probe{Name: gw}
	for range 2 {
		r := <-ch
		if r.err == nil {
			p.Latency, p.Err = r.d, ""
			cancel() // the other port need not answer
			return p
		}
		p.Err = shortErr(r.err)
	}
	return p
}

// refused: the host answered with a reset, so it is there.
func refused(err error) bool {
	if err == nil {
		return false
	}
	var en syscall.Errno
	if errors.As(err, &en) && (en == syscall.ECONNREFUSED || uintptr(en) == 10061) { // WSAECONNREFUSED
		return true
	}
	return strings.Contains(err.Error(), "refused")
}

func fetch(ctx context.Context, get func(context.Context, string) (int, []byte, error), ep Endpoint) Probe {
	return timed(ep.Host, func() error {
		code, body, err := get(ctx, ep.URL)
		switch {
		case err != nil:
			return err
		case code >= 300 && code < 400 && ep.Expect != "":
			return errRedirected
		case code >= 400:
			return errors.New("HTTP " + strconv.Itoa(code))
		case ep.Expect != "" && !strings.Contains(string(body), ep.Expect):
			return errRewritten
		}
		return nil
	})
}

var (
	errRedirected error = msgError(l10n.N("被转到了别的页面"))
	errRewritten  error = msgError(l10n.N("内容被改写了"))
)

// msgError is an error whose message is a Chinese text, said in the
// language in use when the error is read (the errors are made before the
// language is known).
type msgError string

func (e msgError) Error() string { return l10n.T(string(e)) }

// shortErr is an error as one short phrase, in the language in use, where
// it is a common one.
func shortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return l10n.T("超时")
	case strings.Contains(s, "no such host"):
		return l10n.T("找不到这个域名")
	case refused(err):
		return l10n.T("连接被拒绝")
	case strings.Contains(s, "certificate"):
		return l10n.T("证书不对")
	case strings.Contains(s, "unreachable"):
		return l10n.T("网络不可达")
	case strings.Contains(s, "reset"):
		return l10n.T("连接被重置")
	}
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return s
}
