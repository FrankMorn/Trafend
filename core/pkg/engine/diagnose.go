package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/diagnose"
	"trafend.local/core/internal/dns"
	"trafend.local/core/internal/netenv"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Network diagnosis (网络诊断): the engine lends the diagnosis its
// resolver, its state and its log; partial reports go out on TDiagnose.

// diagApp is who asks Trafend's resolver during a diagnosis.
var diagApp = apitypes.App{ID: apps.SelfID, Name: "Trafend", State: apitypes.Allowed, System: true}

var errOffline error = msgError(l10n.N("测试模式不联网"))

// msgError is an error whose message is a Chinese text, said in the
// language in use when the error is read (the error is made before the
// language is known).
type msgError string

func (e msgError) Error() string { return l10n.T(string(e)) }

// Diagnose runs the network diagnosis; app (an ID) narrows it to one app.
func (e *Engine) Diagnose(ctx context.Context, id, query string) apitypes.DiagnoseReport {
	if id == "" {
		var b [6]byte
		rand.Read(b[:])
		id = hex.EncodeToString(b[:])
	}
	return diagnose.Run(ctx, e.diagProbes(), id, query, func(r apitypes.DiagnoseReport) {
		e.bus.Publish(apitypes.TDiagnose, "progress", r)
	})
}

func (e *Engine) diagProbes() diagnose.Probes {
	p := diagnose.Probes{
		Links:    diagnose.Links,
		Adapters: diagnose.Adapters,
		Dial:     (&net.Dialer{}).DialContext,
		Resolve:  e.diagResolve,
		Upstream: e.diagUpstream,
		DNS: func() diagnose.DNSState {
			s := e.dnsSummary()
			return diagnose.DNSState{Provider: s.Provider, Encrypted: s.Encrypted, Fallback: s.Fallback, SelfCheck: s.SelfCheck}
		},
		Fetch: diagFetch,
		Portal: func(ctx context.Context) (bool, string) {
			e.checkPortal(ctx) // also lets a login page through, as on a network change
			pt := e.portal.Last()
			switch {
			case len(pt.Domains) > 0:
				return pt.Captive, "http://" + pt.Domains[0] + "/"
			case pt.Captive:
				return true, netenv.CheckURL
			}
			return false, ""
		},
		Trafend: e.diagTrafend,
		Rates:   e.diagRates,
	}
	if e.opts.NoNetwork {
		p.Links = func() ([]diagnose.Link, bool) { return nil, false }
		p.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errOffline }
		if e.opts.Upstreams == nil {
			p.Upstream = func(context.Context, string) (string, error) { return "", errOffline }
		}
		p.Fetch = func(context.Context, string) (int, []byte, error) { return 0, nil, errOffline }
		p.Portal = func(context.Context) (bool, string) { return false, "" }
	}
	return p
}

// diagResolve looks a name up the way apps do, through Trafend's resolver.
func (e *Engine) diagResolve(ctx context.Context, name string) error {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ans := e.resolver.Resolve(ctx, dns.Query{Msg: m, App: diagApp})
	if ans.Rcode != mdns.RcodeSuccess {
		return errors.New(mdns.RcodeToString[ans.Rcode])
	}
	for _, rr := range ans.Answer {
		if a, ok := rr.(*mdns.A); ok {
			if a.A.IsUnspecified() {
				return errors.New(l10n.T("被拦截"))
			}
			return nil
		}
	}
	return errors.New(l10n.T("没有结果"))
}

// diagUpstream asks the DNS provider directly, past the cache.
func (e *Engine) diagUpstream(ctx context.Context, name string) (string, error) {
	m := new(mdns.Msg)
	m.SetQuestion(mdns.Fqdn(name), mdns.TypeA)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, up, err := e.upstreams().Exchange(ctx, m)
	if err != nil {
		return "", err
	}
	return up.Name(), nil
}

// diagFetch gets a page directly (no proxy), without following redirects:
// a login page answers with one.
func diagFetch(ctx context.Context, url string) (int, []byte, error) {
	c := &http.Client{Timeout: 6 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 5 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	return resp.StatusCode, body, nil
}

// diagTrafend is Trafend's side: status, open questions, recent blocks
// (the last 2 minutes; 30 when asked about one app or site).
func (e *Engine) diagTrafend(query string) diagnose.TrafendState {
	t := diagnose.TrafendState{Status: e.Status(), Prompts: e.prompts.List(), Apps: e.apps.List(), Window: 2 * time.Minute}
	if query != "" {
		t.Window = 30 * time.Minute
	}
	// today only: at a minute past midnight the window is shorter
	page, err := e.netlog.Query(apitypes.LogQuery{Filter: "blocked", AppID: query, Limit: 500})
	if err != nil {
		e.log.Warn("diagnose: log", "err", err)
		return t
	}
	since := time.Now().Add(-t.Window)
	for _, c := range page.Items {
		if c.Start.Before(since) {
			break // newest first
		}
		t.Blocks = append(t.Blocks, c)
	}
	return t
}

// diagRates is each app's throughput over one second, from the bytes of
// its open connections.
func (e *Engine) diagRates(ctx context.Context) []diagnose.AppRate {
	before := map[int64]apitypes.Connection{}
	for _, c := range e.netlog.Active() {
		before[c.ID] = c
	}
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(time.Second):
	}
	at := map[string]int{} // app → index in out
	var out []diagnose.AppRate
	for _, c := range e.netlog.Active() {
		b := before[c.ID] // opened during the second: all of it counts
		in, up := max(0, c.BytesIn-b.BytesIn), max(0, c.BytesOut-b.BytesOut)
		if in+up == 0 {
			continue
		}
		i, ok := at[c.AppID]
		if !ok {
			i = len(out)
			at[c.AppID] = i
			out = append(out, diagnose.AppRate{AppID: c.AppID, Name: c.AppName})
		}
		out[i].In += in
		out[i].Out += up
	}
	return out
}
