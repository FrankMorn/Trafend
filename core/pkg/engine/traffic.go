package engine

import (
	"context"
	"os"
	"sync"
	"time"

	"trafend.local/core/internal/netenv"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// trafficState reads what can send traffic elsewhere on this computer:
// the system proxy and the hosts file. Read only, nothing is changed.
type trafficState struct {
	mu        sync.Mutex
	readProxy func() []netenv.Proxy
	hostsPath string
	readFile  func(string) ([]byte, error)
}

// trafficInit fills in the system's readers where tests set none.
func (e *Engine) trafficInit() *trafficState {
	t := &e.traffic
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.readProxy == nil {
		t.readProxy = netenv.ReadProxy
	}
	if t.hostsPath == "" {
		t.hostsPath = netenv.HostsPath()
	}
	if t.readFile == nil {
		t.readFile = os.ReadFile
	}
	return t
}

// proxyTargets are where the system proxy sends traffic, with the app
// listening there when it is this computer.
func (e *Engine) proxyTargets() []netenv.ProxyTarget {
	t := e.trafficInit()
	var out []netenv.ProxyTarget
	for _, p := range t.readProxy() {
		for _, pt := range p.Targets() {
			if pt.Local {
				pt.App, pt.Dead = e.portApp(pt.Port)
			}
			out = append(out, pt)
		}
	}
	return out
}

// portApp is the app waiting for connections on a port of this computer;
// dead when nobody does (unknown where the platform cannot tell).
func (e *Engine) portApp(port uint16) (name string, dead bool) {
	o, ok := e.interceptor().(platform.PortOwner)
	if !ok {
		return "", false
	}
	p := o.ListenerOn(port)
	if p == nil {
		return "", true
	}
	if p.Path == "" || e.apps == nil {
		return "", false
	}
	a, _ := e.apps.Resolve(p)
	return a.Name, false
}

func (e *Engine) hostsEntries() []netenv.HostsEntry {
	t := e.trafficInit()
	b, err := t.readFile(t.hostsPath)
	if err != nil {
		return nil
	}
	return netenv.ParseHosts(b)
}

// trafficFindings: the system proxy and the hosts file, as the behaviour
// analysis's findings. A proxy app that is gone is told only when it is
// still gone a few seconds later (an app restarting is not).
func (e *Engine) trafficFindings(ctx context.Context, alerts string) []apitypes.RiskFinding {
	var out []apitypes.RiskFinding
	add := func(f apitypes.RiskFinding) {
		if f.Level == "info" && alerts == "few" {
			return
		}
		out = append(out, f)
	}
	targets := e.proxyTargets()
	for _, t := range targets {
		if t.Dead {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(5 * time.Second):
			}
			targets = e.proxyTargets()
			break
		}
	}
	for _, t := range targets {
		add(netenv.ProxyFinding(t))
	}
	for _, f := range netenv.HostsFindings(e.hostsEntries()) {
		add(f)
	}
	return out
}

// httpsSignals: the security check saw HTTPS connections opened with a
// certificate not the site's, still open.
func (e *Engine) httpsSignals() []netenv.Signal {
	var out []netenv.Signal
	for _, f := range e.privacyReport().Findings {
		if f.Group == "https" && f.Level == "alert" && !f.Acked {
			out = append(out, netenv.Signal{ID: "privacy:" + f.ID, Kind: "https", Text: f.Title})
		}
	}
	return out
}

// withTraffic adds the proxy and the hosts file to the network for the
// app.
func (e *Engine) withTraffic(env apitypes.NetEnv) apitypes.NetEnv {
	if env.Network == nil {
		return env
	}
	for _, t := range e.proxyTargets() {
		s := t.Addr
		if t.PAC {
			s = l10n.Tf("自动代理脚本 %s", t.Addr)
		}
		if t.App != "" {
			s += " · " + t.App
		}
		if t.Dead {
			s += " · " + l10n.T("程序未运行")
		}
		if env.Proxy == "" {
			env.Proxy = s
		}
	}
	env.Hosts = len(e.hostsEntries())
	return env
}
