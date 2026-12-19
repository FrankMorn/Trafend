package engine

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"trafend.local/core/internal/config"
	"trafend.local/core/internal/netenv"
	"trafend.local/core/pkg/apitypes"
)

// netState is the network watch: the networks this computer has been on
// (saved), the current one, and whether it is public.
type netState struct {
	mu     sync.Mutex
	book   *netenv.Book
	env    apitypes.NetEnv // last published
	saved  time.Time
	public atomic.Bool // the current network counts as 公共
	read   func() (netenv.Snapshot, error)
}

const netPoll = 20 * time.Second

// startNetEnv reads the network every 20 seconds and at once when it
// changes. Only the system's own tables are read; nothing is sent.
func (e *Engine) startNetEnv() {
	n := &e.net
	n.mu.Lock()
	n.book = netenv.LoadBook([]byte(e.apps.KV("netenv")))
	if n.read == nil {
		n.read = netenv.Read
	}
	n.mu.Unlock()
	e.tasks.Every("netenv.read", netPoll, e.readNetwork)
	e.tasks.Go("netenv.read.first", func(ctx context.Context) error {
		e.readNetwork(ctx)
		return nil
	})
}

// readNetwork takes a new read and tells what changed: the app of the
// network or its devices, the behaviour analysis of something to report.
func (e *Engine) readNetwork(context.Context) {
	n := &e.net
	if n.book == nil {
		return
	}
	s, err := n.read()
	if err != nil {
		e.log.Debug("netenv: read", "err", err)
	}
	now := time.Now()
	n.mu.Lock()
	save, alert := n.book.Observe(s, now)
	e.netPublicLocked()
	env := e.withTraffic(n.book.Env(now, e.netTight()))
	var data []byte
	if save || now.Sub(n.saved) > 5*time.Minute {
		data, n.saved = n.book.Save(), now
	}
	changed := !reflect.DeepEqual(env, n.env)
	n.env = env
	n.mu.Unlock()
	if data != nil {
		e.apps.SetKV("netenv", string(data))
	}
	if changed {
		e.bus.Publish(apitypes.TNetEnv, "update", env)
	}
	if alert {
		e.log.Info("netenv: something to report")
		e.kickRisk()
	}
}

// kickRisk asks the behaviour analysis to run now.
func (e *Engine) kickRisk() {
	if e.risk.kick == nil {
		return
	}
	select {
	case e.risk.kick <- struct{}{}:
	default:
	}
}

func (e *Engine) netPublicLocked() {
	p := e.net.book.Current()
	e.net.public.Store(p != nil && p.EffectiveType() == netenv.Public)
}

// netTight: connections coming in are blocked because the current
// network is public and the user keeps the setting on (cheap: asked for
// every program that listens, every couple of seconds).
func (e *Engine) netTight() bool {
	return e.net.public.Load() && e.cfg.Bool(config.NetPublicTighten, nil)
}

// netEnv is the current network for the app.
func (e *Engine) netEnv() apitypes.NetEnv {
	n := &e.net
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.book == nil {
		return apitypes.NetEnv{}
	}
	n.env = e.withTraffic(n.book.Env(time.Now(), e.netTight()))
	return n.env
}

// setNetType records what the user calls a network: 家庭, 公司 or 公共.
func (e *Engine) setNetType(id, typ string) (apitypes.NetEnv, error) {
	n := &e.net
	n.mu.Lock()
	if n.book == nil {
		n.mu.Unlock()
		return apitypes.NetEnv{}, apiError("unavailable", "network watch not running")
	}
	if err := n.book.SetType(id, typ); err != nil {
		n.mu.Unlock()
		return apitypes.NetEnv{}, apiError("bad_params", "%v", err)
	}
	e.netPublicLocked()
	env := e.withTraffic(n.book.Env(time.Now(), e.netTight()))
	n.env = env
	data := n.book.Save()
	n.saved = time.Now()
	n.mu.Unlock()
	e.apps.SetKV("netenv", string(data))
	e.bus.Publish(apitypes.TNetEnv, "update", env)
	e.kickRisk() // device findings are muted on public networks
	return env, nil
}

// netFindings are the network watch's findings for the behaviour
// analysis's report.
func (e *Engine) netFindings(alerts string) []apitypes.RiskFinding {
	n := &e.net
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.book == nil {
		return nil
	}
	encrypted := e.cfg.String(config.DNSProvider, nil) != "system"
	return n.book.Findings(time.Now(), encrypted, alerts)
}

// handleNetEnv answers the network methods.
func (e *Engine) handleNetEnv(method string, params []byte) (any, error) {
	if method == apitypes.MNetEnvSetType {
		p, err := decode[struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.setNetType(p.ID, p.Type)
	}
	return e.netEnv(), nil
}
