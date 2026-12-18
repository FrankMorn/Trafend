package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"time"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/exposure"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// exposureState is the router as last read over UPnP and the exposure
// findings the user called fine. The open ports are read afresh each time.
type exposureState struct {
	mu     sync.Mutex
	router apitypes.RouterInfo
	acks   map[string]bool
	loaded bool
}

// routerStale: the router is read again when the report is asked for
// after this long.
const routerStale = 5 * time.Minute

func (e *Engine) exposureLoad() {
	x := &e.expo
	if x.loaded || e.apps == nil {
		return
	}
	x.loaded = true
	json.Unmarshal([]byte(e.apps.KV("exposureRouter")), &x.router)
	json.Unmarshal([]byte(e.apps.KV("exposureAck")), &x.acks)
	x.router.Running = false
}

// exposureReport is what this computer lets others reach now, with the
// router as last read; a stale or never read router is read again in the
// background (the result comes on TExposure).
func (e *Engine) exposureReport() apitypes.ExposureReport {
	x := &e.expo
	x.mu.Lock()
	e.exposureLoad()
	stale := time.Since(x.router.At) > routerStale
	x.mu.Unlock()
	if stale {
		return e.ScanExposure()
	}
	return e.buildExposure()
}

func (e *Engine) buildExposure() apitypes.ExposureReport {
	socks, ok := e.openPorts()
	x := &e.expo
	x.mu.Lock()
	router, acks := x.router, x.acks
	x.mu.Unlock()
	rep := exposure.Build(time.Now(), socks, router, ok)
	for i, f := range rep.Findings {
		rep.Findings[i].Acked = acks[f.ID]
	}
	return rep
}

// openPorts are the sockets other devices can reach, with their apps and
// whether Trafend stops connections coming in to them. ok is false where
// the platform cannot list them.
func (e *Engine) openPorts() (socks []exposure.Socket, ok bool) {
	l, ok := e.interceptor().(platform.PortLister)
	if !ok || e.apps == nil {
		return nil, false
	}
	for _, s := range l.OpenPorts() {
		a, _ := e.apps.Resolve(s.Proc)
		if a.ID == "" || a.ID == apps.SelfID {
			continue
		}
		if a.ID == apps.SystemID && s.Local.Port() == apps.DeliveryPort {
			if d, ok := e.apps.Get(apps.DeliveryID); ok {
				a = d
			}
		}
		socks = append(socks, exposure.Socket{App: a, Protocol: s.Protocol, Local: s.Local, Blocked: e.blockInbound(s.Proc)})
	}
	return socks, true
}

// ScanExposure reads the router again unless that is under way; the
// report comes on TExposure. Read only: no mapping is added or removed.
func (e *Engine) ScanExposure() apitypes.ExposureReport {
	x := &e.expo
	x.mu.Lock()
	e.exposureLoad()
	if x.router.Running || e.opts.NoNetwork {
		x.mu.Unlock()
		return e.buildExposure()
	}
	x.router.Running = true
	x.mu.Unlock()
	e.tasks.Go("exposure.router", func(ctx context.Context) error {
		e.readRouter(ctx)
		e.bus.Publish(apitypes.TExposure, "done", e.buildExposure())
		return nil
	})
	return e.buildExposure()
}

// readRouter asks the router for its port mappings and keeps the answer.
func (e *Engine) readRouter(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r := exposure.Router(ctx, localAddrs(), 2*time.Second)
	x := &e.expo
	x.mu.Lock()
	x.router = r
	x.mu.Unlock()
	if b, err := json.Marshal(r); err == nil {
		e.apps.SetKV("exposureRouter", string(b))
	}
	e.log.Info("exposure: router", "state", r.State, "mappings", len(r.Mappings), "others", r.Others, "err", r.Error)
}

// localAddrs are this computer's addresses.
func localAddrs() []netip.Addr {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// ackExposure records that the user looked at a finding and it is fine
// (ok=false takes that back).
func (e *Engine) ackExposure(id string, ok bool) apitypes.ExposureReport {
	x := &e.expo
	x.mu.Lock()
	e.exposureLoad()
	if x.acks == nil {
		x.acks = map[string]bool{}
	}
	if ok {
		x.acks[id] = true
	} else {
		delete(x.acks, id)
	}
	b, _ := json.Marshal(x.acks)
	x.mu.Unlock()
	e.apps.SetKV("exposureAck", string(b))
	rep := e.buildExposure()
	e.bus.Publish(apitypes.TExposure, "ack", rep)
	return rep
}

// exposureCall answers the exposure API methods.
func (e *Engine) exposureCall(method string, params json.RawMessage) (any, error) {
	switch method {
	case apitypes.MExposureScan:
		return e.ScanExposure(), nil
	case apitypes.MExposureAck:
		p, err := decode[struct {
			ID string `json:"id"`
			OK bool   `json:"ok"`
		}](params)
		if err != nil {
			return nil, err
		}
		return e.ackExposure(p.ID, p.OK), nil
	}
	return e.exposureReport(), nil
}
