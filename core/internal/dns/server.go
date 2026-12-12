package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	mdns "github.com/miekg/dns"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Server is the local DNS server of development mode: it listens on UDP
// and TCP and attributes every query to one app (no process information
// over a socket).
type Server struct {
	Addr     string
	Resolver *Resolver
	App      func() apitypes.App

	mu   sync.Mutex
	udp  *mdns.Server
	tcp  *mdns.Server
	addr string
}

// Start listens and serves in the background.
func (s *Server) Start() error {
	h := mdns.HandlerFunc(func(w mdns.ResponseWriter, m *mdns.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		app := apitypes.App{ID: "system", Name: l10n.T("系统服务"), State: apitypes.Allowed, System: true}
		if s.App != nil {
			app = s.App()
		}
		r := s.Resolver.Resolve(ctx, Query{Msg: m, App: app})
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			size := 512
			if o := m.IsEdns0(); o != nil {
				size = int(o.UDPSize())
			}
			r.Truncate(size)
		}
		w.WriteMsg(r)
	})
	pc, err := net.ListenPacket("udp", s.Addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		return err
	}
	s.mu.Lock()
	s.addr = pc.LocalAddr().String()
	s.udp = &mdns.Server{PacketConn: pc, Handler: h}
	s.tcp = &mdns.Server{Listener: ln, Handler: h}
	udp, tcp := s.udp, s.tcp
	s.mu.Unlock()
	go udp.ActivateAndServe()
	go tcp.ActivateAndServe()
	return nil
}

// ListenAddr is the bound address (useful with port 0).
func (s *Server) ListenAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

// Stop closes the listeners.
func (s *Server) Stop() error {
	s.mu.Lock()
	udp, tcp := s.udp, s.tcp
	s.mu.Unlock()
	var errs []error
	if udp != nil {
		errs = append(errs, udp.Shutdown())
	}
	if tcp != nil {
		errs = append(errs, tcp.Shutdown())
	}
	return errors.Join(errs...)
}

// ResolveRaw answers a raw query from the platform's DNS proxy.
func (r *Resolver) ResolveRaw(ctx context.Context, raw []byte, app apitypes.App) []byte {
	m := new(mdns.Msg)
	if err := m.Unpack(raw); err != nil {
		return nil
	}
	ans := r.Resolve(ctx, Query{Msg: m, App: app})
	out, err := ans.Pack()
	if err != nil {
		return nil
	}
	return out
}
