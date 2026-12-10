// Package api serves the local API (design §6): request/response and topic
// subscriptions as JSON frames over a replaceable transport. Development
// mode uses WebSocket on 127.0.0.1 with a random token; macOS uses a Unix
// socket in the App Group container with peer code-signature checks.
package api

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"trafend.local/core/internal/runtime"
	"trafend.local/core/pkg/apitypes"
)

// Backend answers methods and owns the bus.
type Backend interface {
	Handle(ctx context.Context, method string, params json.RawMessage) (any, error)
	Bus() *runtime.Bus
}

// Conn is one client connection of any transport.
type Conn interface {
	Read() (apitypes.Frame, error)
	Write(apitypes.Frame) error
	Close() error
}

// Server dispatches frames of connected clients.
type Server struct {
	Backend Backend
	Log     *slog.Logger
	// Verify checks a Unix-socket peer (code signature); nil allows all.
	Verify func(c net.Conn) error

	mu    sync.Mutex
	conns map[Conn]struct{}
	lns   []io.Closer
}

// NewToken makes a random token for the development transport.
func NewToken() string {
	var b [24]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Serve runs one connection until it closes.
func (s *Server) Serve(ctx context.Context, c Conn) {
	s.mu.Lock()
	if s.conns == nil {
		s.conns = map[Conn]struct{}{}
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	var wmu sync.Mutex
	write := func(f apitypes.Frame) error {
		wmu.Lock()
		defer wmu.Unlock()
		return c.Write(f)
	}
	subs := map[string]func(){}
	var smu sync.Mutex
	defer func() {
		cancel()
		smu.Lock()
		for _, unsub := range subs {
			unsub()
		}
		smu.Unlock()
		c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	for {
		f, err := c.Read()
		if err != nil {
			return
		}
		switch f.Method {
		case apitypes.MSubscribe, apitypes.MUnsubscribe:
			var p struct {
				Topic string `json:"topic"`
			}
			json.Unmarshal(f.Params, &p)
			smu.Lock()
			if f.Method == apitypes.MSubscribe && p.Topic != "" && subs[p.Topic] == nil {
				ch, unsub := s.Backend.Bus().Subscribe(p.Topic, 256)
				subs[p.Topic] = unsub
				go func() {
					for ev := range ch {
						data, err := json.Marshal(ev.Data)
						if err != nil {
							continue
						}
						if write(apitypes.Frame{Topic: ev.Topic, Event: ev.Event, Data: data}) != nil {
							cancel()
							return
						}
					}
				}()
			} else if f.Method == apitypes.MUnsubscribe {
				if unsub := subs[p.Topic]; unsub != nil {
					unsub()
					delete(subs, p.Topic)
				}
			}
			smu.Unlock()
			write(apitypes.Frame{ID: f.ID, Result: json.RawMessage("true")})
		default:
			go func(f apitypes.Frame) {
				res, err := s.call(ctx, f)
				out := apitypes.Frame{ID: f.ID}
				if err != nil {
					var ae *apitypes.Error
					if !errors.As(err, &ae) {
						ae = &apitypes.Error{Code: "internal", Message: err.Error()}
					}
					out.Error = ae
				}
				if res != nil {
					data, merr := json.Marshal(res)
					if merr != nil {
						out.Error = &apitypes.Error{Code: "internal", Message: merr.Error()}
					} else {
						out.Result = data
					}
				}
				write(out)
			}(f)
		}
	}
}

func (s *Server) call(ctx context.Context, f apitypes.Frame) (res any, err error) {
	defer func() {
		if r := recover(); r != nil {
			s.logger().Error("api panic", "method", f.Method, "panic", r)
			err = &apitypes.Error{Code: "internal", Message: "internal error"}
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return s.Backend.Handle(ctx, f.Method, f.Params)
}

// Close closes listeners and connections.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.lns {
		l.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	return nil
}

// ---- WebSocket transport (development mode) ----

type wsConn struct{ c *websocket.Conn }

func (w wsConn) Read() (apitypes.Frame, error) {
	var f apitypes.Frame
	err := w.c.ReadJSON(&f)
	return f, err
}
func (w wsConn) Write(f apitypes.Frame) error {
	w.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return w.c.WriteJSON(f)
}
func (w wsConn) Close() error { return w.c.Close() }

// ServeWS listens on addr (127.0.0.1 only) and accepts clients that
// present token. It returns the bound address.
func (s *Server) ServeWS(ctx context.Context, addr, token string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", errors.New("the development API listens on loopback only")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	up := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" }}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if len(got) > 7 && got[:7] == "Bearer " {
			got = got[7:]
		} else {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		c.SetReadLimit(1 << 20)
		s.Serve(ctx, wsConn{c})
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	s.mu.Lock()
	s.lns = append(s.lns, srv)
	s.mu.Unlock()
	go srv.Serve(ln)
	return ln.Addr().String(), nil
}

// ---- stream transport (Unix socket / named pipe): one JSON frame per line ----

type streamConn struct {
	c   net.Conn
	dec *json.Decoder
	w   *bufio.Writer
}

func (s streamConn) Read() (apitypes.Frame, error) {
	var f apitypes.Frame
	err := s.dec.Decode(&f)
	return f, err
}
func (s streamConn) Write(f apitypes.Frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	s.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	s.w.Write(data)
	s.w.WriteByte('\n')
	return s.w.Flush()
}
func (s streamConn) Close() error { return s.c.Close() }

// NewStreamConn wraps a stream connection (client and server side).
func NewStreamConn(c net.Conn) Conn {
	return streamConn{c: c, dec: json.NewDecoder(bufio.NewReader(c)), w: bufio.NewWriter(c)}
}

// ServeListener accepts stream clients on ln (a Unix socket), checking each
// peer with Verify.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) {
	s.mu.Lock()
	s.lns = append(s.lns, ln)
	s.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if s.Verify != nil {
				if err := s.Verify(c); err != nil {
					s.logger().Warn("api peer rejected", "err", err)
					c.Close()
					continue
				}
			}
			go s.Serve(ctx, NewStreamConn(c))
		}
	}()
}
