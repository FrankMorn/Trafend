// Package client talks to the Trafend core over the local API (design §6).
// The app imports it together with apitypes, so both sides share one set
// of types.
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"trafend.local/core/pkg/apitypes"
)

// Endpoint is how to reach a development-mode core; the core writes it to
// api.json in its data directory.
type Endpoint struct {
	URL   string `json:"url"`
	Token string `json:"token"`
	DNS   string `json:"dns,omitempty"`
	PID   int    `json:"pid,omitempty"`
}

// EndpointFile is the file name in the data directory.
const EndpointFile = "api.json"

// ReadEndpoint reads api.json from dataDir.
func ReadEndpoint(dataDir string) (Endpoint, error) {
	var ep Endpoint
	data, err := os.ReadFile(filepath.Join(dataDir, EndpointFile))
	if err != nil {
		return ep, err
	}
	err = json.Unmarshal(data, &ep)
	return ep, err
}

// transport carries JSON frames: a WebSocket in development mode, a Unix
// socket with one frame per line on macOS.
type transport interface {
	ReadJSON(v any) error
	WriteJSON(v any) error
	SetWriteDeadline(t time.Time) error
	Close() error
}

type streamTransport struct {
	c   net.Conn
	dec *json.Decoder
	w   *bufio.Writer
}

func (s *streamTransport) ReadJSON(v any) error { return s.dec.Decode(v) }
func (s *streamTransport) WriteJSON(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.w.Write(data)
	s.w.WriteByte('\n')
	return s.w.Flush()
}
func (s *streamTransport) SetWriteDeadline(t time.Time) error { return s.c.SetWriteDeadline(t) }
func (s *streamTransport) Close() error                       { return s.c.Close() }

// DialUnix connects to the core's Unix socket (macOS: in the App Group
// container). The core checks our code signature.
func DialUnix(ctx context.Context, path string) (*Client, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	return newClient(&streamTransport{c: c, dec: json.NewDecoder(bufio.NewReader(c)), w: bufio.NewWriter(c)}), nil
}

// Client is a connection to the core. It is safe for concurrent use.
type Client struct {
	ws     transport
	wmu    sync.Mutex
	mu     sync.Mutex
	nextID int64
	calls  map[int64]chan apitypes.Frame
	subs   map[string][]func(apitypes.Frame)
	closed chan struct{}
	err    error
	// OnClose is called once when the connection ends.
	OnClose func(error)
}

// Dial connects to ep.
func Dial(ctx context.Context, ep Endpoint) (*Client, error) {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+ep.Token)
	d := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	ws, _, err := d.DialContext(ctx, ep.URL, h)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(64 << 20)
	return newClient(ws), nil
}

func newClient(t transport) *Client {
	c := &Client{ws: t, calls: map[int64]chan apitypes.Frame{}, subs: map[string][]func(apitypes.Frame){}, closed: make(chan struct{})}
	go c.readLoop()
	return c
}

func (c *Client) readLoop() {
	var err error
	for {
		var f apitypes.Frame
		if err = c.ws.ReadJSON(&f); err != nil {
			break
		}
		if f.Topic != "" {
			c.mu.Lock()
			var fns []func(apitypes.Frame)
			for topic, list := range c.subs {
				if f.Topic == topic || len(f.Topic) > len(topic) && f.Topic[:len(topic)+1] == topic+"/" {
					fns = append(fns, list...)
				}
			}
			c.mu.Unlock()
			for _, fn := range fns {
				fn(f)
			}
			continue
		}
		c.mu.Lock()
		ch := c.calls[f.ID]
		delete(c.calls, f.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- f
		}
	}
	c.mu.Lock()
	c.err = err
	calls := c.calls
	c.calls = map[int64]chan apitypes.Frame{}
	c.mu.Unlock()
	for _, ch := range calls {
		ch <- apitypes.Frame{Error: &apitypes.Error{Code: "closed", Message: "connection closed"}}
	}
	close(c.closed)
	if c.OnClose != nil {
		c.OnClose(err)
	}
}

// Done is closed when the connection ends.
func (c *Client) Done() <-chan struct{} { return c.closed }

// Close closes the connection.
func (c *Client) Close() error { return c.ws.Close() }

// Call invokes method and decodes the result into out (may be nil).
func (c *Client) Call(ctx context.Context, method string, params, out any) error {
	var raw json.RawMessage
	if params != nil {
		data, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = data
	}
	ch := make(chan apitypes.Frame, 1)
	c.mu.Lock()
	select {
	case <-c.closed:
		c.mu.Unlock()
		return errors.New("trafend: connection closed")
	default:
	}
	c.nextID++
	id := c.nextID
	c.calls[id] = ch
	c.mu.Unlock()
	c.wmu.Lock()
	c.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := c.ws.WriteJSON(apitypes.Frame{ID: id, Method: method, Params: raw})
	c.wmu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.calls, id)
		c.mu.Unlock()
		return err
	}
	select {
	case f := <-ch:
		if f.Error != nil {
			if out != nil && len(f.Result) > 0 {
				json.Unmarshal(f.Result, out)
			}
			return f.Error
		}
		if out != nil && len(f.Result) > 0 {
			if err := json.Unmarshal(f.Result, out); err != nil {
				return fmt.Errorf("%s: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.calls, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

// Subscribe calls fn for every event of topic (and its subtopics). Events
// arrive on the connection's reader goroutine: hand them on quickly.
func (c *Client) Subscribe(ctx context.Context, topic string, fn func(event string, data json.RawMessage)) error {
	c.mu.Lock()
	c.subs[topic] = append(c.subs[topic], func(f apitypes.Frame) { fn(f.Event, f.Data) })
	c.mu.Unlock()
	return c.Call(ctx, apitypes.MSubscribe, map[string]string{"topic": topic}, nil)
}
