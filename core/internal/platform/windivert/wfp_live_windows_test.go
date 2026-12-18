package windivert

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"trafend.local/core/internal/platform"
)

// wfpLiveHandler records flows and drops those to one address.
type wfpLiveHandler struct {
	t      *testing.T
	target netip.Addr
	mu     sync.Mutex
	seen   []platform.Flow
	closed int
}

func (h *wfpLiveHandler) NewFlow(f platform.Flow) platform.Decision {
	h.mu.Lock()
	h.seen = append(h.seen, f)
	h.mu.Unlock()
	path := ""
	if f.Proc != nil {
		path = f.Proc.Path
	}
	h.t.Logf("flow %d %s in=%v %v → %v %s", f.ID, f.Protocol, f.Inbound, f.Local, f.Remote, path)
	if f.Remote.Addr() == h.target {
		return platform.Drop
	}
	return platform.Allow
}
func (h *wfpLiveHandler) FlowStats(uint64, int64, int64)            {}
func (h *wfpLiveHandler) FlowClosed(uint64)                         { h.mu.Lock(); h.closed++; h.mu.Unlock() }
func (h *wfpLiveHandler) DNSQuery([]byte, *platform.Process) []byte { return nil }

// TestWFPLive runs against the real filtering engine: as administrator,
// with TRAFEND_WFP_LIVE=1. It sees curl's connections, and blocks curl
// from reaching 1.0.0.1 after the first try.
func TestWFPLive(t *testing.T) {
	if os.Getenv("TRAFEND_WFP_LIVE") != "1" {
		t.Skip("set TRAFEND_WFP_LIVE=1 and run as administrator")
	}
	w, err := NewWFP(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &wfpLiveHandler{t: t, target: netip.MustParseAddr("1.0.0.1")}
	if err := w.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	curl := func(host string) error {
		return exec.Command("curl.exe", "-s", "-o", "NUL", "--max-time", "4", "http://"+host+"/").Run()
	}
	if err := curl("1.1.1.1"); err != nil {
		t.Errorf("curl 1.1.1.1 (allowed): %v", err)
	}
	curl("1.0.0.1")             // the first try reaches the core, which drops it
	time.Sleep(4 * time.Second) // ETW reports within a second or two
	if err := curl("1.0.0.1"); err == nil {
		t.Errorf("curl 1.0.0.1 got through after the core dropped it")
	}
	// our own process's connection is seen and marked Self
	if c, err := net.DialTimeout("tcp", "1.1.1.1:80", 4*time.Second); err == nil {
		c.Close()
	}
	time.Sleep(2 * time.Second)

	h.mu.Lock()
	defer h.mu.Unlock()
	var curlSeen, selfSeen bool
	for _, f := range h.seen {
		if f.Remote.Addr() == netip.MustParseAddr("1.1.1.1") && f.Proc != nil && !f.Self {
			curlSeen = true
		}
		if f.Self {
			selfSeen = true
		}
	}
	if !curlSeen {
		t.Error("curl's connection to 1.1.1.1 was not reported with its process")
	}
	if !selfSeen {
		t.Error("the test's own connection was not marked Self")
	}
	t.Logf("%d flows, %d closed, %d raw events", len(h.seen), h.closed, w.raw.Load())
}
