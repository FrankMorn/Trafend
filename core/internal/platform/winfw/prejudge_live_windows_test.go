package winfw

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"trafend.local/core/internal/platform"
)

// prejudgeHandler stops the helper program as it starts, until released.
type prejudgeHandler struct {
	wfpLiveHandler
	helper   string
	mu2      sync.Mutex
	decided  bool
	asked    int
	prejudge int
}

func (h *prejudgeHandler) Prejudge(p *platform.Process) bool {
	if !strings.EqualFold(p.Path, h.helper) {
		return false
	}
	h.mu2.Lock()
	defer h.mu2.Unlock()
	h.prejudge++
	return !h.decided
}

func (h *prejudgeHandler) NewFlow(f platform.Flow) platform.Decision {
	if f.Proc != nil && strings.EqualFold(f.Proc.Path, h.helper) {
		h.mu2.Lock()
		defer h.mu2.Unlock()
		h.asked++
		if !h.decided {
			return platform.Drop
		}
	}
	return platform.Allow
}

// TestPrejudgeLive: a program the core would ask about is stopped as it
// starts, before its first connection; its stopped connection asks; once
// released it connects. TRAFEND_WFP_LIVE=1, administrator, and
// TRAFEND_PREJUDGE_HELPER: a program that waits 2 s, connects to
// 1.1.1.1:80 and exits 0 when it could.
func TestPrejudgeLive(t *testing.T) {
	helper := os.Getenv("TRAFEND_PREJUDGE_HELPER")
	if os.Getenv("TRAFEND_WFP_LIVE") != "1" || helper == "" {
		t.Skip("set TRAFEND_WFP_LIVE=1 and TRAFEND_PREJUDGE_HELPER, run as administrator")
	}
	w, err := NewWFP(nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &prejudgeHandler{wfpLiveHandler: wfpLiveHandler{t: t}, helper: helper}
	if err := w.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	time.Sleep(time.Second)

	if err := exec.Command(helper).Run(); err == nil {
		t.Error("the undecided program connected: not stopped as it started")
	}
	time.Sleep(1500 * time.Millisecond)
	h.mu2.Lock()
	t.Logf("prejudged %d, asked %d", h.prejudge, h.asked)
	if h.asked == 0 {
		t.Error("its stopped connection did not ask")
	}
	h.decided = true
	h.mu2.Unlock()
	w.ReleaseApp(helper)
	if err := exec.Command(helper).Run(); err != nil {
		t.Errorf("released, it still cannot connect: %v", err)
	}
}

// TestPrejudgeLoopbackLive: an app stopped as it starts still reaches
// programs on this computer.
func TestPrejudgeLoopbackLive(t *testing.T) {
	if os.Getenv("TRAFEND_WFP_LIVE") != "1" {
		t.Skip("set TRAFEND_WFP_LIVE=1 and run as administrator")
	}
	w, err := NewWFP(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background(), &wfpLiveHandler{t: t}); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	self, _ := os.Executable()
	w.blockApp(w.appID(self))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialTimeout("tcp", l.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("loopback stopped: %v", err)
	}
	c.Close()
	if c, err := net.DialTimeout("tcp", "1.1.1.1:80", 3*time.Second); err == nil {
		c.Close()
		t.Error("the app-wide filter let it out")
	}
}
