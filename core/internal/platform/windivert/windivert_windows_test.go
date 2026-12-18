//go:build windows

package windivert

import (
	"log/slog"
	"net"
	"net/netip"
	"os"
	"time"

	"context"
	"errors"
	dnsmsg "github.com/miekg/dns"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"trafend.local/core/internal/platform"
)

var resources, _ = filepath.Abs("../../../../app/resources/windows-amd64")

type nopHandler struct{}

func (nopHandler) NewFlow(platform.Flow) platform.Decision   { return platform.Allow }
func (nopHandler) FlowStats(uint64, int64, int64)            {}
func (nopHandler) FlowClosed(uint64)                         {}
func (nopHandler) DNSQuery([]byte, *platform.Process) []byte { return nil }

func TestLoadAndAdmin(t *testing.T) {
	w, err := New(resources, nil)
	if errors.Is(err, ErrFilesMissing) {
		t.Skip("the package no longer carries WinDivert")
	}
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("elevated: see TestLive")
	}
	if err := w.Start(context.Background(), nopHandler{}); !errors.Is(err, ErrNeedAdmin) {
		t.Fatalf("want ErrNeedAdmin, got %v", err)
	}
}

func TestProcessInfo(t *testing.T) {
	var c procCache
	p := c.get(uint32(windows.GetCurrentProcessId()))
	if p == nil || p.Path == "" || p.StartTime == 0 {
		t.Fatalf("self: %+v", p)
	}
	if snapshotName(windows.GetCurrentProcessId()) == "" {
		t.Fatal("snapshot name of self")
	}
	// a dual-stack listener is found for IPv4 lookups too
	ln, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	if got := ownerFromTables(protoTCP, port, false); got != windows.GetCurrentProcessId() {
		t.Fatalf("dual-stack owner: %d", got)
	}
	if c.get(4).Name != "System" {
		t.Fatal("pid 4")
	}
	// explorer: a system file with version info
	name, _, company := versionInfo(filepath.Join(windowsDir(), "explorer.exe"))
	if name == "" || company == "" {
		t.Fatalf("explorer version info: %q %q", name, company)
	}
}

func windowsDir() string {
	d, _ := windows.GetWindowsDirectory()
	return d
}

// liveHandler: connections to port 81 are blocked, to port 82 paused, the
// rest allowed; trafend-live-test.example.com resolves to 10.11.12.13.
type liveHandler struct {
	w      *Interceptor
	paused chan uint64
	flows  chan platform.Flow
}

func (h *liveHandler) NewFlow(f platform.Flow) platform.Decision {
	select {
	case h.flows <- f:
	default:
	}
	switch f.Remote.Port() {
	case 81:
		return platform.Drop
	case 82:
		h.paused <- f.ID
		return platform.Pause
	}
	return platform.Allow
}
func (h *liveHandler) FlowStats(uint64, int64, int64) {}
func (h *liveHandler) FlowClosed(uint64)              {}
func (h *liveHandler) DNSQuery(raw []byte, p *platform.Process) []byte {
	var m dnsmsg.Msg
	if m.Unpack(raw) != nil || len(m.Question) != 1 {
		return nil
	}
	if m.Question[0].Name != "trafend-live-test.example.com." {
		return nil // not ours: drop (the test only asks for its own name)
	}
	r := new(dnsmsg.Msg)
	r.SetReply(&m)
	if m.Question[0].Qtype == dnsmsg.TypeA {
		r.Answer = []dnsmsg.RR{&dnsmsg.A{Hdr: dnsmsg.RR_Header{Name: m.Question[0].Name, Rrtype: dnsmsg.TypeA, Class: dnsmsg.ClassINET, Ttl: 5}, A: net.IPv4(10, 11, 12, 13)}}
	}
	out, _ := r.Pack()
	return out
}

// TestLive needs administrator rights and the network:
//
//	TRAFEND_LIVE=1 go test -run TestLive -v ./internal/platform/windivert/
func TestLive(t *testing.T) {
	if os.Getenv("TRAFEND_LIVE") == "" || !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("set TRAFEND_LIVE=1 and run as administrator")
	}
	w, err := New(resources, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := &liveHandler{w: w, paused: make(chan uint64, 4), flows: make(chan platform.Flow, 64)}
	if err := w.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	time.Sleep(300 * time.Millisecond)
	const host = "1.1.1.1"

	// allowed (port 80): connects, and the flow names this process
	c, err := net.DialTimeout("tcp", host+":80", 5*time.Second)
	if err != nil {
		t.Fatalf("allowed connection failed: %v", err)
	}
	c.Close()
	found := false
	for len(h.flows) > 0 {
		f := <-h.flows
		if f.Remote.Port() == 80 && f.Proc != nil && f.Proc.PID == os.Getpid() && f.Self {
			found = true
		}
	}
	if !found {
		t.Error("the flow did not carry this process")
	}

	// blocked (port 81): fails at once with a reset
	start := time.Now()
	if c, err := net.DialTimeout("tcp", host+":81", 10*time.Second); err == nil {
		c.Close()
		t.Error("blocked connection succeeded")
	} else if time.Since(start) > 3*time.Second {
		t.Errorf("blocked connection took %v: no reset? (%v)", time.Since(start), err)
	}

	// paused (port 82): waits until resumed (1.1.1.1 does not listen on 82,
	// so "allowed" ends in a timeout or refusal from the far side, after
	// the pause)
	go func() {
		id := <-h.paused
		time.Sleep(2 * time.Second)
		w.Resume(id, platform.Drop)
	}()
	start = time.Now()
	if c, err := net.DialTimeout("tcp", host+":82", 10*time.Second); err == nil {
		c.Close()
	}
	if d := time.Since(start); d < 1500*time.Millisecond || d > 6*time.Second {
		t.Errorf("paused connection finished after %v, want about 2 s", d)
	}

	// DNS: the system resolver gets our answer
	addrs, err := net.DefaultResolver.LookupHost(context.Background(), "trafend-live-test.example.com")
	if err != nil || len(addrs) == 0 || addrs[0] != "10.11.12.13" {
		t.Errorf("DNS through Trafend: %v %v", addrs, err)
	}
}

func TestIPLen(t *testing.T) {
	v4 := buildIP(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), protoUDP, make([]byte, 8+5))
	if ipLen(v4) != len(v4) {
		t.Fatalf("v4: %d != %d", ipLen(v4), len(v4))
	}
	v6 := buildIP(netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"), protoUDP, make([]byte, 8+5))
	if ipLen(v6) != len(v6) {
		t.Fatalf("v6: %d != %d", ipLen(v6), len(v6))
	}
	if ipLen(nil) != 0 || ipLen([]byte{0x50}) != 0 {
		t.Fatal("garbage")
	}
}

func TestWatchdogFailsOpen(t *testing.T) {
	w := &Interceptor{Log: slog.Default(), calls: map[uint64]time.Time{}, flows: map[tuple]*flow{}}
	if w.Problem() != "" {
		t.Fatal("problem before anything happened")
	}
	old := stuckAfter
	stuckAfter = 0
	defer func() { stuckAfter = old }()
	done := make(chan struct{})
	called := make(chan struct{}, 1)
	w.OnFailOpen = func() { called <- struct{}{} }
	w.net = &handle{d: &dll{shutdown: windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")}}
	go w.call(func() { <-done })
	time.Sleep(20 * time.Millisecond)
	w.mu.Lock()
	n := len(w.calls)
	w.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d calls tracked", n)
	}
	w.failOpen()
	close(done)
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("OnFailOpen not called")
	}
	if w.Problem() == "" {
		t.Fatal("no problem reported after failing open")
	}
}

func TestSigner(t *testing.T) {
	if s := signerOf(filepath.Join(resources, "WinDivert.dll")); s != "" {
		t.Logf("WinDivert.dll signer %q (the official DLL is unsigned)", s)
	}
	// a signed program installed on most machines
	for _, p := range []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
	} {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		s := signerOf(p)
		if s == "" {
			t.Fatalf("%s: no signer", p)
		}
		t.Logf("%s → %q, root %s", filepath.Base(p), s, installRoot(p, s))
		if signerOf(p) != s {
			t.Fatal("cache changed the answer")
		}
	}
	// an unsigned file
	f := filepath.Join(t.TempDir(), "x.exe")
	os.WriteFile(f, []byte("MZ not a program"), 0o644)
	if s := signerOf(f); s != "" {
		t.Fatalf("unsigned file signed by %q", s)
	}
}

func TestInstallRoot(t *testing.T) {
	cases := []struct{ path, signer, want string }{
		{`C:\Program Files\Google\Chrome\Application\140.0.1\chrome.exe`, "Google LLC", "c:/program files/google/chrome"},
		{`C:\Program Files (x86)\Google\Chrome Remote Desktop\157.0.8103.41\remoting_network.exe`, "Google LLC", "c:/program files (x86)/google/chrome remote desktop"},
		{`C:\Program Files\Tailscale\tailscaled.exe`, "Tailscale Inc.", "c:/program files/tailscale"},
		{`C:\Users\a b\AppData\Local\Lark\app\aha_doctor\aha_doctor.exe`, "Beijing Feishu Technology", "c:/users/a b/appdata/local/lark"},
		{`C:\Users\a\AppData\Local\Lark\app\Lark.exe`, "Beijing Feishu Technology", "c:/users/a/appdata/local/lark"},
		{`C:\Users\a\AppData\Local\Programs\orca\Orca.exe`, "x", "c:/users/a/appdata/local/programs/orca"},
		{`C:\Users\a\AppData\Local\Discord\app-1.0.9\Discord.exe`, "Discord Inc.", "c:/users/a/appdata/local/discord"},
		{`D:\Games\Foo\bin\foo.exe`, "Foo", "d:/games/foo/bin"},
		{`C:\Program Files\app.exe`, "x", "c:/program files"},
	}
	for _, c := range cases {
		if got := installRoot(c.path, c.signer); got != c.want {
			t.Errorf("%s: %q, want %q", c.path, got, c.want)
		}
	}
}
