//go:build darwin && cgo

// Package main is the C bridge of the Go core, built as a c-archive and
// linked into the macOS system extension (design §5.2):
//
//	go build -buildmode=c-archive -o libtrafend.a ./bridge
//
// Only this package uses cgo. Swift calls the exported functions; the core
// calls back into Swift through function pointers registered with
// TrafendSetCallbacks. Process information crosses as JSON, which keeps the
// ABI to a handful of functions.
//
// Built and run on macOS 15+ (see macos/README.md for what was verified).
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/libbsm.h>

typedef void (*trafend_verdict_fn)(uint64_t flow_id, int decision);
typedef int  (*trafend_verify_fn)(const void *audit_token, int len);

typedef char *(*trafend_describe_fn)(int pid);
static char *trafend_call_describe(trafend_describe_fn f, int pid) { return f ? f(pid) : NULL; }

static void trafend_call_verdict(trafend_verdict_fn f, uint64_t id, int d) { if (f) f(id, d); }
static int  trafend_call_verify(trafend_verify_fn f, const void *tok, int len) { return f ? f(tok, len) : 1; }

// trafend_peer_token reads the audit token of a Unix socket peer.
static int trafend_peer_token(int fd, audit_token_t *tok) {
	socklen_t len = sizeof(*tok);
	return getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, tok, &len);
}
*/
import "C"

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/platform/darwinports"
	"trafend.local/core/internal/platform/darwinproc"
	"trafend.local/core/internal/platform/proctree"
	"trafend.local/core/pkg/engine"
)

func main() {} // required by c-archive

var (
	mu       sync.Mutex
	eng      *engine.Engine
	icpt     = &bridgeInterceptor{}
	verdictF C.trafend_verdict_fn
	verifyF  C.trafend_verify_fn
	closeAPI func() error

	describeF C.trafend_describe_fn
	// tree finds the coding agent behind a process and the toolchain
	// that built it, walking its ancestors.
	tree = &proctree.Tree{OS: darwinproc.OS{Describer: describe}}
)

// describe asks Swift for a process as it reports one for a flow (path and
// code signature), so a toolchain found as a parent is the same app.
func describe(pid int) *platform.Process {
	mu.Lock()
	f := describeF
	mu.Unlock()
	cs := C.trafend_call_describe(f, C.int(pid))
	if cs == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(cs))
	var p platform.Process
	if json.Unmarshal([]byte(C.GoString(cs)), &p) != nil {
		return nil
	}
	return &p
}

// TrafendSetDescribe registers Swift's describe: a process as JSON, by PID,
// in memory the core frees (malloc); NULL when it is gone.
//
//export TrafendSetDescribe
func TrafendSetDescribe(f C.trafend_describe_fn) {
	mu.Lock()
	describeF = f
	mu.Unlock()
}

// bridgeInterceptor forwards resumes and updates to Swift.
type bridgeInterceptor struct{ h platform.Handler }

func (b *bridgeInterceptor) Capabilities() platform.Capabilities {
	// CanRetroDrop stays false until M0 V5 shows data verdicts are cheap
	// enough to keep on every allowed flow.
	return platform.Capabilities{Name: "macos", CanPause: true, CanRetroDrop: false, PeriodicStat: true, DNS: true}
}
func (b *bridgeInterceptor) Start(_ context.Context, h platform.Handler) error { b.h = h; return nil }
func (b *bridgeInterceptor) Stop() error                                       { return nil }
func (b *bridgeInterceptor) Resume(id uint64, d platform.Decision) {
	mu.Lock()
	f := verdictF
	mu.Unlock()
	C.trafend_call_verdict(f, C.uint64_t(id), C.int(d))
}

// Update is never called while CanRetroDrop is false. It must not reach
// Swift's resume: a flow that was not paused cannot be resumed.
func (b *bridgeInterceptor) Update(uint64, platform.Decision) {}

// ports lists the sockets waiting for connections (lsof, as root: every
// process's).
var ports = &darwinports.Lister{}

// procs are the processes of the sockets last listed, by PID (describing
// one asks Swift for its signature): renewed with each list.
var procs struct {
	sync.Mutex
	at time.Time
	m  map[int]*platform.Process
}

// sockProc is the process of a listed socket; nil when it is gone.
func sockProc(pid int, at time.Time) *platform.Process {
	procs.Lock()
	if !procs.at.Equal(at) {
		procs.at, procs.m = at, map[int]*platform.Process{}
	}
	p, ok := procs.m[pid]
	procs.Unlock()
	if ok {
		return p
	}
	p = describe(pid)
	if p != nil && p.Path == "" {
		p = nil
	}
	procs.Lock()
	if procs.at.Equal(at) {
		procs.m[pid] = p
	}
	procs.Unlock()
	return p
}

// listening are the sockets keep says, with their processes; IPv4 and
// IPv6 sockets on one address count once per protocol. Trafend's own are
// left out.
func listening(keep func(darwinports.Socket) bool) []platform.Listening {
	socks, at := ports.Sockets()
	self := os.Getpid()
	seen := map[string]bool{}
	var out []platform.Listening
	for _, s := range socks {
		k := s.Protocol + " " + s.Local.String()
		if s.PID == self || seen[k] || !keep(s) {
			continue
		}
		seen[k] = true
		if p := sockProc(s.PID, at); p != nil {
			out = append(out, platform.Listening{Proc: p, Local: s.Local, Protocol: s.Protocol})
		}
	}
	return out
}

// OpenPorts lists what other devices can reach on this Mac: TCP sockets
// listening and bound UDP sockets, the system's own (AirPlay, file
// sharing, launchd's for Remote Login) included; loopback-only ones left
// out (platform.PortLister).
func (b *bridgeInterceptor) OpenPorts() []platform.Listening {
	return listening(func(s darwinports.Socket) bool { return !s.Loopback() })
}

// Listening lists the programs waiting for TCP connections from other
// devices (platform.ListenerLister). launchd, which holds the sockets of
// the services it starts on demand, is left out, as Windows leaves out
// its kernel.
func (b *bridgeInterceptor) Listening() []platform.Listening {
	return listening(func(s darwinports.Socket) bool { return s.Protocol == "tcp" && !s.Loopback() && s.PID > 1 })
}

// ListenerOn is the process waiting for TCP connections on port, on any
// address (loopback included), or nil (platform.PortOwner).
func (b *bridgeInterceptor) ListenerOn(port uint16) *platform.Process {
	socks, at := ports.Sockets()
	for _, s := range socks {
		if s.Protocol == "tcp" && s.Local.Port() == port {
			if p := sockProc(s.PID, at); p != nil {
				return p
			}
			return &platform.Process{PID: s.PID} // someone listens, unnamed
		}
	}
	return nil
}

// TrafendSetCallbacks registers Swift's callbacks: verdict resumes a paused
// flow; verify checks an API client's code signature by audit token.
//
//export TrafendSetCallbacks
func TrafendSetCallbacks(verdict C.trafend_verdict_fn, verify C.trafend_verify_fn) {
	mu.Lock()
	verdictF, verifyF = verdict, verify
	mu.Unlock()
}

// TrafendStart starts the core with its data directory and the API socket
// path (in the App Group container). It returns 0 on success.
//
//export TrafendStart
func TrafendStart(dataDir, socketPath *C.char) C.int {
	mu.Lock()
	defer mu.Unlock()
	if eng != nil {
		return 0
	}
	dir := C.GoString(dataDir)
	private := engine.PrivateDir(dir)
	logger := openLog(dir)
	slog.SetDefault(logger)
	if private != nil {
		slog.Warn("could not close the data folder to others", "err", private)
	}
	e, err := engine.New(engine.Options{DataDir: dir, Interceptor: icpt, Logger: logger,
		LearnFirstRun: 15 * time.Minute, SelfCheckByClients: true})
	if err != nil {
		slog.Error("trafend init", "err", err)
		return 1
	}
	if err := e.Start(context.Background()); err != nil {
		slog.Error("trafend start", "err", err)
		return 2
	}
	path := C.GoString(socketPath)
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		slog.Error("trafend api socket", "err", err)
		e.Stop()
		return 3
	}
	os.Chmod(path, 0o666) // access is decided by the code signature check
	slog.Info("trafend core started", "pid", os.Getpid(), "data", dir, "api", path)
	closeAPI = e.ServeListener(context.Background(), ln, verifyPeer)
	eng = e
	return 0
}

// verifyPeer asks Swift to check the peer's code signature (same Team ID).
func verifyPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var tok C.audit_token_t
	var rc C.int
	raw.Control(func(fd uintptr) { rc = C.trafend_peer_token(C.int(fd), &tok) })
	if rc != 0 {
		return syscall.EPERM
	}
	mu.Lock()
	f := verifyF
	mu.Unlock()
	if C.trafend_call_verify(f, unsafe.Pointer(&tok), C.int(unsafe.Sizeof(tok))) == 0 {
		return errors.New("peer is not signed by our team")
	}
	return nil
}

// TrafendStop stops the core.
//
//export TrafendStop
func TrafendStop() {
	mu.Lock()
	e := eng
	eng = nil
	mu.Unlock()
	if e != nil {
		if closeAPI != nil {
			closeAPI()
		}
		e.Stop()
	}
}

type flowIn struct {
	ID         uint64            `json:"id"`
	Inbound    bool              `json:"inbound"`
	Protocol   string            `json:"protocol"`
	Local      string            `json:"local"`
	Remote     string            `json:"remote"`
	RemoteHost string            `json:"remoteHost"`
	Proc       *platform.Process `json:"proc"`
	Self       bool              `json:"self"`
}

// TrafendNewFlow judges a new flow given as JSON and returns 0 allow,
// 1 drop, 2 pause. Before the core runs everything is allowed (fail open).
//
//export TrafendNewFlow
func TrafendNewFlow(flowJSON *C.char) C.int {
	if icpt.h == nil {
		return C.int(platform.Allow)
	}
	var in flowIn
	if err := json.Unmarshal([]byte(C.GoString(flowJSON)), &in); err != nil {
		return C.int(platform.Allow)
	}
	if !in.Self {
		tree.Fill(in.Proc)
	}
	f := platform.Flow{ID: in.ID, Inbound: in.Inbound, Protocol: in.Protocol, RemoteHost: in.RemoteHost, Proc: in.Proc, Self: in.Self}
	f.Local, _ = netip.ParseAddrPort(in.Local)
	f.Remote, _ = netip.ParseAddrPort(in.Remote)
	if systemLookup(f) {
		return C.int(platform.Allow)
	}
	return C.int(icpt.h.NewFlow(f))
}

// systemLookup: is this the system resolver asking a DNS server on an
// app's behalf? macOS names such a flow after the domain it asks about, not
// the server. Judged like a connection, the question about a blocked domain
// was dropped before the DNS proxy could answer 0.0.0.0: the app waited 30
// seconds, and the system took the server for dead. The DNS proxy gets
// every one of these and judges it (TrafendDNSQuery).
func systemLookup(f platform.Flow) bool {
	return !f.Inbound && f.RemoteHost != "" && f.Remote.Port() == 53
}

// TrafendFlowStats reports cumulative byte counts.
//
//export TrafendFlowStats
func TrafendFlowStats(id C.uint64_t, in, out C.int64_t) {
	if icpt.h != nil {
		icpt.h.FlowStats(uint64(id), int64(in), int64(out))
	}
}

// TrafendFlowClosed reports a closed flow.
//
//export TrafendFlowClosed
func TrafendFlowClosed(id C.uint64_t) {
	if icpt.h != nil {
		icpt.h.FlowClosed(uint64(id))
	}
}

// TrafendDNSQuery answers a raw DNS query from the DNS proxy. It writes the
// answer to out and returns its length, 0 for no answer, or -1 when out is
// too small.
//
//export TrafendDNSQuery
func TrafendDNSQuery(query *C.uchar, n C.int, procJSON *C.char, out *C.uchar, outCap C.int) C.int {
	raw := C.GoBytes(unsafe.Pointer(query), n)
	var ans []byte
	if icpt.h == nil {
		// The core is not running: answer anyway, or the whole Mac loses
		// DNS (fail open, design §5.2).
		ans = forward(raw)
	} else {
		var proc *platform.Process
		if procJSON != nil {
			var p platform.Process
			if json.Unmarshal([]byte(C.GoString(procJSON)), &p) == nil {
				proc = &p
				tree.Fill(proc)
			}
		}
		ans = icpt.h.DNSQuery(raw, proc)
	}
	if len(ans) == 0 {
		return 0
	}
	if len(ans) > int(outCap) {
		return -1
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outCap)), ans)
	return C.int(len(ans))
}

// forward sends a query to the network's own DNS servers, unfiltered. The
// DNS proxy does not see the extension's own lookups, so this cannot loop.
func forward(q []byte) []byte {
	for _, s := range systemServers() {
		c, err := net.DialTimeout("udp", net.JoinHostPort(s, "53"), 2*time.Second)
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, 65535)
		_, err = c.Write(q)
		var n int
		if err == nil {
			n, err = c.Read(buf)
		}
		c.Close()
		if err == nil && n > 0 {
			return buf[:n]
		}
	}
	return nil
}

// systemServers reads the primary resolvers from /etc/resolv.conf, which
// macOS keeps in step with the network settings.
func systemServers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "nameserver"); ok {
			if a, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil && !a.IsLoopback() {
				out = append(out, a.String())
			}
		}
	}
	return out
}

// openLog writes the core's log to core.log in the data directory (a system
// extension has no terminal). The previous run's log is kept as core.log.1.
func openLog(dir string) *slog.Logger {
	path := filepath.Join(dir, "core.log")
	os.Rename(path, path+".1")
	var w io.Writer = os.Stderr
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		w = &capped{f: f, left: 20 << 20}
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

// capped stops writing after a limit, so a chatty failure cannot fill the disk.
type capped struct {
	mu   sync.Mutex
	f    *os.File
	left int
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.left <= 0 {
		return len(p), nil
	}
	c.left -= len(p)
	return c.f.Write(p)
}
