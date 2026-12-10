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
// UNVERIFIED: not built yet (needs macOS). M0 V1, V2, V7.
package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/libbsm.h>

typedef void (*trafend_verdict_fn)(uint64_t flow_id, int decision);
typedef int  (*trafend_verify_fn)(const void *audit_token, int len);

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
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"trafend.local/core/internal/platform"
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
)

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
func (b *bridgeInterceptor) Update(id uint64, d platform.Decision) { b.Resume(id, d) }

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
	e, err := engine.New(engine.Options{DataDir: C.GoString(dataDir), Interceptor: icpt})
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
	f := platform.Flow{ID: in.ID, Inbound: in.Inbound, Protocol: in.Protocol, RemoteHost: in.RemoteHost, Proc: in.Proc, Self: in.Self}
	f.Local, _ = netip.ParseAddrPort(in.Local)
	f.Remote, _ = netip.ParseAddrPort(in.Remote)
	return C.int(icpt.h.NewFlow(f))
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
	if icpt.h == nil {
		return 0
	}
	raw := C.GoBytes(unsafe.Pointer(query), n)
	var proc *platform.Process
	if procJSON != nil {
		var p platform.Process
		if json.Unmarshal([]byte(C.GoString(procJSON)), &p) == nil {
			proc = &p
		}
	}
	ans := icpt.h.DNSQuery(raw, proc)
	if len(ans) == 0 {
		return 0
	}
	if len(ans) > int(outCap) {
		return -1
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outCap)), ans)
	return C.int(len(ans))
}
