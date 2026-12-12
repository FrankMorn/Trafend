//go:build windows

package windivert

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/tlsmeta"
	"trafend.local/core/pkg/l10n"
)

// WinDivert API constants (windivert.h).
const (
	layerNetwork = 0
	layerFlow    = 2
	layerSocket  = 3

	eventFlowEstablished = 1
	eventFlowDeleted     = 2
	eventSocketBind      = 3
	eventSocketConnect   = 4
	eventSocketListen    = 5
	eventSocketAccept    = 6
	eventSocketClose     = 7

	flagSniff    = 0x0001
	flagRecvOnly = 0x0004

	paramQueueLength = 0
	paramQueueTime   = 1
	paramQueueSize   = 2

	shutdownBoth = 3
)

// address mirrors WINDIVERT_ADDRESS (80 bytes).
type address struct {
	Timestamp int64
	Bits      uint32
	_         uint32
	Data      [64]byte
}

func (a *address) layer() uint8   { return uint8(a.Bits) }
func (a *address) event() uint8   { return uint8(a.Bits >> 8) }
func (a *address) outbound() bool { return a.Bits>>17&1 == 1 }
func (a *address) loopback() bool { return a.Bits>>18&1 == 1 }
func (a *address) ipv6() bool     { return a.Bits>>20&1 == 1 }
func (a *address) setOutbound(v bool) {
	a.Bits &^= 1 << 17
	if v {
		a.Bits |= 1 << 17
	}
}

// markChecksums says the packet's IP/TCP/UDP checksums are valid (we
// compute them ourselves).
func (a *address) markChecksums() { a.Bits |= 1<<21 | 1<<22 | 1<<23 }

// endpoint reads the Flow/Socket data of an event.
type endpoint struct {
	pid    uint32
	proto  uint8
	local  [4]uint32
	remote [4]uint32
	lport  uint16
	rport  uint16
}

func (a *address) endpoint() endpoint {
	d := a.Data[:]
	le := binary.LittleEndian
	var e endpoint
	e.pid = le.Uint32(d[16:])
	for i := range 4 {
		e.local[i] = le.Uint32(d[20+4*i:])
		e.remote[i] = le.Uint32(d[36+4*i:])
	}
	e.lport = le.Uint16(d[52:])
	e.rport = le.Uint16(d[54:])
	e.proto = d[56]
	return e
}

// dll holds the WinDivert entry points.
type dll struct {
	open, recv, recvEx, send, close, shutdown, setParam *windows.LazyProc
}

// ErrFilesMissing means WinDivert.dll or WinDivert64.sys is not where it
// should be: usually an antivirus moved it to quarantine.
var ErrFilesMissing error = msgError(l10n.N("WinDivert 文件不见了"))

// ErrDriverBlocked means Windows or an antivirus refused to load the driver.
var ErrDriverBlocked error = msgError(l10n.N("拦截驱动被阻止加载"))

func loadDLL(dir string) (*dll, error) {
	path := filepath.Join(dir, "WinDivert.dll")
	for _, f := range []string{path, filepath.Join(dir, "WinDivert64.sys")} {
		if _, err := os.Stat(f); err != nil {
			return nil, fmt.Errorf(l10n.T("%w：%s（%v）"), ErrFilesMissing, filepath.Base(f), err)
		}
	}
	l := windows.NewLazyDLL(path)
	if err := l.Load(); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_VIRUS_INFECTED) || errors.Is(err, windows.ERROR_VIRUS_DELETED) {
			return nil, fmt.Errorf(l10n.T("%w：WinDivert.dll（%v）"), ErrDriverBlocked, err)
		}
		return nil, err
	}
	return &dll{open: l.NewProc("WinDivertOpen"), recv: l.NewProc("WinDivertRecv"), recvEx: l.NewProc("WinDivertRecvEx"), send: l.NewProc("WinDivertSend"),
		close: l.NewProc("WinDivertClose"), shutdown: l.NewProc("WinDivertShutdown"), setParam: l.NewProc("WinDivertSetParam")}, nil
}

type handle struct {
	d *dll
	h uintptr
}

// ErrNeedAdmin is returned when the driver cannot be loaded because the
// program is not running as administrator.
var ErrNeedAdmin error = msgError(l10n.N("需要以管理员身份运行才能加载 WinDivert 驱动"))

func (d *dll) openHandle(filter string, layer int, priority int16, flags uint64) (*handle, error) {
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	r, _, e := d.open.Call(uintptr(unsafe.Pointer(f)), uintptr(layer), uintptr(priority), uintptr(flags))
	if r == uintptr(windows.InvalidHandle) {
		if errors.Is(e, windows.ERROR_ACCESS_DENIED) {
			return nil, ErrNeedAdmin
		}
		switch {
		case errors.Is(e, windows.ERROR_FILE_NOT_FOUND):
			return nil, fmt.Errorf(l10n.T("%w：加载时找不到 WinDivert64.sys（%v）"), ErrFilesMissing, e)
		case errors.Is(e, windows.ERROR_INVALID_IMAGE_HASH), errors.Is(e, windows.ERROR_DRIVER_BLOCKED),
			errors.Is(e, windows.ERROR_VIRUS_INFECTED), errors.Is(e, windows.ERROR_VIRUS_DELETED),
			errors.Is(e, windows.ERROR_SERVICE_DISABLED):
			return nil, fmt.Errorf(l10n.T("%w（%v）"), ErrDriverBlocked, e)
		}
		return nil, fmt.Errorf("WinDivertOpen(%q): %w", filter, e)
	}
	return &handle{d, r}, nil
}

func (h *handle) recv(buf []byte, a *address) (int, error) {
	var n uint32
	r, _, e := h.d.recv.Call(h.h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(a)))
	if r == 0 {
		return 0, e
	}
	return int(n), nil
}

// batchMax is WINDIVERT_BATCH_MAX.
const batchMax = 0xff

// recvBatch receives up to len(as) packets at once into buf (one system
// call instead of one per packet); it returns the bytes received and the
// number of addresses filled.
func (h *handle) recvBatch(buf []byte, as []address) (int, int, error) {
	var n uint32
	alen := uint32(len(as)) * uint32(unsafe.Sizeof(as[0]))
	r, _, e := h.d.recvEx.Call(h.h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&n)), 0,
		uintptr(unsafe.Pointer(&as[0])), uintptr(unsafe.Pointer(&alen)), 0)
	if r == 0 {
		return 0, 0, e
	}
	return int(n), int(alen / uint32(unsafe.Sizeof(as[0]))), nil
}

func (h *handle) sendPacket(b []byte, a *address) error {
	r, _, e := h.d.send.Call(h.h, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0, uintptr(unsafe.Pointer(a)))
	if r == 0 {
		return e
	}
	return nil
}

func (h *handle) param(p int, v uint64) { h.d.setParam.Call(h.h, uintptr(p), uintptr(v)) }
func (h *handle) stop()                 { h.d.shutdown.Call(h.h, shutdownBoth) }
func (h *handle) closeHandle()          { h.d.close.Call(h.h) }

// ---- the interceptor ----

type verdict int

const (
	pending verdict = iota
	allowed
	blocked
)

type held struct {
	b []byte
	a address
}

type flow struct {
	id       uint64
	t        tuple
	v6       bool
	inbound  bool
	verdict  verdict
	held     []held // first packets while pending
	in, out  int64
	reported [2]int64
	last     time.Time
	// the first bytes the app sent, until its TLS hello is read
	hello   []byte
	tlsDone bool
	tlsSeen int
}

type ownerKey struct {
	proto uint8
	port  uint16
}

type ownerEntry struct {
	pid uint32
	at  time.Time
}

// Interceptor is the WinDivert platform.
type Interceptor struct {
	Dir string // where WinDivert.dll and WinDivert64.sys are
	Log *slog.Logger

	d                      *dll
	net, sock, flowH, stat *handle
	h                      platform.Handler
	self                   uint32

	mu     sync.Mutex
	flows  map[tuple]*flow
	byID   map[uint64]*flow
	owners map[ownerKey]ownerEntry
	nextID atomic.Uint64
	procs  procCache

	cancel context.CancelFunc
	wg     sync.WaitGroup

	// OnFailOpen is called once if the core stops answering and
	// interception is switched off so the network keeps working.
	OnFailOpen func()
	calls      map[uint64]time.Time // calls into the core in progress
	callSeq    uint64
	failedOpen atomic.Bool
}

// stuckAfter is how long a call into the core may take before the
// watchdog lets all traffic through.
var stuckAfter = 15 * time.Second

// call runs fn (a call into the core) where the watchdog can see it.
func (w *Interceptor) call(fn func()) {
	w.mu.Lock()
	w.callSeq++
	id := w.callSeq
	w.calls[id] = time.Now()
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		delete(w.calls, id)
		w.mu.Unlock()
	}()
	fn()
}

// Problem says why interception is off, if the watchdog switched it off.
func (w *Interceptor) Problem() string {
	if w.failedOpen.Load() {
		return l10n.N("Trafend 的核心卡住了，为了不断网已暂时放行全部连接")
	}
	return ""
}

// failOpen closes the diverting handle: Windows then passes every packet
// as if Trafend were not there. The sniffers stay.
func (w *Interceptor) failOpen() {
	if !w.failedOpen.CompareAndSwap(false, true) {
		return
	}
	w.Log.Error("the core stopped answering: interception switched off so the network keeps working")
	w.mu.Lock()
	for _, f := range w.flows {
		for _, p := range f.held {
			w.net.sendPacket(p.b, &p.a)
		}
		f.held = nil
		f.verdict = allowed
	}
	w.mu.Unlock()
	w.net.stop()
	if w.OnFailOpen != nil {
		go w.OnFailOpen()
	}
}

// New loads WinDivert from dir; it fails without the files or without
// administrator rights (at Start).
func New(dir string, log *slog.Logger) (*Interceptor, error) {
	d, err := loadDLL(dir)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &Interceptor{Dir: dir, Log: log, d: d, self: uint32(os.Getpid()),
		flows: map[tuple]*flow{}, byID: map[uint64]*flow{}, owners: map[ownerKey]ownerEntry{}, calls: map[uint64]time.Time{}}, nil
}

func (w *Interceptor) Capabilities() platform.Capabilities {
	return platform.Capabilities{Name: "windivert", CanPause: true, CanRetroDrop: true, PeriodicStat: true, DNS: true}
}

// The packets diverted: every connection's first packet both ways, and all
// outbound UDP (UDP has no handshake; known flows pass straight through).
const netFilter = "!loopback and !impostor and ((tcp.Syn and !tcp.Ack) or (outbound and udp))"

// Restartable: Start may follow Stop (game mode).
func (w *Interceptor) Restartable() {}

// SetOnFailOpen sets what to do when the watchdog switches interception off.
func (w *Interceptor) SetOnFailOpen(fn func()) { w.OnFailOpen = fn }

func (w *Interceptor) Start(ctx context.Context, h platform.Handler) error {
	w.h = h
	w.failedOpen.Store(false)
	w.mu.Lock()
	w.flows, w.byID, w.calls = map[tuple]*flow{}, map[uint64]*flow{}, map[uint64]time.Time{}
	w.mu.Unlock()
	var err error
	// Sniffers first, so owners are known before packets are held.
	if w.sock, err = w.d.openHandle("true", layerSocket, 0, flagSniff|flagRecvOnly); err != nil {
		return err
	}
	if w.flowH, err = w.d.openHandle("true", layerFlow, 0, flagSniff|flagRecvOnly); err != nil {
		w.sock.closeHandle()
		return err
	}
	// bare TCP ACKs carry no data: leaving them out halves the copies
	if w.stat, err = w.d.openHandle("!loopback and (udp or tcp.PayloadLength > 0)", layerNetwork, -100, flagSniff|flagRecvOnly); err != nil {
		w.sock.closeHandle()
		w.flowH.closeHandle()
		return err
	}
	if w.net, err = w.d.openHandle(netFilter, layerNetwork, 0, 0); err != nil {
		w.sock.closeHandle()
		w.flowH.closeHandle()
		w.stat.closeHandle()
		return err
	}
	w.net.param(paramQueueLength, 16384)
	w.net.param(paramQueueTime, 4000)
	w.net.param(paramQueueSize, 32<<20)
	w.stat.param(paramQueueLength, 16384)
	w.stat.param(paramQueueSize, 32<<20)

	ctx, w.cancel = context.WithCancel(context.Background())
	for _, f := range []func(context.Context){w.socketLoop, w.flowLoop, w.statLoop, w.netLoop, w.housekeeping} {
		w.wg.Add(1)
		go func() { defer w.wg.Done(); f(ctx) }()
	}
	w.Log.Info("WinDivert interception started")
	return nil
}

// Stop closes the handles; diverted traffic flows normally again.
func (w *Interceptor) Stop() error {
	if w.cancel == nil {
		return nil
	}
	w.cancel()
	for _, h := range []*handle{w.net, w.sock, w.flowH, w.stat} {
		h.stop()
	}
	// release held packets: let them go rather than lose them
	w.mu.Lock()
	for _, f := range w.flows {
		for _, p := range f.held {
			w.net.sendPacket(p.b, &p.a)
		}
		f.held = nil
	}
	w.mu.Unlock()
	w.wg.Wait()
	for _, h := range []*handle{w.net, w.sock, w.flowH, w.stat} {
		h.closeHandle()
	}
	w.cancel = nil
	return nil
}

func (w *Interceptor) socketLoop(ctx context.Context) {
	buf := make([]byte, 1)
	var a address
	for ctx.Err() == nil {
		if _, err := w.sock.recv(buf, &a); err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if a.loopback() {
			continue
		}
		e := a.endpoint()
		k := ownerKey{e.proto, e.lport}
		w.mu.Lock()
		switch a.event() {
		case eventSocketBind, eventSocketConnect, eventSocketListen, eventSocketAccept:
			if e.lport != 0 {
				w.owners[k] = ownerEntry{e.pid, time.Now()}
			}
		case eventSocketClose:
			if o, ok := w.owners[k]; ok && o.pid == e.pid {
				delete(w.owners, k)
			}
		}
		w.mu.Unlock()
	}
}

func (w *Interceptor) flowLoop(ctx context.Context) {
	buf := make([]byte, 1)
	var a address
	for ctx.Err() == nil {
		if _, err := w.flowH.recv(buf, &a); err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		e := a.endpoint()
		t := tuple{e.proto, addrPort(e.local, e.lport), addrPort(e.remote, e.rport)}
		switch a.event() {
		case eventFlowEstablished:
			w.mu.Lock()
			if _, ok := w.owners[ownerKey{e.proto, e.lport}]; !ok {
				w.owners[ownerKey{e.proto, e.lport}] = ownerEntry{e.pid, time.Now()}
			}
			w.mu.Unlock()
		case eventFlowDeleted:
			w.mu.Lock()
			f, ok := w.flows[t]
			if ok {
				w.forget(f)
			}
			w.mu.Unlock()
			if ok {
				w.h.FlowStats(f.id, f.in, f.out)
				w.h.FlowClosed(f.id)
			}
		}
	}
}

// statLoop counts bytes per flow from a sniffed copy of the traffic,
// received in batches.
func (w *Interceptor) statLoop(ctx context.Context) {
	buf := make([]byte, batchMax*1600)
	as := make([]address, batchMax)
	for ctx.Err() == nil {
		n, k, err := w.stat.recvBatch(buf, as)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		now := time.Now()
		b := buf[:n]
		var hellos []flowHello
		w.mu.Lock()
		for i := 0; i < k && len(b) > 0; i++ {
			size := ipLen(b)
			if size <= 0 || size > len(b) {
				break
			}
			if p, err := parse(b[:size]); err == nil {
				out := as[i].outbound()
				if f, ok := w.flows[tupleOf(p, out)]; ok {
					if out {
						f.out += int64(size)
						if h, ok := f.readHello(p); ok {
							hellos = append(hellos, flowHello{f.id, h})
						}
					} else {
						f.in += int64(size)
					}
					f.last = now
				}
			}
			b = b[size:]
		}
		w.mu.Unlock()
		if o, ok := w.h.(platform.TLSObserver); ok {
			for _, fh := range hellos {
				o.FlowTLS(fh.id, fh.h.SNI, fh.h.JA4)
			}
		}
	}
}

type flowHello struct {
	id uint64
	h  tlsmeta.Hello
}

// readHello collects a TCP flow's first outbound bytes until they make a
// TLS ClientHello (or plainly are not one). It reports a hello once.
func (f *flow) readHello(p packet) (tlsmeta.Hello, bool) {
	if f.tlsDone || p.proto != protoTCP || len(p.payload) == 0 {
		return tlsmeta.Hello{}, false
	}
	f.hello = append(f.hello, p.payload...)
	f.tlsSeen++
	h, err := tlsmeta.Parse(f.hello)
	if err == nil || !errors.Is(err, tlsmeta.ErrIncomplete) || f.tlsSeen >= 4 || len(f.hello) > 16<<10 {
		f.tlsDone, f.hello = true, nil
	}
	return h, err == nil
}

// ipLen is the total length of the IP packet at the start of b.
func ipLen(b []byte) int {
	if len(b) < 1 {
		return 0
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 4 {
			return 0
		}
		return int(binary.BigEndian.Uint16(b[2:]))
	case 6:
		if len(b) < 6 {
			return 0
		}
		return 40 + int(binary.BigEndian.Uint16(b[4:]))
	}
	return 0
}

// housekeeping reports byte counts every second, times out held flows and
// forgets idle UDP flows.
func (w *Interceptor) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		type stat struct {
			id      uint64
			in, out int64
		}
		var stats []stat
		var closed []uint64
		var expired []*flow
		now := time.Now()
		w.mu.Lock()
		for _, f := range w.flows {
			if f.reported != [2]int64{f.in, f.out} {
				f.reported = [2]int64{f.in, f.out}
				stats = append(stats, stat{f.id, f.in, f.out})
			}
			switch {
			case f.verdict == pending && now.Sub(f.last) > 30*time.Second:
				expired = append(expired, f)
			case f.t.proto == protoUDP && now.Sub(f.last) > 2*time.Minute,
				f.verdict == blocked && now.Sub(f.last) > time.Minute:
				w.forget(f)
				closed = append(closed, f.id)
			}
		}
		for k, o := range w.owners {
			if now.Sub(o.at) > 30*time.Minute {
				delete(w.owners, k)
			}
		}
		stuck := false
		for _, at := range w.calls {
			if now.Sub(at) > stuckAfter {
				stuck = true
			}
		}
		w.mu.Unlock()
		if stuck {
			w.failOpen()
		}
		for _, s := range stats {
			w.h.FlowStats(s.id, s.in, s.out)
		}
		for _, id := range closed {
			w.h.FlowClosed(id)
		}
		for _, f := range expired {
			w.apply(f.id, platform.Drop)
		}
	}
}

// forget removes a flow; w.mu is held.
func (w *Interceptor) forget(f *flow) {
	delete(w.flows, f.t)
	delete(w.byID, f.id)
}

func (w *Interceptor) netLoop(ctx context.Context) {
	buf := make([]byte, 0xffff)
	for ctx.Err() == nil {
		var a address
		n, err := w.net.recv(buf, &a)
		if err != nil {
			if ctx.Err() != nil || w.failedOpen.Load() {
				return
			}
			continue
		}
		b := append([]byte(nil), buf[:n]...)
		p, err := parse(b)
		if err != nil {
			w.net.sendPacket(b, &a) // not ours to judge
			continue
		}
		w.packet(p, b, a)
	}
}

func (w *Interceptor) packet(p packet, b []byte, a address) {
	out := a.outbound()
	t := tupleOf(p, out)
	if out && p.proto == protoUDP && p.dport == 53 {
		go w.dns(p, b, a, t)
		return
	}
	w.mu.Lock()
	f, ok := w.flows[t]
	if ok {
		f.last = time.Now()
		switch f.verdict {
		case allowed:
			w.mu.Unlock()
			w.net.sendPacket(b, &a)
		case blocked:
			w.mu.Unlock()
			if out && p.isSYN() {
				w.reset(p, a)
			}
		default:
			if len(f.held) < 16 && !(p.isSYN() && len(f.held) > 0) { // keep one SYN; drop its retransmissions
				f.held = append(f.held, held{b, a})
			}
			w.mu.Unlock()
		}
		return
	}
	f = &flow{id: w.nextID.Add(1), t: t, v6: p.v6, inbound: !out, last: time.Now(), held: []held{{b, a}}}
	if p.proto == protoTCP {
		f.out = int64(len(b)) // the SYN the stat sniffer may not attribute
	}
	w.flows[t] = f
	w.byID[f.id] = f
	w.mu.Unlock()
	go w.judge(f, p)
}

// judge asks the core about a new flow.
func (w *Interceptor) judge(f *flow, p packet) {
	pid := w.owner(f.t, f.v6)
	proc := w.procs.get(pid)
	fl := platform.Flow{ID: f.id, Inbound: f.inbound, Protocol: p.protoName(), Local: f.t.local, Remote: f.t.remote,
		Proc: proc, Self: pid != 0 && pid == w.self}
	var d platform.Decision
	w.call(func() { d = w.h.NewFlow(fl) })
	w.apply(f.id, d)
}

// owner finds the process of a local port: from socket events (usually
// there before the first packet), else at once from the system tables, and
// only then waits a moment for a late event.
func (w *Interceptor) owner(t tuple, v6 bool) uint32 {
	k := ownerKey{t.proto, t.local.Port()}
	lookup := func() (uint32, bool) {
		w.mu.Lock()
		defer w.mu.Unlock()
		o, ok := w.owners[k]
		return o.pid, ok
	}
	if pid, ok := lookup(); ok {
		return pid
	}
	for i := 0; ; i++ {
		if pid := ownerFromTables(t.proto, t.local.Port(), v6); pid != 0 {
			w.mu.Lock()
			w.owners[k] = ownerEntry{pid, time.Now()}
			w.mu.Unlock()
			return pid
		}
		if i == 4 {
			return 0
		}
		time.Sleep(10 * time.Millisecond)
		if pid, ok := lookup(); ok {
			return pid
		}
	}
}

// apply carries out a decision for a flow.
func (w *Interceptor) apply(id uint64, d platform.Decision) {
	w.mu.Lock()
	f, ok := w.byID[id]
	if !ok {
		w.mu.Unlock()
		return
	}
	switch d {
	case platform.Pause:
		w.mu.Unlock()
		return
	case platform.Allow:
		f.verdict = allowed
	default:
		f.verdict = blocked
	}
	queue := f.held
	f.held = nil
	w.mu.Unlock()
	for _, h := range queue {
		if d == platform.Allow {
			w.net.sendPacket(h.b, &h.a)
		} else if p, err := parse(h.b); err == nil && h.a.outbound() && p.isSYN() {
			w.reset(p, h.a)
		}
	}
}

// reset answers an outbound SYN with a TCP reset, so the app fails at once.
func (w *Interceptor) reset(syn packet, a address) {
	rst := resetFor(syn)
	a.setOutbound(false)
	a.markChecksums()
	w.net.sendPacket(rst, &a)
}

// dns answers a DNS query with the core's resolver.
func (w *Interceptor) dns(p packet, b []byte, a address, t tuple) {
	pid := w.owner(t, p.v6)
	if pid == w.self {
		w.net.sendPacket(b, &a) // our own resolver talking to a plain DNS server
		return
	}
	// A VPN's DNS (Tailscale MagicDNS, a Clash/sing-box TUN with fake-ip)
	// and a VPN client's own lookups are the VPN's: answering them here
	// would break its routing.
	if known.Overlay(t.remote.Addr()) {
		w.net.sendPacket(b, &a)
		return
	}
	proc := w.procs.get(pid)
	if proc != nil && known.VPN(proc.Path) {
		w.net.sendPacket(b, &a)
		return
	}
	var resp []byte
	w.call(func() { resp = w.h.DNSQuery(p.payload, proc) })
	if resp == nil {
		return // dropped
	}
	reply := udpReply(p, resp)
	a.setOutbound(false)
	a.markChecksums()
	if err := w.net.sendPacket(reply, &a); err != nil {
		w.Log.Debug("DNS reply", "err", err)
	}
}

// Resume finishes a paused flow.
func (w *Interceptor) Resume(id uint64, d platform.Decision) { w.apply(id, d) }

// Update changes the verdict of a live flow: allowed again, or cut.
func (w *Interceptor) Update(id uint64, d platform.Decision) {
	w.mu.Lock()
	f, ok := w.byID[id]
	if !ok {
		w.mu.Unlock()
		return
	}
	if d == platform.Allow {
		f.verdict = allowed
		w.mu.Unlock()
		return
	}
	f.verdict = blocked
	t := f.t
	w.mu.Unlock()
	if t.proto == protoTCP {
		cutTCP4(t) // UDP: later packets are dropped as they pass
	}
}

func addrPort(w [4]uint32, port uint16) netip.AddrPort { return netip.AddrPortFrom(addrFrom(w), port) }
