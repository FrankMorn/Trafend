package winfw

// The WFP platform: Windows' own filtering engine, driven from user mode,
// with no driver of Trafend's. Connections and their bytes come from ETW
// (Microsoft-Windows-Kernel-Network, see etw_windows.go); Trafend answers
// by adding WFP block filters. (WFP's own net events of allowed
// connections never arrived in tests, auditing on or off.) It cannot hold a connection while the user
// decides: the first connection of a flow the core drops has already
// started; IPv4 TCP is cut at once, and a filter blocks the app's further
// connections to that address until the core allows them.
//
// The filters live in a dynamic WFP session: Windows removes them when the
// service stops or dies, so a crash never leaves the network blocked.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/l10n"
)

// errWFPUnavailable: Windows' filtering platform cannot be opened.
var errWFPUnavailable error = msgError(l10n.N("Windows 筛选平台（WFP）不可用"))

var (
	modFwp              = windows.NewLazySystemDLL("fwpuclnt.dll")
	procEngineOpen      = modFwp.NewProc("FwpmEngineOpen0")
	procEngineClose     = modFwp.NewProc("FwpmEngineClose0")
	procEngineGetOption = modFwp.NewProc("FwpmEngineGetOption0")
	procEngineSetOption = modFwp.NewProc("FwpmEngineSetOption0")
	procFreeMemory      = modFwp.NewProc("FwpmFreeMemory0")
	procNetEventSub     = modFwp.NewProc("FwpmNetEventSubscribe2")
	procNetEventUnsub   = modFwp.NewProc("FwpmNetEventUnsubscribe0")
	procQueryDosDeviceW = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryDosDeviceW")
	wfpSublayer         = wf.SublayerID(windows.GUID{Data1: 0x6b1f2c3a, Data2: 0x51d4, Data3: 0x4e0b, Data4: [8]byte{0x9a, 0x7e, 0x2d, 0x11, 0x84, 0x3c, 0x5f, 0x20}})
	wfpProvider         = wf.ProviderID(windows.GUID{Data1: 0x6b1f2c3a, Data2: 0x51d4, Data3: 0x4e0b, Data4: [8]byte{0x9a, 0x7e, 0x2d, 0x11, 0x84, 0x3c, 0x5f, 0x21}})
	netEventCallback    = windows.NewCallback(onNetEvent)
	activeWFP           atomic.Pointer[WFP]
)

const (
	rpcAuthnWinNT = 10

	optCollectNetEvents = 0 // FWPM_ENGINE_COLLECT_NET_EVENTS
	optNetEventKeywords = 1 // FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS

	keywordPortScanningDrop = 0x20 // FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP
	fwpUint32               = 3

	eventClassifyDrop = 3

	flagIPProtocol = 0x1
	flagLocalAddr  = 0x2
	flagRemoteAddr = 0x4
	flagAppID      = 0x20
	flagIPVersion  = 0x100

	dirInbound   = 1
	dirInboundMS = 0x3900 // FWP_DIRECTION_IN as net events carry it (seen: 14592)
)

// fwpValue is FWP_VALUE0 holding a UINT32.
type fwpValue struct {
	Type  uint32
	_     uint32
	Value uint64
}

type byteBlob struct {
	Size uint32
	Data *byte
}

// netEventHeader is FWPM_NET_EVENT_HEADER2, what FWPM_NET_EVENT3 starts
// with (x64 layout: 104 bytes).
type netEventHeader struct {
	Timestamp     windows.Filetime
	Flags         uint32
	IPVersion     uint32
	IPProtocol    uint8
	_             [3]byte
	LocalAddr     [16]byte
	RemoteAddr    [16]byte
	LocalPort     uint16
	RemotePort    uint16
	ScopeID       uint32
	AppID         byteBlob
	UserID        uintptr
	AddressFamily uint32
	PackageSID    uintptr
}

// netEvent3 is FWPM_NET_EVENT3: the header, the type, and a pointer to
// the type's details.
type netEvent3 struct {
	Header netEventHeader
	Type   uint32
	Detail *classifyDetail
}

// classifyDetail is the start shared by FWPM_NET_EVENT_CLASSIFY_ALLOW0 and
// FWPM_NET_EVENT_CLASSIFY_DROP2.
type classifyDetail struct {
	FilterID        uint64
	LayerID         uint16
	ReauthReason    uint32
	OriginalProfile uint32
	CurrentProfile  uint32
	Direction       uint32
	IsLoopback      int32
}

// netEvent is what a net event says, copied out of WFP's memory.
type netEvent struct {
	filterID uint64
	inbound  bool
	t        tuple
	v6       bool
	appID    string
	dir      uint32 // as the event says (FWP_DIRECTION or MS_FWP_DIRECTION)
}

type wfpFlow struct {
	id       uint64
	t        tuple
	v6       bool
	inbound  bool
	pid      uint32
	appID    string
	at       time.Time
	last     time.Time
	blocked  bool
	in, out  int64
	reported [2]int64
	rule     *blockKey // the block filter that stopped it (asked again)
}

// startedProc is a process seen starting.
type startedProc struct {
	path string
	at   time.Time
}

// kernelEvent is one Kernel-Network event, parsed.
type kernelEvent struct {
	id   uint16
	pid  uint32
	size int64
	t    tuple
	v6   bool
}

// blockKey is what one block filter covers: an app's connections to (or
// from) one address; with no address, all its outgoing ones (an app
// stopped as it started, see prejudge).
type blockKey struct {
	appID   string
	remote  netip.Addr
	inbound bool
}

type blockFilter struct {
	ids     []wf.RuleID
	kernel  map[uint64]bool
	lastHit time.Time
	lastAsk time.Time
	asking  bool
	guard   bool // stops an app's inbound ahead (guardInbound): kept while it holds
}

// WFP is the platform that uses Windows' filtering engine directly.
type WFP struct {
	Log *slog.Logger

	h       platform.Handler
	self    uint32
	sess    *wf.Session
	engine  windows.Handle
	sub     windows.Handle
	saved   map[uint32]uint64 // engine options as they were
	events  chan netEvent
	kernel  chan kernelEvent
	etw     *etwSession
	lost    atomic.Int64
	raw     atomic.Int64
	appIDs  map[string]string // program path → WFP app ID
	started map[uint32]startedProc
	descs   map[string]describedFile // program path → file details (prejudge)

	mu      sync.Mutex
	flows   map[tuple]*wfpFlow
	byID    map[uint64]*wfpFlow
	blocks  map[blockKey]*blockFilter
	byRule  map[uint64]blockKey // kernel filter ID → its block
	nextID  atomic.Uint64
	procs   procCache
	devices map[string]string // \device\harddiskvolume3 → c:

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// ErrNeedAdmin: Windows' filtering engine and kernel events need
// administrator rights.
var ErrNeedAdmin error = msgError(l10n.N("需要以管理员身份运行才能拦截联网"))

// NewWFP returns the WFP platform. Starting it needs administrator rights.
func NewWFP(log *slog.Logger) (*WFP, error) {
	if err := modFwp.Load(); err != nil {
		return nil, errWFPUnavailable
	}
	if err := procNetEventSub.Find(); err != nil {
		return nil, fmt.Errorf(l10n.T("%w：需要 Windows 10 或更新的版本"), errWFPUnavailable)
	}
	if log == nil {
		log = slog.Default()
	}
	return &WFP{Log: log, self: uint32(os.Getpid())}, nil
}

func (w *WFP) Capabilities() platform.Capabilities {
	return platform.Capabilities{Name: "wfp", CanRetroDrop: true, PeriodicStat: true}
}

// Restartable: Start may follow Stop (game mode).
func (w *WFP) Restartable() {}

func (w *WFP) Start(ctx context.Context, h platform.Handler) error {
	if !activeWFP.CompareAndSwap(nil, w) {
		return errors.New("WFP: already started")
	}
	w.h = h
	w.flows, w.byID = map[tuple]*wfpFlow{}, map[uint64]*wfpFlow{}
	w.blocks, w.byRule = map[blockKey]*blockFilter{}, map[uint64]blockKey{}
	w.devices = dosDevices()
	w.events = make(chan netEvent, 1024)
	w.kernel = make(chan kernelEvent, 16384)
	w.appIDs = map[string]string{}
	w.started = map[uint32]startedProc{}
	w.descs = map[string]describedFile{}
	fail := func(err error) error {
		w.close()
		activeWFP.Store(nil)
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return fmt.Errorf("%w: %v", ErrNeedAdmin, err)
		}
		return err
	}
	var err error
	w.sess, err = wf.New(&wf.Options{Name: "Trafend", Description: "Trafend 防火墙", Dynamic: true}) // l10n:keep: Windows shows it to admins, made before the language is known
	if err != nil {
		return fail(fmt.Errorf("WFP: %w", err))
	}
	if err := w.sess.AddProvider(&wf.Provider{ID: wfpProvider, Name: "Trafend", Description: "Trafend 防火墙"}); err != nil { // l10n:keep
		return fail(fmt.Errorf("WFP provider: %w", err))
	}
	if err := w.sess.AddSublayer(&wf.Sublayer{ID: wfpSublayer, Name: "Trafend", Description: "Trafend 的拦截规则", // l10n:keep
		Provider: wfpProvider, Weight: 0x7fff}); err != nil {
		return fail(fmt.Errorf("WFP sublayer: %w", err))
	}
	if r, _, _ := procEngineOpen.Call(0, rpcAuthnWinNT, 0, 0, uintptr(unsafe.Pointer(&w.engine))); r != 0 {
		return fail(fmt.Errorf("WFP engine: %w", windows.Errno(r)))
	}
	// Net events say when one of Trafend's filters stopped something,
	// and, with port scanning drops, when the system dropped a connection
	// to a port nothing listens on (how scans show). Put back on stop.
	w.saved = map[uint32]uint64{}
	for _, o := range []struct {
		opt uint32
		on  uint64
	}{{optCollectNetEvents, 1}, {optNetEventKeywords, keywordPortScanningDrop}} {
		old, err := w.option(o.opt)
		if err != nil {
			return fail(fmt.Errorf("WFP option %d: %w", o.opt, err))
		}
		if old&o.on != o.on {
			if err := w.setOption(o.opt, old|o.on); err != nil {
				return fail(fmt.Errorf("WFP option %d: %w", o.opt, err))
			}
			w.saved[o.opt] = old
		}
	}
	var sub struct {
		Template uintptr
		Flags    uint32
		Session  windows.GUID
	}
	if r, _, _ := procNetEventSub.Call(uintptr(w.engine), uintptr(unsafe.Pointer(&sub)), netEventCallback, 0, uintptr(unsafe.Pointer(&w.sub))); r != 0 {
		return fail(fmt.Errorf("WFP subscribe: %w", windows.Errno(r)))
	}
	if w.etw, err = startETW(w.onKernel); err != nil {
		return fail(err)
	}
	ctx, w.cancel = context.WithCancel(context.Background())
	for _, f := range []func(context.Context){w.eventLoop, w.housekeeping} {
		w.wg.Add(1)
		go func() { defer w.wg.Done(); f(ctx) }()
	}
	w.Log.Info("WFP interception started", "optionsChanged", len(w.saved))
	return nil
}

// Stop removes every filter (the dynamic session ends) and puts the
// engine options back.
func (w *WFP) Stop() error {
	if w.cancel == nil {
		return nil
	}
	w.cancel()
	w.close()
	w.wg.Wait()
	w.cancel = nil
	activeWFP.Store(nil)
	return nil
}

func (w *WFP) close() {
	if w.etw != nil {
		w.etw.stop()
		w.etw = nil
	}
	if w.sub != 0 {
		procNetEventUnsub.Call(uintptr(w.engine), uintptr(w.sub))
		w.sub = 0
	}
	if w.engine != 0 {
		for opt, v := range w.saved {
			w.setOption(opt, v)
		}
		procEngineClose.Call(uintptr(w.engine))
		w.engine = 0
	}
	if w.sess != nil {
		w.sess.Close()
		w.sess = nil
	}
}

func (w *WFP) option(opt uint32) (uint64, error) {
	var p *fwpValue
	if r, _, _ := procEngineGetOption.Call(uintptr(w.engine), uintptr(opt), uintptr(unsafe.Pointer(&p))); r != 0 {
		return 0, windows.Errno(r)
	}
	defer procFreeMemory.Call(uintptr(unsafe.Pointer(&p)))
	if p.Type != fwpUint32 {
		return 0, nil
	}
	return uint64(uint32(p.Value)), nil
}

func (w *WFP) setOption(opt uint32, v uint64) error {
	val := fwpValue{Type: fwpUint32, Value: v}
	if r, _, _ := procEngineSetOption.Call(uintptr(w.engine), uintptr(opt), uintptr(unsafe.Pointer(&val))); r != 0 {
		return windows.Errno(r)
	}
	return nil
}

// onNetEvent runs on a thread of WFP's: it copies what matters and returns.
func onNetEvent(_ uintptr, e *netEvent3) uintptr {
	w := activeWFP.Load()
	if w == nil || e == nil {
		return 0
	}
	w.raw.Add(1)
	if e.Detail == nil || e.Type != eventClassifyDrop {
		return 0
	}
	h := &e.Header
	const need = flagIPProtocol | flagLocalAddr | flagRemoteAddr | flagIPVersion
	if h.Flags&need != need || (h.IPProtocol != protoTCP && h.IPProtocol != protoUDP) {
		return 0
	}
	d := e.Detail
	if d.IsLoopback != 0 {
		return 0
	}
	ne := netEvent{filterID: d.FilterID,
		inbound: d.Direction == dirInbound || d.Direction == dirInboundMS, dir: d.Direction, v6: h.IPVersion == 1}
	var local, remote netip.Addr
	if ne.v6 {
		local, remote = netip.AddrFrom16(h.LocalAddr).Unmap(), netip.AddrFrom16(h.RemoteAddr).Unmap()
	} else {
		local, remote = addr4(h.LocalAddr), addr4(h.RemoteAddr)
	}
	if !remote.IsValid() || remote.IsUnspecified() || remote.IsLoopback() || h.RemotePort == 0 && h.IPProtocol == protoTCP {
		return 0
	}
	ne.t = tuple{h.IPProtocol, netip.AddrPortFrom(local, h.LocalPort), netip.AddrPortFrom(remote, h.RemotePort)}
	if h.Flags&flagAppID != 0 && h.AppID.Size >= 2 && h.AppID.Data != nil {
		ne.appID = windows.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(h.AppID.Data)), h.AppID.Size/2))
	}
	select {
	case w.events <- ne:
	default:
		w.lost.Add(1)
	}
	return 0
}

// addr4 reads an IPv4 address WFP keeps as a host-order UINT32.
func addr4(b [16]byte) netip.Addr {
	v := binary.LittleEndian.Uint32(b[:4])
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func (w *WFP) eventLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-w.events:
			if o, ok := w.h.(platform.InboundObserver); ok && e.inbound {
				o.InboundDropped(e.t.remote, e.t.local, protoName(e.t.proto))
			}
			w.dropped(e)
		case e := <-w.kernel:
			w.onConnection(e)
		}
	}
}

// onKernel runs on the ETW thread: it notes process starts and queues
// network events.
func (w *WFP) onKernel(ev etwEvent) {
	if ev.process {
		w.processStarted(ev)
		return
	}
	id, b := ev.id, ev.data
	var e kernelEvent
	switch {
	case id >= 10 && id <= 15, id == 42, id == 43:
		if len(b) < 20 {
			return
		}
		e.t = tuple{protoTCP, netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), beUint16(b[18:])),
			netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[8:12])), beUint16(b[16:]))}
	case id >= 26 && id <= 31, id == 58, id == 59:
		if len(b) < 44 {
			return
		}
		e.v6 = true
		e.t = tuple{protoTCP, netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[24:40])).Unmap(), beUint16(b[42:])),
			netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), beUint16(b[40:]))}
	default:
		return
	}
	switch id {
	case 14, 30: // retransmissions: counted when sent first
		return
	case 42, 43, 58, 59:
		e.t.proto = protoUDP
	}
	r := e.t.remote.Addr()
	if r.IsLoopback() || r.IsUnspecified() || r.IsMulticast() || e.t.local.Addr().IsLoopback() {
		return
	}
	e.id = id
	e.pid = binary.LittleEndian.Uint32(b)
	e.size = int64(binary.LittleEndian.Uint32(b[4:]))
	select {
	case w.kernel <- e:
	default:
		w.lost.Add(1)
	}
}

// processStarted remembers a new process's program: a short-lived one is
// gone by the time its connection is judged (ETW reports within a second).
// The event's fields before the image name differ between versions, so
// the name is found by its \Device\ prefix.
func (w *WFP) processStarted(ev etwEvent) {
	if len(ev.data) < 4 {
		return
	}
	pid := binary.LittleEndian.Uint32(ev.data)
	name := imageName(ev.data)
	if name == "" {
		return
	}
	path := w.dosPath(name)
	w.mu.Lock()
	w.started[pid] = startedProc{path, time.Now()}
	w.mu.Unlock()
	if pj, ok := w.h.(platform.Prejudger); ok && !strings.HasPrefix(strings.ToLower(path), systemRoot) {
		go w.prejudge(pj, pid, path)
	}
}

// prejudge asks the core about a program as it starts: one the user has
// not decided on is stopped before its first connection leaves (ETW
// reports connections only once made: a short request, an update
// check, would get through). Its first stopped connection asks.
func (w *WFP) prejudge(pj platform.Prejudger, pid uint32, path string) {
	proc := w.described(path)
	if proc == nil {
		return
	}
	p := *proc
	p.PID = int(pid)
	if !pj.Prejudge(&p) {
		return
	}
	if id := w.appID(path); id != "" {
		w.blockApp(id)
	}
}

// described is a program's file details, kept a while: programs start
// again and again, and checking a signature takes time.
func (w *WFP) described(path string) *platform.Process {
	w.mu.Lock()
	d, ok := w.descs[path]
	w.mu.Unlock()
	if ok && time.Since(d.at) < 10*time.Minute {
		return d.p
	}
	p := &platform.Process{}
	describeFile(p, path)
	w.mu.Lock()
	if len(w.descs) > 2048 {
		clear(w.descs)
	}
	w.descs[path] = describedFile{p, time.Now()}
	w.mu.Unlock()
	return p
}

type describedFile struct {
	p  *platform.Process
	at time.Time
}

// blockApp stops all outgoing connections of an app.
func (w *WFP) blockApp(appID string) {
	k := blockKey{appID: appID}
	w.mu.Lock()
	if b, ok := w.blocks[k]; ok {
		b.lastHit = time.Now()
		w.mu.Unlock()
		return
	}
	b := &blockFilter{kernel: map[uint64]bool{}, lastHit: time.Now()}
	w.blocks[k] = b
	sess := w.sess
	w.mu.Unlock()
	if sess == nil {
		return
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		guid, err := windows.GenerateGUID()
		if err != nil {
			continue
		}
		r := &wf.Rule{ID: wf.RuleID(guid), Name: "Trafend 等你决定", Layer: layer, Sublayer: wfpSublayer, Provider: wfpProvider, // l10n:keep
			Weight: 1000, Action: wf.ActionBlock, Conditions: []*wf.Match{
				{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
				// talking to programs on this computer is not going online
				{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
			}}
		if err := sess.AddRule(r); err != nil {
			w.Log.Warn("WFP: app block filter", "app", appID, "err", err)
			continue
		}
		w.mu.Lock()
		b.ids = append(b.ids, r.ID)
		b.kernel[r.KernelID] = true
		w.byRule[r.KernelID] = k
		w.mu.Unlock()
	}
}

// guardInbound stops connections coming in to the programs that listen
// and that the core says may not be reached, before any is made: one
// app-wide filter each at the accept layers. Without it a connection is
// cut only once ETW reports it, and an IPv6 one is not cut at all. Run
// every couple of seconds: a program that starts listening in between
// is handled the old way until the next run.
func (w *WFP) guardInbound(g platform.InboundGuard) {
	want := map[string]bool{}
	asked := map[uint32]bool{}
	for _, l := range listeners() {
		pid := l.pid
		if asked[pid] || pid <= 4 || pid == w.self {
			continue
		}
		asked[pid] = true
		proc := w.procs.get(pid)
		if proc == nil || proc.Path == "" {
			continue
		}
		if !g.BlockInbound(proc) {
			continue
		}
		if id := w.appID(proc.Path); id != "" {
			want[id] = true
		}
	}
	w.mu.Lock()
	var gone []blockKey
	for k, b := range w.blocks {
		if b.guard && !want[k.appID] {
			gone = append(gone, k)
		}
	}
	for id := range want {
		if _, ok := w.blocks[blockKey{appID: id, inbound: true}]; ok {
			delete(want, id)
		}
	}
	w.mu.Unlock()
	for _, k := range gone {
		w.unblock(k)
	}
	for id := range want {
		w.guardApp(id)
	}
}

// guardApp stops all connections coming in to an app but those from this
// computer.
func (w *WFP) guardApp(appID string) {
	k := blockKey{appID: appID, inbound: true}
	b := &blockFilter{kernel: map[uint64]bool{}, lastHit: time.Now(), guard: true}
	w.mu.Lock()
	w.blocks[k] = b
	sess := w.sess
	w.mu.Unlock()
	if sess == nil {
		return
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6} {
		guid, err := windows.GenerateGUID()
		if err != nil {
			continue
		}
		r := &wf.Rule{ID: wf.RuleID(guid), Name: "Trafend 阻止连入", Layer: layer, Sublayer: wfpSublayer, Provider: wfpProvider, // l10n:keep
			Weight: 1000, Action: wf.ActionBlock, Conditions: []*wf.Match{
				{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
				{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
			}}
		if err := sess.AddRule(r); err != nil {
			w.Log.Warn("WFP: inbound guard filter", "app", appID, "err", err)
			continue
		}
		w.mu.Lock()
		b.ids = append(b.ids, r.ID)
		b.kernel[r.KernelID] = true
		w.byRule[r.KernelID] = k
		w.mu.Unlock()
	}
}

// ReleaseApp lifts the filters that stop the app at path: the user
// allowed it (platform.AppReleaser).
func (w *WFP) ReleaseApp(path string) {
	id := w.appID(path)
	if id == "" {
		return
	}
	w.mu.Lock()
	var keys []blockKey
	for k, b := range w.blocks {
		if k.appID == id && !b.guard {
			keys = append(keys, k)
		}
	}
	w.mu.Unlock()
	for _, k := range keys {
		w.unblock(k)
	}
}

// imageName finds the NT path (\Device\…) in a process start event.
func imageName(b []byte) string {
	prefix := []byte{'\\', 0, 'D', 0, 'e', 0, 'v', 0, 'i', 0, 'c', 0, 'e', 0, '\\', 0}
	for i := 4; i+len(prefix) <= len(b); i += 2 {
		if string(b[i:i+len(prefix)]) != string(prefix) {
			continue
		}
		u := unsafe.Slice((*uint16)(unsafe.Pointer(&b[i])), (len(b)-i)/2)
		return windows.UTF16ToString(u)
	}
	return ""
}

func beUint16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

// onConnection: a connection began, carried bytes or ended. New ones go
// to the core: TCP when it connects or is accepted, UDP on its first
// packet out.
func (w *WFP) onConnection(e kernelEvent) {
	now := time.Now()
	w.mu.Lock()
	f, ok := w.flows[e.t]
	switch e.id {
	case 13, 29: // disconnected
		if ok {
			delete(w.flows, e.t)
			delete(w.byID, f.id)
		}
		w.mu.Unlock()
		if ok {
			w.h.FlowStats(f.id, f.in, f.out)
			w.h.FlowClosed(f.id)
		}
		return
	case 10, 26, 42, 58: // sent
		if ok {
			f.out += e.size
			f.last = now
		}
	case 11, 27, 43, 59: // received
		if ok {
			f.in += e.size
			f.last = now
		}
	}
	isNew := !ok && (e.id == 12 || e.id == 28 || e.id == 15 || e.id == 31 || e.id == 42 || e.id == 58)
	if !isNew {
		w.mu.Unlock()
		return
	}
	f = &wfpFlow{id: w.nextID.Add(1), t: e.t, v6: e.v6, inbound: e.id == 15 || e.id == 31, pid: e.pid, at: now, last: now}
	if e.id == 42 || e.id == 58 {
		f.out = e.size
	}
	w.flows[e.t] = f
	w.byID[f.id] = f
	w.mu.Unlock()
	go w.judge(f, false)
}

// dropped: one of Trafend's filters stopped a connection. The core is
// asked again now and then, so an app the user since allowed gets through.
func (w *WFP) dropped(e netEvent) {
	w.mu.Lock()
	k, ok := w.byRule[e.filterID]
	if !ok {
		w.mu.Unlock()
		return // another firewall's
	}
	if _, known := w.flows[e.t]; known {
		w.mu.Unlock()
		return
	}
	b := w.blocks[k]
	now := time.Now()
	b.lastHit = now
	if b.asking || now.Sub(b.lastAsk) < 5*time.Second {
		w.mu.Unlock()
		return
	}
	b.asking, b.lastAsk = true, now
	// the direction is the filter's: the event's has been seen saying
	// out for a connection stopped coming in, which, asked about as
	// going out and allowed, lifted the filter
	if e.inbound != k.inbound {
		w.Log.Debug("WFP: drop event direction differs from its filter", "event", e.inbound, "filter", k.inbound, "dir", e.dir)
	}
	f := &wfpFlow{id: w.nextID.Add(1), t: e.t, v6: e.v6, inbound: k.inbound, appID: e.appID, at: now, blocked: true, rule: &k}
	w.byID[f.id] = f
	w.mu.Unlock()
	go w.judge(f, true)
}

func (w *WFP) judge(f *wfpFlow, again bool) {
	pid := f.pid
	if pid == 0 {
		pid = ownerFromTables(f.t.proto, f.t.local.Port(), f.v6)
	}
	proc := w.procs.get(pid)
	// Gone already: its start event says what it was. ETW delivers each
	// CPU's buffer on its own, so that event may still be on its way.
	for i := 0; (proc == nil || proc.Path == "") && pid > 4 && i < 15; i++ {
		w.mu.Lock()
		sp, ok := w.started[pid]
		w.mu.Unlock()
		if ok {
			proc = &platform.Process{PID: int(pid)}
			describeFile(proc, sp.path)
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if (proc == nil || proc.Path == "") && f.appID != "" {
		// a connection stopped before it was made is in no table: the
		// filter's app ID names the program; its file says the rest
		// (signature, name), as for any process
		if path := w.dosPath(f.appID); path != "" {
			if d := w.described(path); d != nil {
				p := *d
				p.Path = path
				proc = &p
			}
		}
	}
	if f.appID == "" && proc != nil {
		id := w.appID(proc.Path)
		w.mu.Lock()
		f.appID = id
		w.mu.Unlock()
	}
	fl := platform.Flow{ID: f.id, Inbound: f.inbound, Protocol: protoName(f.t.proto), Local: f.t.local, Remote: f.t.remote,
		Proc: proc, Self: pid != 0 && pid == w.self}
	d := w.h.NewFlow(fl)
	k := blockKey{f.appID, f.t.remote.Addr(), f.inbound}
	if f.rule != nil {
		k = *f.rule
	}
	if again {
		w.mu.Lock()
		if b, ok := w.blocks[k]; ok {
			b.asking = false
		}
		w.mu.Unlock()
		if d == platform.Allow {
			w.unblock(k)
		}
		w.h.FlowClosed(f.id) // it never started
		w.mu.Lock()
		delete(w.byID, f.id)
		w.mu.Unlock()
		return
	}
	if d == platform.Drop {
		w.block(f)
	}
}

func protoName(p uint8) string {
	if p == protoTCP {
		return "tcp"
	}
	return "udp"
}

func (w *WFP) Resume(id uint64, d platform.Decision) { w.Update(id, d) }

func (w *WFP) Update(id uint64, d platform.Decision) {
	w.mu.Lock()
	f, ok := w.byID[id]
	w.mu.Unlock()
	if !ok {
		return
	}
	if d == platform.Allow {
		w.unblock(blockKey{f.appID, f.t.remote.Addr(), f.inbound})
		return
	}
	w.block(f)
}

// block cuts the flow where Windows can and stops the app reaching the
// address until the core says otherwise.
func (w *WFP) block(f *wfpFlow) {
	w.mu.Lock()
	f.blocked = true
	w.mu.Unlock()
	if f.t.proto == protoTCP {
		cutTCP4(f.t) // IPv6 has no such call: the connection lives on
	}
	if f.appID == "" {
		return
	}
	k := blockKey{f.appID, f.t.remote.Addr(), f.inbound}
	w.mu.Lock()
	if b, ok := w.blocks[k]; ok {
		b.lastHit = time.Now()
		w.mu.Unlock()
		return
	}
	b := &blockFilter{kernel: map[uint64]bool{}, lastHit: time.Now()}
	w.blocks[k] = b
	sess := w.sess
	w.mu.Unlock()
	if sess == nil {
		return
	}
	layer := wf.LayerALEAuthConnectV4
	switch {
	case f.v6 && f.inbound:
		layer = wf.LayerALEAuthRecvAcceptV6
	case f.v6:
		layer = wf.LayerALEAuthConnectV6
	case f.inbound:
		layer = wf.LayerALEAuthRecvAcceptV4
	}
	remote := k.remote
	if f.v6 && remote.Is4() {
		remote = netip.AddrFrom16(remote.As16()) // a dual-stack socket's IPv4 peer
	}
	guid, err := windows.GenerateGUID()
	if err != nil {
		return
	}
	r := &wf.Rule{ID: wf.RuleID(guid), Name: "Trafend 拦截", Layer: layer, Sublayer: wfpSublayer, Provider: wfpProvider, // l10n:keep
		Weight: 1000, Action: wf.ActionBlock, Conditions: []*wf.Match{
			{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: k.appID},
			{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: remote},
		}}
	if err := sess.AddRule(r); err != nil {
		w.Log.Warn("WFP: block filter", "app", k.appID, "remote", k.remote, "err", err)
		w.mu.Lock()
		delete(w.blocks, k)
		w.mu.Unlock()
		return
	}
	w.mu.Lock()
	b.ids = append(b.ids, r.ID)
	b.kernel[r.KernelID] = true
	w.byRule[r.KernelID] = k
	w.mu.Unlock()
}

func (w *WFP) unblock(k blockKey) {
	w.mu.Lock()
	b, ok := w.blocks[k]
	if ok {
		delete(w.blocks, k)
		for id := range b.kernel {
			delete(w.byRule, id)
		}
	}
	sess := w.sess
	w.mu.Unlock()
	if !ok || sess == nil {
		return
	}
	for _, id := range b.ids {
		sess.DeleteRule(id)
	}
}

// housekeeping reports bytes, ends flows that went quiet or that Windows
// no longer has, and drops block filters nothing has hit for a while
// (the core is asked again on the next try).
func (w *WFP) housekeeping(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for n := 0; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		var live map[tuple]bool
		if g, ok := w.h.(platform.InboundGuard); ok && n%2 == 0 {
			w.guardInbound(g)
		}
		if n%15 == 0 {
			live = tcpConnections() // a missed disconnect
		}
		type stat struct {
			id      uint64
			in, out int64
		}
		var stats []stat
		var closed []uint64
		var stale []blockKey
		now := time.Now()
		w.mu.Lock()
		for k, f := range w.flows {
			if f.reported != [2]int64{f.in, f.out} {
				f.reported = [2]int64{f.in, f.out}
				stats = append(stats, stat{f.id, f.in, f.out})
			}
			var gone bool
			switch {
			case f.blocked:
				gone = now.Sub(f.at) > time.Minute
			case f.t.proto == protoUDP:
				gone = now.Sub(f.last) > 2*time.Minute
			default:
				gone = live != nil && !live[k] && now.Sub(f.at) > 30*time.Second
			}
			if gone {
				delete(w.flows, k)
				delete(w.byID, f.id)
				closed = append(closed, f.id)
			}
		}
		for pid, sp := range w.started {
			if now.Sub(sp.at) > 10*time.Minute {
				delete(w.started, pid)
			}
		}
		for k, b := range w.blocks {
			if now.Sub(b.lastHit) > 10*time.Minute && !b.asking && !b.guard {
				stale = append(stale, k)
			}
		}
		w.mu.Unlock()
		for _, s := range stats {
			w.h.FlowStats(s.id, s.in, s.out)
		}
		for _, id := range closed {
			w.h.FlowClosed(id)
		}
		for _, k := range stale {
			w.unblock(k)
		}
		if n := w.lost.Swap(0); n > 0 {
			w.Log.Warn("WFP: events lost", "n", n)
		}
	}
}

// appID is WFP's name for a program file, as filters match it.
func (w *WFP) appID(path string) string {
	if path == "" || path == "System" {
		return ""
	}
	w.mu.Lock()
	id, ok := w.appIDs[path]
	w.mu.Unlock()
	if ok {
		return id
	}
	id, err := wf.AppID(path)
	if err != nil {
		id = ""
	}
	w.mu.Lock()
	if len(w.appIDs) > 4096 {
		clear(w.appIDs)
	}
	w.appIDs[path] = id
	w.mu.Unlock()
	return id
}

// tcpConnections lists the TCP connections Windows has, as tuples (nil
// when the tables cannot be read). IPv4 peers of dual-stack sockets are
// listed unmapped, as net events give them.
func tcpConnections() map[tuple]bool {
	le := binary.LittleEndian
	m := map[tuple]bool{}
	for _, v6 := range []bool{false, true} {
		af := uintptr(afInet)
		if v6 {
			af = afInet6
		}
		b, err := table(procGetExtendedTcp, af, tcpTableOwnerPIDAll)
		if err != nil || len(b) < 4 {
			return nil
		}
		n := int(le.Uint32(b))
		row := 24
		if v6 {
			row = 56
		}
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			r := b[4+i*row:]
			var t tuple
			if v6 {
				t = tuple{protoTCP, netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[0:16])).Unmap(), port(le.Uint32(r[20:]))),
					netip.AddrPortFrom(netip.AddrFrom16([16]byte(r[24:40])).Unmap(), port(le.Uint32(r[44:])))}
			} else {
				t = tuple{protoTCP, netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[4:8])), port(le.Uint32(r[8:]))),
					netip.AddrPortFrom(netip.AddrFrom4([4]byte(r[12:16])), port(le.Uint32(r[16:])))}
			}
			m[t] = true
		}
	}
	return m
}

// dosPath turns WFP's \device\harddiskvolume3\... into C:\....
func (w *WFP) dosPath(p string) string {
	lp := strings.ToLower(p)
	for dev, drive := range w.devices {
		if strings.HasPrefix(lp, dev+`\`) {
			return drive + p[len(dev):]
		}
	}
	return p
}

func dosDevices() map[string]string {
	m := map[string]string{}
	buf := make([]uint16, 512)
	for c := 'A'; c <= 'Z'; c++ {
		drive := string(c) + ":"
		d, _ := windows.UTF16PtrFromString(drive)
		r, _, _ := procQueryDosDeviceW.Call(uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if r == 0 {
			continue
		}
		m[strings.ToLower(windows.UTF16ToString(buf))] = drive
	}
	return m
}

// ReportsInboundDrops: every connection coming in that a firewall
// stopped reaches the handler (InboundDropped), the system firewall's too.
func (w *WFP) ReportsInboundDrops() bool { return true }

// Listening lists the programs waiting for connections from other devices.
func (w *WFP) Listening() []platform.Listening {
	var out []platform.Listening
	seen := map[netip.AddrPort]bool{}
	for _, l := range listeners() {
		if l.pid <= 4 || l.pid == w.self || seen[l.local] {
			continue
		}
		seen[l.local] = true
		proc := w.procs.get(l.pid)
		if proc == nil || proc.Path == "" {
			continue
		}
		out = append(out, platform.Listening{Proc: proc, Local: l.local, Protocol: "tcp"})
	}
	return out
}
