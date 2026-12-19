package winfw

// A real-time ETW session on Microsoft-Windows-Kernel-Network: Windows'
// own report of every TCP and UDP send, receive, connect and disconnect,
// with the process ID and the byte count. Needs administrator rights; no
// driver of Trafend's.

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAdvapi          = windows.NewLazySystemDLL("advapi32.dll")
	procStartTrace     = modAdvapi.NewProc("StartTraceW")
	procControlTrace   = modAdvapi.NewProc("ControlTraceW")
	procEnableTraceEx2 = modAdvapi.NewProc("EnableTraceEx2")
	procOpenTrace      = modAdvapi.NewProc("OpenTraceW")
	procProcessTrace   = modAdvapi.NewProc("ProcessTrace")
	procCloseTrace     = modAdvapi.NewProc("CloseTrace")

	kernelNetwork = windows.GUID{Data1: 0x7dd42a49, Data2: 0x5329, Data3: 0x4832, Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}}
	kernelProcess = windows.GUID{Data1: 0x22fb2cd6, Data2: 0x0e7b, Data3: 0x422b, Data4: [8]byte{0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}}

	etwCallback = windows.NewCallback(onETWEvent)
	etwMu       sync.Mutex
	etwHandlers = map[uintptr]func(e etwEvent){}
)

const (
	etwSessionName = "Trafend-Network"

	wnodeFlagTracedGUID       = 0x00020000
	eventTraceRealTimeMode    = 0x00000100
	eventTraceUseMsFlushTimer = 0x00000010
	eventTraceControlStop     = 1
	enableProvider            = 1
	traceLevelVerbose         = 5
	keywordIPv4               = 0x10
	keywordIPv6               = 0x20
	keywordProcess            = 0x10
	processTraceRealTime      = 0x00000100
	processTraceEventRecord   = 0x10000000
	invalidTrace              = ^uint64(0)

	propsSize = 120 // EVENT_TRACE_PROPERTIES (x64)
	nameRoom  = 1024
)

// eventHeader is the start of EVENT_RECORD (x64) up to what is read.
type eventRecord struct {
	Size           uint16
	HeaderType     uint16
	Flags          uint16
	EventProperty  uint16
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	ProviderID     windows.GUID
	ID             uint16 // EVENT_DESCRIPTOR
	Version        uint8
	Channel        uint8
	Level          uint8
	Opcode         uint8
	Task           uint16
	Keyword        uint64
	ProcessorTime  uint64
	ActivityID     windows.GUID
	BufferContext  uint32
	ExtendedCount  uint16
	UserDataLength uint16
	ExtendedData   uintptr
	UserData       unsafe.Pointer
	UserContext    uintptr
}

// etwEvent is one event: which provider (process or network), its ID and
// version, and its data, valid only during the call.
type etwEvent struct {
	process bool
	id      uint16
	version uint8
	data    []byte
}

// etwSession is one running session and its consumer.
type etwSession struct {
	session uint64
	trace   uint64
	props   []byte
	key     uintptr
	done    chan struct{}
}

// startETW starts the session and calls fn for each event of
// Kernel-Network and each process start of Kernel-Process, on one thread
// of its own, until stop.
func startETW(fn func(e etwEvent)) (*etwSession, error) {
	name, _ := windows.UTF16FromString(etwSessionName)
	s := &etwSession{props: make([]byte, propsSize+nameRoom), done: make(chan struct{})}
	reset := func() {
		clear(s.props)
		le := func(off int, v uint32) { *(*uint32)(unsafe.Pointer(&s.props[off])) = v }
		le(0, uint32(len(s.props))) // Wnode.BufferSize
		le(40, 1)                   // Wnode.ClientContext: QPC
		le(44, wnodeFlagTracedGUID) // Wnode.Flags
		// FlushTimer in milliseconds: a program that connects a moment
		// after it starts must be seen starting first (prejudge)
		le(64, eventTraceRealTimeMode|eventTraceUseMsFlushTimer)
		le(68, 100)
		le(116, propsSize)
	}
	reset()
	r, _, _ := procStartTrace.Call(uintptr(unsafe.Pointer(&s.session)), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&s.props[0])))
	if r == uintptr(windows.ERROR_ALREADY_EXISTS) {
		// left over from a service that died: take it over
		procControlTrace.Call(0, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&s.props[0])), eventTraceControlStop)
		reset()
		r, _, _ = procStartTrace.Call(uintptr(unsafe.Pointer(&s.session)), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&s.props[0])))
	}
	if r != 0 {
		return nil, fmt.Errorf("ETW session: %w", windows.Errno(r))
	}
	if r, _, _ := procEnableTraceEx2.Call(uintptr(s.session), uintptr(unsafe.Pointer(&kernelNetwork)), enableProvider,
		traceLevelVerbose, keywordIPv4|keywordIPv6, 0, 0, 0); r != 0 {
		s.stopSession()
		return nil, fmt.Errorf("ETW kernel network: %w", windows.Errno(r))
	}
	if r, _, _ := procEnableTraceEx2.Call(uintptr(s.session), uintptr(unsafe.Pointer(&kernelProcess)), enableProvider,
		traceLevelVerbose, keywordProcess, 0, 0, 0); r != 0 {
		s.stopSession()
		return nil, fmt.Errorf("ETW kernel process: %w", windows.Errno(r))
	}

	var logfile [448]byte // EVENT_TRACE_LOGFILEW (x64)
	*(**uint16)(unsafe.Pointer(&logfile[8])) = &name[0]
	*(*uint32)(unsafe.Pointer(&logfile[28])) = processTraceRealTime | processTraceEventRecord
	*(*uintptr)(unsafe.Pointer(&logfile[424])) = etwCallback
	etwMu.Lock()
	for k := uintptr(1); ; k++ {
		if _, ok := etwHandlers[k]; !ok {
			s.key = k
			break
		}
	}
	etwHandlers[s.key] = fn
	etwMu.Unlock()
	*(*uintptr)(unsafe.Pointer(&logfile[440])) = s.key // Context
	r1, _, _ := procOpenTrace.Call(uintptr(unsafe.Pointer(&logfile[0])))
	runtime.KeepAlive(name)
	if uint64(r1) == invalidTrace {
		s.stopSession()
		s.forget()
		return nil, errors.New("ETW: cannot open the session")
	}
	s.trace = uint64(r1)
	go func() {
		defer close(s.done)
		runtime.LockOSThread()
		r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&s.trace)), 1, 0, 0)
		etwProcessResult.Store(uint32(r))
	}()
	return s, nil
}

func (s *etwSession) stop() {
	s.stopSession()
	<-s.done
	procCloseTrace.Call(uintptr(s.trace))
	s.forget()
}

func (s *etwSession) stopSession() {
	name, _ := windows.UTF16FromString(etwSessionName)
	procControlTrace.Call(uintptr(s.session), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&s.props[0])), eventTraceControlStop)
}

func (s *etwSession) forget() {
	etwMu.Lock()
	delete(etwHandlers, s.key)
	etwMu.Unlock()
}

var etwRaw, etwProcessResult atomic.Uint32

func onETWEvent(r *eventRecord) uintptr {
	etwRaw.Add(1)
	if r == nil || r.UserData == nil {
		return 0
	}
	process := r.ProviderID == kernelProcess
	if !process && r.ProviderID != kernelNetwork || process && r.ID != 1 {
		return 0
	}
	etwMu.Lock()
	fn := etwHandlers[r.UserContext]
	etwMu.Unlock()
	if fn != nil {
		fn(etwEvent{process, r.ID, r.Version, unsafe.Slice((*byte)(r.UserData), r.UserDataLength)})
	}
	return 0
}
