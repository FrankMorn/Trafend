//go:build windows

package winfw

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/l10n"
)

// procCache maps process IDs to what is known about the process; entries
// are checked against the process's start time, since IDs are reused.
type procCache struct {
	mu     sync.Mutex
	m      map[uint32]procCached
	agents map[uint32]agentCached // ancestors looked at for agentOf
}

type agentCached struct {
	start int64
	ref   *platform.AgentRef
	seen  time.Time
}

type procCached struct {
	p    *platform.Process
	seen time.Time
}

var systemRoot = strings.ToLower(filepath.Clean(os.Getenv("SystemRoot"))) + `\`

func (c *procCache) get(pid uint32) *platform.Process {
	switch pid {
	case 0:
		return nil
	case 4:
		return &platform.Process{PID: 4, Path: "System", Name: "System", Vendor: "Microsoft", Platform: true, SigningID: "system"}
	}
	start := startTime(pid)
	c.mu.Lock()
	if e, ok := c.m[pid]; ok && e.p.StartTime == start {
		e.seen = time.Now()
		c.m[pid] = e
		c.mu.Unlock()
		return e.p
	}
	c.mu.Unlock()
	p := &platform.Process{PID: int(pid), StartTime: start}
	path, err := imagePath(pid)
	if err != nil {
		// protected processes refuse even administrators: at least the
		// executable's name, from a process snapshot
		if name := snapshotName(pid); name != "" {
			path, err = name, nil
			// Only Microsoft- or antimalware-signed code runs protected.
			p.Platform, p.SigningID, p.Vendor = true, strings.ToLower(name), l10n.N("受保护的系统进程")
		}
	}
	if err == nil && !p.Platform {
		describeFile(p, path)
	} else if err == nil {
		p.Path = path
	}
	if err == nil && !p.Platform && known.DevBuild(p.Path) {
		p.Responsible = c.toolchainParent(pid, start)
	}
	p.Agent = c.agentOf(pid, start, path, 0)
	if err == nil && !p.Platform {
		p.Launcher = c.startedBy(pid, start, path)
	}
	if err == nil && risk.ScriptTool(path) {
		// PowerShell, mshta, certutil…: what it ran and who started it
		// tell a script the user ran from one a document dropped
		p.Cmdline, p.StartedBy = known.Redact(cmdline(pid)), launcher(pid)
	}
	c.mu.Lock()
	if c.m == nil {
		c.m = map[uint32]procCached{}
	}
	c.m[pid] = procCached{p, time.Now()}
	if len(c.m) > 4096 { // forget processes not seen for a while
		for k, e := range c.m {
			if time.Since(e.seen) > 10*time.Minute {
				delete(c.m, k)
			}
		}
	}
	c.mu.Unlock()
	return p
}

func openProc(pid uint32) (windows.Handle, error) {
	return windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
}

func startTime(pid uint32) int64 {
	h, err := openProc(pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var c, e, k, u windows.Filetime
	if windows.GetProcessTimes(h, &c, &e, &k, &u) != nil {
		return 0
	}
	return c.Nanoseconds()
}

func imagePath(pid uint32) (string, error) {
	h, err := openProc(pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

// versionInfo reads the display name (FileDescription, else ProductName)
// and company from the executable's version resource.
func versionInfo(path string) (desc, product, company string) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil || size == 0 {
		return "", "", ""
	}
	data := make([]byte, size)
	if windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&data[0])) != nil {
		return "", "", ""
	}
	var tp unsafe.Pointer
	var tl uint32
	langs := []string{"040904b0", "040904e4", "080404b0", "000004b0"}
	if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\VarFileInfo\Translation`, unsafe.Pointer(&tp), &tl) == nil && tl >= 4 {
		t := unsafe.Slice((*uint16)(tp), tl/2)
		langs = append([]string{fmt.Sprintf("%04x%04x", t[0], t[1])}, langs...)
	}
	str := func(key string) string {
		for _, l := range langs {
			var p unsafe.Pointer
			var n uint32
			if windows.VerQueryValue(unsafe.Pointer(&data[0]), `\StringFileInfo\`+l+`\`+key, unsafe.Pointer(&p), &n) == nil && n > 0 {
				if s := strings.TrimSpace(windows.UTF16ToString(unsafe.Slice((*uint16)(p), n))); s != "" {
					return s
				}
			}
		}
		return ""
	}
	product = str("ProductName")
	desc = str("FileDescription")
	if desc == "" || len(desc) > 60 {
		desc = product
	}
	if len(product) > 60 {
		product = ""
	}
	return desc, product, str("CompanyName")
}

// ---- port owners from the system tables (when the socket layer missed it) ----

var (
	iphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcp = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdp = iphlpapi.NewProc("GetExtendedUdpTable")
	procSetTcpEntry    = iphlpapi.NewProc("SetTcpEntry")
	errNoTable         = fmt.Errorf("no table")
)

const (
	tcpTableOwnerPIDAll      = 5
	tcpTableOwnerPIDListener = 3
	udpTableOwnerPID         = 1
	afInet                   = 2
	afInet6                  = 23
)

func table(proc *windows.LazyProc, af, class uintptr) ([]byte, error) {
	size := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, af, class, 0)
		switch r {
		case 0:
			return buf[:size], nil
		case uintptr(windows.ERROR_INSUFFICIENT_BUFFER):
			size += 16 << 10
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errNoTable
}

func port(dw uint32) uint16 { return uint16(dw&0xff)<<8 | uint16(dw>>8&0xff) }

// ownerFromTables finds the process with local port open for proto. Both
// tables are searched: a dual-stack (IPv6) socket's IPv4 connections are
// listed in the IPv6 table.
// listenSock is a TCP socket waiting for connections, and its process.
type listenSock struct {
	pid   uint32
	local netip.AddrPort
}

// listeners are the TCP sockets waiting for connections from other
// computers (not those bound to loopback only), IPv4 and IPv6.
func listeners() []listenSock {
	le := binary.LittleEndian
	var out []listenSock
	for _, v6 := range []bool{false, true} {
		af, row, addrAt, addrLen, portAt, pidAt := uintptr(afInet), 24, 4, 4, 8, 20
		if v6 {
			af, row, addrAt, addrLen, portAt, pidAt = afInet6, 56, 0, 16, 20, 52
		}
		b, err := table(procGetExtendedTcp, af, tcpTableOwnerPIDListener)
		if err != nil || len(b) < 4 {
			continue
		}
		n := int(le.Uint32(b))
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			r := b[4+i*row:]
			a, _ := netip.AddrFromSlice(r[addrAt : addrAt+addrLen])
			if a.Unmap().IsLoopback() {
				continue
			}
			out = append(out, listenSock{le.Uint32(r[pidAt:]), netip.AddrPortFrom(a.Unmap(), port(le.Uint32(r[portAt:])))})
		}
	}
	return out
}

func ownerFromTables(proto uint8, lport uint16, v6 bool) uint32 {
	if pid := ownerFromTable(proto, lport, v6); pid != 0 {
		return pid
	}
	return ownerFromTable(proto, lport, !v6)
}

func ownerFromTable(proto uint8, lport uint16, v6 bool) uint32 {
	le := binary.LittleEndian
	af := uintptr(afInet)
	if v6 {
		af = afInet6
	}
	if proto == protoTCP {
		b, err := table(procGetExtendedTcp, af, tcpTableOwnerPIDAll)
		if err != nil || len(b) < 4 {
			return 0
		}
		n := int(le.Uint32(b))
		row, pidAt, portAt := 24, 20, 8
		if v6 {
			row, pidAt, portAt = 56, 52, 20
		}
		for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
			r := b[4+i*row:]
			if port(le.Uint32(r[portAt:])) == lport {
				return le.Uint32(r[pidAt:])
			}
		}
		return 0
	}
	b, err := table(procGetExtendedUdp, af, udpTableOwnerPID)
	if err != nil || len(b) < 4 {
		return 0
	}
	n := int(le.Uint32(b))
	row, pidAt, portAt := 12, 8, 4
	if v6 {
		row, pidAt, portAt = 28, 24, 20
	}
	for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
		r := b[4+i*row:]
		if port(le.Uint32(r[portAt:])) == lport {
			return le.Uint32(r[pidAt:])
		}
	}
	return 0
}

// cutTCP4 ends an IPv4 TCP connection (MIB_TCP_STATE_DELETE_TCB); there is
// no such call for IPv6.
func cutTCP4(t tuple) bool {
	if !t.local.Addr().Is4() || !t.remote.Addr().Is4() {
		return false
	}
	var row [5]uint32
	row[0] = 12 // delete TCB
	l, r := t.local.Addr().As4(), t.remote.Addr().As4()
	row[1] = binary.LittleEndian.Uint32(l[:])
	row[2] = uint32(t.local.Port()>>8) | uint32(t.local.Port()&0xff)<<8
	row[3] = binary.LittleEndian.Uint32(r[:])
	row[4] = uint32(t.remote.Port()>>8) | uint32(t.remote.Port()&0xff)<<8
	ret, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row[0])))
	return ret == 0
}

// snapshotName is the executable name of pid from a Toolhelp snapshot,
// which works for protected processes too.
func snapshotName(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == pid {
			return windows.UTF16ToString(e.ExeFile[:])
		}
	}
	return ""
}

// startedBy finds the program that started pid, past shells and console
// hosts, up to four generations back. System programs (Explorer, services)
// are not launchers: everything the user starts would have one.
func (c *procCache) startedBy(pid uint32, start int64, path string) *platform.Process {
	for range 4 {
		ppid := parentPID(pid)
		if ppid == 0 || ppid == 4 || ppid == pid {
			return nil
		}
		pp := c.get(ppid)
		if pp == nil || pp.Platform || pp.Path == "" || (pp.StartTime != 0 && start != 0 && pp.StartTime > start) {
			return nil
		}
		if !isShell(pp.Path) && !strings.EqualFold(pp.Path, path) {
			l := *pp
			l.Agent, l.Launcher = nil, nil
			return &l
		}
		pid, start = ppid, pp.StartTime
	}
	return nil
}

// toolchainParent finds the toolchain (go, cargo, python, node…) that
// started a program it built, up to four generations back: go run →
// main.exe, or npm → node → electron.exe. A parent started after the
// child is a reused PID, not the parent.
func (c *procCache) toolchainParent(pid uint32, start int64) *platform.Process {
	for range 4 {
		ppid := parentPID(pid)
		if ppid == 0 || ppid == 4 || ppid == pid {
			return nil
		}
		pp := c.get(ppid)
		if pp == nil || (pp.StartTime != 0 && start != 0 && pp.StartTime > start) {
			return nil
		}
		if pp.Responsible != nil {
			return pp.Responsible
		}
		if _, ok := known.Toolchain(pp.Path); ok {
			return pp
		}
		pid, start = ppid, pp.StartTime
	}
	return nil
}

// agentOf finds the AI coding agent that is pid or started it, up to 12
// generations back (claude → cmd → bash → npm → node → esbuild). Only the
// path and, for script runtimes, the command line of each ancestor are
// read; results are cached by PID and start time.
func (c *procCache) agentOf(pid uint32, start int64, path string, depth int) *platform.AgentRef {
	if pid == 0 || pid == 4 || depth > 12 {
		return nil
	}
	c.mu.Lock()
	if e, ok := c.agents[pid]; ok && e.start == start {
		e.seen = time.Now()
		c.agents[pid] = e
		c.mu.Unlock()
		return e.ref
	}
	c.mu.Unlock()
	if path == "" {
		path, _ = imagePath(pid)
	}
	var ref *platform.AgentRef
	cmd := ""
	if path != "" && known.WantsCmdline(path) {
		cmd = cmdline(pid)
	}
	if kind, ok := known.AgentOf(path, cmd); ok {
		ref = &platform.AgentRef{Kind: kind, PID: int(pid), StartTime: start, Dir: procDir(pid), Via: launcher(pid)}
		// an agent the same agent started (a subagent, a helper run) is
		// part of the outer run
		if ppid := parentPID(pid); ppid != 0 && ppid != pid {
			if pstart := startTime(ppid); pstart != 0 && (start == 0 || pstart <= start) {
				if outer := c.agentOf(ppid, pstart, "", depth+1); outer != nil && outer.Kind == kind {
					ref = outer
				}
			}
		}
	} else if known.Desktop(path) {
		// a browser, a cloud drive, a chat app the agent opened is the
		// user's own program from then on: its traffic is not the agent's
		ref = nil
	} else if ppid := parentPID(pid); ppid != 0 && ppid != pid {
		// a parent started after the child is a reused PID
		if pstart := startTime(ppid); pstart != 0 && (start == 0 || pstart <= start) {
			ref = c.agentOf(ppid, pstart, "", depth+1)
		}
	}
	c.mu.Lock()
	if c.agents == nil {
		c.agents = map[uint32]agentCached{}
	}
	c.agents[pid] = agentCached{start, ref, time.Now()}
	if len(c.agents) > 4096 {
		for k, e := range c.agents {
			if time.Since(e.seen) > 10*time.Minute {
				delete(c.agents, k)
			}
		}
	}
	c.mu.Unlock()
	return ref
}

// launcher names the program that started pid, past shells and console
// hosts: an agent run from PowerShell in Windows Terminal → WindowsTerminal.
func launcher(pid uint32) string {
	shell := ""
	for range 4 {
		ppid := parentPID(pid)
		if ppid == 0 || ppid == 4 || ppid == pid {
			break
		}
		path, err := imagePath(ppid)
		if err != nil {
			break
		}
		name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		switch strings.ToLower(name) {
		case "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "fish", "nu", "conhost", "openconsole", "wsl", "wslhost", "node", "bun", "npx":
			if shell == "" {
				shell = name
			}
			pid = ppid
			continue
		case "explorer", "services", "svchost", "wininit":
			return shell
		}
		return name
	}
	return shell
}

// procDir reads a process's current folder from its parameters block.
// 64-bit processes only (agents are): offsets are those of x64 Windows.
func procDir(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var wow bool
	if windows.IsWow64Process(h, &wow) != nil || wow || unsafe.Sizeof(uintptr(0)) != 8 {
		return ""
	}
	// raw words, never Go pointers: these addresses are the other process's
	var pbi [6]uintptr
	var n uint32
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&pbi[0]), uint32(unsafe.Sizeof(pbi)), &n) != nil {
		return ""
	}
	read := func(addr uintptr, buf []byte) bool {
		var got uintptr
		return addr != 0 && windows.ReadProcessMemory(h, addr, &buf[0], uintptr(len(buf)), &got) == nil && got == uintptr(len(buf))
	}
	word := make([]byte, 8)
	if !read(pbi[1]+0x20, word) { // PEB.ProcessParameters
		return ""
	}
	params := uintptr(binary.LittleEndian.Uint64(word))
	us := make([]byte, 16)
	if !read(params+0x38, us) { // RTL_USER_PROCESS_PARAMETERS.CurrentDirectory.DosPath
		return ""
	}
	size := int(binary.LittleEndian.Uint16(us[0:]))
	if size == 0 || size > 4096 {
		return ""
	}
	raw := make([]byte, size)
	if !read(uintptr(binary.LittleEndian.Uint64(us[8:])), raw) {
		return ""
	}
	u := make([]uint16, size/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	d := windows.UTF16ToString(u)
	if len(d) > 3 {
		d = strings.TrimSuffix(d, `\`)
	}
	return d
}

// cmdline is a process's command line ("" when it cannot be read).
func cmdline(pid uint32) string {
	h, err := openProc(pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	const processCommandLineInformation = 60 // Windows 8.1 and later
	buf := make([]byte, 4096)
	for range 2 {
		var n uint32
		err := windows.NtQueryInformationProcess(h, processCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &n)
		if err == nil {
			us := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0]))
			if us.Buffer == nil || us.Length == 0 {
				return ""
			}
			return windows.UTF16ToString(unsafe.Slice(us.Buffer, us.Length/2))
		}
		if n <= uint32(len(buf)) || n > 1<<20 {
			return ""
		}
		buf = make([]byte, n)
	}
	return ""
}

func parentPID(pid uint32) uint32 {
	h, err := openProc(pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var info windows.PROCESS_BASIC_INFORMATION
	var n uint32
	if windows.NtQueryInformationProcess(h, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &n) != nil {
		return 0
	}
	return uint32(info.InheritedFromUniqueProcessId)
}

// isShell: shells and console hosts, which start programs for the user
// rather than for themselves.
func isShell(path string) bool {
	switch strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))) {
	case "cmd", "powershell", "pwsh", "bash", "sh", "zsh", "fish", "nu", "conhost", "openconsole", "wsl", "wslhost", "windowsterminal":
		return true
	}
	return false
}

// describeFile fills in what the program file says: its path, name and
// vendor, and for a signed program the app it belongs to.
func describeFile(p *platform.Process, path string) {
	p.Path = path
	desc, product, company := versionInfo(path)
	p.Name, p.Vendor = desc, company
	if strings.HasPrefix(strings.ToLower(path), systemRoot) {
		p.Platform = true
		p.SigningID = strings.ToLower(filepath.Base(path))
		if p.Vendor == "" {
			p.Vendor = "Microsoft"
		}
	} else if signer := signerOf(path); signer != "" {
		// Signed: the signer and the install folder make the app, so
		// updates (new files, new version folders) and helper
		// programs of the same product are the same app.
		p.TeamID = signer
		p.SigningID = "dir:" + installRoot(path, signer)
		if product != "" {
			p.Name = product
		}
		if p.Vendor == "" {
			p.Vendor = signer
		}
	}
}
