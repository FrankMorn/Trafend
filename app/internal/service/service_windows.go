//go:build windows

package service

// The Windows service (design §2.3): the core runs as TrafendCore under
// LocalSystem, started with Windows, so protection does not depend on the
// app being open or on the user being an administrator. The app installs
// it once (Windows asks for an administrator), then talks to it over the
// local API like any client. The service runs a copy of Trafend.exe in
// Program Files, which only administrators can change: a copy in the
// user's folders could be swapped for anything, and the service runs it
// as SYSTEM.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"trafend.local/core/pkg/engine"
	"trafend.local/core/pkg/l10n"
)

const serviceName = "TrafendCore"

// oldFiles are what earlier versions put there (the WinDivert driver): the
// service removes them when installed. A loaded driver keeps its file
// until Windows restarts.
var oldFiles = []string{"WinDivert.dll", "WinDivert64.sys", "WinDivert-LICENSE.txt", "WinDivert64.sys.new"}

// serviceDir is where the service's program lives.
func serviceDir() string {
	pf := os.Getenv("ProgramW6432")
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	return filepath.Join(pf, "Trafend", "Service")
}

// DataDir holds the service's settings, records and api.json.
func DataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Trafend")
}

// State reports whether the service is installed and running
// (needs no administrator rights).
func State() (installed, running bool) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(m, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &st) != nil {
		return true, false
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING
}

// StartAsUser starts the installed service; users may (the
// service's security descriptor allows it).
func StartAsUser() error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(m, name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	if err := windows.StartService(h, 0, nil); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return err
	}
	return nil
}

// Outdated reports whether the installed service runs another
// build than this program (after an update), so it should be reinstalled.
func Outdated() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	svcExe := filepath.Join(serviceDir(), "Trafend.exe")
	if strings.EqualFold(filepath.Clean(exe), filepath.Clean(svcExe)) {
		return false
	}
	return fileSum(exe) != fileSum(svcExe)
}

// sameContent reports whether a and b both exist with the same bytes.
func sameContent(a, b string) bool {
	sa, err := os.Stat(a)
	if err != nil {
		return false
	}
	sb, err := os.Stat(b)
	if err != nil || sa.Size() != sb.Size() {
		return false
	}
	return fileSum(a) == fileSum(b)
}

func fileSum(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return string(h.Sum(nil))
}

// ---- running as the service ----

// Run is Trafend.exe -service, started by Windows.
func Run() {
	if err := svc.Run(serviceName, coreService{}); err != nil {
		os.Exit(1)
	}
}

type coreService struct{}

func (coreService) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	elog, _ := eventlog.Open(serviceName)
	report := func(format string, args ...any) {
		if elog != nil {
			elog.Error(1, fmt.Sprintf(format, args...))
		}
	}
	dir := DataDir()
	os.MkdirAll(dir, 0o755)
	secureErr := secureDataDir(dir)
	logFile, _ := os.OpenFile(filepath.Join(dir, "core.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if st, err := logFile.Stat(); err == nil && st.Size() > 8<<20 {
		logFile.Truncate(0)
	}
	log := slog.New(slog.NewTextHandler(logFile, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if secureErr != nil {
		log.Warn("could not limit access to the data folder", "err", secureErr)
	}
	// a rule left by a service that crashed: names resolve as usual until
	// the DNS server is up again
	clearDNSRule()
	dnsAddr := DNSAddr
	if !dnsAddrFree() {
		log.Warn("DNS server address taken: no domain blocking", "addr", DNSAddr)
		dnsAddr = ""
	}
	exe, _ := os.Executable()
	icpt, err := engine.WFP()
	if err != nil {
		report("Trafend: %v", err)
		return true, 1
	}
	e, err := engine.New(engine.Options{DataDir: dir, Interceptor: icpt, Logger: log, DNSAddr: dnsAddr,
		LearnFirstRun: learnFirstRun, Self: sameProgram(exe), ShareEndpoint: shareEndpoint,
		// the watchdog switched interception off: exit, Windows restarts us
		OnFailOpen: func() { clearDNSRule(); log.Error("watchdog: exiting for a restart"); os.Exit(3) }})
	if err == nil {
		err = e.Start(context.Background())
	}
	if err != nil {
		report("Trafend: %v", err)
		return true, 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, closeAPI, err := e.ServeDev(ctx, "127.0.0.1:0")
	if err != nil {
		report("Trafend API: %v", err)
		e.Stop()
		return true, 3
	}
	if dnsAddr != "" {
		if err := setDNSRule(dnsIP); err != nil {
			log.Warn("DNS rule", "err", err)
		} else {
			log.Info("DNS rule: every name goes to Trafend", "server", dnsAddr)
		}
	}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Info("Trafend service running", "version", engine.Version)
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			clearDNSRule() // before the DNS server goes
			closeAPI()
			e.Stop()
			os.Remove(filepath.Join(dir, "api.json"))
			return false, 0
		}
	}
	return false, 0
}

// learnFirstRun: on the very first start new apps are allowed on their own
// for this long, instead of a burst of questions about programs already
// installed.
const learnFirstRun = 15 * time.Minute

// ---- install / uninstall (run elevated: Trafend.exe -install-service) ----

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf(l10n.T("连接服务管理器：%w"), err)
	}
	defer m.Disconnect()
	// stop a running copy so its files can be replaced
	if s, err := m.OpenService(serviceName); err == nil {
		stopAndWait(s)
		s.Close()
	}
	dir := serviceDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := copyFile(exe, filepath.Join(dir, "Trafend.exe")); err != nil {
		return fmt.Errorf(l10n.T("复制程序：%w"), err)
	}
	for _, f := range oldFiles {
		p := filepath.Join(dir, f)
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			// the driver still loaded: gone at the next restart
			if p16, err := windows.UTF16PtrFromString(p); err == nil {
				windows.MoveFileEx(p16, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			}
		}
	}
	bin := filepath.Join(dir, "Trafend.exe")
	s, err := m.OpenService(serviceName)
	if err != nil {
		s, err = m.CreateService(serviceName, bin, mgr.Config{
			DisplayName: l10n.T("Trafend 防火墙"),
			Description: l10n.T("Trafend 的拦截核心：开机就开始保护，不需要打开 Trafend 窗口。"),
			StartType:   mgr.StartAutomatic,
		}, "-service")
		if err != nil {
			return fmt.Errorf(l10n.T("创建服务：%w"), err)
		}
		eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 24*3600)
	s.SetRecoveryActionsOnNonCrashFailures(true)
	// users may start it (not stop or change it)
	Hidden("sc.exe", "sdset", serviceName,
		"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)")
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf(l10n.T("启动服务：%w"), err)
	}
	return waitRunning(s)
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer clearDNSRule()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // not installed
	}
	stopAndWait(s)
	err = s.Delete()
	s.Close()
	eventlog.Remove(serviceName)
	os.RemoveAll(serviceDir())
	return err
}

func stopAndWait(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	for i := 0; err == nil && st.State != svc.Stopped && i < 50; i++ {
		time.Sleep(200 * time.Millisecond)
		st, err = s.Query()
	}
}

func waitRunning(s *mgr.Service) error {
	for i := 0; i < 75; i++ {
		st, err := s.Query()
		if err != nil {
			return err
		}
		switch st.State {
		case svc.Running:
			// the API is up once api.json is written
			if _, err := os.Stat(filepath.Join(DataDir(), "api.json")); err == nil {
				return nil
			}
		case svc.Stopped:
			return fmt.Errorf(l10n.T("服务启动后马上停了（退出码 %d），详情见 %s"), st.ServiceSpecificExitCode, filepath.Join(DataDir(), "core.log"))
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New(l10n.T("服务启动超时"))
}

// copyFile replaces to with a copy of from. A file already the same is
// left alone (a file in use cannot be replaced).
func copyFile(from, to string) error {
	if sameContent(from, to) {
		return nil
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := to + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, to); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func Hidden(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return cmd.Run()
}

// ---- asking for administrator rights ----

var procShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

type shellExecuteInfo struct {
	size      uint32
	mask      uint32
	hwnd      uintptr
	verb      *uint16
	file      *uint16
	params    *uint16
	dir       *uint16
	show      int32
	instApp   uintptr
	idList    uintptr
	class     *uint16
	keyClass  uintptr
	hotKey    uint32
	iconOrMon uintptr
	process   windows.Handle
}

// RunElevated runs this program with args as administrator (Windows asks
// the user) and waits for it. The elevated run writes an error, if any, to
// a file whose name it gets with -result.
func RunElevated(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	res := filepath.Join(os.TempDir(), fmt.Sprintf("trafend-%d-%d.txt", os.Getpid(), time.Now().UnixNano()))
	defer os.Remove(res)
	// The elevated run is a new process with no window: it learns the
	// language to say its errors in from the result file.
	os.WriteFile(res, []byte(langPrefix+l10n.Lang()), 0o644)
	args = append(args, "-result", res)
	for i, a := range args {
		args[i] = syscall.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	info := shellExecuteInfo{mask: 0x40 /* SEE_MASK_NOCLOSEPROCESS */, verb: verb, file: file, params: params, show: windows.SW_HIDE}
	info.size = uint32(unsafe.Sizeof(info))
	if r, _, e := procShellExecuteEx.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		if errors.Is(e, windows.ERROR_CANCELLED) {
			return errors.New(l10n.T("你取消了管理员授权"))
		}
		return e
	}
	defer windows.CloseHandle(info.process)
	windows.WaitForSingleObject(info.process, uint32((3 * time.Minute).Milliseconds()))
	var code uint32
	windows.GetExitCodeProcess(info.process, &code)
	if code != 0 {
		msg, _ := os.ReadFile(res)
		if len(msg) == 0 || strings.HasPrefix(string(msg), langPrefix) {
			msg = []byte(l10n.Tf("出错了（退出码 %d）", code))
		}
		return errors.New(strings.TrimSpace(string(msg)))
	}
	return nil
}

// langPrefix starts the result file RunElevated hands the elevated run,
// before the run writes an error over it: the language of the UI.
const langPrefix = "lang:"

// ElevatedTask runs -install-service / -uninstall-service and exits.
func ElevatedTask(install, uninstall bool, result string) {
	if result != "" {
		if b, err := os.ReadFile(result); err == nil && strings.HasPrefix(string(b), langPrefix) {
			l10n.SetLang(strings.TrimPrefix(string(b), langPrefix))
		}
	}
	var err error
	switch {
	case install:
		err = installService()
	case uninstall:
		err = uninstallService()
	}
	if err != nil {
		if result != "" {
			os.WriteFile(result, []byte(err.Error()), 0o644)
		}
		os.Exit(1)
	}
	os.Exit(0)
}

// sameProgram recognizes Trafend's window: the service is a copy of the
// app's program (Install copies it), so a process running the same file,
// wherever it was installed, is Trafend. Checked once per file version.
func sameProgram(own string) func(*engine.Process) bool {
	info, err := os.Stat(own)
	if err != nil {
		return nil
	}
	ownSum := fileSum(own)
	type key struct {
		path string
		size int64
		mod  time.Time
	}
	var mu sync.Mutex
	seen := map[key]bool{}
	return func(p *engine.Process) bool {
		if p == nil || p.Path == "" || !strings.EqualFold(filepath.Base(p.Path), filepath.Base(own)) {
			return false
		}
		fi, err := os.Stat(p.Path)
		if err != nil || fi.Size() != info.Size() {
			return false
		}
		k := key{strings.ToLower(p.Path), fi.Size(), fi.ModTime()}
		mu.Lock()
		defer mu.Unlock()
		ok, done := seen[k]
		if !done {
			ok = ownSum != "" && fileSum(p.Path) == ownSum
			seen[k] = ok
		}
		return ok
	}
}
