package engine

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"time"
	"trafend.local/core/internal/platform/windivert"

	"trafend.local/core/internal/api"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/client"
)

// Simulator returns the fake interception layer (development mode): new
// connections every rate.
// Process is a program as the interceptor sees it (Options.Self).
type Process = platform.Process

func Simulator(rate time.Duration) platform.Interceptor { return platform.NewSimulator(rate) }

// SimulatorN is Simulator that stops after n connections (tests).
func SimulatorN(rate time.Duration, n int) platform.Interceptor {
	s := platform.NewSimulator(rate)
	s.Max = n
	return s
}

// SimApp is a program the simulator plays: its path, signature, the
// domains it connects to and how busy it is.
type SimApp = platform.SimApp

// SimulatorWith is SimulatorN playing apps in place of the default ones
// (screenshots that show apps installed on the Mac that renders them).
func SimulatorWith(rate time.Duration, n int, apps []SimApp) platform.Interceptor {
	s := platform.NewSimulator(rate)
	s.Max, s.Apps = n, apps
	return s
}

// ServeDev serves the local API over WebSocket on addr (loopback) with a
// fresh token and writes api.json to the data directory, so the app and
// command-line tools can find it.
func (e *Engine) ServeDev(ctx context.Context, addr string) (client.Endpoint, func() error, error) {
	srv := &api.Server{Backend: e, Log: e.log}
	token := api.NewToken()
	bound, err := srv.ServeWS(ctx, addr, token)
	if err != nil {
		return client.Endpoint{}, nil, err
	}
	ep := client.Endpoint{URL: "ws://" + bound + "/api", Token: token, DNS: e.DNSAddr(), PID: os.Getpid()}
	if e.opts.DataDir != "" {
		data, _ := json.MarshalIndent(ep, "", "  ")
		path := filepath.Join(e.opts.DataDir, client.EndpointFile)
		if err := config.WriteFileAtomic(path, data); err != nil {
			srv.Close()
			return ep, nil, err
		}
		os.Chmod(path, 0o600)
	}
	return ep, srv.Close, nil
}

// ServeListener serves the local API over a stream listener (the macOS
// Unix socket). verify checks each peer's code signature.
func (e *Engine) ServeListener(ctx context.Context, ln net.Listener, verify func(net.Conn) error) func() error {
	srv := &api.Server{Backend: e, Log: e.log, Verify: verify}
	srv.ServeListener(ctx, ln)
	return srv.Close
}

// WinDivert is the Windows interception layer, loading WinDivert.dll and
// WinDivert64.sys from dir. Starting it needs administrator rights.
func WinDivert(dir string) (platform.Interceptor, error) {
	icpt, err := windivert.New(dir, nil)
	if err != nil {
		return nil, err
	}
	return icpt, nil
}

// WFP is the Windows interception layer without a driver of Trafend's:
// Windows' own filtering engine, driven from user mode. It cannot hold a
// connection while the user decides, nor filter DNS. Starting it needs
// administrator rights.
func WFP() (platform.Interceptor, error) {
	icpt, err := windivert.NewWFP(nil)
	if err != nil {
		return nil, err
	}
	return icpt, nil
}

// ErrNeedAdmin is returned (wrapped) by Start when the WinDivert driver
// cannot be loaded without administrator rights.
var ErrNeedAdmin = windivert.ErrNeedAdmin

// ErrFilesMissing: WinDivert.dll or WinDivert64.sys is gone (usually an
// antivirus quarantined it). ErrDriverBlocked: Windows or an antivirus
// refused to load the driver.
var (
	ErrFilesMissing  = windivert.ErrFilesMissing
	ErrDriverBlocked = windivert.ErrDriverBlocked
)
