package main

// Connecting to the core: the Windows service, the macOS extension, or one built in.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"time"

	"github.com/egoist/mygo"

	"trafend.local/app/internal/restart"
	"trafend.local/app/internal/service"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/engine"
	"trafend.local/core/pkg/l10n"
)

// connect finds the core: the macOS socket, a running development core,
// or (development) an embedded one.
func (st *state) connect(embed bool, simulate time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if goruntime.GOOS == "darwin" && !st.forceSim && simulate == 0 && !st.dataDirSet {
		if c := st.dialExtension(); c != nil {
			st.postUI(func() { st.attach(c) })
			return
		}
	}
	if st.useService(simulate) {
		if st.connectService(ctx) {
			return
		}
	}
	if ep, err := client.ReadEndpoint(st.dataDir); err == nil {
		if c, err := client.Dial(ctx, ep); err == nil {
			st.postUI(func() { st.attach(c) })
			return
		}
	}
	if !embed {
		st.postUI(func() { st.r.connErr = l10n.T("找不到正在运行的 Trafend 核心") })
		return
	}
	if err := st.startEmbedded(simulate); err != nil {
		st.postUI(func() { st.r.connErr = l10n.Tf("内置核心启动失败：%s", err.Error()) })
	}
}

// useService: the Windows service is the core, unless a development flag
// asks for the built-in one.
func (st *state) useService(simulate time.Duration) bool {
	return goruntime.GOOS == "windows" && !st.forceSim && simulate == 0 && !st.dataDirSet
}

// connectService attaches to the TrafendCore service, starting it if it is
// installed but stopped.
func (st *state) connectService(ctx context.Context) bool {
	installed, running := service.State()
	if !installed {
		return false
	}
	if !running {
		service.StartAsUser()
	}
	for i := 0; i < 50; i++ {
		if ep, err := client.ReadEndpoint(service.DataDir()); err == nil {
			if c, err := client.Dial(ctx, ep); err == nil {
				outdated := service.Outdated()
				st.postUI(func() {
					st.r.intercept, st.r.interceptWhy = "service", ""
					st.r.serviceOutdated = outdated
					st.attach(c)
				})
				return true
			}
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	st.postUI(func() { st.r.serviceDown = true })
	return false
}

// enableService installs (or updates) the service as administrator, then
// starts Trafend again to use it.
func (st *state) enableService() {
	st.r.serviceBusy = true
	go func() {
		err := service.RunElevated("-install-service")
		st.postUI(func() {
			st.r.serviceBusy = false
			if err != nil {
				st.toast(l10n.T("没能开启后台服务"), err.Error())
				return
			}
			if err := restart.Self(); err != nil {
				st.toast(l10n.T("后台服务已开启"), l10n.T("请重新打开 Trafend"))
				return
			}
			mygo.App.Quit()
		})
	}()
}

// disableService removes the service (as administrator).
func (st *state) disableService() {
	st.r.serviceBusy = true
	go func() {
		err := service.RunElevated("-uninstall-service")
		st.postUI(func() {
			st.r.serviceBusy = false
			if err != nil {
				st.toast(l10n.T("没能卸载后台服务"), err.Error())
				return
			}
			if restart.Self() == nil {
				mygo.App.Quit()
			}
		})
	}()
}

var embedded *engine.Engine

// startEmbedded runs the core inside the app. On Windows it intercepts
// for real with WinDivert (needs administrator rights and the driver files
// next to the program); otherwise, or when that fails, the simulator stands
// in and the app says so (st.r.intercept).
func (st *state) startEmbedded(simulate time.Duration) error {
	mode, why := "simulator", ""
	var e *engine.Engine
	if goruntime.GOOS == "windows" && !st.forceSim && simulate == 0 {
		icpt, err := engine.WinDivert(service.WinDivertDir())
		if err == nil {
			// real records apart from the simulated ones, unless -data says
			dir := st.dataDir
			if !st.dataDirSet {
				if base, err := os.UserConfigDir(); err == nil {
					dir = filepath.Join(base, "Trafend", "core")
				}
			}
			e, err = engine.New(engine.Options{DataDir: dir, DNSAddr: "127.0.0.1:0", Interceptor: icpt})
			if err == nil {
				if err = e.Start(context.Background()); err != nil {
					e = nil
				}
			}
		}
		switch {
		case err == nil:
			mode = "windivert"
		case errors.Is(err, engine.ErrNeedAdmin):
			why = "admin"
		case errors.Is(err, engine.ErrFilesMissing), errors.Is(err, engine.ErrDriverBlocked):
			why = "av:" + err.Error()
		default:
			why = err.Error()
		}
	}
	if e == nil {
		var err error
		// Random traffic only with -simulate; "模拟联网" works either way.
		e, err = engine.New(engine.Options{DataDir: st.dataDir, DNSAddr: "127.0.0.1:0", Interceptor: engine.Simulator(simulate)})
		if err != nil {
			return err
		}
		if err := e.Start(context.Background()); err != nil {
			return err
		}
	}
	ep, _, err := e.ServeDev(context.Background(), "127.0.0.1:0")
	if err != nil {
		e.Stop()
		return err
	}
	embedded = e
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := client.Dial(ctx, ep)
	if err != nil {
		return err
	}
	st.postUI(func() {
		st.r.embedded = true
		st.r.intercept, st.r.interceptWhy = mode, why
		st.attach(c)
	})
	return nil
}

// macSocketPath is the system extension's API socket. The extension runs
// as root, so it lives in a system folder rather than an App Group
// container (which would be root's own).
func macSocketPath() string { return "/Library/Application Support/Trafend/api.sock" }
