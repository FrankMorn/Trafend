package main

// The macOS system extension (macos/TrafendExtension): the real core runs
// in it, and the app is only its client. Until it is turned on, the app
// runs a built-in core on the simulator, and the overview page offers to
// turn it on: macOS asks the user to allow the extension in System Settings
// and then to allow filtering network content.

import (
	"context"
	"errors"
	"fmt"
	"os"
	goruntime "runtime"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"trafend.local/app/internal/restart"
	"trafend.local/app/modules/sysext"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/l10n"
)

var (
	sysMgrOnce sync.Once
	sysMgr     sysext.Manager
)

// sysextManager is the native module, or nil off macOS or when it is
// missing (go run without `mygo native build`).
func sysextManager() sysext.Manager {
	sysMgrOnce.Do(func() {
		if goruntime.GOOS != "darwin" {
			return
		}
		m, err := sysext.NewManager()
		if err != nil {
			return
		}
		sysMgr = m
	})
	return sysMgr
}

// bundledExtension is the bundle ID of the system extension inside this
// app, or "" (not macOS, or a build without it).
func bundledExtension() string {
	m := sysextManager()
	if m == nil {
		return ""
	}
	id, _ := m.Bundled()
	return id
}

// dialExtension connects to the extension's core. When the extension is
// configured but not answering yet (just after login, or while macOS
// restarts it after an update), it waits a little before giving up.
func (st *state) dialExtension() *client.Client {
	dial := func() *client.Client {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		c, err := client.DialUnix(ctx, macSocketPath())
		if err != nil {
			return nil
		}
		return c
	}
	if c := dial(); c != nil {
		return c
	}
	m := sysextManager()
	if m == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s, err := m.Status(ctx)
	cancel()
	if err != nil || !s.Filter {
		return nil
	}
	for range 20 {
		time.Sleep(time.Second)
		if c := dial(); c != nil {
			return c
		}
	}
	return nil
}

// updateSysext runs at launch: when protection is on, it asks macOS to
// activate the bundled extension again. That does nothing when it is the
// one running, and replaces an older one (after an update of Trafend)
// without asking the user.
func updateSysext() {
	m := sysextManager()
	if m == nil {
		return
	}
	id, _ := m.Bundled()
	if id == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if s, err := m.Status(ctx); err != nil || !s.Filter {
		return
	}
	if m.Activate(ctx, id, func() {}) == nil {
		// Saving the filter and DNS proxy again records this copy's code
		// signature: macOS rejects a copy signed otherwise than the one
		// that saved them (a development build over a release, or the
		// other way), and the protection stops until they are saved.
		m.Configure(ctx, id, true)
	}
}

// enableSysext installs the extension, turns its filter and DNS proxy on,
// waits for its core, then starts Trafend again to use it.
func (st *state) enableSysext() {
	m, id := sysextManager(), st.r.sysextID
	if m == nil || id == "" || st.r.sysextStep != "" {
		return
	}
	st.r.sysextStep, st.r.sysextErr = "activating", ""
	go func() {
		step := func(s string) { st.postUI(func() { st.r.sysextStep = s }) }
		fail := func(err error) {
			msg := err.Error()
			switch {
			case errors.Is(err, sysext.ErrNotInApplications):
				msg = l10n.T("请先把 Trafend 拖进「应用程序」文件夹，从那里打开，再开启。")
			case errors.Is(err, sysext.ErrDenied):
				msg = l10n.T("你没有允许 Trafend 过滤网络内容。再点一次「开启真实拦截」，在弹出的对话框里点「允许」。")
			}
			st.postUI(func() { st.r.sysextStep, st.r.sysextErr = "", msg })
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := m.Activate(ctx, id, func() { step("approval") }); err != nil {
			fail(err)
			return
		}
		step("configuring")
		if err := m.Configure(ctx, id, true); err != nil {
			fail(err)
			return
		}
		step("waiting")
		for range 30 {
			if c := st.dialExtension(); c != nil {
				c.Close()
				st.postUI(func() {
					if restart.Self() == nil {
						mygo.App.Quit()
					}
				})
				return
			}
			time.Sleep(time.Second)
		}
		fail(errors.New(l10n.T("系统扩展装好了，但它的核心没有响应。可以重启电脑后再打开 Trafend。")))
	}()
}

// disableSysext turns the filter and DNS proxy off and removes the
// extension, then starts Trafend again (on the simulator).
func (st *state) disableSysext() {
	m, id := sysextManager(), st.r.sysextID
	if m == nil || id == "" || st.r.sysextStep != "" {
		return
	}
	st.r.sysextStep = "removing"
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := m.Configure(ctx, id, false)
		if err == nil {
			err = m.Deactivate(ctx, id)
		}
		st.postUI(func() {
			st.r.sysextStep = ""
			if err != nil {
				st.toast(l10n.T("没能卸载系统扩展"), err.Error())
				return
			}
			if restart.Self() == nil {
				mygo.App.Quit()
			}
		})
	}()
}

// sysextCLI runs `Trafend -sysext activate|deactivate|status` for scripts
// and testing. The requests need the app's main thread, so it runs inside
// the app, without windows.
func sysextCLI(cmd string) {
	code := 0
	mygo.App.WhenReady(func() {
		go func() {
			defer func() { mygo.App.Quit() }()
			m := sysextManager()
			if m == nil {
				fmt.Fprintln(os.Stderr, "the sysext module is not available here")
				code = 1
				return
			}
			id, _ := m.Bundled()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			var err error
			switch cmd {
			case "activate":
				if err = m.Activate(ctx, id, func() {
					fmt.Println("needs-approval: System Settings → General → Login Items & Extensions → Network Extensions")
				}); err == nil {
					err = m.Configure(ctx, id, true)
				}
			case "deactivate":
				if err = m.Configure(ctx, id, false); err == nil {
					err = m.Deactivate(ctx, id)
				}
			case "status":
				var s sysext.Status
				if s, err = m.Status(ctx); err == nil {
					fmt.Printf("extension=%s filter=%v dns=%v\n", id, s.Filter, s.DNS)
				}
			default:
				err = errors.New("usage: -sysext activate|deactivate|status")
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				code = 1
			}
		}()
	})
	if err := mygo.App.Run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}

// openExtensionSettings opens System Settings where extensions are allowed.
func openExtensionSettings() {
	mygo.Shell.OpenExternal("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
}
