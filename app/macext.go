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
	"github.com/egoist/mygo/native"

	"trafend.local/app/internal/restart"
	"trafend.local/app/modules/sysext"
	"trafend.local/core/pkg/apitypes"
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
	m := sysextManager()
	if m == nil {
		return dial()
	}
	// The extension's core can answer while its filter is gone (turned
	// off in System Settings, then on again): that is no protection, and
	// Trafend runs on the simulator and offers to turn it on.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	s, err := m.Status(ctx)
	cancel()
	if err != nil || !s.Filter {
		return nil
	}
	if c := dial(); c != nil {
		return c
	}
	for range 20 {
		time.Sleep(time.Second)
		if c := dial(); c != nil {
			return c
		}
	}
	return nil
}

// macProtectionOff: macOS has the system extension's filter off, so its
// core will not come back by itself. The user turned Trafend off in
// System Settings (Login Items & Extensions, or the VPN & Filters list).
func macProtectionOff() bool {
	m := sysextManager()
	if m == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := m.Status(ctx)
	return err == nil && !s.Filter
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

// setupUI is the welcome page's setup screen, where turning on the system
// extension is guided step by step (dialogs.go sysextSetup).
type setupUI struct {
	on bool // the welcome page shows the setup screen
	// resume: the screen came back at launch (prefs.Setup) and has yet to
	// pick up where the last run stopped; resumed: it did
	resume, resumed bool
	// failed: the step that failed ("approval", "configuring", "waiting"),
	// shown with sysextErr; "" when it did not fail
	failed string
	// reboot: macOS finishes installing the extension when the Mac
	// restarts (failed is "approval")
	reboot        bool
	approvalAsked bool // System Settings approval was asked for this time
}

// welcomeSetup is what the welcome page chose, kept in prefs while the
// setup runs: the extension's core has a store of its own, and gets them
// before Trafend restarts onto it.
type welcomeSetup struct {
	Preset  string `json:"preset,omitempty"`
	DevMode bool   `json:"devMode,omitempty"`
}

// errNeedsReboot: the Swift module's error when macOS will finish
// activating the extension only after the Mac restarts
// (OSSystemExtensionRequest.Result.willCompleteAfterReboot).
func errNeedsReboot(err error) bool {
	var ne *native.Error
	return errors.As(err, &ne) && ne.Domain == "TrafendSysext" && ne.Number == 1
}

// sysextOrder: the steps turning on the system extension shows, in order.
// "activating" (asking macOS) and "approval" (System Settings) are one.
var sysextOrder = []string{"approval", "configuring", "waiting"}

// sysextProgress says how far turning the extension on got: the step in
// progress (-1 none; len(sysextOrder) once it is all done and Trafend
// restarts) and the step that failed (-1 none).
func sysextProgress(step, err, failed string) (cur, bad int) {
	cur, bad = -1, -1
	if step == "activating" {
		step = "approval"
	}
	for i, s := range sysextOrder {
		if s == step {
			cur = i
		}
		if step == "" && err != "" && s == failed {
			bad = i
		}
	}
	if step == "done" || step == "restarting" {
		cur = len(sysextOrder)
	}
	return cur, bad
}

// enableSysext installs the extension, turns its filter and DNS proxy on,
// waits for its core, then starts Trafend again to use it. Each step shows
// as it happens, also while the user is in System Settings.
func (st *state) enableSysext() {
	m, id := sysextManager(), st.r.sysextID
	if m == nil || id == "" || st.r.sysextStep != "" {
		return
	}
	st.r.sysextStep, st.r.sysextErr, st.setup.failed, st.setup.reboot, st.setup.approvalAsked = "activating", "", "", false, false
	carry := st.prefs.Setup
	go func() {
		cur := "approval"
		step := func(s string) {
			cur = s
			st.postUI(func() {
				if s == "approval" {
					st.setup.approvalAsked = true
				}
				// approved in System Settings: the filter alert comes
				// next, so Trafend comes back to the front with its steps
				if s == "configuring" && st.setup.approvalAsked {
					st.showWindow()
				}
				st.r.sysextStep = s
			})
		}
		fail := func(err error) {
			msg, reboot := err.Error(), false
			switch {
			case errors.Is(err, sysext.ErrNotInApplications):
				msg = l10n.T("请先把 Trafend 拖进「应用程序」文件夹，从那里打开，再开启。")
			case errors.Is(err, sysext.ErrDenied):
				msg = l10n.T("你没有允许 Trafend 过滤网络内容。再试一次，在弹出的对话框里点「允许」。")
			case errNeedsReboot(err):
				msg, reboot = l10n.T("macOS 要在重启后才能装好 Trafend 的系统扩展。请重启 Mac，之后打开 Trafend，它会从这里继续。"), true
			}
			failed := cur
			st.postUI(func() { st.r.sysextStep, st.r.sysextErr, st.setup.failed, st.setup.reboot = "", msg, failed, reboot })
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
				carryWelcome(c, carry)
				c.Close()
				st.postUI(func() {
					// only now is the first run over: the next launch
					// opens on the overview, not on the welcome page
					st.prefs.Onboarded, st.prefs.Setup = true, nil
					st.savePrefs()
					// The user may still be in System Settings: Trafend
					// waits for them to come back and press 进入 Trafend
					// rather than restarting under them.
					st.r.sysextStep = "done"
					st.showWindow()
				})
				return
			}
			time.Sleep(time.Second)
		}
		fail(errors.New(l10n.T("系统扩展装好了，但它的核心没有响应。可以重启电脑后再打开 Trafend。")))
	}()
}

// enterExtension starts Trafend again on the extension's core once the
// setup is done.
func (st *state) enterExtension() {
	st.r.sysextStep = "restarting"
	if err := restart.Self(); err != nil {
		st.r.sysextStep, st.r.sysextErr, st.setup.failed = "", l10n.T("真实拦截已开启，但 Trafend 没能自动重新打开。请退出 Trafend 再打开它。"), "waiting"
		return
	}
	mygo.App.Quit()
}

// carryWelcome saves the welcome page's protection preset and developer
// mode in the extension's core. The learning period follows by itself
// (syncLearn).
func carryWelcome(c *client.Client, w *welcomeSetup) {
	if w == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if w.Preset != "" {
		c.Call(ctx, apitypes.MPreset, map[string]string{"preset": w.Preset}, nil)
	}
	c.Call(ctx, apitypes.MSettingSet, apitypes.SetSetting{Key: "dev.mode", Value: w.DevMode}, nil)
}

// startSetup: 开启保护 on the welcome page. The choices and that the
// setup began are saved, so a quit, crash or restart of the Mac comes
// back to the setup screen.
func (st *state) startSetup() {
	st.prefs.Setup = &welcomeSetup{Preset: st.settingString("preset"), DevMode: st.settingBool("dev.mode")}
	st.savePrefs()
	// The steps show first; macOS asks only once the user starts them
	// from the setup screen, so they know what each dialog is for.
	st.setup.on = true
}

// resumeSetup runs once the setup screen is back at launch and Trafend
// is connected: turning the extension on again skips what is done
// already (an active extension, saved configurations) and continues
// where it stopped. Already on the extension's core, it only remains to
// hand over the welcome page's choices.
func (st *state) resumeSetup() {
	if !st.setup.resume || !st.r.connected || !st.r.sysextKnown {
		return
	}
	if st.r.sysextID == "" { // a build without the extension: nothing to resume
		st.setup.resume = false
		st.finishSetup()
		return
	}
	st.setup.resume, st.setup.resumed = false, true
	if st.r.embedded {
		st.enableSysext()
		return
	}
	if w := st.prefs.Setup; w != nil {
		if w.Preset != "" {
			st.setPreset(w.Preset)
		}
		st.setSetting("dev.mode", w.DevMode)
	}
	st.finishSetup()
}

// finishSetup ends the first run on the overview.
func (st *state) finishSetup() {
	st.setup.on = false
	st.prefs.Onboarded, st.prefs.Setup = true, nil
	st.savePrefs()
	st.route = route{page: "home"}
	st.refreshAll()
}

// skipSysext ends the first run without the system extension: Trafend
// runs on the simulator, and the overview still offers 开启真实拦截 (or
// shows the steps still under way).
func (st *state) skipSysext() {
	if st.r.sysextStep == "" {
		st.r.sysextErr, st.setup.failed, st.setup.reboot = "", "", false
	}
	st.finishSetup()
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
