// Trafend 主程序：菜单栏常驻 + 主窗口。界面用 lobe-mygo 组件，黑白配色，没有品牌色；
// 数据全部来自 Go 核心的本地 API（core/pkg/client），核心和界面共用 apitypes。
//
// 连接方式：
//   - macOS：连系统扩展在 /Library/Application Support/Trafend 里监听的 Unix socket，
//     还没装好系统扩展时先用内置核心（模拟拦截），首页引导用户开启；
//   - 开发模式：读核心数据目录里的 api.json 连 WebSocket；找不到正在运行的核心时，
//     在本进程里启动一个内置核心（带模拟的拦截层），方便在没有系统扩展的机器上使用和调试。
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/engine"
)

// prefs 是只属于界面的设置，存在界面自己的 prefs.json 里（核心的设置在核心里）。
type prefs struct {
	Appearance int  `json:"appearance"` // 0 跟随系统 1 浅色 2 深色
	Notify     bool `json:"notify"`     // 拦截时发系统通知
	Onboarded  bool `json:"onboarded"`  // 看过欢迎页
	// LearnReviewed: 看过学习期自动允许的应用清单
	LearnReviewed bool `json:"learnReviewed"`
	// PrivacyKnown: 已经通知过的隐私体检发现，有新的才再通知
	PrivacyKnown []string `json:"privacyKnown,omitempty"`
	// RiskKnown: 已经通知过的连接风险发现
	RiskKnown []string `json:"riskKnown,omitempty"`
	// AgentOK: places on the 智能体网控 page the user said are fine
	// ("kind|host"): a relay they chose, a site they meant to send to
	AgentOK []string `json:"agentOK,omitempty"`
	// NoWeekly: 关掉了每周小结；WeeklyAt: 上次发小结（或开始计时）的时间
	NoWeekly bool `json:"noWeekly,omitempty"`
	// LogStatsFolded: the log page's summary shows only its first line
	LogStatsFolded bool      `json:"logStatsFolded,omitempty"`
	WeeklyAt       time.Time `json:"weeklyAt,omitzero"`
}

// route 是当前看的页面；page 为 "app" 时 appID 是哪个应用。
type route struct {
	page  string
	appID string
}

// appQuery 是应用页的筛选和排序。
type appQuery struct {
	tab  int    // 0 全部 1 已允许 2 已阻止 3 待决定
	sort string // traffic / blocked / conns / name
	text string
}

// logQuery 是记录页的筛选。从别的页面点进来时会带上 app、domain、hour、reason。
type logQuery struct {
	kind   int // 0 全部 1 仅拦截 2 已放行 3 值得留意
	appID  string
	domain string
	hour   int    // -1 表示不限
	reason string // "" 表示全部原因
	text   string
	order  string // new / old
	rng    string // today / 7d
	// session: one agent session; agentDir: what agents did in one
	// project folder (both from the 智能体网控 page)
	session, sessionName string
	agentDir             string
}

func allLogs() logQuery { return logQuery{hour: -1, order: "new", rng: "today"} }

type state struct {
	r       remote
	route   route
	history []route
	navOpen bool
	navW    float32
	prefs   prefs
	prefsAt string // prefs.json

	fl          flowUI          // home's flow picture
	privOpen    map[string]bool // privacy findings showing their evidence
	learnChoice int             // welcome page: index into learnChoices
	weeklyBusy  bool            // a weekly summary is being put together
	privScanAt  time.Time       // when a privacy check was started from here
	privDoneAt  time.Time       // when its result shows (after the scan has shown long enough)

	aq         appQuery
	lq         logQuery
	allDomains bool
	appList    ui.ListState
	logList    ui.ListState
	appRows    []apitypes.AppStats
	icons      iconCache

	// dialogs
	pauseOpen   bool
	forgetOpen  bool
	clearOpen   bool
	record      *apitypes.Connection // record detail dialog
	moreInfo    bool
	forceSim    bool              // -simulator
	dataDirSet  bool              // -data given
	quitting    atomic.Bool       // a quit is under way: windows may close
	onceFor     string            // the prompt whose 记住我的选择 is unticked
	quietTest   string            // tests: stands in for quietReason
	riskToldAt  time.Time         // the last risk notification
	agRange     int               // 智能体网控: 0 today, 1 last 7 days
	edits       map[string]string // advanced text settings being edited
	promptLater map[string]bool   // prompts put off in the panel ("稍后决定")
	panel       *mygo.Window      // the floating prompt window
	panelAt     int               // the panel's height as last placed
	panelShown  atomic.Bool
	revealed    string // last path shown in the file manager (tests)

	// platform
	post    func(func()) // run on the UI thread (win.Update); nil in tests
	win     *mygo.Window
	tray    *mygo.Tray
	ctx     *ui.Context
	toastFn func(title, desc string)
	quit    func()
	dataDir string
	lastLQ  string    // the log query last asked for
	lastLQT time.Time // when the log was last loaded
	lqKey   string    // the log query without its search text
	lqText  string    // the search text, to wait for typing to pause
}

func newState() *state {
	st := &state{route: route{page: "home"}, navOpen: true, navW: 220,
		aq: appQuery{sort: "traffic"}, lq: allLogs(), promptLater: map[string]bool{}}
	st.appList.Key = func(i int) any { return st.appRows[i].ID }
	st.logList.Key = func(i int) any { return st.r.logPage.Items[i].ID }
	return st
}

// goTo 跳到 r，把当前页面记进历史，供“返回”用。
func (st *state) goTo(r route) {
	if r == st.route {
		return
	}
	st.history = append(st.history, st.route)
	if len(st.history) > 50 {
		st.history = st.history[1:]
	}
	st.route = r
	st.refreshPage()
}

func (st *state) back() {
	if n := len(st.history); n > 0 {
		st.route, st.history = st.history[n-1], st.history[:n-1]
		st.refreshPage()
	}
}

func (st *state) openApp(id string) {
	st.allDomains = false
	st.r.detail = apitypes.AppDetail{}
	st.r.appSet = nil
	if a, ok := st.r.appsByID[id]; ok {
		st.r.detail.AppStats = a
	}
	st.goTo(route{page: "app", appID: id})
}

// openLog 带着筛选条件打开记录页。
func (st *state) openLog(q logQuery) {
	st.lq = q
	st.logList = ui.ListState{Key: st.logList.Key}
	if st.route.page == "log" {
		st.loadLog(false)
		return
	}
	st.goTo(route{page: "log"})
}

// openApps 带着排序打开应用页。
func (st *state) openApps(q appQuery) {
	st.aq = q
	st.goTo(route{page: "apps"})
}

func (st *state) toast(title, desc string) {
	if st.toastFn != nil {
		st.toastFn(title, desc)
	}
}

// ---- 界面设置 ----

func (st *state) loadPrefs(path string) {
	st.prefsAt = path
	st.prefs = prefs{}
	if data, err := os.ReadFile(path); err == nil {
		json.Unmarshal(data, &st.prefs)
	}
}

func (st *state) savePrefs() {
	if st.prefsAt == "" {
		return
	}
	data, _ := json.MarshalIndent(st.prefs, "", "  ")
	os.MkdirAll(filepath.Dir(st.prefsAt), 0o755)
	os.WriteFile(st.prefsAt, data, 0o644)
}

func (st *state) applyAppearance(c *ui.Context) {
	switch st.prefs.Appearance {
	case 1:
		c.SetTheme(theme.Default().Theme(false))
	case 2:
		c.SetTheme(theme.Default().Theme(true))
	default:
		theme.Apply(c)
	}
}

// ---- 连接核心 ----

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
		st.postUI(func() { st.r.connErr = "找不到正在运行的 Trafend 核心" })
		return
	}
	if err := st.startEmbedded(simulate); err != nil {
		st.postUI(func() { st.r.connErr = "内置核心启动失败：" + err.Error() })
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
	installed, running := serviceState()
	if !installed {
		return false
	}
	if !running {
		startServiceAsUser()
	}
	for i := 0; i < 50; i++ {
		if ep, err := client.ReadEndpoint(serviceDataDir()); err == nil {
			if c, err := client.Dial(ctx, ep); err == nil {
				outdated := serviceOutdated()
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
		err := runElevated("-install-service")
		st.postUI(func() {
			st.r.serviceBusy = false
			if err != nil {
				st.toast("没能开启后台服务", err.Error())
				return
			}
			if err := relaunch(); err != nil {
				st.toast("后台服务已开启", "请重新打开 Trafend")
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
		err := runElevated("-uninstall-service")
		st.postUI(func() {
			st.r.serviceBusy = false
			if err != nil {
				st.toast("没能卸载后台服务", err.Error())
				return
			}
			if relaunch() == nil {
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
		icpt, err := engine.WinDivert(windivertDir())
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

// windivertDir finds WinDivert.dll: next to the program (packaged by
// mygo build) or in resources/ (running from source).
func windivertDir() string {
	exe, _ := os.Executable()
	dirs := []string{filepath.Dir(exe), filepath.Join(filepath.Dir(exe), "resources")}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, filepath.Join(wd, "resources"))
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "WinDivert.dll")); err == nil {
			return d
		}
	}
	return dirs[0]
}

// macSocketPath is the system extension's API socket. The extension runs
// as root, so it lives in a system folder rather than an App Group
// container (which would be root's own).
func macSocketPath() string { return "/Library/Application Support/Trafend/api.sock" }

// ---- 启动 ----

func main() {
	def, _ := os.UserConfigDir()
	dataDir := flag.String("data", filepath.Join(def, "Trafend-dev"), "core data directory (development mode)")
	embed := flag.Bool("embed", true, "start a built-in core when none is running")
	simulate := flag.Duration("simulate", 0, "built-in core: random simulated traffic every interval (0: none, only 模拟联网)")
	hidden := flag.Bool("hidden", false, "start in the menu bar without a window")
	forceSim := flag.Bool("simulator", false, "built-in core: use the simulator even where real interception is possible")
	waitPID := flag.Int("wait-pid", 0, "wait for this process to exit first (relaunch as administrator)")
	serviceMode := flag.Bool("service", false, "Windows: run as the TrafendCore service (started by Windows)")
	install := flag.Bool("install-service", false, "Windows: install or update the TrafendCore service (as administrator)")
	uninstall := flag.Bool("uninstall-service", false, "Windows: remove the TrafendCore service (as administrator)")
	result := flag.String("result", "", "with -install-service / -uninstall-service: write an error here")
	sysextCmd := flag.String("sysext", "", "macOS: activate, deactivate or status of the system extension, then quit")
	flag.Parse()
	if *serviceMode {
		runService()
		return
	}
	if *install || *uninstall {
		elevatedTask(*install, *uninstall, *result)
		return
	}
	if *waitPID > 0 {
		waitForExit(*waitPID)
	}

	if *sysextCmd != "" {
		sysextCLI(*sysextCmd)
		return
	}
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	// The whole app (modals, toasts, tooltips and the tray menu, not just
	// the trees that set Lang) speaks Simplified Chinese, so CJK text uses
	// Chinese glyphs even on a Japanese system (钟 时 动 戏 differ).
	mygo.App.SetLocale(uiLang)
	st := newState()
	st.dataDir = *dataDir
	flag.Visit(func(f *flag.Flag) { st.dataDirSet = st.dataDirSet || f.Name == "data" })
	st.loadPrefs(filepath.Join(def, "Trafend", "prefs.json"))

	mygo.App.WhenReady(func() {
		win := st.openWindow()
		st.openPanel()
		if *hidden || mygo.App.WasOpenedAtLogin() {
			win.Hide()
		}
		st.setupTray()
		mygo.App.OnWindowAllClosed(func() {}) // keep running in the menu bar
		mygo.App.OnNotificationClick(func(id string) {
			if app, ok := strings.CutPrefix(id, "app:"); ok {
				st.postUI(func() { st.openApp(app) })
			}
			switch id {
			case "privacy":
				st.postUI(func() { st.goTo(route{page: "privacy"}) })
			case "weekly":
				st.postUI(func() { q := allLogs(); q.kind, q.rng = 1, "7d"; st.openLog(q) })
			}
			st.showWindow()
		})
		mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
			st.quitting.Store(true)
			if embedded != nil {
				// stop the core (and with it the WinDivert handles), but
				// never let a stuck driver call keep Trafend from quitting
				done := make(chan struct{})
				go func() { embedded.Stop(); close(done) }()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
				}
			}
		})
		st.forceSim = *forceSim
		go func() {
			if id := bundledExtension(); id != "" {
				st.postUI(func() { st.r.sysextID = id })
				updateSysext()
			}
		}()
		go st.connect(*embed, *simulate)
		go st.loop(*embed)
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func (st *state) openWindow() *mygo.Window {
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:                appName,
		Width:                1120,
		Height:               760,
		MinWidth:             900,
		MinHeight:            600,
		TitleBarStyle:        mygo.TitleBarHidden,
		TrafficLightPosition: &mygo.Point{X: 12, Y: 12},
		Vibrancy:             mygo.VibrancySidebar,
		BackgroundColor:      "light-dark(#f8f8f8, #000000)",
		Content:              ui.View(st.view),
	})
	st.win = win
	// Every state change may start or end a prompt: keep the panel in step.
	st.post = func(fn func()) { win.Update(func() { fn(); st.syncPanel() }) }
	// Closing the window keeps Trafend in the menu bar.
	win.OnClose(func(e *mygo.CloseEvent) {
		if st.quitting.Load() {
			return // quitting: let it close, or the quit is cancelled
		}
		e.PreventDefault()
		win.Hide()
	})
	return win
}

func (st *state) showWindow() {
	if st.win != nil {
		st.win.Show()
		st.win.Focus()
	}
}

// loop refreshes the visible page when there is news, and reconnects.
func (st *state) loop(embed bool) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for range t.C {
		reconnect := false
		st.postUI(func() {
			if st.r.connected {
				if st.r.dirty && st.win != nil && st.win.IsVisible() {
					st.refreshPage()
				} else if st.route.page == "home" && st.fl.rng == 0 && st.win != nil && st.win.IsVisible() {
					st.loadFlow() // the live picture moves on its own
				}
				// the live log follows the search box after a short pause
				st.debounceLog()
				st.weekly()
			} else {
				reconnect = true
			}
		})
		if reconnect && embedded == nil {
			st.connect(false, 0)
		}
	}
}

// followLogQuery loads the log at once when a tab or filter changes, and
// a moment after typing in the search box pauses.
func (st *state) followLogQuery() {
	q := st.logQuery()
	text := q.Search
	q.Search = ""
	key, _ := json.Marshal(q)
	if string(key) != st.lqKey {
		st.loadLog(false)
		return
	}
	if text != st.lqText {
		st.lqText = text
		time.AfterFunc(350*time.Millisecond, func() { st.postUI(st.debounceLog) })
	}
}

// noteLogQuery remembers the query being loaded.
func (st *state) noteLogQuery() {
	q := st.logQuery()
	full, _ := json.Marshal(q)
	st.lqText, st.lastLQ = q.Search, string(full)
	q.Search = ""
	key, _ := json.Marshal(q)
	st.lqKey = string(key)
}

func (st *state) debounceLog() {
	if st.route.page != "log" {
		return
	}
	q, _ := json.Marshal(st.logQuery())
	if string(q) != st.lastLQ {
		st.lastLQ = string(q)
		st.loadLog(false)
	}
}

// ---- 菜单栏 ----

func (st *state) setupTray() {
	t, err := mygo.NewTray(mygo.TrayOptions{ID: "trafend", Icon: trayIcon(), IconIsTemplate: true, ToolTip: appName})
	if err != nil {
		log.Printf("tray: %v", err)
		return
	}
	st.tray = t
	t.OnClick(func() { st.showWindow() })
	st.trayChanged()
}

// trayChanged rebuilds the menu: status, today's blocks, pause, open, prompts.
func (st *state) trayChanged() {
	if st.tray == nil {
		return
	}
	s := st.r.status
	head := "正在连接核心…"
	switch {
	case !st.r.connected:
		head = "没有连上 Trafend 核心"
	case s.Stopped:
		head = "拦截已完全停止（游戏模式）"
	case s.Paused:
		head = "保护已暂停"
	case s.Level == "green":
		head = "保护中"
	case s.Level != "":
		head = "需要注意：" + s.Text
	}
	items := []*mygo.MenuItem{
		{Label: head, Disabled: true},
		{Label: fmt.Sprintf("今日拦截 %s 次", num(st.r.summary.BlockedToday)), Disabled: true},
		mygo.Separator(),
	}
	if n := len(st.r.prompts); n > 0 {
		items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("%d 个应用等你决定", n), Disabled: true})
		items = append(items, st.trayPrompts()...)
		items = append(items, mygo.Separator())
	}
	if denied := st.trayDenied(); len(denied) > 0 {
		items = append(items, &mygo.MenuItem{Label: "最近被你拒绝的应用", Submenu: denied}, mygo.Separator())
	}
	if len(st.r.scenarios) > 0 {
		var sub []*mygo.MenuItem
		for _, sc := range st.r.scenarios {
			sub = append(sub, &mygo.MenuItem{Label: sc.Label, Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.simulate(sc.Key) })
			}})
		}
		items = append(items, &mygo.MenuItem{Label: "模拟联网（开发模式）", Submenu: sub}, mygo.Separator())
	}
	if s.Paused || s.Stopped {
		items = append(items, &mygo.MenuItem{Label: "恢复保护", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(st.resume) }})
	} else {
		items = append(items, &mygo.MenuItem{Label: "暂停保护", Submenu: []*mygo.MenuItem{
			{Label: "15 分钟", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(15) }) }},
			{Label: "1 小时", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(60) }) }},
			{Label: "直到我手动恢复", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.pause(0) }) }},
		}})
		if st.canStopAll() {
			items = append(items, &mygo.MenuItem{Label: "游戏模式（完全停止拦截）", Submenu: []*mygo.MenuItem{
				{Label: "3 小时", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.stopAll(180) }) }},
				{Label: "直到我手动恢复", Click: func(*mygo.MenuItem, *mygo.Window) { st.postUI(func() { st.stopAll(0) }) }},
			}})
		}
	}
	items = append(items,
		&mygo.MenuItem{Label: "打开 Trafend", Click: func(*mygo.MenuItem, *mygo.Window) { st.showWindow() }},
		mygo.Separator(),
		&mygo.MenuItem{Label: "退出 Trafend", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
	)
	st.tray.SetMenu(mygo.NewMenu(items))
	st.tray.SetToolTip(appName + " · " + head)
}

// ---- 通知 ----

func (st *state) notifyPrompt(apitypes.Prompt) {
	st.syncPanel() // the floating panel asks; no system notification
}

// notifyBlocked sends at most one notification every 10 seconds.
var lastBlockNote time.Time

func (st *state) notifyBlocked(cs []apitypes.Connection) {
	if st.win == nil {
		return
	}
	var blocked []apitypes.Connection
	for _, c := range cs {
		if c.Verdict == "block" {
			blocked = append(blocked, c)
		}
	}
	if len(blocked) == 0 || time.Since(lastBlockNote) < 10*time.Second {
		return
	}
	lastBlockNote = time.Now()
	c := blocked[0]
	// the app in the title and the address on a line of its own: a long
	// address in a sentence wraps at its hyphens
	title := "已拦截 " + c.AppName
	body := toastHost(c.Domain) + " · " + c.Reason.Text
	if len(blocked) > 1 {
		body += fmt.Sprintf("\n另有 %d 次", len(blocked)-1)
	}
	st.notifyApp(c.AppID, title, body)
}

// toastHost fits an address on one line of a notification by dropping its
// leading labels: nw-umwatson.events.data.microsoft.com → …events.data.microsoft.com.
func toastHost(d string) string {
	const max = 30
	cut := false
	for len(d) > max && strings.Count(d, ".") >= 2 {
		d = d[strings.IndexByte(d, '.')+1:]
		cut = true
	}
	if cut {
		return "…" + d
	}
	return d
}

// notifyApp shows a notification with the app's own icon (the balloon's
// large icon on Windows); clicking it opens the app's page.
func (st *state) notifyApp(appID, title, body string) {
	path := st.appPath(appID)
	go func() {
		var img []byte
		if p := bundlePath(path); p != "" {
			img, _ = mygo.Shell.FileIcon(iconSource(p), 96)
		}
		mygo.NewNotification(mygo.NotificationOptions{ID: "app:" + appID, Title: title, Body: body, Silent: true, Image: img}).Show()
	}()
}

// deniedTries counts blocked connections of apps the user switched off,
// to tell them once when such an app keeps trying (a feature of it may
// be broken because of Trafend).
var (
	deniedTries = map[string][]time.Time{}
	deniedTold  = map[string]time.Time{}
)

// watchDenied: an app the user denied tried 5 times within 2 minutes →
// one notification per app per 6 hours, which leads to its switch.
func (st *state) watchDenied(cs []apitypes.Connection) {
	if st.win == nil {
		return
	}
	now := time.Now()
	for _, c := range cs {
		if c.Verdict != "block" || c.Reason.Decider != apitypes.DeciderAppOff || c.AppID == "" {
			continue
		}
		ts := append(deniedTries[c.AppID], now)
		for len(ts) > 0 && now.Sub(ts[0]) > 2*time.Minute {
			ts = ts[1:]
		}
		deniedTries[c.AppID] = ts
		if len(ts) >= 5 && now.Sub(deniedTold[c.AppID]) > 6*time.Hour {
			deniedTold[c.AppID] = now
			st.notifyApp(c.AppID, c.AppName+" 一直想联网，但被你拒绝了",
				"如果它有功能不正常，可能就是这个原因。点这里可以重新允许它联网。")
		}
	}
}

// toastHost shows lobe toasts; it is drawn once per frame.
func (st *state) toastHost(c *ui.Context) {
	st.ctx = c
	st.toastFn = func(title, desc string) {
		feedback.ShowToast(c, feedback.ToastProps{Title: title, Description: desc})
	}
	feedback.ToastHost(c, feedback.ToastHostProps{})
}

// trayMaxPrompts is how many pending apps the tray menu lists itself.
const trayMaxPrompts = 8

// trayPrompts lists pending apps in the tray menu, each with a submenu to
// answer it without opening a window.
func (st *state) trayPrompts() []*mygo.MenuItem {
	var items []*mygo.MenuItem
	ps := st.r.prompts
	for i, p := range ps {
		if i == trayMaxPrompts {
			items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("还有 %d 个，打开 Trafend 查看…", len(ps)-i), Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.goTo(route{page: "home"}) })
				st.showWindow()
			}})
			break
		}
		label := p.AppName
		if p.Domain != "" {
			label += " → " + p.Domain
		}
		do := func(decision string) func(*mygo.MenuItem, *mygo.Window) {
			return func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() { st.answerFromPanel(p, decision) })
			}
		}
		items = append(items, &mygo.MenuItem{Label: label, Submenu: []*mygo.MenuItem{
			{Label: "允许，以后都允许", Click: do(apitypes.DecideAllow)},
			{Label: "拒绝，以后都拒绝", Click: do(apitypes.DecideDeny)},
			mygo.Separator(),
			{Label: "只允许这一次", Click: do(apitypes.DecideOnce)},
			{Label: "只拒绝这一次", Click: do(apitypes.DecideDenyOnce)},
		}})
	}
	return items
}

// trayDenied lists the apps the user switched off that were active today,
// most recent first, to allow one again without opening a window (a
// feature broke because of a hasty 拒绝).
func (st *state) trayDenied() []*mygo.MenuItem {
	var apps []apitypes.AppStats
	for _, a := range st.r.apps {
		if a.State == apitypes.Denied && !a.System && !a.LastSeen.IsZero() {
			apps = append(apps, a)
		}
	}
	slices.SortFunc(apps, func(a, b apitypes.AppStats) int { return b.LastSeen.Compare(a.LastSeen) })
	var items []*mygo.MenuItem
	for i, a := range apps {
		if i == 6 {
			break
		}
		items = append(items, &mygo.MenuItem{Label: fmt.Sprintf("允许 %s 联网（今天拦了 %s 次）", a.Name, num(a.Blocked)),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				st.postUI(func() {
					call(st, apitypes.MAppSetState, map[string]string{"id": a.ID, "state": string(apitypes.Allowed)}, func(apitypes.App) {
						st.toast("已允许 "+a.Name+" 联网", "")
						st.loadApps()
					})
				})
			}})
	}
	return items
}
