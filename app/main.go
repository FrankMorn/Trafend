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
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/app/internal/restart"
	"trafend.local/app/internal/service"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// prefs 是只属于界面的设置，存在界面自己的 prefs.json 里（核心的设置在核心里）。
type prefs struct {
	Appearance int  `json:"appearance"` // 0 跟随系统 1 浅色 2 深色
	Notify     bool `json:"notify"`     // 拦截时发系统通知
	Onboarded  bool `json:"onboarded"`  // 看过欢迎页
	// Setup: 开启保护 was pressed on the welcome page and turning on the
	// macOS system extension has not finished; the next launch resumes it
	Setup *welcomeSetup `json:"setup,omitempty"`
	// LearnReviewed: 看过学习期自动允许的应用清单
	LearnReviewed bool `json:"learnReviewed"`
	// PrivacyKnown: 已经通知过的安全体检发现，有新的才再通知
	PrivacyKnown []string `json:"privacyKnown,omitempty"`
	// RiskKnown: 已经通知过的连接风险发现
	RiskKnown []string `json:"riskKnown,omitempty"`
	// AgentOK: places on the 智能体网控 page the user said are fine
	// ("kind|host"): a relay they chose, a site they meant to send to
	AgentOK []string `json:"agentOK,omitempty"`
	// NoWeekly: 关掉了每周小结；WeeklyAt: 上次发小结（或开始计时）的时间
	NoWeekly bool `json:"noWeekly,omitempty"`
	// LogStatsOpen: the log page's summary shows everything; by default
	// only its first line
	LogStatsOpen bool `json:"logStatsOpen,omitempty"`
	// LearnChosen: the welcome page's choice of how long to learn, kept
	// here because the core may change after it (Windows: the service
	// starts with a fresh store of its own). LearnUntil is when it ends,
	// zero for not at all or ended by hand.
	LearnChosen bool      `json:"learnChosen,omitempty"`
	LearnUntil  time.Time `json:"learnUntil,omitzero"`
	WeeklyAt    time.Time `json:"weeklyAt,omitzero"`
	// LangReset: the language MyGo kept from the days the app always chose
	// Chinese was let go (see setupLang)
	LangReset bool `json:"langReset,omitempty"`
}

// route 是当前看的页面；page 为 "app" 时 appID 是哪个应用。
type route struct {
	page  string
	appID string
}

// appQuery 是应用页的筛选和排序。
type appQuery struct {
	tab  int    // 0 全部 1 已允许 2 已拒绝 3 待决定
	sort string // traffic / blocked / conns / name
	text string
	// kept: rows whose state changed here stay where they are until the
	// tab, the search or the order changes (keptFor), so a switch flipped
	// by mistake is still under the pointer
	kept    map[string]bool
	keptFor string
	// 待决定: the apps asked about now come first; the rest (no lasting
	// decision, nothing asked now) fold under them unless restAll
	asking, rest int
	restAll      bool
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
	upd updateState // updates of the app itself
	// login caches whether the app starts at login (see openAtLogin)
	login   bool
	loginAt time.Time
	r       remote
	route   route
	history []route
	navOpen bool
	navW    float32
	prefs   prefs
	prefsAt string // prefs.json

	fl       flowUI          // home's flow picture
	dg       diagUI          // 网络诊断
	privOpen map[string]bool // privacy findings showing their evidence
	privHot  map[string]bool // security check groups with something to handle, by title
	px       extrasUI        // camera and microphone, telemetry (capaccess.go)
	// riskConns: the recent connections of an open finding, by its ID
	// (nil entry: loading)
	riskConns map[string]*apitypes.LogPage
	// missed: questions that ran out while the user was away, asked
	// again on return (noteExpired); seenExpired: expiries already looked at
	missed, seenExpired map[string]bool
	learnChoice         int       // welcome page: index into learnChoices
	setup               setupUI   // welcome page: turning on the macOS system extension (macext.go)
	weeklyBusy          bool      // a weekly summary is being put together
	privScanAt          time.Time // when a privacy check was started from here
	privDoneAt          time.Time // when its result shows (after the scan has shown long enough)
	tm                  timedUI   // 计费网络 and 定时规则

	aq         appQuery
	lq         logQuery
	allDomains bool
	appList    ui.ListState
	logList    ui.ListState
	appRows    []apitypes.AppStats
	icons      iconCache

	// dialogs
	pauseOpen   bool
	decideMenu  string // the pending app whose 更多选择 menu is open
	forgetOpen  bool
	trustAsk    string // the developer 信任这个开发者 asks about
	clearOpen   bool
	record      *apitypes.Connection // record detail dialog
	moreInfo    bool
	forceSim    bool              // -simulator
	dataDirSet  bool              // -data given
	quitting    atomic.Bool       // a quit is under way: windows may close
	winBlurred  atomic.Bool       // the main window is not in front
	pendingAll  bool              // home: every waiting app shown, not the first few
	rememberFor string            // the prompt whose 以后都这样 is ticked
	promptMore  string            // the prompt showing its details
	quietTest   string            // tests: stands in for quietReason
	riskToldAt  time.Time         // the last risk notification
	agRange     int               // 智能体网控: 0 today, 1 last 7 days
	agWhereAll  bool              // 在哪里用过: every row, not the first few
	edits       map[string]string // advanced text settings being edited
	promptLater map[string]bool   // prompts put off in the panel ("稍后决定")
	panel       *mygo.Window      // the floating prompt window
	panelAt     int               // last placed height
	panelLastW  int               // last placed width
	panelShown  atomic.Bool
	revealed    string // last path shown in the file manager (tests)

	// platform
	post      func(func()) // run on the UI thread (win.Update); nil in tests
	win       *mygo.Window
	tray      *mygo.Tray
	trayKey   string // the menu last set (trayChanged)
	ctx       *ui.Context
	toastFn   func(title, desc string)
	undoFn    func(title string, undo func())
	alertFn   func(title, desc string, look func())
	quit      func()
	dataDir   string
	lastLQ    string    // the log query last asked for
	lastLQT   time.Time // when the log was last loaded
	refreshed time.Time // when the visible page was last reloaded
	lqKey     string    // the log query without its search text
	lqText    string    // the search text, to wait for typing to pause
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

// toastUndo says what was just done, with 撤销.
func (st *state) toastUndo(title string, undo func()) {
	if st.undoFn != nil {
		st.undoFn(title, undo)
	}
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

// ---- 启动 ----

func main() {
	def, _ := os.UserConfigDir()
	dataDir := flag.String("data", filepath.Join(def, "Trafend-dev"), "core data directory (development mode)")
	embed := flag.Bool("embed", true, "start a built-in core when none is running")
	simulate := flag.Duration("simulate", 0, "built-in core: random simulated traffic every interval (0: none, only 模拟联网)") // l10n:keep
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
		service.Run()
		return
	}
	if *install || *uninstall {
		service.ElevatedTask(*install, *uninstall, *result)
		return
	}
	if *waitPID > 0 {
		restart.WaitForExit(*waitPID)
	}

	if *sysextCmd != "" {
		sysextCLI(*sysextCmd)
		return
	}
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	st := newState()
	st.dataDir = *dataDir
	flag.Visit(func(f *flag.Flag) { st.dataDirSet = st.dataDirSet || f.Name == "data" })
	st.loadPrefs(filepath.Join(def, "Trafend", "prefs.json"))

	mygo.App.WhenReady(func() {
		st.setupLang()
		win := st.openWindow()
		st.openPanel()
		if *hidden || mygo.App.WasOpenedAtLogin() {
			win.Hide()
		}
		st.setupTray()
		mygo.App.OnWindowAllClosed(func() {}) // keep running in the menu bar
		// A click on the Dock icon brings the closed window back. The
		// prompt panel may still be up, so look at the main window itself.
		mygo.App.OnActivate(func(bool) {
			if st.win != nil && !st.win.IsVisible() {
				st.showWindow()
			}
		})
		mygo.App.OnNotificationClick(func(id string) {
			if app, ok := strings.CutPrefix(id, "app:"); ok {
				st.postUI(func() { st.openApp(app) })
			}
			switch id {
			case "privacy", "probe":
				st.postUI(func() { st.goTo(route{page: "privacy"}) })
			case "weekly":
				st.postUI(func() { q := allLogs(); q.kind, q.rng = 1, "7d"; st.openLog(q) })
			}
			st.showWindow()
		})
		mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
			st.quitting.Store(true)
			if embedded != nil {
				// stop the core (and with it its filters), but never let
				// a stuck call keep Trafend from quitting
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
			id := bundledExtension()
			st.postUI(func() { st.r.sysextID, st.r.sysextKnown = id, true })
			if id != "" {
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
	// the flow picture moves only while someone looks at it
	st.winBlurred.Store(!win.IsFocused())
	win.OnFocus(func() { st.winBlurred.Store(false); win.Update(func() {}) })
	win.OnBlur(func() { st.winBlurred.Store(true) })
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
				if st.win != nil && st.win.IsVisible() && !st.win.IsMinimized() {
					due := time.Since(st.refreshed) >= pageEvery(st.route.page, st.win.IsFocused())
					if st.r.dirty || st.r.news && due {
						st.refreshPage()
					} else if st.route.page == "home" && st.fl.rng == 0 && due {
						st.refreshed = time.Now()
						st.loadFlow() // the live picture moves on its own
					}
				}
				// the live log follows the search box after a short pause
				st.debounceLog()
				st.weekly()
				st.maybeCheckUpdate()
			} else {
				reconnect = true
			}
		})
		if reconnect && embedded == nil {
			// The system extension was turned off in System Settings:
			// rather than waiting for a core that will not come back,
			// Trafend goes on with the built-in one (the simulator)
			// and the overview offers to turn protection on again.
			if embed && macProtectionOff() {
				st.postUI(func() {
					st.r.sysextErr = l10n.T("Trafend 的系统扩展在系统设置中被关闭，网络已不受保护。点「开启真实拦截」重新开启。")
					st.route = route{page: "home"}
				})
				st.connect(true, 0)
				continue
			}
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
