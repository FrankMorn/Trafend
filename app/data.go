package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	goruntime "runtime"
	"slices"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/client"
	"trafend.local/core/pkg/l10n"
)

// remote is what the app knows from the core. It is only touched on the UI
// thread: fetches run in goroutines and hand their results over with post.
type remote struct {
	c         *client.Client
	connected bool
	toldLang  string         // the language this core was told, by told
	told      *client.Client // the connection toldLang was told on
	connErr   string
	embedded  bool // the core runs inside this process (development mode)

	status       apitypes.Status
	summary      apitypes.Summary
	flow         apitypes.FlowMap
	flowIdle     bool // nothing online now: flow shows today
	privacy      apitypes.PrivacyReport
	privacyAsked bool // asked for a first check
	risk         apitypes.RiskReport
	exposure     apitypes.ExposureReport  // 对外开放
	netenv       apitypes.NetEnv          // the network now and its devices
	capaccess    apitypes.CapReport       // 摄像头与麦克风
	telemetry    apitypes.TelemetryReport // 遥测, also 设置 → 拦截遥测
	agents       []apitypes.AgentSession
	agentsSeen   bool                 // an AI agent connected this week: the page shows
	behavior     apitypes.AppBehavior // of the open app
	apps         []apitypes.AppStats
	appsByID     map[string]apitypes.AppStats
	detail       apitypes.AppDetail
	appSet       []apitypes.Setting // per-app settings of the open app
	settings     []apitypes.Setting
	prompts      []apitypes.Prompt
	usage        apitypes.HistoryUsage
	allowed      []string
	trust        []string // developers whose new programs are allowed without asking
	listInfo     []apitypes.ListInfo
	scenarios    []apitypes.SimScenario // dev mode: "模拟联网"
	// intercept is the built-in core's interception layer: "wfp"
	// (real, Windows), "simulator", or "" (an outside core).
	intercept, interceptWhy string
	// the Windows service: older build than the app; installed but not
	// answering; an install or removal running
	serviceOutdated, serviceDown, serviceBusy bool
	// macOS system extension: its bundle ID in this app ("" without one),
	// the step of turning it on ("activating", "approval", "configuring",
	// "waiting", "removing") and the last error
	sysextID, sysextStep, sysextErr string
	sysextKnown                     bool // whether this build carries a system extension is known (sysextID)

	logPage    apitypes.LogPage
	logLoaded  apitypes.LogQuery // the query logPage answers
	logLoading bool
	logSeq     int

	dirty bool // the user changed something: reload the page at the next tick
	news  bool // new log records since the last refresh: reload when pageEvery says
}

// call runs a method in the background and applies the result on the UI
// thread. Without post (tests) it runs inline.
func call[T any](st *state, method string, params any, apply func(T)) {
	c := st.r.c
	if c == nil {
		return
	}
	run := func() {
		var out T
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := c.Call(ctx, method, params, &out)
		cancel()
		st.postUI(func() {
			if err != nil {
				st.callFailed(method, err)
				return
			}
			apply(out)
		})
	}
	if st.post == nil {
		run()
		return
	}
	go run()
}

func (st *state) postUI(fn func()) {
	if st.post == nil {
		fn()
		return
	}
	st.post(fn)
}

func (st *state) callFailed(method string, err error) {
	if ae, ok := err.(*apitypes.Error); ok && ae.Code == "closed" {
		return
	}
	if method == apitypes.MSettingSet || method == apitypes.MSettingReset {
		st.loadSettings() // undo the optimistic change
		if ae, ok := err.(*apitypes.Error); ok {
			st.toast(l10n.T("设置保存失败"), ae.Message)
			return
		}
	}
	st.toast(l10n.T("操作失败"), l10n.Tf("%s：%v", method, err))
}

// attach starts using a connected client: subscribe and load everything.
func (st *state) attach(c *client.Client) {
	st.r.c, st.r.connected, st.r.connErr = c, true, ""
	sub := func(topic string, fn func(event string, data json.RawMessage)) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c.Subscribe(ctx, topic, func(ev string, data json.RawMessage) {
			st.postUI(func() { fn(ev, data) })
		})
	}
	sub(apitypes.TStatus, func(_ string, data json.RawMessage) {
		var s apitypes.Status
		if json.Unmarshal(data, &s) == nil {
			st.r.status = s
			st.trayChanged()
		}
	})
	sub(apitypes.TPrompts, func(ev string, data json.RawMessage) {
		st.loadPrompts()
		if ev == "added" {
			var p apitypes.Prompt
			if json.Unmarshal(data, &p) == nil {
				st.notifyPrompt(p)
			}
		}
	})
	sub(apitypes.TApps, func(string, json.RawMessage) { st.r.news = true })
	if !st.r.embedded {
		// The core may ask us to look up its self-check name (macOS: the
		// system extension cannot check its own DNS proxy).
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		c.Subscribe(ctx, apitypes.TSelfCheck, func(ev string, data json.RawMessage) {
			var name string
			if ev == "probe" && json.Unmarshal(data, &name) == nil && name != "" {
				go func() {
					lctx, lcancel := context.WithTimeout(context.Background(), 4*time.Second)
					defer lcancel()
					net.DefaultResolver.LookupTXT(lctx, name)
				}()
			}
		})
		cancel()
		if goruntime.GOOS == "darwin" {
			call(st, apitypes.MSelfCheck, nil, func(string) {})
		}
	}
	sub(apitypes.TSettings, func(string, json.RawMessage) { st.loadSettings() })
	sub(apitypes.TRisk, func(_ string, data json.RawMessage) { st.riskEvent(data) })
	sub(apitypes.TExposure, func(_ string, data json.RawMessage) { st.exposureEvent(data); st.trayChanged() })
	sub(apitypes.TNetEnv, func(_ string, data json.RawMessage) { st.netenvEvent(data) })
	sub(apitypes.TMetered, st.meteredEvent)
	sub(apitypes.TDiagnose, func(_ string, data json.RawMessage) { st.diagnoseEvent(data) })
	sub(apitypes.TPrivacy, func(ev string, data json.RawMessage) { st.privacyEvent(ev, data); st.trayChanged() })
	sub(apitypes.TLog, func(_ string, data json.RawMessage) {
		st.r.news = true
		var cs []apitypes.Connection
		if json.Unmarshal(data, &cs) == nil {
			if st.prefs.Notify {
				st.notifyBlocked(cs)
			}
			st.watchDenied(cs)
			st.flowBlocked(cs)
		}
	})
	if st.post != nil {
		go func() {
			<-c.Done()
			st.postUI(func() {
				if st.r.c == c {
					st.r.c, st.r.connected = nil, false
					st.r.connErr = l10n.T("与 Trafend 核心的连接已断开")
					st.trayChanged()
				}
			})
		}()
	}
	st.refreshAll()
}

func (st *state) refreshAll() {
	if st.tellCoreLang() {
		return // again once the core speaks the new language
	}
	call(st, apitypes.MStatus, nil, func(s apitypes.Status) { st.r.status = s; st.trayChanged(); st.syncLearn(s) })
	st.loadSettings()
	st.loadPrompts()
	st.loadPrivacy()
	st.loadRisk()
	st.loadExposure()
	st.loadNetenv()
	st.checkAgents()
	st.loadTimed()
	call(st, apitypes.MSimScenarios, nil, func(s []apitypes.SimScenario) { st.r.scenarios = s; st.trayChanged() })
	st.refreshPage()
}

// simulate runs a dev-mode scenario: one app connects somewhere.
func (st *state) simulate(key string) {
	clear(st.promptLater) // a test should ask even about an app put off before
	call(st, apitypes.MSimulate, map[string]string{"key": key}, func(string) { st.r.dirty = true })
}

// pageEvery is how often news from the core (new connections, which come
// all the time) may reload a page. What the user does reloads it at once.
// Security check's own parts also arrive as events of their own, and its
// queries read days of history. A window behind others is hardly read.
func pageEvery(page string, focused bool) time.Duration {
	switch {
	case page == "privacy" && focused:
		return 30 * time.Second
	case page == "privacy":
		return time.Minute
	case !focused:
		return 15 * time.Second
	}
	return 0 // every tick of the loop
}

// refreshPage reloads what the visible page shows.
func (st *state) refreshPage() {
	st.r.dirty, st.r.news, st.refreshed = false, false, time.Now()
	switch st.route.page {
	case "home":
		st.loadSummary()
		st.loadFlow()
	case "apps":
		st.loadApps()
	case "app":
		st.loadDetail(st.route.appID)
		st.loadBehavior(st.route.appID)
		st.loadTimed()
	case "log":
		// news comes all the time: reload at most every five seconds
		if time.Since(st.lastLQT) < 5*time.Second {
			st.r.dirty = true
		} else {
			st.loadLog(false)
		}
	case "settings":
		st.loadUsage()
		st.loadTelemetry()
		st.loadTimed()
	case "privacy":
		st.loadPrivacy()
		st.loadRisk()
		st.loadExposure()
		st.loadNetenv()
		st.loadCapAccess()
		st.loadTelemetry()
	case "agents":
		st.loadAgents()
	}
	if st.r.apps == nil {
		st.loadApps()
	}
}

func (st *state) loadSummary() {
	call(st, apitypes.MSummary, nil, func(s apitypes.Summary) { st.r.summary = s })
}

func (st *state) loadApps() {
	call(st, apitypes.MApps, nil, func(a []apitypes.AppStats) {
		st.r.apps = a
		st.r.appsByID = make(map[string]apitypes.AppStats, len(a))
		for _, x := range a {
			st.r.appsByID[x.ID] = x
		}
		st.trayChanged() // 最近被你拒绝的应用
	})
}

func (st *state) loadDetail(id string) {
	call(st, apitypes.MAppDetail, map[string]string{"id": id}, func(d apitypes.AppDetail) {
		if st.route.appID == id {
			st.r.detail = d
		}
	})
	call(st, apitypes.MSettings, map[string]string{"appId": id}, func(s []apitypes.Setting) {
		if st.route.appID == id {
			st.r.appSet = s
		}
	})
}

func (st *state) loadSettings() {
	call(st, apitypes.MSettings, nil, func(s []apitypes.Setting) { st.r.settings = s })
}

func (st *state) loadPrompts() {
	call(st, apitypes.MPrompts, nil, func(p []apitypes.Prompt) {
		st.r.prompts = p
		st.noteExpired()
		st.trayChanged()
	})
}

func (st *state) loadUsage() {
	call(st, apitypes.MHistoryUsage, nil, func(u apitypes.HistoryUsage) { st.r.usage = u })
	call(st, apitypes.MAllowedDomain, nil, func(d []string) { st.r.allowed = d })
	call(st, apitypes.MTrustList, nil, func(l []string) { st.r.trust = l })
	call(st, apitypes.MListsInfo, nil, func(l []apitypes.ListInfo) { st.r.listInfo = l })
}

// logQuery turns the page's filters into an API query.
func (st *state) logQuery() apitypes.LogQuery {
	q := apitypes.LogQuery{AppID: st.lq.appID, Domain: st.lq.domain, Reason: st.lq.reason, Session: st.lq.session,
		AgentDir: st.lq.agentDir, Search: strings.TrimSpace(st.lq.text), Oldest: st.lq.order == "old", Range: st.lq.rng}
	switch st.lq.kind {
	case 1:
		q.Filter = "blocked"
	case 2:
		q.Filter = "allowed"
	case 3:
		q.Notable = true
	}
	if st.lq.hour >= 0 {
		h := st.lq.hour
		q.Hour = &h
	}
	return q
}

func sameQuery(a, b apitypes.LogQuery) bool {
	a.Cursor, b.Cursor, a.Limit, b.Limit = "", "", 0, 0
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// loadLog loads the first page (keeping as many rows as are loaded, for a
// refresh) or, with more, the next page.
func (st *state) loadLog(more bool) {
	q := st.logQuery()
	if more {
		if st.r.logLoading || st.r.logPage.Next == "" || !sameQuery(q, st.r.logLoaded) {
			return
		}
		q.Cursor, q.Limit = st.r.logPage.Next, 200
	} else {
		q.Limit = 200
		if sameQuery(q, st.r.logLoaded) {
			q.Limit = min(1000, max(200, len(st.r.logPage.Items)))
		}
	}
	st.r.logLoading = true
	if !more {
		st.lastLQT = time.Now()
		st.noteLogQuery()
	}
	st.r.logSeq++
	seq := st.r.logSeq
	call(st, apitypes.MLog, q, func(p apitypes.LogPage) {
		if seq != st.r.logSeq {
			return // a newer query is on its way
		}
		st.r.logLoading = false
		if more {
			st.r.logPage.Items = append(st.r.logPage.Items, p.Items...)
			st.r.logPage.Next, st.r.logPage.Total = p.Next, p.Total
			return
		}
		st.r.logPage = p
		st.r.logLoaded = q
	})
}

// ---- actions ----

func (st *state) setAppState(id string, allow bool) {
	s := apitypes.Denied
	if allow {
		s = apitypes.Allowed
	}
	st.putAppState(id, s)
}

// switchApp flips an app's switch in the list: its row stays put until
// the view changes, and the toast can take it back.
func (st *state) switchApp(a apitypes.AppStats, on bool) {
	if st.aq.kept == nil {
		st.aq.kept = map[string]bool{}
	}
	st.aq.kept[a.ID] = true
	prev := a.State
	st.setAppState(a.ID, on)
	msg := l10n.Tf("已拒绝 %s 联网", a.Name)
	if on {
		msg = l10n.Tf("已允许 %s 联网", a.Name)
	}
	st.toastUndo(msg, func() { st.putAppState(a.ID, prev) })
}

func (st *state) putAppState(id string, s apitypes.AppState) {
	// optimistic: show it at once
	for i := range st.r.apps {
		if st.r.apps[i].ID == id {
			st.r.apps[i].State = s
		}
	}
	if st.r.detail.ID == id {
		st.r.detail.State = s
	}
	call(st, apitypes.MAppSetState, map[string]any{"id": id, "state": s}, func(apitypes.App) { st.r.dirty = true })
}

func (st *state) forgetApp(id, name string) {
	call(st, apitypes.MAppForget, map[string]string{"id": id}, func(bool) {
		st.toast(l10n.Tf("已忘记 %s", name), l10n.T("下次联网时将重新询问"))
		st.back()
		st.loadApps()
	})
}

func (st *state) pause(minutes int) {
	call(st, apitypes.MPause, map[string]int{"minutes": minutes}, func(s apitypes.Status) { st.r.status = s; st.trayChanged() })
}

// stopAll is game mode: interception switched off entirely, the driver
// unused, for games whose anti-cheat refuses it.
func (st *state) stopAll(minutes int) {
	call(st, apitypes.MPause, map[string]any{"minutes": minutes, "full": true}, func(s apitypes.Status) {
		st.r.status = s
		st.trayChanged()
	})
}

// canStopAll: the interceptor can be switched off and on (Windows).
func (st *state) canStopAll() bool { return st.r.status.Platform == "wfp" }

func (st *state) resume() {
	call(st, apitypes.MResume, nil, func(s apitypes.Status) { st.r.status = s; st.trayChanged() })
}

func (st *state) answer(p apitypes.Prompt, decision string) {
	st.r.prompts = removePrompt(st.r.prompts, p.ID)
	if decision == apitypes.DecideOnce || decision == apitypes.DecideAllow {
		st.watchAllowed(p, time.Now())
	}
	call(st, apitypes.MPromptAnswer, map[string]string{"id": p.ID, "decision": decision}, func(bool) {
		st.loadPrompts()
		st.r.dirty = true
	})
}

func removePrompt(ps []apitypes.Prompt, id string) []apitypes.Prompt {
	out := ps[:0:0]
	for _, p := range ps {
		if p.ID != id {
			out = append(out, p)
		}
	}
	return out
}

func (st *state) setSetting(key string, value any) {
	for i := range st.r.settings {
		if st.r.settings[i].Key == key {
			st.r.settings[i].Value = value
		}
	}
	call(st, apitypes.MSettingSet, apitypes.SetSetting{Key: key, Value: value}, func(s []apitypes.Setting) { st.r.settings = s })
}

// resetSetting puts a setting back to the preset's value.
func (st *state) resetSetting(key string) {
	delete(st.edits, key)
	call(st, apitypes.MSettingReset, map[string]string{"key": key}, func(s []apitypes.Setting) { st.r.settings = s })
}

func (st *state) setAppSetting(appID, key string, value any) {
	for i := range st.r.appSet {
		if st.r.appSet[i].Key == key {
			st.r.appSet[i].Value = value
		}
	}
	call(st, apitypes.MSettingSet, apitypes.SetSetting{Key: key, Value: value, AppID: appID}, func(apitypes.App) {
		st.loadDetail(appID)
	})
}

func (st *state) setPreset(p string) {
	call(st, apitypes.MPreset, map[string]string{"preset": p}, func(s []apitypes.Setting) { st.r.settings = s })
}

func (st *state) allowDomain(domain string, allow bool) {
	call(st, apitypes.MAllowDomain, map[string]any{"domain": domain, "allow": allow}, func(d []string) {
		st.r.allowed = d
		if allow {
			st.toast(l10n.Tf("已放行 %s", domain), l10n.T("此网站不再拦截"))
		}
	})
}

// setting returns a global setting by key.
func (st *state) setting(key string) (apitypes.Setting, bool) {
	for _, s := range st.r.settings {
		if s.Key == key {
			return s, true
		}
	}
	return apitypes.Setting{}, false
}

func (st *state) settingString(key string) string {
	s, _ := st.setting(key)
	switch v := s.Value.(type) {
	case string:
		return v
	case float64:
		return fmt.Sprint(int(v))
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func (st *state) settingBool(key string) bool {
	s, _ := st.setting(key)
	b, _ := s.Value.(bool)
	return b
}

// allowCheckAfter is how long an app just allowed has to connect before
// the user is told it may need to try again.
var allowCheckAfter = 10 * time.Second

// watchAllowed: where the first connection was stopped rather than held
// (WFP), an app allowed may already have given up and shows an error.
// If it has not connected within a few seconds, one notification says
// so; an app that reconnected on its own says nothing.
func (st *state) watchAllowed(p apitypes.Prompt, at time.Time) {
	if st.r.status.Platform != "wfp" {
		return
	}
	time.AfterFunc(allowCheckAfter, func() {
		st.postUI(func() {
			q := apitypes.LogQuery{Filter: "allowed", AppID: p.AppID, Limit: 20}
			call(st, apitypes.MLog, q, func(page apitypes.LogPage) {
				for _, c := range page.Items {
					if c.Kind == "flow" && !c.Start.Before(at) {
						return
					}
				}
				st.notifyApp(p.AppID, l10n.Tf("已允许 %s 联网", p.AppName), l10n.T("尚未连上，可能需要在应用中重试"))
			})
		})
	})
}

// trustDeveloper adds or removes a developer whose new programs are
// allowed without asking; trusting one also allows its open questions.
func (st *state) trustDeveloper(signer string, trust bool) {
	call(st, apitypes.MTrustSet, map[string]any{"signer": signer, "trust": trust}, func(l []string) {
		st.r.trust = l
		st.loadPrompts()
		st.r.dirty = true
		if trust {
			st.toast(l10n.Tf("已信任 %s", signerShort(signer)), l10n.T("其签名的应用将直接允许联网"))
		}
	})
}

func (st *state) trusts(signer string) bool { return slices.Contains(st.r.trust, signer) }

// signerShort is a developer's name for a glance.
func signerShort(s string) string {
	if i := strings.IndexAny(s, "(（,"); i > 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}
