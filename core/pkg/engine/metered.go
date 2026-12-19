package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/config"
	"trafend.local/core/internal/metered"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Heavy use of a metered network: more than this within this long.
const (
	meteredWindow = 30 * time.Minute
	meteredLimit  = 200 << 20
)

// meteredState is the network's cost and the user's list of apps to pause
// on a metered network (计费网络省流).
type meteredState struct {
	mu      sync.Mutex
	cur     metered.State
	since   time.Time       // when the network became what it is now
	choices map[string]bool // app ID → pause it or not, as the user chose
	usage   metered.Usage
	// lastPaused: the apps paused at the last change, with their paths
	lastPaused map[string]string
}

func (e *Engine) startMetered() {
	m := &e.metered
	json.Unmarshal([]byte(e.apps.KV("meteredApps")), &m.choices)
	m.usage = metered.Usage{Window: meteredWindow, Limit: meteredLimit}
	m.since = time.Now()
	e.pipe.Metered = e.meteredPaused
	ch, _ := e.bus.Subscribe(apitypes.TSettings, 16)
	e.tasks.Go("metered.settings", func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case ev, ok := <-ch:
				if !ok {
					return nil
				}
				if k, _ := ev.Data.(string); k == config.MeteredPause || k == config.Preset {
					e.meteredRulesChanged()
				}
			}
		}
	})
	e.tasks.Every("metered.usage", time.Minute, func(context.Context) { e.meteredUsage(time.Now()) })
	if e.opts.NoNetwork {
		return // tests set the network with setMetered
	}
	e.tasks.Go("metered.first", func(context.Context) error { e.setMetered(metered.Detect()); return nil })
	e.tasks.Every("metered.detect", 15*time.Second, func(context.Context) { e.setMetered(metered.Detect()) })
}

// meteredPaused reports whether an app is stopped now: the network is
// metered, the user turned pausing on, and the app is on the list (the
// user's choice, else the suggestion).
func (e *Engine) meteredPaused(a apitypes.App) bool {
	m := &e.metered
	m.mu.Lock()
	on := m.cur.Metered
	choice, chosen := m.choices[a.ID]
	m.mu.Unlock()
	if !on || !e.cfg.Bool(config.MeteredPause, nil) {
		return false
	}
	if chosen {
		return choice
	}
	return metered.Suggested(a)
}

func (e *Engine) meteredNow() bool {
	e.metered.mu.Lock()
	defer e.metered.mu.Unlock()
	return e.metered.cur.Metered
}

// setMetered takes in what the network is now. Becoming metered with
// pausing on cuts the paused apps' open connections.
func (e *Engine) setMetered(st metered.State) {
	m := &e.metered
	m.mu.Lock()
	changed := st != m.cur
	if changed {
		m.cur, m.since = st, time.Now()
		m.usage.Reset()
	}
	m.mu.Unlock()
	if !changed {
		return
	}
	e.log.Info("metered network", "metered", st.Metered, "why", st.Why)
	e.publishStatus()
	e.meteredRulesChanged()
}

// meteredRulesChanged tells the clients, cuts the open connections of
// the apps paused now, and lets go of those no longer paused: a platform
// that stops apps ahead (WFP) keeps stopping them until told.
func (e *Engine) meteredRulesChanged() {
	e.bus.Publish(apitypes.TMetered, "changed", e.meteredState())
	now := map[string]string{}
	for _, a := range e.apps.List() {
		if e.meteredPaused(a) {
			now[a.ID] = a.Path
		}
	}
	m := &e.metered
	m.mu.Lock()
	last := m.lastPaused
	m.lastPaused = now
	m.mu.Unlock()
	for id, path := range last {
		if _, still := now[id]; !still {
			if _, forbidden := e.scheduleBlocks(id, time.Now()); !forbidden {
				e.release(path)
			}
		}
	}
	for id := range now {
		if _, was := last[id]; !was {
			e.rejudgeApp(id)
		}
	}
}

// meteredUsage samples each app's use since the network became metered
// and announces the apps that used more than meteredLimit within
// meteredWindow, once each. Only informs: nothing is stopped.
func (e *Engine) meteredUsage(now time.Time) {
	m := &e.metered
	m.mu.Lock()
	on, since := m.cur.Metered, m.since
	m.mu.Unlock()
	if !on || !e.cfg.Bool(config.MeteredAlert, nil) || e.netlog == nil {
		return
	}
	// whole hours from the one the network became metered in; the first
	// sample is the base, so what came before does not count
	stats, err := e.netlog.AppStats(since.Truncate(time.Hour), nil)
	if err != nil {
		e.log.Warn("metered: usage", "err", err)
		return
	}
	totals := map[string]int64{}
	names := map[string]string{}
	for _, s := range stats {
		totals[s.ID], names[s.ID] = s.Bytes(), s.Name
	}
	m.mu.Lock()
	heavy := m.usage.Add(now, totals)
	m.mu.Unlock()
	minutes := int(min(meteredWindow, now.Sub(since)+time.Minute-1).Minutes())
	for _, h := range heavy {
		if h.AppID == apps.SelfID {
			continue
		}
		e.bus.Publish(apitypes.TMetered, "heavy", apitypes.MeteredUsage{AppID: h.AppID, AppName: names[h.AppID], Bytes: h.Bytes, Minutes: max(1, minutes)})
	}
}

// meteredState is the network and the list, for the clients: the apps
// suggested or chosen, paused ones first. System components are never
// listed (see metered.Suggested).
func (e *Engine) meteredState() apitypes.MeteredState {
	all := e.apps.List()
	m := &e.metered
	m.mu.Lock()
	defer m.mu.Unlock()
	out := apitypes.MeteredState{Metered: m.cur.Metered, Why: m.cur.Why, Text: metered.Text(m.cur.Why), Apps: []apitypes.MeteredApp{}}
	out.Pausing = out.Metered && e.cfg.Bool(config.MeteredPause, nil)
	for _, a := range all {
		if a.System || a.ID == apps.SelfID || a.ID == apps.UnknownID {
			continue
		}
		choice, chosen := m.choices[a.ID]
		sugg := metered.Suggested(a)
		if !chosen && !sugg {
			continue
		}
		paused := sugg
		if chosen {
			paused = choice
		}
		out.Apps = append(out.Apps, apitypes.MeteredApp{AppID: a.ID, Name: a.Name, Paused: paused, Suggested: sugg, Bytes: m.usage.Recent(a.ID)})
	}
	slices.SortFunc(out.Apps, func(a, b apitypes.MeteredApp) int {
		if a.Paused != b.Paused {
			if a.Paused {
				return -1
			}
			return 1
		}
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

// setMeteredApp records whether the user wants an app paused on metered
// networks.
func (e *Engine) setMeteredApp(id string, pause bool) (apitypes.MeteredState, error) {
	a, ok := e.apps.Get(id)
	if !ok {
		return apitypes.MeteredState{}, apiError("not_found", "no app %q", id)
	}
	if a.System || id == apps.SelfID || id == apps.UnknownID {
		return apitypes.MeteredState{}, apiError("bad_value", "%s", l10n.T("系统组件和其他服务共用进程，不能单独暂停"))
	}
	m := &e.metered
	m.mu.Lock()
	if m.choices == nil {
		m.choices = map[string]bool{}
	}
	m.choices[id] = pause
	data, _ := json.Marshal(maps.Clone(m.choices))
	m.mu.Unlock()
	e.apps.SetKV("meteredApps", string(data))
	e.meteredRulesChanged()
	return e.meteredState(), nil
}
