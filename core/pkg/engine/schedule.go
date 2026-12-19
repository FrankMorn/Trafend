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
	"trafend.local/core/internal/schedule"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// scheduleState holds each app's schedule (定时规则) and which apps it
// forbade at the last look.
type scheduleState struct {
	mu      sync.Mutex
	rules   map[string][]apitypes.ScheduleRule
	blocked map[string]bool
}

func (e *Engine) startSchedules() {
	s := &e.sched
	json.Unmarshal([]byte(e.apps.KV("schedules")), &s.rules)
	e.pipe.Schedule = func(a apitypes.App) (string, bool) { return e.scheduleBlocks(a.ID, time.Now()) }
	// a period that starts cuts the app's open connections within 15
	// seconds; new ones are stopped at once by the verdict
	e.tasks.Every("schedule", 15*time.Second, func(context.Context) { e.scheduleTick(time.Now()) })
}

func (e *Engine) scheduleBlocks(id string, now time.Time) (string, bool) {
	e.sched.mu.Lock()
	r := e.sched.rules[id]
	e.sched.mu.Unlock()
	if len(r) == 0 {
		return "", false
	}
	return schedule.Eval(r, now)
}

// scheduleTick cuts the open connections of apps whose forbidden period
// has just begun, and lets go of those whose period has ended: a
// platform that stops apps ahead (WFP) keeps stopping them until told.
func (e *Engine) scheduleTick(now time.Time) {
	s := &e.sched
	s.mu.Lock()
	ids := slices.Collect(maps.Keys(s.rules))
	s.mu.Unlock()
	cur := map[string]bool{}
	var started []string
	for _, id := range ids {
		if _, b := e.scheduleBlocks(id, now); b {
			cur[id] = true
		}
	}
	var ended []string
	s.mu.Lock()
	for id := range cur {
		if !s.blocked[id] {
			started = append(started, id)
		}
	}
	for id := range s.blocked {
		if !cur[id] {
			ended = append(ended, id)
		}
	}
	s.blocked = cur
	s.mu.Unlock()
	for _, id := range started {
		e.rejudgeApp(id)
	}
	for _, id := range ended {
		if a, ok := e.apps.Get(id); ok && !e.meteredPaused(a) {
			e.release(a.Path)
		}
	}
}

// timedStops: an app just started would have all its connections stopped
// by its schedule or by metered pausing (for platform.Prejudger).
func (e *Engine) timedStops(a apitypes.App) bool {
	if a.System || a.ID == apps.SelfID || a.ID == apps.UnknownID {
		return false
	}
	_, blocked := e.scheduleBlocks(a.ID, time.Now())
	return blocked || e.meteredPaused(a)
}

// rejudgeApp runs the verdict again over one app's open connections.
func (e *Engine) rejudgeApp(id string) {
	e.rejudge(func(fi *flowInfo) bool { return fi.subject.App.ID == id }, func(fi *flowInfo) {
		if a, ok := e.apps.Get(id); ok {
			fi.subject.App = a
		}
	})
}

// schedules lists the apps with a schedule and what it means now.
func (e *Engine) schedules() []apitypes.AppSchedule {
	now := time.Now()
	s := &e.sched
	s.mu.Lock()
	rules := maps.Clone(s.rules)
	s.mu.Unlock()
	out := []apitypes.AppSchedule{}
	for id, rs := range rules {
		a, ok := e.apps.Get(id)
		if !ok {
			continue // forgotten; comes back with the app
		}
		as := apitypes.AppSchedule{AppID: id, AppName: a.Name, Rules: rs, Texts: []string{}}
		for _, r := range rs {
			as.Texts = append(as.Texts, schedule.Describe(r))
		}
		as.Reason, as.Blocked = schedule.Eval(rs, now)
		out = append(out, as)
	}
	slices.SortFunc(out, func(a, b apitypes.AppSchedule) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.AppName), strings.ToLower(b.AppName)), cmp.Compare(a.AppID, b.AppID))
	})
	return out
}

// setSchedule replaces an app's schedule; no rules removes it. A period
// in force now cuts the app's open connections at once.
func (e *Engine) setSchedule(id string, rules []apitypes.ScheduleRule) ([]apitypes.AppSchedule, error) {
	a, ok := e.apps.Get(id)
	if !ok {
		return nil, apiError("not_found", "no app %q", id)
	}
	if a.System || id == apps.SelfID || id == apps.UnknownID || id == apps.SystemID {
		return nil, apiError("bad_value", "%s", l10n.T("系统组件和其他服务共用进程，不能单独设定时规则"))
	}
	rules, err := schedule.Normalize(rules)
	if err != nil {
		return nil, apiError("bad_value", "%v", err)
	}
	s := &e.sched
	s.mu.Lock()
	if s.rules == nil {
		s.rules = map[string][]apitypes.ScheduleRule{}
	}
	if len(rules) == 0 {
		delete(s.rules, id)
	} else {
		s.rules[id] = rules
	}
	data, _ := json.Marshal(s.rules)
	s.mu.Unlock()
	e.apps.SetKV("schedules", string(data))
	e.rejudgeApp(id)
	e.scheduleTick(time.Now())
	if _, b := e.scheduleBlocks(id, time.Now()); !b && !e.meteredPaused(a) {
		e.release(a.Path) // edited out of a period in force
	}
	return e.schedules(), nil
}

// handleTimed answers the metered-network and schedule methods; ok is
// false for any other method.
func (e *Engine) handleTimed(method string, params json.RawMessage) (res any, ok bool, err error) {
	switch method {
	case apitypes.MMeteredGet:
		return e.meteredState(), true, nil
	case apitypes.MMeteredSetApp:
		p, err := decode[struct {
			AppID string `json:"appId"`
			Pause bool   `json:"pause"`
		}](params)
		if err != nil {
			return nil, true, err
		}
		st, err := e.setMeteredApp(p.AppID, p.Pause)
		return st, true, err
	case apitypes.MSchedules:
		return e.schedules(), true, nil
	case apitypes.MScheduleSet:
		p, err := decode[struct {
			AppID string                  `json:"appId"`
			Rules []apitypes.ScheduleRule `json:"rules"`
		}](params)
		if err != nil {
			return nil, true, err
		}
		list, err := e.setSchedule(p.AppID, p.Rules)
		return list, true, err
	}
	return nil, false, nil
}
