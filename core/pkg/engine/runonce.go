package engine

import (
	"sync"
	"time"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// "仅允许一次" and "仅拒绝一次" hold while the program runs: a platform
// that cannot hold a connection has cut the first one already, so
// "this connection only" would just ask again when the program retries.
// The choice covers the processes of the app seen since, and ends when
// the last of them exits; the next start asks again.

type runChoice struct {
	allow   bool
	pids    map[int]int64 // PID → start time (0: unknown)
	checked time.Time
}

type runChoices struct {
	mu    sync.Mutex
	apps  map[string]*runChoice
	alive func(pid int, start int64) bool
	now   func() time.Time
}

func newRunChoices() *runChoices {
	return &runChoices{apps: map[string]*runChoice{}, alive: processAlive, now: time.Now}
}

// set records a once-answer for app, given by process p.
func (r *runChoices) set(app string, allow bool, p *platform.Process) {
	if p == nil || p.PID <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.apps[app] = &runChoice{allow: allow, pids: map[int]int64{p.PID: p.StartTime}, checked: r.now()}
}

// get returns the choice for app while one of its processes runs; p, a
// process of the app connecting now, joins it.
func (r *runChoices) get(app string, p *platform.Process) (allow, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.apps[app]
	if c == nil {
		return false, false
	}
	if now := r.now(); now.Sub(c.checked) >= time.Second {
		c.checked = now
		for pid, start := range c.pids {
			if !r.alive(pid, start) {
				delete(c.pids, pid)
			}
		}
	}
	if len(c.pids) == 0 {
		delete(r.apps, app)
		return false, false
	}
	if p != nil && p.PID > 0 {
		c.pids[p.PID] = p.StartTime
	}
	return c.allow, true
}

// clear forgets app's choice (it was decided for good).
func (r *runChoices) clear(app string) {
	r.mu.Lock()
	delete(r.apps, app)
	r.mu.Unlock()
}

func runReason(allow bool) (apitypes.Verdict, apitypes.Reason) {
	if allow {
		return apitypes.Allow, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("已允许这次运行")}
	}
	return apitypes.Block, apitypes.Reason{Decider: apitypes.DeciderPrompt, Text: l10n.T("已拒绝这次运行")}
}
