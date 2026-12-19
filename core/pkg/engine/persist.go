package engine

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/persist"
	"trafend.local/core/internal/platform/winfw"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// persistLook is how often autostart points are read again; the risk
// analysis may run more often (a probe from outside).
const persistLook = 10 * time.Minute

// persistState is the last look at what starts by itself.
type persistState struct {
	mu     sync.Mutex
	st     *persist.State
	lookAt time.Time
}

// persistFindings reads the autostart points (at most every ten
// minutes) and tells what is new since the first look, as risk findings.
func (e *Engine) persistFindings(now time.Time, in risk.Inputs) []apitypes.RiskFinding {
	if !persist.Supported || e.apps == nil {
		return nil
	}
	p := &e.persist
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.st == nil {
		p.st = &persist.State{}
		json.Unmarshal([]byte(e.apps.KV("persist")), p.st)
	}
	if now.Sub(p.lookAt) >= persistLook {
		p.lookAt = now
		p.st.Update(persist.Collect(), now)
		if b, err := json.Marshal(p.st); err == nil {
			e.apps.SetKV("persist", string(b))
		}
	}

	byPath := map[string]apitypes.App{}
	for _, a := range in.Apps {
		if a.Path != "" {
			byPath[strings.ToLower(a.Path)] = a
		}
	}
	places := map[string]map[string]bool{}
	for _, s := range in.Conns {
		if s.Conns > s.Blocked {
			if places[s.App] == nil {
				places[s.App] = map[string]bool{}
			}
			places[s.App][s.Dest] = true
		}
	}
	own := "" // Trafend's own folder (the core is in Service below it)
	if self, err := os.Executable(); err == nil {
		own = filepath.Dir(self)
		if strings.EqualFold(filepath.Base(own), "Service") {
			own = filepath.Dir(own)
		}
		own = strings.ToLower(own) + `\`
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	var out []apitypes.RiskFinding
	for _, s := range p.st.Recent() {
		f := persist.Look(s.Entry, os.Getenv("SystemRoot"), winfw.FileInfo, exists)
		file := f.Program.File()
		if own != "" && strings.HasPrefix(strings.ToLower(file), own) || ownLogin(s.Entry, file) {
			continue // Trafend's own
		}
		switch a, ok := byPath[strings.ToLower(f.Program.Path)]; {
		case f.Missing || persist.Host(f.Program.Path):
			// a script host runs many things: its connections are not this entry's
		case ok:
			f.AppID, f.AppName, f.Places = a.ID, a.Name, len(places[a.ID])
		default:
			f.Places = 0 // never seen connecting
		}
		fd, ok := persist.Finding(s, f)
		if !ok || (fd.Level == "info" && in.Alerts == "few") {
			continue
		}
		out = append(out, fd)
	}
	return out
}

// withPersist adds the autostart findings to the analysis's, notices
// first as Analyze orders them.
func withPersist(fs, more []apitypes.RiskFinding) []apitypes.RiskFinding {
	if len(more) == 0 {
		return fs
	}
	fs = append(fs, more...)
	slices.SortStableFunc(fs, func(x, y apitypes.RiskFinding) int {
		return cmp.Compare(noticeFirst(x), noticeFirst(y))
	})
	return fs
}

func noticeFirst(f apitypes.RiskFinding) int {
	if f.Level == "notice" {
		return 0
	}
	return 1
}

// loginName is the name the app's 开机时启动 is written under (its app ID).
const loginName = "app.otosan.trafend"

// ownLogin is Trafend's own 开机时启动, wherever the app is run from (a
// copy outside Program Files too): its name and its program both say so.
func ownLogin(e persist.Entry, file string) bool {
	return (e.Kind == persist.KindRun || e.Kind == persist.KindStartup) &&
		strings.EqualFold(e.Name, loginName) && strings.EqualFold(file[strings.LastIndexAny(file, `/\`)+1:], "Trafend.exe")
}
