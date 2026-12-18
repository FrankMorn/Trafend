package engine

import (
	"encoding/json"
	"os"
	"time"

	"trafend.local/core/internal/installed"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// leftovers are the findings about programs of uninstalled software that
// still connect. Which app was seen in which installed product is kept
// (KV "installs"): only an app once seen installed can be left over.
func (e *Engine) leftovers(in risk.Inputs) []apitypes.RiskFinding {
	ps, hives := installed.Products()
	if len(hives) == 0 {
		return nil // nothing could be read: say nothing
	}
	x := &e.extras
	x.mu.Lock()
	if x.installs == nil {
		x.installs = map[string]risk.Install{}
		json.Unmarshal([]byte(e.apps.KV("installs")), &x.installs)
	}
	apps := make([]apitypes.App, 0, len(in.Apps))
	for _, a := range in.Apps {
		apps = append(apps, a)
	}
	changed := risk.TrackInstalls(x.installs, apps, ps, hives, in.Now)
	var ls []risk.Leftover
	for id, m := range x.installs {
		if m.Gone != 0 {
			ls = append(ls, risk.Leftover{App: id, Product: m.Product, Gone: time.Unix(m.Gone, 0)})
		}
	}
	var b []byte
	if changed {
		b, _ = json.Marshal(x.installs)
	}
	x.mu.Unlock()
	if b != nil {
		e.apps.SetKV("installs", string(b))
	}
	if len(ls) == 0 {
		return nil
	}
	dests := map[string][]string{}
	for _, s := range in.Conns {
		if s.Conns > s.Blocked && len(dests[s.App]) < 5 {
			dests[s.App] = append(dests[s.App], s.Dest)
		}
	}
	for i := range ls {
		a := in.Apps[ls[i].App]
		if _, err := os.Stat(a.Path); err == nil {
			ls[i].Exists = true
		}
		ls[i].Last, _ = e.netlog.LastAllowed(ls[i].App)
		ls[i].Dests = dests[ls[i].App]
	}
	app := func(id string) apitypes.App {
		if a, ok := in.Apps[id]; ok {
			return a
		}
		return apitypes.App{ID: id, Name: id}
	}
	return risk.LeftoverFindings(in.Now, ls, app)
}
