package engine

import (
	"os"
	"strings"
	"time"

	"trafend.local/core/internal/capaccess"
	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform/winfw"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// capReport is which apps used the camera, microphone and location in the
// last 7 days. Reading the record is cheap; it is read at most every 20
// seconds.
func (e *Engine) capReport(now time.Time) apitypes.CapReport {
	x := &e.extras
	x.mu.Lock()
	if now.Sub(x.capAt) < 20*time.Second {
		r := x.cap
		x.mu.Unlock()
		return r
	}
	x.mu.Unlock()
	r := apitypes.CapReport{At: now, Supported: capaccess.Supported, Apps: []apitypes.CapApp{}}
	byPath := map[string]apitypes.App{}
	var store []apitypes.App
	for _, a := range e.apps.List() {
		if a.Path == "" {
			continue
		}
		byPath[strings.ToLower(a.Path)] = a
		if strings.Contains(strings.ToLower(a.Path), `\windowsapps\`) {
			store = append(store, a)
		}
	}
	for _, c := range capaccess.Build(capaccess.Read(), now.AddDate(0, 0, -7)) {
		ca := apitypes.CapApp{Name: c.Name, Path: c.Path, Package: c.Package, Last: c.Last}
		var a apitypes.App
		var ok bool
		if c.Packaged {
			a, ok = packageApp(store, c.Package)
		} else {
			a, ok = byPath[strings.ToLower(c.Path)]
		}
		if ok {
			ca.AppID, ca.Name = a.ID, a.Name
		}
		if !c.Packaged {
			ca.Unsigned = e.unsignedProgram(c.Path, a, ok)
		}
		for _, u := range c.Uses {
			ca.Uses = append(ca.Uses, apitypes.CapUse{Cap: u.Cap, Start: u.Start, Stop: u.Stop, Active: u.Active})
		}
		r.Apps = append(r.Apps, ca)
	}
	x.mu.Lock()
	x.cap, x.capAt = r, now
	x.mu.Unlock()
	return r
}

// packageApp finds a Store app's program among the known apps: its
// folder is WindowsApps\<name>_<version>_<arch>__<publisher>.
func packageApp(store []apitypes.App, family string) (apitypes.App, bool) {
	name, pub, ok := strings.Cut(strings.ToLower(family), "_")
	if !ok {
		return apitypes.App{}, false
	}
	for _, a := range store {
		p := strings.ToLower(a.Path)
		i := strings.Index(p, `\windowsapps\`+name+"_")
		if i < 0 {
			continue
		}
		dir := p[i+len(`\windowsapps\`):]
		if j := strings.IndexByte(dir, '\\'); j >= 0 && strings.HasSuffix(dir[:j], "__"+pub) {
			return a, true
		}
	}
	return apitypes.App{}, false
}

// unsignedProgram: a program without a signature. Trafend's own record
// says so for apps it knows; others are checked once.
func (e *Engine) unsignedProgram(path string, a apitypes.App, known bool) bool {
	if known {
		return a.TeamID == "" && a.SigningID == "" && !a.System
	}
	x := &e.extras
	x.mu.Lock()
	v, ok := x.unsigned[path]
	x.mu.Unlock()
	if ok {
		return v
	}
	if _, err := os.Stat(path); err != nil {
		return false // gone: nothing to tell about its signature
	}
	signer, _, _ := winfw.FileInfo(path)
	v = signer == ""
	x.mu.Lock()
	if x.unsigned == nil {
		x.unsigned = map[string]bool{}
	}
	x.unsigned[path] = v
	x.mu.Unlock()
	return v
}

// captures are the apps that used the camera or microphone in the last
// 7 days, with what those in use now sent in about the last hour.
func (e *Engine) captures(now time.Time) []risk.Capture {
	var out []risk.Capture
	for _, a := range e.capReport(now).Apps {
		c := risk.Capture{Key: a.AppID, App: a.AppID, Name: a.Name, Path: a.Path, Last: a.Last, Unsigned: a.Unsigned}
		if c.Key == "" {
			c.Key = strings.ToLower(a.Path + a.Package)
		}
		for _, u := range a.Uses {
			if u.Cap == capaccess.Location {
				continue
			}
			c.Used = append(c.Used, u.Cap)
			if u.Active {
				c.Using = append(c.Using, u.Cap)
				if c.Since.IsZero() || u.Start.Before(c.Since) {
					c.Since = u.Start
				}
			}
		}
		if len(c.Used) == 0 {
			continue
		}
		c.Meeting = capaccess.App{Path: a.Path, Package: a.Package, Packaged: a.Package != ""}.Meeting()
		if !c.Meeting && a.AppID != "" {
			if b, ok := e.apps.Get(a.AppID); ok && (known.Browser(b.Path) || b.System) {
				c.Meeting = true // a browser by another name, or Windows itself
			}
		}
		if len(c.Using) > 0 && a.AppID != "" && e.netlog != nil {
			if hs, err := e.netlog.Hourly(now.Add(-time.Hour), now, a.AppID); err == nil {
				for _, h := range hs {
					c.Upload += h.BytesOut
				}
			}
		}
		out = append(out, c)
	}
	return out
}
