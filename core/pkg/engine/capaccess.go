package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/capaccess"
	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform/winfw"
	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
)

// startCapWatch follows the privacy indicators on macOS, where no record
// is kept to read (only with the system extension: not in tests or a
// simulation).
func (e *Engine) startCapWatch() {
	if !capaccess.Watched || e.caps.Name != "macos" {
		return
	}
	w := &capaccess.Watcher{
		Load:    func() string { return e.apps.KV("capSessions") },
		Save:    func(s string) { e.apps.SetKV("capSessions", s) },
		Changed: func() { x := &e.extras; x.mu.Lock(); x.capAt = time.Time{}; x.mu.Unlock() },
		Log:     e.log,
		Boot:    capaccess.BootTime(),
	}
	e.capWatch = w
	e.tasks.Go("capaccess.watch", w.Run)
}

// capReport is which apps used the camera, microphone, location (and on
// macOS screen recording) in the last 7 days. Reading the record is
// cheap; it is read at most every 20 seconds (on macOS sooner after a
// change).
func (e *Engine) capReport(now time.Time) apitypes.CapReport {
	x := &e.extras
	x.mu.Lock()
	if now.Sub(x.capAt) < 20*time.Second {
		r := x.cap
		x.mu.Unlock()
		return r
	}
	x.mu.Unlock()
	since := now.AddDate(0, 0, -7)
	r := apitypes.CapReport{At: now, Supported: capaccess.Supported && (!capaccess.Watched || e.capWatch != nil), Apps: []apitypes.CapApp{}}
	byPath := map[string]apitypes.App{}
	bySig := map[string]apitypes.App{}
	var store []apitypes.App
	for _, a := range e.apps.List() {
		if a.Path == "" {
			continue
		}
		byPath[strings.ToLower(a.Path)] = a
		if strings.Contains(strings.ToLower(a.Path), `\windowsapps\`) {
			store = append(store, a)
		}
		if a.SigningID != "" {
			if b, ok := bySig[a.SigningID]; !ok || len(a.Path) < len(b.Path) {
				bySig[a.SigningID] = a // the app itself before a copy inside another
			}
		}
	}
	var list []capaccess.App
	if capaccess.Watched {
		if e.capWatch != nil {
			list = e.capWatch.Apps(since)
		}
	} else {
		list = capaccess.Build(capaccess.Read(), since)
	}
	for _, c := range list {
		// on macOS Package is the app's bundle ID
		ca := apitypes.CapApp{Name: c.Name, Path: c.Path, Package: c.Package + c.BundleID, Last: c.Last}
		var a apitypes.App
		var ok bool
		switch {
		case c.BundleID != "":
			a, ok = bySig[c.BundleID]
			if ok {
				ca.Path = a.Path
			} else {
				ca.Path = bundlePath(c.BundleID)
			}
			if ca.Name == "" {
				ca.Name = bundleName(ca.Path, c.BundleID)
			}
		case c.Packaged:
			a, ok = packageApp(store, c.Package)
		default:
			a, ok = byPath[strings.ToLower(c.Path)]
		}
		if ok {
			ca.AppID, ca.Name = a.ID, a.Name
		}
		switch {
		case capaccess.Watched:
			// macOS: what Trafend knows of the app's signature; nothing
			// said of one it has not seen
			ca.Unsigned = ok && e.unsignedProgram(a.Path, a, true)
		case !c.Packaged:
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

// bundles are the macOS apps found by bundle ID (Spotlight), with when.
var bundles struct {
	sync.Mutex
	m map[string]bundleHit
}

type bundleHit struct {
	path string
	at   time.Time
}

// bundlePath is where the macOS app with this bundle ID is ("" when
// Spotlight does not know it), asked again after an hour.
func bundlePath(id string) string {
	if runtime.GOOS != "darwin" || strings.ContainsAny(id, `'"\`) {
		return ""
	}
	bundles.Lock()
	h, ok := bundles.m[id]
	bundles.Unlock()
	if ok && time.Since(h.at) < time.Hour {
		return h.path
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "/usr/bin/mdfind", "kMDItemCFBundleIdentifier == '"+id+"'").Output()
	h = bundleHit{path: pickBundle(strings.Split(string(out), "\n")), at: time.Now()}
	bundles.Lock()
	if bundles.m == nil {
		bundles.m = map[string]bundleHit{}
	}
	bundles.m[id] = h
	bundles.Unlock()
	return h.path
}

// pickBundle is the app among Spotlight's answers: one in an Applications
// folder before a copy elsewhere (a download, a build), the shortest path.
func pickBundle(paths []string) string {
	best, bestApps := "", false
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if !strings.HasSuffix(p, ".app") {
			continue
		}
		apps := strings.HasPrefix(p, "/Applications/") || strings.HasPrefix(p, "/System/Applications/") || strings.Contains(p, "/Applications/")
		if best == "" || apps && !bestApps || apps == bestApps && len(p) < len(best) {
			best, bestApps = p, apps
		}
	}
	return best
}

// bundleName is a macOS app's name for people: its bundle's name, else
// the bundle ID.
func bundleName(path, id string) string {
	if path != "" {
		return strings.TrimSuffix(filepath.Base(path), ".app")
	}
	return id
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
		if c.Key == "" {
			c.Key = a.Name // a macOS app Trafend could not place
		}
		for _, u := range a.Uses {
			if u.Cap != capaccess.Webcam && u.Cap != capaccess.Microphone {
				continue // location, screen recording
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
		m := capaccess.App{Path: a.Path, Package: a.Package, Packaged: a.Package != ""}
		if capaccess.Watched {
			m = capaccess.App{Path: a.Path, BundleID: a.Package}
		}
		c.Meeting = m.Meeting()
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
