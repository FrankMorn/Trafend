package apps

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// exists reports a file (a variable for tests).
var exists = func(p string) bool { _, err := os.Stat(p); return err == nil }

// temporary reports a path a program only runs from for a while: go test
// and go run binaries, temporary folders, the Trash, the copy macOS makes
// of a browser while it updates.
func temporary(p string) bool {
	l := strings.ToLower(filepath.ToSlash(p))
	for _, m := range []string{"/var/folders/", "/go-build", "/tmp/", "/appdata/local/temp/", "/windows/temp/",
		"/.trash/", "/$recycle.bin/", "code_sign_clone"} {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}

// bundleRoot is the outermost .app of a macOS path ("" outside one).
func bundleRoot(p string) string {
	if i := strings.Index(p, ".app/"); i > 0 {
		return p[:i+4]
	}
	return ""
}

// main reports the main program of its bundle: X.app/Contents/MacOS/X,
// not a helper deeper inside.
func mainOfBundle(p string) bool {
	root := bundleRoot(p)
	return root != "" && path.Dir(p) == root+"/Contents/MacOS"
}

// Tidy cleans up profiles that no longer stand for anything, given when
// each app last connected (zero: not in the history). It runs at start
// and once a day:
//
//   - names given by an earlier rule ("2.1.341" for Claude Code) are
//     made again;
//   - a program from a temporary place that is gone is removed (each go
//     test binary was an app);
//   - a program (or a script's project folder) that is gone and has not
//     connected for 30 days is removed, unless the user denied it: that
//     stays, in case it returns;
//   - a record from before a program's signature was read (path:…) is
//     removed when a signed record has the same path;
//   - a helper with its own record from before helpers counted as their
//     app is removed when its app has
//     the same decision: should it connect again, it starts from it.
//     After a day without connecting: helpers count as their app now.
//
// It returns the IDs removed.
func (s *Store) Tidy(lastSeen map[string]time.Time) []string {
	now := s.now()
	idle := func(id string, d time.Duration) bool { return now.Sub(lastSeen[id]) > d }
	s.mu.Lock()
	var renamed []apitypes.App
	var gone []string
	byPath := map[string]string{}
	mains := map[string]*apitypes.App{} // team + bundle → its main program's app
	for id, a := range s.apps {
		if a.Path == "" {
			continue
		}
		if !strings.HasPrefix(id, "path:") {
			byPath[strings.ToLower(a.Path)] = id
		}
		if a.TeamID != "" && mainOfBundle(a.Path) {
			mains[a.TeamID+"|"+bundleRoot(a.Path)] = a
		}
	}
	for id, a := range s.apps {
		if id == SystemID || id == UnknownID || id == SelfID || a.Path == "" {
			continue
		}
		if a.Kind != "dev" && versionFolder.MatchString(a.Name) {
			if n := DisplayName(a.Path); n != a.Name && !versionFolder.MatchString(n) {
				a.Name = n
				a.Revision++
				s.save(a)
				renamed = append(renamed, *a)
			}
		}
		remove := false
		switch {
		case strings.HasPrefix(id, "path:") && byPath[strings.ToLower(a.Path)] != "":
			remove = true
		case strings.ContainsAny(a.Path, `/\`) && !exists(a.Path):
			if temporary(a.Path) {
				remove = true // a go-build folder does not come back
			} else {
				remove = a.State != apitypes.Denied && idle(id, 30*24*time.Hour)
			}
		case a.Meta["project"] != "" && !exists(a.Meta["project"]):
			remove = idle(id, 30*24*time.Hour)
		case a.TeamID != "" && !mainOfBundle(a.Path):
			if m := mains[a.TeamID+"|"+bundleRoot(a.Path)]; m != nil && m.ID != id && m.State == a.State &&
				len(a.Overrides) == 0 && len(a.BlockedSites) == 0 && idle(id, 24*time.Hour) {
				remove = true
			}
		}
		if remove {
			gone = append(gone, id)
		}
	}
	for _, id := range gone {
		delete(s.apps, id)
		if s.db != nil {
			s.db.Exec(`DELETE FROM apps WHERE id = ?`, id)
		}
	}
	for k, e := range s.procs {
		for _, id := range gone {
			if e.id == id {
				delete(s.procs, k)
			}
		}
	}
	s.mu.Unlock()
	if s.bus != nil {
		for _, a := range renamed {
			s.bus.Publish(apitypes.TApps+"/"+a.ID, "changed", a)
		}
		for _, id := range gone {
			s.bus.Publish(apitypes.TApps+"/"+id, "removed", id)
		}
	}
	return gone
}

// sibling is the app of another program in the same bundle with the same
// signer, for a new helper to start from (s.mu held).
func (s *Store) sibling(a *apitypes.App) *apitypes.App {
	root := bundleRoot(a.Path)
	if a.TeamID == "" || root == "" {
		return nil
	}
	var best *apitypes.App
	for _, o := range s.apps {
		if o.ID != a.ID && o.TeamID == a.TeamID && bundleRoot(o.Path) == root {
			if best == nil || mainOfBundle(o.Path) {
				best = o
			}
		}
	}
	return best
}
