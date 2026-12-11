package apps

import (
	"slices"
	"testing"
	"time"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

func TestTidy(t *testing.T) {
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	saved := exists
	defer func() { exists = saved }()
	present := map[string]bool{
		"/Users/a/.local/share/claude/versions/2.1.341":                                   true,
		"/Applications/Chrome.app/Contents/MacOS/Chrome":                                  true,
		"/Applications/Chrome.app/Contents/Frameworks/H.app/Contents/MacOS/Chrome Helper": true,
		"/Applications/Edge.app/Contents/Frameworks/H.app/Contents/MacOS/Edge Helper":     true,
		"/Applications/Edge.app/Contents/MacOS/Edge":                                      true,
		"/usr/libexec/remotepairingd":                                                     true,
	}
	exists = func(p string) bool { return present[p] }
	add := func(a apitypes.App) { s.apps[a.ID] = &a }
	allow, deny := apitypes.Allowed, apitypes.Denied
	add(apitypes.App{ID: "sig:Q:claude", Name: "2.1.341", Path: "/Users/a/.local/share/claude/versions/2.1.341", State: allow})
	add(apitypes.App{ID: "path:t1", Name: "app.test", Path: "/private/var/folders/x/T/go-build1/b001/app.test"})
	add(apitypes.App{ID: "path:t2", Name: "app.test", Path: "/private/var/folders/x/T/go-build2/b001/app.test"})
	add(apitypes.App{ID: "path:old", Name: "old", Path: "/Users/a/bin/old", State: allow})
	add(apitypes.App{ID: "path:bad", Name: "bad", Path: "/Users/a/bin/bad", State: deny})
	add(apitypes.App{ID: "path:/usr/libexec/remotepairingd", Path: "/usr/libexec/remotepairingd", State: allow})
	add(apitypes.App{ID: "platform:rp", Path: "/usr/libexec/remotepairingd", State: allow})
	add(apitypes.App{ID: "sig:G:chrome", TeamID: "G", Path: "/Applications/Chrome.app/Contents/MacOS/Chrome", State: allow})
	add(apitypes.App{ID: "sig:G:chrome.helper", TeamID: "G", Path: "/Applications/Chrome.app/Contents/Frameworks/H.app/Contents/MacOS/Chrome Helper", State: allow})
	add(apitypes.App{ID: "sig:M:edge", TeamID: "M", Path: "/Applications/Edge.app/Contents/MacOS/Edge", State: allow})
	add(apitypes.App{ID: "sig:M:edge.helper", TeamID: "M", Path: "/Applications/Edge.app/Contents/Frameworks/H.app/Contents/MacOS/Edge Helper", State: deny})
	seen := map[string]time.Time{
		"path:t2":             now.Add(-time.Hour), // gone all the same
		"sig:G:chrome.helper": now.Add(-2 * time.Hour),
		"path:old":            now.Add(-40 * 24 * time.Hour),
	}
	gone := s.Tidy(seen)
	slices.Sort(gone)
	want := []string{"path:/usr/libexec/remotepairingd", "path:old", "path:t1", "path:t2"}
	if !slices.Equal(gone, want) {
		t.Errorf("removed %v, want %v", gone, want)
	}
	if a, _ := s.Get("sig:Q:claude"); a.Name != "claude" {
		t.Errorf("renamed: %q", a.Name)
	}
	// a helper seen again starts from its app's decision
	h, _ := s.Resolve(&platform.Process{PID: 9, Path: "/Applications/Chrome.app/Contents/Frameworks/H.app/Contents/MacOS/Chrome Helper",
		TeamID: "G", SigningID: "chrome.helper"})
	if h.State != allow {
		t.Errorf("helper: %+v", h)
	}
	// an app that moved follows its program
	present["/Applications/Chrome2.app/Contents/MacOS/Chrome"] = true
	delete(present, "/Applications/Chrome.app/Contents/MacOS/Chrome")
	c, _ := s.Resolve(&platform.Process{PID: 10, Path: "/Applications/Chrome2.app/Contents/MacOS/Chrome", TeamID: "G", SigningID: "chrome"})
	if c.ID != "sig:G:chrome" || c.Path != "/Applications/Chrome2.app/Contents/MacOS/Chrome" {
		t.Errorf("moved: %+v", c)
	}
}
