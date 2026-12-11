package engine

import (
	"os"
	"path/filepath"
	"sync"
	"time"

	"trafend.local/core/internal/known"
)

// modelHosts are the model endpoints users set in their agents' configs
// (a relay set up through cc-switch), read again every five minutes.
var modelHosts struct {
	sync.Mutex
	at    time.Time
	hosts map[string]bool
}

// modelHost reports a user's own model endpoint. The service runs for
// every user: each home folder's configs count.
func (e *Engine) modelHost(host string) bool {
	modelHosts.Lock()
	defer modelHosts.Unlock()
	if time.Since(modelHosts.at) > 5*time.Minute {
		modelHosts.at = time.Now()
		modelHosts.hosts = map[string]bool{}
		for _, home := range homes() {
			for _, h := range known.ConfiguredModelHosts(home) {
				modelHosts.hosts[h] = true
			}
		}
	}
	return modelHosts.hosts[host]
}

// homes are the users' home folders.
func homes() []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if fi, err := os.Stat(h); err == nil && fi.IsDir() && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if h, err := os.UserHomeDir(); err == nil {
		add(h)
	}
	for _, pat := range []string{filepath.Join(os.Getenv("SystemDrive")+`\`, "Users", "*"), "/Users/*", "/home/*"} {
		m, _ := filepath.Glob(pat)
		for _, h := range m {
			add(h)
		}
	}
	return out
}
