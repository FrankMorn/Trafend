package engine

import (
	"os"
	"strings"
	"time"
)

// When the watchdog switches interception off, everything is let through
// until the service restarts, and the restarted service looks healthy. The
// times are kept in a plain file, not the database (which may be what got
// stuck), so the status can say it happened (failOpens).

const failOpenFile = "failopen.txt"

// noteFailOpen records that the watchdog switched interception off.
func (e *Engine) noteFailOpen(now time.Time) {
	path := e.path(failOpenFile)
	if path == "" {
		return
	}
	var keep []string
	for _, t := range readFailOpens(path) {
		if now.Sub(t) < 7*24*time.Hour {
			keep = append(keep, t.Format(time.RFC3339))
		}
	}
	keep = append(keep, now.Format(time.RFC3339))
	os.WriteFile(path, []byte(strings.Join(keep, "\n")+"\n"), 0o644)
}

// failOpens counts the watchdog's switch-offs in the day before now.
func (e *Engine) failOpens(now time.Time) int {
	path := e.path(failOpenFile)
	if path == "" {
		return 0
	}
	n := 0
	for _, t := range readFailOpens(path) {
		if d := now.Sub(t); d >= 0 && d < 24*time.Hour {
			n++
		}
	}
	return n
}

func readFailOpens(path string) []time.Time {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []time.Time
	for _, l := range strings.Split(string(b), "\n") {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(l)); err == nil {
			out = append(out, t)
		}
	}
	return out
}
