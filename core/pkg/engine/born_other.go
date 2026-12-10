//go:build !windows

package engine

import (
	"os"
	"time"
)

// fileBorn is when the file last changed (no creation time here).
func fileBorn(path string) (time.Time, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}
