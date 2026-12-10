//go:build windows

package engine

import (
	"os"
	"syscall"
	"time"
)

// fileBorn is when the file came onto this computer: the later of its
// creation and modification times (a copy keeps the modification time but
// is created anew; a download is new on both).
func fileBorn(path string) (time.Time, bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, false
	}
	t := fi.ModTime()
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		if c := time.Unix(0, d.CreationTime.Nanoseconds()); c.After(t) {
			t = c
		}
	}
	return t, true
}
