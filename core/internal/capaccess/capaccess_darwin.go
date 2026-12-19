package capaccess

import (
	"time"

	"golang.org/x/sys/unix"
)

// Supported: the core follows the privacy indicators (Watcher).
const Supported = true

// Watched: macOS keeps no record to read; the core follows the log.
const Watched = true

// Read is Windows' record; macOS has none (see Watcher).
func Read() []Entry { return nil }

// BootTime is when the Mac started.
func BootTime() time.Time {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return time.Time{}
	}
	return time.Unix(tv.Unix())
}
