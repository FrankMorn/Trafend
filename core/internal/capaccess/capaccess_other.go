//go:build !windows && !darwin

package capaccess

import "time"

// Supported: only Windows and macOS keep the record.
const Supported = false

// Watched: macOS only.
const Watched = false

// Read is only implemented on Windows.
func Read() []Entry { return nil }

// BootTime is only needed on macOS.
func BootTime() time.Time { return time.Time{} }
