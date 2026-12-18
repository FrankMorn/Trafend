//go:build !windows

package engine

import (
	"errors"
	"syscall"
)

// processAlive reports whether the process still runs.
func processAlive(pid int, _ int64) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
