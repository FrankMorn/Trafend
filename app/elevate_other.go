//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func isElevated() bool        { return false }
func relaunchElevated() error { return errors.New("only on Windows") }

// waitForExit waits (up to 15 s) for the instance that relaunched us.
func waitForExit(pid int) {
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// relaunch starts Trafend again; the new instance waits for this one to
// quit. On macOS a bundled app is opened through LaunchServices, so it
// stays a proper app (Dock, menu bar, notifications).
func relaunch() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	pid := strconv.Itoa(os.Getpid())
	if goruntime.GOOS == "darwin" {
		if i := strings.Index(exe, ".app/Contents/MacOS/"); i >= 0 {
			bundle := exe[:i+len(".app")]
			return exec.Command("open", "-n", bundle, "--args", "-wait-pid", pid).Start()
		}
	}
	cmd := exec.Command(filepath.Clean(exe), "-wait-pid", pid)
	return cmd.Start()
}
