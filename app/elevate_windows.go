//go:build windows

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// isElevated reports whether Trafend runs as administrator, which loading
// the WinDivert driver needs.
func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// relaunchElevated starts Trafend again as administrator (Windows asks the
// user); the new instance waits for this one to quit.
func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"-wait-pid", itoa(os.Getpid())}
	for _, a := range os.Args[1:] {
		args = append(args, syscall.EscapeArg(a))
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL)
}

// relaunch starts Trafend again (normal rights); the new instance waits
// for this one to quit.
func relaunch() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "-wait-pid", itoa(os.Getpid()))
	return cmd.Start()
}

// waitForExit waits (up to 15 s) for the instance that relaunched us.
func waitForExit(pid int) {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	windows.WaitForSingleObject(h, uint32((15 * time.Second).Milliseconds()))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
