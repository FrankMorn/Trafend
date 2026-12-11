//go:build windows

package restart

import (
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
)

// Self starts Trafend again (normal rights); the new instance waits
// for this one to quit.
func Self() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, "-wait-pid", itoa(os.Getpid()))
	return cmd.Start()
}

// WaitForExit waits (up to 15 s) for the instance that relaunched us.
func WaitForExit(pid int) {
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
