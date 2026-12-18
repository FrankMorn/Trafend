package engine

import "golang.org/x/sys/windows"

const stillActive = 259

// processAlive reports whether the process still runs (start time is not
// checked: a reused PID within the second between checks is unlikely).
func processAlive(pid int, _ int64) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err == windows.ERROR_ACCESS_DENIED
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) != nil {
		return false
	}
	return code == stillActive
}
