//go:build windows

package main

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procQueryNotificationState = windows.NewLazySystemDLL("shell32.dll").NewProc("SHQueryUserNotificationState")
	procGetLastInputInfo       = windows.NewLazySystemDLL("user32.dll").NewProc("GetLastInputInfo")
	procGetTickCount           = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount")
)

// quietReason says why the prompt panel should not pop up now: a
// full-screen game or video, a presentation, Focus / do-not-disturb, or
// nobody at the computer. "" when it may.
func quietReason() string {
	var state uint32
	if r, _, _ := procQueryNotificationState.Call(uintptr(unsafe.Pointer(&state))); r == 0 {
		switch state {
		case 2: // QUNS_BUSY: a full-screen app
			return "fullscreen"
		case 3: // QUNS_RUNNING_D3D_FULL_SCREEN: a game
			return "fullscreen"
		case 4: // QUNS_PRESENTATION_MODE
			return "presentation"
		case 6: // QUNS_QUIET_TIME: just after setup
			return "quiet"
		}
	}
	if idle() > 3*time.Minute {
		return "away"
	}
	return ""
}

// idle is the time since the last keyboard or mouse input.
func idle() time.Duration {
	info := struct{ size, time uint32 }{size: 8}
	if r, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info))); r == 0 {
		return 0
	}
	now, _, _ := procGetTickCount.Call()
	return time.Duration(uint32(now)-info.time) * time.Millisecond
}
