package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// osName is the system in words: Windows 11（版本 26100）.
func osName() string {
	v := windows.RtlGetVersion()
	name := "Windows 10"
	if v.MajorVersion == 10 && v.BuildNumber >= 22000 {
		name = "Windows 11"
	} else if v.MajorVersion != 10 {
		name = fmt.Sprintf("Windows %d.%d", v.MajorVersion, v.MinorVersion)
	}
	return fmt.Sprintf("%s（版本 %d）", name, v.BuildNumber)
}
