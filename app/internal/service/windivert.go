package service

import (
	"os"
	"path/filepath"
	"runtime"
)

// WinDivertDir finds WinDivert.dll: next to the program (packaged by
// mygo build) or in resources/windows-<arch> (running from source).
func WinDivertDir() string {
	exe, _ := os.Executable()
	own := filepath.Join("resources", "windows-"+runtime.GOARCH)
	dirs := []string{filepath.Dir(exe), filepath.Join(filepath.Dir(exe), own)}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, filepath.Join(wd, own))
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "WinDivert.dll")); err == nil {
			return d
		}
	}
	return dirs[0]
}
