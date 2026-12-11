package service

import (
	"os"
	"path/filepath"
)

// WinDivertDir finds WinDivert.dll: next to the program (packaged by
// mygo build) or in resources/ (running from source).
func WinDivertDir() string {
	exe, _ := os.Executable()
	dirs := []string{filepath.Dir(exe), filepath.Join(filepath.Dir(exe), "resources")}
	if wd, err := os.Getwd(); err == nil {
		dirs = append(dirs, filepath.Join(wd, "resources"))
	}
	for _, d := range dirs {
		if _, err := os.Stat(filepath.Join(d, "WinDivert.dll")); err == nil {
			return d
		}
	}
	return dirs[0]
}
