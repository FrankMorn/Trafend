package main

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// defaultDownloadsDir is the user's 下载 folder, wherever they moved it.
func defaultDownloadsDir() string {
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil && p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads")
}
