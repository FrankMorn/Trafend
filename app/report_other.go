//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

// defaultDownloadsDir is ~/Downloads.
func defaultDownloadsDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Downloads")
}
