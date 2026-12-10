//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIconSource(t *testing.T) {
	win := os.Getenv("SystemRoot")
	explorer := filepath.Join(win, "explorer.exe")
	if !hasIcon(explorer) || iconSource(explorer) != explorer {
		t.Fatal("explorer has its own icon")
	}
	// Chrome Remote Desktop's network helper has none; it borrows one
	matches, _ := filepath.Glob(`C:\Program Files (x86)\Google\Chrome Remote Desktop\*\remoting_network.exe`)
	if len(matches) == 0 {
		t.Skip("Chrome Remote Desktop not installed")
	}
	src := iconSource(matches[0])
	if src == matches[0] || !hasIcon(src) {
		t.Fatalf("no donor icon: %s", src)
	}
	t.Log("remoting_network.exe →", src)
}
