//go:build windows

package persist

import (
	"os"
	"testing"

	"trafend.local/core/internal/platform/winfw"
)

// TestLive reads this computer's autostart points (PERSIST_LIVE=1). Not
// elevated, the task files and other users are partly unreadable.
func TestLive(t *testing.T) {
	if os.Getenv("PERSIST_LIVE") == "" {
		t.Skip("set PERSIST_LIVE=1")
	}
	s := Collect()
	n := map[string]int{}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	told := 0
	for _, e := range s.Entries {
		n[e.Kind]++
		f := Look(e, os.Getenv("SystemRoot"), winfw.FileInfo, exists)
		if fd, ok := Finding(Seen{Entry: e}, f); ok {
			told++
			t.Logf("%s %s | %s | %s", fd.Level, fd.Title, fd.Detail, fd.Path)
		}
	}
	t.Logf("entries %v, unseen %v, would tell %d", n, s.Unseen, told)
}
