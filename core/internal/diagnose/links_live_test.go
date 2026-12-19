//go:build windows

package diagnose

import (
	"os"
	"testing"
)

// TestLinksLive prints this computer's adapters (LIVE=1).
func TestLinksLive(t *testing.T) {
	if os.Getenv("LIVE") == "" {
		t.Skip("set LIVE=1")
	}
	ls, ok := Links()
	t.Logf("known %v", ok)
	for _, l := range ls {
		t.Logf("%+v", l)
	}
	for _, a := range Adapters() {
		t.Logf("problem %+v", a)
	}
}
