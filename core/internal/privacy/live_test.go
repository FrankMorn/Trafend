package privacy

import (
	"context"
	"os"
	"runtime"
	"testing"
	"time"

	"trafend.local/core/internal/platform/windivert"
)

// TestLiveSystem reads this computer: TRAFEND_LIVE_PRIVACY=1 go test -run LiveSystem -v ./internal/privacy
func TestLiveSystem(t *testing.T) {
	if os.Getenv("TRAFEND_LIVE_PRIVACY") == "" {
		t.Skip("set TRAFEND_LIVE_PRIVACY=1")
	}
	start := time.Now()
	s := ReadSystem()
	t.Logf("read took %v", time.Since(start).Round(time.Millisecond))
	t.Logf("items %d, roots %d, managed %+v", len(s.Items), len(s.Roots), s.Managed)
	for _, c := range ExtraRoots(s.Roots) {
		t.Logf("extra root: %s / %v", name(c.Subject), c.Subject.Organization)
	}
	for _, h := range s.Kernel {
		t.Logf("hook %s %q %q alt=%d n=%d svc=%q %s", h.Kind, h.Name, h.Display, h.Altitude, h.Count, h.Service, h.Path)
	}
	info := windivert.FileInfo
	if runtime.GOOS == "darwin" {
		info = CodeSign // as the engine does
	}
	start = time.Now()
	r := Check(context.Background(), Inputs{System: s, FileInfo: info})
	t.Logf("check took %v", time.Since(start).Round(time.Millisecond))
	for _, f := range r.Findings {
		t.Logf("[%s] %s (%s) %v", f.Level, f.Title, f.Kind, f.Evidence)
	}
}
