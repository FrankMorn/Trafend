//go:build windows

package windivert

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestAgentOfSelf: run from Claude Code (CLAUDECODE=1), this test process
// was started by it, a few generations back.
func TestAgentOfSelf(t *testing.T) {
	pid := windows.GetCurrentProcessId()
	if cmdline(pid) == "" {
		t.Error("no command line for this process")
	}
	var c procCache
	p := c.get(pid)
	t.Logf("agent: %+v", p.Agent)
	wd, _ := os.Getwd()
	if d := procDir(pid); !strings.EqualFold(d, wd) {
		t.Errorf("procDir = %q, want %q", d, wd)
	}
	if os.Getenv("CLAUDECODE") == "1" && (p.Agent == nil || p.Agent.Kind != "claude") {
		t.Errorf("under Claude Code, agent = %+v", p.Agent)
	}
}
