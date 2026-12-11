//go:build darwin && cgo

package darwinproc

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/platform/proctree"
)

func TestReadsProcesses(t *testing.T) {
	var o OS
	self := os.Getpid()
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe) // /var is /private/var
	if got := o.Path(self); got != exe {
		t.Errorf("path %q, want %q", got, exe)
	}
	if o.Parent(self) != os.Getppid() {
		t.Errorf("parent %d", o.Parent(self))
	}
	if st := o.StartTime(self); st == 0 || time.Since(time.UnixMicro(st)) > time.Hour {
		t.Errorf("start %d", st)
	}
	wd, _ := os.Getwd()
	if got := o.Dir(self); got != wd {
		t.Errorf("dir %q, want %q", got, wd)
	}
	cmd := exec.Command("/bin/sh", "-c", "sleep 5; :", "two words")
	cmd.Dir = "/private/tmp"
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	time.Sleep(50 * time.Millisecond)
	pid := cmd.Process.Pid
	if got := o.Cmdline(pid); got != "/bin/sh -c sleep 5; : two words" {
		t.Errorf("cmdline %q", got)
	}
	if got := o.Dir(pid); got != "/private/tmp" {
		t.Errorf("child dir %q", got)
	}
	if o.Parent(pid) != self || o.StartTime(pid) < o.StartTime(self) {
		t.Error("child's parent")
	}
	if o.Path(999999) != "" || o.Parent(999999) != 0 || o.Cmdline(999999) != "" {
		t.Error("a missing process reads as something")
	}
}

// TestLiveTree prints this process's agent, if an agent runs the tests:
// go test -run LiveTree -v ./internal/platform/darwinproc
func TestLiveTree(t *testing.T) {
	tr := &proctree.Tree{OS: OS{}}
	a := tr.AgentOf(os.Getpid())
	if a == nil {
		t.Skip("not run by a coding agent")
	}
	t.Logf("agent %s pid %d dir %s via %s", a.Kind, a.PID, a.Dir, a.Via)
	if !strings.HasPrefix(a.Dir, "/") {
		t.Error("no working folder")
	}
}
