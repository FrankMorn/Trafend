package proctree

import (
	"testing"

	"trafend.local/core/internal/platform"
)

type proc struct {
	parent int
	start  int64
	path   string
	cmd    string
	dir    string
}

type fakeOS map[int]proc

func (f fakeOS) Parent(pid int) int      { return f[pid].parent }
func (f fakeOS) StartTime(pid int) int64 { return f[pid].start }
func (f fakeOS) Path(pid int) string     { return f[pid].path }
func (f fakeOS) Cmdline(pid int) string  { return f[pid].cmd }
func (f fakeOS) Dir(pid int) string      { return f[pid].dir }
func (f fakeOS) Describe(pid int) *platform.Process {
	if pid == 20 {
		return &platform.Process{PID: pid, Path: f[pid].path, SigningID: "go", TeamID: "EQHXZ8M8AV"}
	}
	return nil
}

// Terminal → login → zsh → claude → zsh → go → (go-build)/main, and an
// npm package's node under claude.
var mac = fakeOS{
	1:  {path: "/sbin/launchd"},
	2:  {parent: 1, start: 10, path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"},
	3:  {parent: 2, start: 11, path: "/usr/bin/login"},
	4:  {parent: 3, start: 12, path: "/bin/zsh"},
	10: {parent: 4, start: 13, path: "/Users/a/.local/share/claude/versions/2.1.337", dir: "/Users/a/src/proj"},
	11: {parent: 10, start: 14, path: "/bin/zsh"},
	20: {parent: 11, start: 15, path: "/opt/homebrew/Cellar/go/1.26/libexec/bin/go"},
	21: {parent: 20, start: 16, path: "/private/var/folders/x/T/go-build123/b001/exe/main"},
	30: {parent: 1, start: 20, path: "/opt/homebrew/bin/node", cmd: "node /opt/homebrew/lib/node_modules/@openai/codex/bin/codex.js", dir: "/Users/a/other"},
	31: {parent: 30, start: 21, path: "/usr/bin/curl"},
	// PID 40's parent 41 started after it: reused
	40: {parent: 41, start: 5, path: "/usr/bin/curl"},
	41: {parent: 10, start: 99, path: "/bin/zsh"},
}

func TestAgentAndToolchain(t *testing.T) {
	tr := &Tree{OS: mac}
	p := &platform.Process{PID: 21, StartTime: 16, Path: mac[21].path}
	tr.Fill(p)
	if p.Agent == nil || p.Agent.Kind != "claude" || p.Agent.PID != 10 || p.Agent.Dir != "/Users/a/src/proj" || p.Agent.Via != "Terminal" {
		t.Fatalf("agent: %+v", p.Agent)
	}
	if r := p.Responsible; r == nil || r.PID != 20 || r.TeamID != "EQHXZ8M8AV" || r.StartTime != 15 {
		t.Fatalf("toolchain: %+v", r)
	}
	curl := &platform.Process{PID: 31, StartTime: 21, Path: "/usr/bin/curl", Platform: true}
	tr.Fill(curl)
	if curl.Agent == nil || curl.Agent.Kind != "codex" || curl.Agent.Via != "" || curl.Responsible != nil {
		t.Fatalf("codex under node: %+v %+v", curl.Agent, curl.Responsible)
	}
	reused := &platform.Process{PID: 40, StartTime: 5, Path: "/usr/bin/curl"}
	tr.Fill(reused)
	if reused.Agent != nil {
		t.Fatalf("reused parent PID: %+v", reused.Agent)
	}
	// set by the platform already: kept
	own := &platform.Process{PID: 21, StartTime: 16, Path: mac[21].path, Responsible: &platform.Process{Path: "x"}}
	tr.Fill(own)
	if own.Responsible.Path != "x" {
		t.Fatal("Responsible replaced")
	}
}

func TestAppName(t *testing.T) {
	for in, want := range map[string]string{
		"/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)": "Visual Studio Code",
		"/Applications/Ghostty.app/Contents/MacOS/ghostty":                                                                      "Ghostty",
		"/usr/local/bin/wezterm-gui": "wezterm-gui",
	} {
		if got := AppName(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}

func TestRun(t *testing.T) {
	os := fakeOS{
		1:  {path: "/sbin/launchd"},
		50: {parent: 1, start: 30, path: "/opt/py/bin/python3.14", cmd: "python3 /w/btlab/.venv/bin/btlab watch --token s3cret", dir: "/"},
		60: {parent: 4, start: 31, path: "/opt/py/bin/python3.14", cmd: "python3 job.py", dir: "/w/x"},
		4:  mac[4], 3: mac[3], 2: mac[2],
	}
	tr := &Tree{OS: os}
	job := &platform.Process{PID: 50, StartTime: 30, Path: os[50].path}
	tr.Fill(job)
	if job.Cmdline != "python3 /w/btlab/.venv/bin/btlab watch --token …" || job.Dir != "/" || job.StartedBy != "launchd" {
		t.Fatalf("launchd job: %+v", job)
	}
	term := &platform.Process{PID: 60, StartTime: 31, Path: os[60].path}
	tr.Fill(term)
	if term.StartedBy != "Terminal" || term.Dir != "/w/x" {
		t.Fatalf("from Terminal: %+v", term)
	}
	app := &platform.Process{PID: 2, StartTime: 10, Path: mac[2].path}
	tr.Fill(app)
	if app.Cmdline != "" || app.StartedBy != "" {
		t.Fatalf("app bundle: %+v", app)
	}
}
