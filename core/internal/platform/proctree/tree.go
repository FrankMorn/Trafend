// Package proctree walks a process's ancestors to find the AI coding agent
// it belongs to and the toolchain that built and started it (design §8).
// The walk is the same everywhere; an OS reads one process at a time.
//
// macOS uses it (core/bridge). Windows still has its own copy in
// platform/windivert (proc_windows.go) and can move here.
package proctree

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
)

// OS reads one process. Every method returns the zero value when the
// process is gone or cannot be read.
type OS interface {
	Parent(pid int) int
	StartTime(pid int) int64 // as platform.Process.StartTime
	Path(pid int) string
	Cmdline(pid int) string
	Dir(pid int) string // current working folder
	// Describe is the process as the platform reports it for a flow
	// (signature included), so a toolchain found as a parent is the
	// same app as when it connects itself. nil: PID, start and path.
	Describe(pid int) *platform.Process
}

// Tree fills Agent and the toolchain Responsible of processes. Results are
// cached by PID and start time.
type Tree struct {
	OS OS

	mu     sync.Mutex
	agents map[int]cached[*platform.AgentRef]
	procs  map[int]cached[*platform.Process]
	runs   map[int]cached[run]
}

// run is what a program outside an app bundle runs, and who started it.
type run struct{ cmdline, dir, by string }

type cached[T any] struct {
	start int64
	v     T
	seen  time.Time
}

// Fill sets p.Agent, and p.Responsible for a program a toolchain built and
// runs (go run, node_modules/.bin), when they are not set already.
func (t *Tree) Fill(p *platform.Process) {
	if p == nil || p.PID <= 1 {
		return
	}
	if p.Responsible == nil && !p.Platform && known.DevBuild(p.Path) {
		p.Responsible = t.toolchainParent(p.PID, p.StartTime)
	}
	if p.Agent == nil {
		p.Agent = t.agentOf(p.PID, p.StartTime, p.Path, 0)
	}
	t.fillRun(p)
	if p.Responsible != nil && p.Responsible.PID > 1 {
		r := *p.Responsible // shared through the cache
		t.fillRun(&r)       // go run's project is go's folder
		p.Responsible = &r
	}
}

// fillRun sets Cmdline, Dir and StartedBy of a program outside an app
// bundle and the system's own folders.
func (t *Tree) fillRun(p *platform.Process) {
	if p.Cmdline != "" || p.Path == "" || strings.Contains(p.Path, ".app/") {
		return
	}
	for _, sys := range []string{"/System/", "/Library/Apple/", "/usr/libexec/", "/usr/sbin/", "/sbin/"} {
		if strings.HasPrefix(p.Path, sys) {
			return
		}
	}
	t.mu.Lock()
	e, ok := t.runs[p.PID]
	t.mu.Unlock()
	if !ok || e.start != p.StartTime {
		r := run{cmdline: known.Redact(t.OS.Cmdline(p.PID)), dir: t.OS.Dir(p.PID), by: t.startedBy(p.PID, p.StartTime)}
		e = cached[run]{p.StartTime, r, time.Now()}
		t.mu.Lock()
		t.runs = put(t.runs, p.PID, e)
		t.mu.Unlock()
	}
	p.Cmdline, p.Dir, p.StartedBy = e.v.cmdline, e.v.dir, e.v.by
}

// startedBy names the program that started pid past shells: Terminal,
// Visual Studio Code, cron, or launchd for a job launchd started itself
// (a LaunchAgent, a login item).
func (t *Tree) startedBy(pid int, start int64) string {
	for range 6 {
		ppid := t.OS.Parent(pid)
		if ppid == 1 {
			return "launchd"
		}
		ppid, pstart := t.parent(pid, start)
		if ppid == 0 {
			return ""
		}
		path := t.OS.Path(ppid)
		if path == "" {
			return ""
		}
		if name := strings.TrimPrefix(strings.ToLower(filepath.Base(path)), "-"); !passThrough[name] {
			return AppName(path)
		}
		pid, start = ppid, pstart
	}
	return ""
}

// AgentOf is the agent of a running process (for tools and tests).
func (t *Tree) AgentOf(pid int) *platform.AgentRef {
	return t.agentOf(pid, t.OS.StartTime(pid), "", 0)
}

// parent is pid's parent and its start time; 0 when there is none, or when
// it started after pid (the PID was reused).
func (t *Tree) parent(pid int, start int64) (int, int64) {
	ppid := t.OS.Parent(pid)
	if ppid <= 1 || ppid == pid {
		return 0, 0
	}
	pstart := t.OS.StartTime(ppid)
	if pstart == 0 || (start != 0 && pstart > start) {
		return 0, 0
	}
	return ppid, pstart
}

// toolchainParent finds the toolchain (go, cargo, python, node…) that
// started a program it built, up to four generations back: go run → main,
// or npm → node → esbuild.
func (t *Tree) toolchainParent(pid int, start int64) *platform.Process {
	for range 4 {
		ppid, pstart := t.parent(pid, start)
		if ppid == 0 {
			return nil
		}
		if _, ok := known.Toolchain(t.OS.Path(ppid)); ok {
			return t.describe(ppid, pstart)
		}
		pid, start = ppid, pstart
	}
	return nil
}

func (t *Tree) describe(pid int, start int64) *platform.Process {
	t.mu.Lock()
	if e, ok := t.procs[pid]; ok && e.start == start {
		t.mu.Unlock()
		return e.v
	}
	t.mu.Unlock()
	p := t.OS.Describe(pid)
	if p == nil {
		p = &platform.Process{PID: pid, Path: t.OS.Path(pid)}
	}
	p.StartTime = start
	p.Agent, p.Launcher = nil, nil
	p.Cmdline, p.Dir, p.StartedBy = "", "", ""
	t.mu.Lock()
	t.procs = put(t.procs, pid, cached[*platform.Process]{start, p, time.Now()})
	t.mu.Unlock()
	return p
}

// agentOf finds the AI coding agent that is pid or started it, up to 12
// generations back (claude → zsh → npm → node → esbuild).
func (t *Tree) agentOf(pid int, start int64, path string, depth int) *platform.AgentRef {
	if pid <= 1 || depth > 12 {
		return nil
	}
	t.mu.Lock()
	if e, ok := t.agents[pid]; ok && e.start == start {
		e.seen = time.Now()
		t.agents[pid] = e
		t.mu.Unlock()
		return e.v
	}
	t.mu.Unlock()
	if path == "" {
		path = t.OS.Path(pid)
	}
	var ref *platform.AgentRef
	cmd := ""
	if path != "" && known.WantsCmdline(path) {
		cmd = t.OS.Cmdline(pid)
	}
	if kind, ok := known.AgentOf(path, cmd); ok {
		ref = &platform.AgentRef{Kind: kind, PID: pid, StartTime: start, Dir: t.OS.Dir(pid), Via: t.via(pid, start)}
		// an agent the same agent started (a subagent, a helper run) is
		// part of the outer run
		if ppid, pstart := t.parent(pid, start); ppid != 0 {
			if outer := t.agentOf(ppid, pstart, "", depth+1); outer != nil && outer.Kind == kind {
				ref = outer
			}
		}
	} else if known.Desktop(path) {
		// a browser or chat app the agent opened is the user's own
		// program from then on
		ref = nil
	} else if ppid, pstart := t.parent(pid, start); ppid != 0 {
		ref = t.agentOf(ppid, pstart, "", depth+1)
	}
	t.mu.Lock()
	t.agents = put(t.agents, pid, cached[*platform.AgentRef]{start, ref, time.Now()})
	t.mu.Unlock()
	return ref
}

// put stores an entry, forgetting ones not seen for ten minutes once the
// map is large.
func put[T any](m map[int]cached[T], pid int, e cached[T]) map[int]cached[T] {
	if m == nil {
		m = map[int]cached[T]{}
	}
	m[pid] = e
	if len(m) > 4096 {
		for k, old := range m {
			if time.Since(old.seen) > 10*time.Minute {
				delete(m, k)
			}
		}
	}
	return m
}

// via names the program that started pid, past shells and terminal
// plumbing: claude run from zsh in Terminal → Terminal; from VS Code's
// terminal → Visual Studio Code.
func (t *Tree) via(pid int, start int64) string {
	shell := ""
	for range 6 {
		ppid, pstart := t.parent(pid, start)
		if ppid == 0 {
			break
		}
		path := t.OS.Path(ppid)
		if path == "" {
			break
		}
		if name := strings.TrimPrefix(strings.ToLower(filepath.Base(path)), "-"); passThrough[name] {
			if shell == "" {
				shell = filepath.Base(path)
			}
			pid, start = ppid, pstart
			continue
		}
		return AppName(path)
	}
	return shell
}

// passThrough are programs that start others for the user: shells, login,
// terminal multiplexers, script runners.
var passThrough = map[string]bool{
	"zsh": true, "bash": true, "sh": true, "dash": true, "fish": true, "nu": true, "login": true,
	"tmux": true, "screen": true, "sudo": true, "env": true, "script": true,
	"node": true, "bun": true, "npx": true,
	"uv": true, "uvx": true, "npm": true, "pnpm": true, "yarn": true, "poetry": true, "pipenv": true, "make": true,
}

// AppName is the outermost .app of a path without ".app" (Visual Studio
// Code for its Code Helper), or the executable's name.
func AppName(path string) string {
	if i := strings.Index(path, ".app/"); i > 0 {
		return filepath.Base(path[:i])
	}
	return filepath.Base(path)
}
