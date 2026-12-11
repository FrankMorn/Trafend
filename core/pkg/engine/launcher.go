package engine

import (
	"path/filepath"
	"strings"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// allowedLauncher names the app that started p, when the user has allowed
// that app and p is installed with it: git-lfs.exe, started by git.exe,
// both in C:\Program Files\Git. Such a program keeps working when its
// question goes unanswered (the question stays open). A program merely
// started by an allowed app (a download run from an IDE's terminal) is
// not: it lives elsewhere.
func (e *Engine) allowedLauncher(p *platform.Process) string {
	if p == nil || p.Launcher == nil || p.Path == "" || !known.Trusted(p.Path) {
		return ""
	}
	l := p.Launcher
	a, ok := e.apps.Get(e.apps.Fingerprint(l))
	if !ok || a.State != apitypes.Allowed {
		return ""
	}
	root := installRoot(l.Path)
	if root == "" || !strings.HasPrefix(strings.ToLower(filepath.Clean(p.Path)), root) {
		return ""
	}
	return a.Name
}

func launcherReason(by string) apitypes.Reason {
	return apitypes.Reason{Decider: apitypes.DeciderLauncher, Text: "没等到你的回答；它跟着 " + by + " 一起装、由它启动，先放行"}
}

// installRoot is the folder a program is installed in, above the usual
// subfolders for executables, lower-case and ending in a separator.
// Programs straight in a shared folder (Program Files, /usr/bin) have none.
func installRoot(path string) string {
	dir := filepath.Dir(filepath.Clean(strings.ReplaceAll(path, "\\", string(filepath.Separator))))
	for {
		switch strings.ToLower(filepath.Base(dir)) {
		case "bin", "cmd", "sbin", "libexec", "lib", "mingw64", "mingw32", "usr", "x64", "x86", "macos", "contents", "git-core":
			parent := filepath.Dir(dir)
			if parent == dir {
				return ""
			}
			dir = parent
			continue
		}
		break
	}
	switch strings.ToLower(filepath.Base(dir)) {
	case "", ".", string(filepath.Separator), "program files", "program files (x86)", "programs", "local", "opt", "applications":
		return ""
	}
	if len(strings.Split(strings.Trim(filepath.ToSlash(dir), "/"), "/")) < 2 {
		return ""
	}
	return strings.ToLower(dir) + string(filepath.Separator)
}
