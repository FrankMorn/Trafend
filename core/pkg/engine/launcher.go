package engine

import (
	"path"
	"strings"

	"trafend.local/core/internal/known"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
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
	if root == "" || !strings.HasPrefix(slashed(p.Path), root) {
		return ""
	}
	return a.Name
}

func launcherReason(by string) apitypes.Reason {
	return apitypes.Reason{Decider: apitypes.DeciderLauncher, Text: l10n.Tf("没等到你的回答；它跟着 %s 一起装、由它启动，先放行", by)}
}

// slashed is a path in lower case with forward slashes, the same on every
// platform (Windows paths are compared on Linux in tests).
func slashed(p string) string {
	return path.Clean(strings.ToLower(strings.ReplaceAll(p, "\\", "/")))
}

// installRoot is the folder a program is installed in, above the usual
// subfolders for executables, slashed and ending in "/". Programs straight
// in a shared folder (Program Files, /usr/bin) have none.
func installRoot(p string) string {
	dir := path.Dir(slashed(p))
	for {
		switch path.Base(dir) {
		case "bin", "cmd", "sbin", "libexec", "lib", "mingw64", "mingw32", "usr", "x64", "x86", "macos", "contents", "git-core":
			parent := path.Dir(dir)
			if parent == dir {
				return ""
			}
			dir = parent
			continue
		}
		break
	}
	switch path.Base(dir) {
	case "", ".", "/", "program files", "program files (x86)", "programs", "local", "opt", "applications":
		return ""
	}
	if strings.Count(strings.Trim(dir, "/"), "/") < 1 {
		return ""
	}
	return dir + "/"
}
