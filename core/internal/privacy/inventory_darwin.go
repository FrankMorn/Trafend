package privacy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ReadSystem lists launchd jobs, apps, running programs, system and
// kernel extensions, trusted roots, and device management or a directory
// domain. The core runs as root in the system extension, so it can read
// every user's launch agents.
func ReadSystem() System {
	var s System
	running := map[string]bool{}
	for _, p := range lines(run("/bin/ps", "-axo", "comm=")) {
		if strings.HasPrefix(p, "/") && !appleSystem(p) {
			running[p] = true
			s.Items = append(s.Items, Item{Name: filepath.Base(p), Path: p, Running: true})
		}
	}
	dirs := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents"}
	homes, _ := filepath.Glob("/Users/*/Library/LaunchAgents")
	for _, d := range append(dirs, homes...) {
		files, _ := filepath.Glob(filepath.Join(d, "*.plist"))
		for _, f := range files {
			p := readPlist(f)
			if p == nil || p["Label"] == "" {
				continue
			}
			prog := launchdProgram(p)
			s.Items = append(s.Items, Item{Name: p["Label"], Path: prog, Service: true, Running: running[prog]})
		}
	}
	apps, _ := filepath.Glob("/Applications/*.app")
	more, _ := filepath.Glob("/Applications/*/*.app")
	for _, a := range append(apps, more...) {
		p := readPlist(filepath.Join(a, "Contents", "Info.plist"))
		if p == nil || strings.HasPrefix(p["CFBundleIdentifier"], "com.apple.") {
			continue
		}
		exe := a
		if p["CFBundleExecutable"] != "" {
			exe = filepath.Join(a, "Contents", "MacOS", p["CFBundleExecutable"])
		}
		s.Items = append(s.Items, Item{Name: strings.TrimSuffix(filepath.Base(a), ".app"), Display: p["CFBundleIdentifier"], Path: exe, Running: running[exe]})
	}
	s.Kernel = append(parseSysexts(run("/usr/bin/systemextensionsctl", "list")), parseKexts(run("/usr/bin/kmutil", "showloaded", "--list-only"))...)
	for _, kc := range []string{"/Library/Keychains/System.keychain"} {
		s.Roots = append(s.Roots, parsePEMs([]byte(run("/usr/bin/security", "find-certificate", "-a", "-p", kc)))...)
	}
	s.Managed.MDM = parseEnrollment(run("/usr/bin/profiles", "status", "-type", "enrollment"))
	s.Managed.Domain = parseADDomain(run("/usr/sbin/dsconfigad", "-show"))
	return s
}

// CodeSign is who signed a program on macOS ("Developer ID Application:
// Company (TEAMID)"); product and company are not kept there.
func CodeSign(path string) (signer, product, company string) {
	if path == "" || appleSystem(path) {
		return "", "", ""
	}
	return parseCodesign(run("/usr/bin/codesign", "-dvv", path)), "", ""
}

// readPlist reads a property list, converting a binary one with plutil.
func readPlist(path string) map[string]string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	if p := plistInfo(b); p != nil {
		return p
	}
	return plistInfo([]byte(run("/usr/bin/plutil", "-convert", "xml1", "-o", "-", path)))
}

// run is a tool's output (stdout and stderr: codesign writes to stderr),
// "" when it fails or takes too long.
func run(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(b)
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
