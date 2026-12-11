package known

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Tool is a developer toolchain: its versions and the programs it builds
// and runs count as one app.
type Tool struct {
	Key  string // go, python, …: the app is "dev:" + Key
	Name string
}

// toolExes maps executable names (without .exe, lower case) to their
// toolchain.

// pythonExe matches python, python3, python3.12, pythonw.
var pythonExe = regexp.MustCompile(`^pythonw?(\d+(\.\d+)*)?$`)

// Toolchain says which developer toolchain an executable belongs to, by
// its name, so every installed version (Python312, Python313, the Go
// versions GOTOOLCHAIN downloads, nvm's node versions) is one app. Not
// for a copy in a temporary or download folder, where an impostor would
// sit.
func Toolchain(path string) (Tool, bool) {
	if path == "" || !Trusted(path) {
		return Tool{}, false
	}
	n := strings.ToLower(filepath.Base(strings.ReplaceAll(path, "\\", "/")))
	n = strings.TrimSuffix(n, ".exe")
	if t, ok := ac().toolExes[n]; ok {
		return t, true
	}
	if pythonExe.MatchString(n) {
		return ac().toolExes["py"], true
	}
	return Tool{}, false
}

// DevBuild reports programs a toolchain builds and runs on the spot:
// go run's temporary binaries, cargo's target folder, .NET's bin folder,
// tools inside node_modules or a Python virtual environment. Such a
// program counts as the toolchain that started it, when one did.
func DevBuild(path string) bool {
	p := strings.ToLower(strings.ReplaceAll(path, "\\", "/"))
	for _, m := range []string{"/go-build", "/target/debug/", "/target/release/", "/bin/debug/", "/bin/release/",
		"/node_modules/", "/.venv/", "/venv/", "/__debug_bin", "/.cargo/bin/", "/go/bin/"} {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// Registry reports whether a domain is a package registry or mirror.
func Registry(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	for _, r := range ac().Registries {
		if d == r || strings.HasSuffix(d, "."+r) {
			return true
		}
	}
	return false
}
