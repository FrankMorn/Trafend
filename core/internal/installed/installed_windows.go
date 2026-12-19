package installed

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
)

var (
	mu     sync.Mutex
	cached []Entry
	readAt time.Time
)

// Signed reports whether the program at path, signed by signer, sits in
// the folder of an installed product its signer published.
func Signed(signer, path string) bool {
	if signer == "" || path == "" {
		return false
	}
	return match(entries(), signer, path)
}

func entries() []Entry {
	mu.Lock()
	defer mu.Unlock()
	if time.Since(readAt) < 10*time.Minute {
		return cached
	}
	cached, readAt = read(), time.Now()
	return cached
}

var sysRoot = strings.ToLower(filepath.Clean(os.Getenv("SystemRoot"))) + `\`

func read() []Entry {
	var out []Entry
	const uninstall = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	for _, root := range []struct {
		k    registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, uninstall},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{registry.CURRENT_USER, uninstall},
	} {
		k, err := registry.OpenKey(root.k, root.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, n := range names {
			sk, err := registry.OpenKey(root.k, root.path+`\`+n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			pub, _, _ := sk.GetStringValue("Publisher")
			var dirs []string
			for _, v := range []string{"InstallLocation", "DisplayIcon", "UninstallString"} {
				s, _, _ := sk.GetStringValue(v)
				if d := dirOf(s, v == "InstallLocation"); d != "" {
					dirs = append(dirs, d)
				}
			}
			sk.Close()
			if pub != "" && len(dirs) > 0 {
				out = append(out, Entry{Publisher: pub, Dirs: dirs})
			}
		}
	}
	return out
}

// dirOf is the folder a registry value points into: the value itself for
// InstallLocation, else its program's folder ("C:\x\uninst.exe" /S,
// icon.exe,0). Drive roots, Program Files itself and Windows' folder
// (MsiExec) say nothing.
func dirOf(s string, isDir bool) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if i := strings.Index(s[1:], `"`); i >= 0 {
			s = s[1 : i+1]
		}
	} else if i := strings.Index(strings.ToLower(s), ".exe"); i > 0 {
		s = s[:i+4]
	} else if i := strings.LastIndex(s, ","); i > 0 {
		s = s[:i]
	}
	if !isDir {
		s = filepath.Dir(s)
	}
	d := strings.ToLower(filepath.Clean(s))
	if !filepath.IsAbs(d) || strings.HasPrefix(d+`\`, sysRoot) {
		return ""
	}
	segs := strings.Split(strings.TrimRight(d, `\`), `\`)
	if len(segs) < 2 || (len(segs) == 2 && strings.HasPrefix(segs[1], "program files")) ||
		(len(segs) == 2 && segs[1] == "programdata") {
		return ""
	}
	return strings.TrimRight(d, `\`) + `\`
}
