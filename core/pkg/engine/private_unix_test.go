//go:build unix

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateDir(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	top := t.TempDir()
	dir := filepath.Join(top, "Data")
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	outside := filepath.Join(top, "outside")
	for _, f := range []string{outside, filepath.Join(dir, "history.db"), filepath.Join(dir, "lists", "a.txt")} {
		os.WriteFile(f, nil, 0o644)
	}
	os.Symlink(outside, filepath.Join(dir, "link"))
	if err := PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "history.db-wal"), nil, 0o644)
	for p, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, "lists"): 0o700, filepath.Join(dir, "history.db"): 0o600,
		filepath.Join(dir, "lists", "a.txt"): 0o600, filepath.Join(dir, "history.db-wal"): 0o600, outside: 0o644} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", p, st.Mode().Perm(), err, want)
		}
	}
}
