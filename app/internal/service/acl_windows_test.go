package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestSecureDataDir: the folder and what is already in it end up with
// users reading only, nothing inherited.
func TestSecureDataDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(filepath.Join(dir, "lists"), 0o755)
	os.WriteFile(filepath.Join(dir, "lists", "a.txt"), []byte("x"), 0o644)
	// we own the folder, so we may give ourselves access back afterwards
	defer func() {
		sd, _ := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;WD)")
		dacl, _, _ := sd.DACL()
		windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}()
	if err := secureDataDir(dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(dir, "lists", "a.txt")} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		s := sd.String()
		// BU may read and run (FRFX = 0x1200a9), nothing more
		for _, ace := range strings.Split(strings.TrimPrefix(s, "D:"), ")") {
			if strings.HasSuffix(ace, ";;;BU") && !strings.Contains(ace, ";0x1200a9;") && !strings.Contains(ace, ";FRFX;") {
				t.Errorf("%s: users get more than read: %s", p, s)
			}
		}
		if p == dir && !strings.HasPrefix(s, "D:P") {
			t.Errorf("%s inherits access: %s", p, s)
		}
	}
}
