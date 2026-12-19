package installed

import "testing"

func TestDirOf(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\Huorong\Sysdiag\uninst.exe" /S`: `c:\program files\huorong\sysdiag\`,
		`C:\Program Files\RustDesk\rustdesk.exe,0`:         `c:\program files\rustdesk\`,
		`MsiExec.exe /X{1234}`:                             ``,
		`C:\Program Files\setup.exe`:                       ``,
	} {
		if got := dirOf(in, false); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if got := dirOf(`C:\Program Files\RustDesk\`, true); got != `c:\program files\rustdesk\` {
		t.Errorf("InstallLocation: %q", got)
	}
}
