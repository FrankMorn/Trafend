package prompt

import (
	"testing"

	"trafend.local/core/pkg/apitypes"
)

func TestAdvise(t *testing.T) {
	for _, tc := range []struct {
		app  apitypes.App
		want string
	}{
		{apitypes.App{Name: "Docker Desktop", Path: `C:\Program Files\Docker\Docker\Docker Desktop.exe`, TeamID: "Docker Inc"}, "allow"},
		{apitypes.App{Name: "setup", Path: `C:\Users\a\Downloads\setup.exe`}, "deny"},
		{apitypes.App{Name: "tool", Path: `C:\Program Files\Tool\tool.exe`, TeamID: "Xq Zzyzx Unheard Of Ltd"}, ""},
		{apitypes.App{Name: "tool", Path: `C:\Program Files\Tool\tool.exe`}, ""},
		// signed by a known publisher, yet run from Downloads: no advice
		{apitypes.App{Name: "Docker Desktop", Path: `C:\Users\a\Downloads\Docker Desktop.exe`, TeamID: "Docker Inc"}, ""},
	} {
		if got, why := advise(tc.app); got != tc.want {
			t.Errorf("%s (%s): %q %q, want %q", tc.app.Name, tc.app.Path, got, why, tc.want)
		}
	}
	if got := signerName("Tencent Technology (Shenzhen) Company Limited"); got != "Tencent Technology" {
		t.Errorf("signerName: %q", got)
	}
}

func TestAdviseStoreAndSystem(t *testing.T) {
	if a, _ := advise(apitypes.App{Path: `C:\Program Files\WindowsApps\Foo_1.0_x64__abc\foo.exe`}); a != "allow" {
		t.Errorf("Store app: %q", a)
	}
	if a, _ := advise(apitypes.App{ID: "platform:explorer.exe", Path: `C:\Windows\explorer.exe`}); a != "allow" {
		t.Errorf("Windows component: %q", a)
	}
}
