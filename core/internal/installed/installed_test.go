package installed

import "testing"

func TestMatch(t *testing.T) {
	es := []Entry{
		{Publisher: "深圳市为爱普信息技术有限公司", Dirs: []string{`c:\app\install\i4tools9\`}},
		{Publisher: "Purslane Tech Pte. Ltd.", Dirs: []string{`c:\program files\rustdesk\`}},
	}
	for _, c := range []struct {
		signer, path string
		want         bool
	}{
		{"深圳市为爱普信息技术有限公司", `C:\APP\install\i4Tools9\i4launcher.exe`, true},
		{"PURSLANE", `C:\Program Files\RustDesk\rustdesk.exe`, true},
		{"Someone Else Ltd", `C:\Program Files\RustDesk\rustdesk.exe`, false},
		{"深圳市为爱普信息技术有限公司", `C:\Users\a\Downloads\i4launcher.exe`, false},
	} {
		if got := match(es, c.signer, c.path); got != c.want {
			t.Errorf("%s %s: %v", c.signer, c.path, got)
		}
	}
	if !Store(`C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.2_x64__8wekyb3d8bbwe\wt.exe`) {
		t.Error("Store")
	}
}
