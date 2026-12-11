package known

import (
	"testing"

	"trafend.local/core/internal/catalog"
)

// TestLoadApps: the program lists from the catalog are checked before
// use, and browsers count as ordinary and desktop apps.
func TestLoadApps(t *testing.T) {
	defer LoadApps(catalog.Builtin().Files["apps.json"])
	ok := `"registries":["pypi.org"],"browsers":["chrome"],"systemServices":["svchost.exe"]`
	for _, bad := range []string{
		`{}`,
		`{"toolchains":[{"key":"go","name":"Go","exes":["go"]}],` + ok + `}`,
		`{"toolchains":[{"key":"python","name":"Python","exes":["py"]}],"vpn":["Clash"],` + ok + `}`,
	} {
		if LoadApps([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if err := LoadApps([]byte(`{"toolchains":[{"key":"python","name":"Python","exes":["py"]}],` + ok + `}`)); err != nil {
		t.Fatal(err)
	}
	if !Ordinary("", `C:\x\chrome.exe`) || !Desktop(`C:\x\chrome.exe`) || !Registry("files.pypi.org") {
		t.Fatal("browsers are not ordinary and desktop apps")
	}
	if tl, ok := Toolchain(`C:\Python312\python3.12.exe`); !ok || tl.Key != "python" {
		t.Fatalf("python3.12: %v %v", tl, ok)
	}
}
