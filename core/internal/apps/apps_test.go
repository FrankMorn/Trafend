package apps

import (
	"runtime"
	"testing"

	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

func TestFingerprintSurvivesUpdates(t *testing.T) {
	windowsPaths(t)
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	v1 := &platform.Process{PID: 10, Path: `C:\Users\a\AppData\Local\Foo\app-1.2.3\Foo.exe`}
	v2 := &platform.Process{PID: 11, Path: `C:\Users\a\AppData\Local\Foo\app-1.3.0\Foo.exe`}
	if s.Fingerprint(v1) != s.Fingerprint(v2) {
		t.Fatalf("update changed the app: %s vs %s", s.Fingerprint(v1), s.Fingerprint(v2))
	}
	other := &platform.Process{PID: 12, Path: `C:\Users\a\AppData\Local\Foo\app-1.3.0\Helper.exe`}
	if s.Fingerprint(v1) == s.Fingerprint(other) {
		t.Fatal("unsigned helper merged into the app")
	}
	// signed: signer + install folder; helpers of the product are the same app
	a := &platform.Process{PID: 13, Path: `C:\x\Lark.exe`, TeamID: "Feishu", SigningID: "dir:c:/users/a/appdata/local/lark"}
	b := &platform.Process{PID: 14, Path: `C:\x\aha_doctor.exe`, TeamID: "Feishu", SigningID: "dir:c:/users/a/appdata/local/lark"}
	if s.Fingerprint(a) != s.Fingerprint(b) {
		t.Fatal("signed helper not merged")
	}
	if id := s.Fingerprint(&platform.Process{PID: 15, Path: "MsMpEng.exe"}); id != "name:msmpeng.exe" {
		t.Fatalf("bare name: %s", id)
	}
}

func TestLegacyIDCarriesDecision(t *testing.T) {
	windowsPaths(t)
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := "path:c:/tools/foo.exe#0123456789abcdef"
	s.apps[old] = &apitypes.App{ID: old, Name: "Foo", State: apitypes.Denied, Overrides: map[string]any{"filter.ads": false}}
	a, created := s.Resolve(&platform.Process{PID: 20, Path: `C:\Tools\foo.exe`})
	if !created || a.State != apitypes.Denied || a.Overrides["filter.ads"] != false {
		t.Fatalf("decision not carried over: %+v", a)
	}
	if _, ok := s.Get(old); ok {
		t.Fatal("legacy profile kept")
	}
}

func TestVPNClientsAllowedAtOnce(t *testing.T) {
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Resolve(&platform.Process{PID: 20, Path: `C:\Program Files\Clash Verge\verge-mihomo.exe`})
	if a.Kind != "vpn" || a.State != apitypes.Allowed {
		t.Fatalf("installed VPN client: %+v", a)
	}
	b, _ := s.Resolve(&platform.Process{PID: 21, Path: `C:\Users\a\Downloads\clash.exe`})
	if b.Kind != "vpn" || b.State != apitypes.Undecided {
		t.Fatalf("one in Downloads must still ask: %+v", b)
	}
}

func TestToolchainsMerge(t *testing.T) {
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// an app from before versions were merged, which the user allowed
	old := &apitypes.App{ID: "path:c:/python312/python.exe", Path: `C:\Python312\python.exe`, State: apitypes.Allowed}
	s.apps[old.ID] = old
	a, _ := s.Resolve(&platform.Process{PID: 30, Path: `C:\Users\a\AppData\Local\Programs\Python\Python313\python.exe`})
	if a.ID != "dev:python" || a.Kind != "dev" || a.State != apitypes.Allowed {
		t.Fatalf("merged python: %+v", a)
	}
	if _, ok := s.Get(old.ID); ok {
		t.Fatal("old version still listed")
	}
	goExe := &platform.Process{PID: 40, Path: `C:\Program Files\Go\bin\go.exe`}
	built := &platform.Process{PID: 41, Path: `C:\Users\a\AppData\Local\Temp\go-build1\b001\exe\main.exe`, Responsible: goExe}
	if b, _ := s.Resolve(built); b.ID != "dev:go" {
		t.Fatalf("go run binary: %+v", b)
	}
	if c, _ := s.Resolve(&platform.Process{PID: 42, Path: `C:\Users\a\Downloads\python.exe`}); c.ID == "dev:python" {
		t.Fatal("a python.exe in Downloads is not the toolchain")
	}
}

func TestScriptProjects(t *testing.T) {
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	py := "/opt/homebrew/bin/python3.14"
	plain, _ := s.Resolve(&platform.Process{PID: 1, Path: py, Cmdline: "python3", Dir: "/"})
	if plain.ID != "dev:python" || plain.Name != "Python" {
		t.Fatalf("plain python: %+v", plain)
	}
	s.SetState(plain.ID, apitypes.Allowed)
	bt, _ := s.Resolve(&platform.Process{PID: 2, Path: py, Dir: "/",
		Cmdline: "python /Users/a/btlab/.venv/bin/btlab watch --every 30"})
	if bt.ID != "dev:python:/users/a/btlab" || bt.Name != "Python · btlab" || bt.State != apitypes.Allowed {
		t.Fatalf("btlab: %+v", bt)
	}
	s.SetState(bt.ID, apitypes.Denied)
	ot, _ := s.Resolve(&platform.Process{PID: 3, Path: py, Dir: "/",
		Cmdline: "python /Users/a/otoku/.venv/bin/otoku run"})
	if ot.ID == bt.ID || ot.State != apitypes.Allowed {
		t.Fatalf("otoku: %+v", ot)
	}
	if _, ok := s.Get(bt.ID); !ok {
		t.Fatal("one project replaced another")
	}
	if a, _ := s.Get("dev:python"); a.State != apitypes.Allowed {
		t.Fatalf("toolchain changed: %+v", a)
	}
}

// windowsPaths skips tests built on Windows paths (C:\...) elsewhere,
// where filepath splits on "/" only.
func windowsPaths(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("Windows paths")
	}
}

func TestDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		"/Users/a/.local/share/claude/versions/2.1.337":                "claude",
		"/Applications/Visual Studio Code.app/Contents/MacOS/Electron": "Visual Studio Code",
		"/opt/tool/1.2.3": "1.2.3", // a version-named file elsewhere
		"/usr/bin/curl":   "curl",
	} {
		if got := DisplayName(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// Trafend's window, apart from the core (the Windows service), is Trafend
// itself: allowed, never asked about.
func TestSelfRecognized(t *testing.T) {
	s, err := Open(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetSelf(func(p *platform.Process) bool {
		return p.Path == `C:\Users\a\AppData\Local\Programs\Trafend\Trafend.exe`
	})
	a, _ := s.Resolve(&platform.Process{PID: 10, Path: `C:\Users\a\AppData\Local\Programs\Trafend\Trafend.exe`})
	if a.ID != SelfID || a.State != apitypes.Allowed {
		t.Fatalf("window: %s %s", a.ID, a.State)
	}
	b, _ := s.Resolve(&platform.Process{PID: 11, Path: `C:\Users\a\Downloads\Trafend.exe`})
	if b.ID == SelfID {
		t.Fatal("another Trafend.exe counted as Trafend")
	}
}
