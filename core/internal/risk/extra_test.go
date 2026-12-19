package risk

import (
	"strings"
	"testing"
	"time"

	"trafend.local/core/internal/installed"
	"trafend.local/core/pkg/apitypes"
)

func TestLeftover(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.Local)
	upd := apitypes.App{ID: "upd", Name: "XUpdate", Path: `C:\Program Files\X\XUpdate.exe`}
	portable := apitypes.App{ID: "p", Name: "Tool", Path: `D:\tools\tool.exe`}
	user := apitypes.App{ID: "u", Name: "Chat", Path: `C:\Users\a\AppData\Local\Chat\chat.exe`}
	apps := []apitypes.App{upd, portable, user}
	xp := installed.Product{Name: "X", Hive: "HKLM", Dirs: []string{`c:\program files\x\`}}
	cp := installed.Product{Name: "Chat", Hive: "S-1-5-21-1", Dirs: []string{`c:\users\a\appdata\local\chat\`}}
	both := map[string]bool{"HKLM": true, "S-1-5-21-1": true}

	mem := map[string]Install{}
	if !TrackInstalls(mem, apps, []installed.Product{xp, cp}, both, now) {
		t.Fatal("first sight changes the memory")
	}
	if _, ok := mem["p"]; ok || mem["upd"].Product != "X" || mem["u"].Hive != "S-1-5-21-1" {
		t.Fatalf("memory: %+v", mem)
	}
	// X uninstalled; the user signed out (their hive is not loaded)
	later := now.Add(time.Hour)
	TrackInstalls(mem, apps, nil, map[string]bool{"HKLM": true}, later)
	if mem["upd"].Gone != later.Unix() {
		t.Errorf("X gone: %+v", mem["upd"])
	}
	if mem["u"].Gone != 0 {
		t.Error("an unloaded hive says nothing")
	}
	// the portable tool never had a record
	if mem["p"].Gone != 0 {
		t.Error("portable")
	}

	app := func(id string) apitypes.App {
		for _, a := range apps {
			if a.ID == id {
				return a
			}
		}
		return apitypes.App{ID: id, Name: id}
	}
	gone := time.Unix(mem["upd"].Gone, 0)
	l := Leftover{App: "upd", Product: "X", Gone: gone, Last: gone.Add(2 * time.Hour), Exists: true, Dests: []string{"update.x.example"}}
	fs := LeftoverFindings(gone.Add(3*time.Hour), []Leftover{l}, app)
	if len(fs) != 1 || fs[0].Kind != "leftover" || fs[0].Level != "info" || !strings.Contains(fs[0].Title, "已卸载的 X 仍在联网") {
		t.Fatalf("finding: %+v", fs)
	}
	// during the uninstall, deleted from disk, or quiet for a day: nothing
	for name, l2 := range map[string]Leftover{
		"uninstalling": {App: "upd", Product: "X", Gone: gone, Last: gone.Add(time.Minute), Exists: true},
		"deleted":      {App: "upd", Product: "X", Gone: gone, Last: gone.Add(2 * time.Hour)},
		"quiet":        {App: "upd", Product: "X", Gone: gone, Last: gone.Add(2 * time.Hour), Exists: true},
	} {
		at := gone.Add(3 * time.Hour)
		if name == "quiet" {
			at = gone.Add(30 * time.Hour)
		}
		if fs := LeftoverFindings(at, []Leftover{l2}, app); len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	// reinstalled: no longer gone
	TrackInstalls(mem, apps, []installed.Product{xp}, map[string]bool{"HKLM": true}, later.Add(time.Hour))
	if mem["upd"].Gone != 0 {
		t.Error("reinstalled")
	}
	// moved: the same product elsewhere is not an uninstall
	moved := installed.Product{Name: "X", Hive: "HKLM", Dirs: []string{`d:\x\`}}
	TrackInstalls(mem, apps, []installed.Product{moved}, map[string]bool{"HKLM": true}, later.Add(2*time.Hour))
	if mem["upd"].Gone != 0 {
		t.Error("moved")
	}
	// forgotten apps are forgotten
	TrackInstalls(mem, []apitypes.App{portable}, nil, both, later)
	if len(mem) != 0 {
		t.Errorf("forgotten: %+v", mem)
	}
}

func TestCapture(t *testing.T) {
	now := time.Now()
	cs := []Capture{
		{Key: "rec", Name: "rec", Path: `C:\Program Files\Rec\rec.exe`, Using: []string{"microphone"}, Used: []string{"microphone"}, Since: now, Last: now, Upload: 30 * mb},
		{Key: "zoom", Name: "Zoom", Path: `C:\Program Files\Zoom\zoom.exe`, Using: []string{"webcam", "microphone"}, Used: []string{"webcam", "microphone"}, Meeting: true, Upload: 500 * mb},
		{Key: "dl", Name: "x", Path: `C:\Users\a\Downloads\x.exe`, Used: []string{"webcam"}, Last: now},
		{Key: "nosig", Name: "y", Path: `C:\Program Files\Y\y.exe`, Used: []string{"microphone"}, Unsigned: true, Last: now},
		{Key: "map", Name: "z", Path: `C:\Users\a\Downloads\z.exe`, Used: []string{"location"}, Unsigned: true, Last: now},
		{Key: "quiet", Name: "q", Path: `C:\Program Files\Q\q.exe`, Using: []string{"microphone"}, Used: []string{"microphone"}, Upload: 2 * mb},
	}
	fs := CaptureFindings(cs, "normal")
	got := map[string]string{}
	for _, f := range fs {
		got[f.ID] = f.Title
	}
	want := map[string]string{
		"capture:upload:rec":   "正在使用麦克风并大量上传",
		"capture:origin:dl":    "从下载文件夹运行的程序使用过摄像头",
		"capture:origin:nosig": "无签名程序使用过麦克风",
	}
	if len(got) != len(want) {
		t.Errorf("findings: %v", got)
	}
	for id, title := range want {
		if got[id] != title {
			t.Errorf("%s: %q, want %q", id, got[id], title)
		}
	}
	if fs := CaptureFindings(cs[:1], "few"); len(fs) != 0 {
		t.Error("few: 30 MB is under the doubled threshold")
	}
}
