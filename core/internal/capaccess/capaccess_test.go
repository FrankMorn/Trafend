package capaccess

import (
	"testing"
	"time"
)

func TestFileTime(t *testing.T) {
	// a real record (wemeetapp.exe's camera)
	got := FileTime(134338411037944879).UTC()
	if want := time.Date(2026, 9, 14, 6, 31, 43, 794487900, time.UTC); !got.Equal(want) {
		t.Errorf("FileTime: %v, want %v", got, want)
	}
	if !FileTime(0).IsZero() || !FileTime(filetimeEpoch).IsZero() {
		t.Error("0 and the Unix epoch are no time")
	}
	if got := FileTime(filetimeEpoch + 1e7).Unix(); got != 1 {
		t.Errorf("one second after 1970: %d", got)
	}
}

func TestDecode(t *testing.T) {
	if got := DecodePath(`C:#Program Files (x86)#Microsoft#Edge#Application#msedge.exe`); got != `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` {
		t.Errorf("DecodePath: %q", got)
	}
	for in, want := range map[string]string{
		"Microsoft.WindowsCamera_8wekyb3d8bbwe":  "WindowsCamera",
		"5319275A.WhatsAppDesktop_cv1g1gvanyjgm": "WhatsAppDesktop",
		"Claude_pzs8sxrjxfjjc":                   "Claude",
	} {
		if got := PackageName(in); got != want {
			t.Errorf("PackageName(%q) = %q", in, got)
		}
	}
}

// ft is a FILETIME for t.
func ft(t time.Time) uint64 { return uint64(t.UnixNano()/100) + filetimeEpoch }

func TestBuild(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	week := now.AddDate(0, 0, -7)
	entries := []Entry{
		// a meeting going on now: camera and microphone
		{Cap: Webcam, Key: `C:#APP#WeMeet#wemeetapp.exe`, Start: ft(now.Add(-time.Hour))},
		{Cap: Microphone, Key: `C:#APP#WeMeet#wemeetapp.exe`, Start: ft(now.Add(-time.Hour))},
		// the same app for another user, a month ago: the newer one counts
		{Cap: Microphone, Key: `c:#app#wemeet#WEMEETAPP.exe`, Start: ft(now.AddDate(0, -1, 0)), Stop: ft(now.AddDate(0, -1, 0).Add(time.Minute))},
		// yesterday, ended
		{Cap: Microphone, Key: `C:#Users#a#Downloads#rec.exe`, Start: ft(now.Add(-25 * time.Hour)), Stop: ft(now.Add(-24 * time.Hour))},
		// a Store app's location
		{Cap: Location, Key: "Microsoft.WindowsMaps_8wekyb3d8bbwe", Packaged: true, Start: ft(now.Add(-48 * time.Hour)), Stop: ft(now.Add(-47 * time.Hour))},
		// long ago: left out
		{Cap: Webcam, Key: `C:#old.exe`, Start: ft(now.AddDate(0, 0, -30)), Stop: ft(now.AddDate(0, 0, -30))},
		// allowed but never used
		{Cap: Webcam, Key: `C:#never.exe`},
	}
	apps := Build(entries, week)
	if len(apps) != 3 {
		t.Fatalf("apps: %+v", apps)
	}
	m := apps[0]
	if m.Name != "wemeetapp" || len(m.Using()) != 2 || !m.Used(Microphone) || !m.Meeting() {
		t.Errorf("meeting first, in use: %+v", m)
	}
	if apps[1].Path != `C:\Users\a\Downloads\rec.exe` || len(apps[1].Using()) != 0 || !apps[1].Last.Equal(now.Add(-24*time.Hour)) {
		t.Errorf("recorder: %+v", apps[1])
	}
	if apps[2].Name != "WindowsMaps" || !apps[2].Packaged || !apps[2].Used(Location) {
		t.Errorf("maps: %+v", apps[2])
	}
	if apps[1].Meeting() {
		t.Error("a recorder in Downloads is not a meeting app")
	}
}
