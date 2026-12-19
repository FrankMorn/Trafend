package capaccess

import (
	"os"
	"strings"
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse(logTime, s)
	if err != nil {
		panic(err)
	}
	return t
}

func line(ts, msg string) []byte {
	return []byte(`{"timestamp":"` + ts + `","eventMessage":` + quote(msg) + `,"subsystem":"com.apple.controlcenter"}`)
}

func quote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func TestParseLine(t *testing.T) {
	ev, ok := ParseLine(line("2026-12-19 15:00:00.000001+0900", `Active activity attributions changed to ["cam:us.zoom.xos","mic:us.zoom.xos","scr:com.tencent.xinWeChat","loc:com.apple.Maps","zzz:new.kind","mic:us.zoom.xos"]`))
	if !ok || len(ev.Active) != 4 || ev.Active[0] != (Attr{Webcam, "us.zoom.xos"}) || ev.Active[2] != (Attr{Screen, "com.tencent.xinWeChat"}) || ev.Active[3].Cap != Location {
		t.Errorf("active: %+v", ev)
	}
	if !ev.Time.Equal(time.Date(2026, 12, 19, 6, 0, 0, 1000, time.UTC)) {
		t.Errorf("time: %v", ev.Time)
	}
	if ev, ok := ParseLine(line("2026-12-19 15:00:00.000001+0900", `Active activity attributions changed to []`)); !ok || ev.Active == nil || len(ev.Active) != 0 {
		t.Errorf("nothing in use: %+v %v", ev, ok)
	}
	ev, ok = ParseLine(line("2026-12-19 15:00:00.5+0900", `Sorted active attributions from SystemStatus update: [[cam] zoom.us (us.zoom.xos), [mic] zoom.us (us.zoom.xos), [scr] 微信 (com.tencent.xinWeChat)]`))
	if !ok || ev.Active != nil || ev.Names["us.zoom.xos"] != "zoom.us" || ev.Names["com.tencent.xinWeChat"] != "微信" {
		t.Errorf("names: %+v", ev)
	}
	for _, l := range []string{
		`Filtering the log data using "subsystem == ..."`,
		`{"count":50,"finished":1}`,
		string(line("2026-12-19 15:00:00+0900", `Recent activity attributions changed to ["scr:com.tencent.xinWeChat"]`)),
		string(line("2026-12-19 15:00:00+0900", `Pausing sensor indicator popover requests`)),
	} {
		if _, ok := ParseLine([]byte(l)); ok {
			t.Errorf("not an event: %s", l)
		}
	}
}

func TestTrackerLog(t *testing.T) {
	// captured: WeChat recording the screen three times, logged by two
	// users' Control Center
	f, err := os.Open("testdata/sensor.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var tr Tracker
	read(f, func(ev Event) { tr.Apply(ev) })
	if len(tr.st.Sessions) != 3 {
		t.Fatalf("sessions: %+v", tr.st.Sessions)
	}
	s := tr.st.Sessions[2]
	if s.Cap != Screen || !s.Start.Equal(at("2026-12-19 15:05:51.083282+0900")) || !s.Stop.Equal(at("2026-12-19 15:06:11.249329+0900")) {
		t.Errorf("last: %+v", s)
	}
	apps := tr.Apps(at("2026-12-19 00:00:00+0900"))
	if len(apps) != 1 || apps[0].Name != "微信" || apps[0].BundleID != "com.tencent.xinWeChat" || len(apps[0].Uses) != 1 || !apps[0].Last.Equal(s.Stop) || !apps[0].Meeting() {
		t.Errorf("apps: %+v", apps)
	}
}

func TestTracker(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	ev := func(min int, as ...Attr) Event {
		return Event{Time: t0.Add(time.Duration(min) * time.Minute), Active: append([]Attr{}, as...)}
	}
	zc, zm, rec := Attr{Webcam, "us.zoom.xos"}, Attr{Microphone, "us.zoom.xos"}, Attr{Microphone, "/Users/a/Downloads/rec"}
	var tr Tracker
	tr.Apply(ev(0, zc, zm))
	tr.Apply(ev(30, zm)) // camera off
	tr.Apply(ev(60))     // call over
	if !tr.Apply(ev(70, rec)) || tr.Apply(ev(70, rec)) {
		t.Error("the same list again changes nothing")
	}
	if tr.Apply(ev(5)) {
		t.Error("an older line is not applied")
	}
	apps := tr.Apps(t0.Add(-time.Hour))
	if len(apps) != 2 || apps[0].Path != "/Users/a/Downloads/rec" || apps[0].Name != "rec" || len(apps[0].Using()) != 1 || apps[0].Meeting() {
		t.Fatalf("recorder in use first: %+v", apps)
	}
	z := apps[1]
	if z.BundleID != "us.zoom.xos" || z.Name != "" || len(z.Uses) != 2 || z.Uses[0].Cap != Webcam || !z.Last.Equal(t0.Add(time.Hour)) || !z.Meeting() {
		t.Errorf("zoom: %+v", z)
	}

	// kept and restored; the Mac restarted while recording: the use ends
	// when the log was last followed
	tr.Touch(t0.Add(80 * time.Minute))
	b := tr.Marshal(t0.Add(80 * time.Minute))
	var back Tracker
	back.Load(b, t0.Add(90*time.Minute))
	apps = back.Apps(t0.Add(-time.Hour))
	if len(apps) != 2 || len(apps[0].Using())+len(apps[1].Using()) != 0 {
		t.Errorf("after a restart: %+v", apps)
	}
	// without a restart it is still on
	back.Load(b, t0.Add(-time.Hour))
	if a := back.Apps(t0); len(a[0].Using()) != 1 {
		t.Errorf("still recording: %+v", a)
	}
	// a week later: zoom's uses are old, the recorder still on
	if a := back.Apps(t0.AddDate(0, 0, 8)); len(a) != 1 {
		t.Errorf("a week later: %+v", a)
	}
	back.Apply(ev(100))
	var pruned Tracker
	pruned.Load(back.Marshal(t0.AddDate(0, 0, 9)), time.Time{})
	if len(pruned.st.Sessions) != 0 {
		t.Errorf("old uses are dropped: %+v", pruned.st.Sessions)
	}
}
