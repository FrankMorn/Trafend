package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"trafend.local/core/pkg/apitypes"
)

// ordinaryApp opens the first app that can have a schedule.
func ordinaryApp(t *testing.T, h *harness) apitypes.AppStats {
	t.Helper()
	h.until(10*time.Second, func() bool { return len(h.st.r.apps) > 0 })
	for _, a := range h.st.r.apps {
		if timedApp(a.App) {
			h.st.openApp(a.ID)
			h.st.refreshPage()
			h.settle()
			return a
		}
	}
	t.Fatal("no ordinary app in the simulation")
	return apitypes.AppStats{}
}

func TestScheduleEditor(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.tt = ui.NewTester(st.view, 1120, 2400)
	a := ordinaryApp(t, h)
	h.must("定时规则")
	h.must("计费网络时暂停")
	h.click("添加")
	h.must("只在这段时间允许")
	h.click("保存")
	sc := st.scheduleOf(a.ID)
	if len(sc.Rules) != 1 || sc.Texts[0] != "工作日 09:00–18:00 禁止联网" {
		t.Fatalf("saved: %+v", sc)
	}
	h.must("工作日 09:00–18:00 禁止联网")
	if st.tm.editApp != "" {
		t.Fatal("editor still open")
	}
	// edit it into an overnight rule every day
	h.click("编辑")
	st.tm.days, st.tm.from, st.tm.to = []string{"0", "1", "2", "3", "4", "5", "6"}, "22:00", "07:00"
	h.settle()
	h.must("到第二天 07:00")
	h.click("保存")
	if sc := st.scheduleOf(a.ID); len(sc.Rules) != 1 || sc.Texts[0] != "每天 22:00–07:00 禁止联网" {
		t.Fatalf("edited: %+v", sc)
	}
	// the settings page lists it and leads back to the app
	st.goTo(route{page: "settings"})
	st.refreshPage()
	h.settle()
	h.must("计费网络与定时规则")
	h.click(a.Name + "：每天 22:00–07:00 禁止联网")
	if st.route.page != "app" || st.route.appID != a.ID {
		t.Fatalf("route %+v", st.route)
	}
	h.click("删除")
	if len(st.tm.schedules) != 0 {
		t.Fatalf("not deleted: %+v", st.tm.schedules)
	}
}

func TestMeteredSwitch(t *testing.T) {
	h := newHarness(t, true)
	st := h.st
	h.tt = ui.NewTester(st.view, 1120, 2400)
	a := ordinaryApp(t, h)
	h.must("需在设置中开启「计费网络时暂停后台大流量应用」后生效")
	h.click("计费网络时暂停 " + a.Name)
	if !h.waitFor(func() bool { return st.meteredPaused(a.ID) }) {
		t.Fatalf("not paused: %+v", st.tm.metered)
	}
	st.goTo(route{page: "settings"})
	st.refreshPage()
	h.settle()
	h.must("当前网络不按流量计费")
	h.click(a.Name + "  ×")
	if st.meteredPaused(a.ID) {
		t.Fatal("still paused")
	}
}

func TestMeteredNotes(t *testing.T) {
	title, body := meteredHeavyNote(apitypes.MeteredUsage{AppName: "OneDrive", Bytes: 350<<20 + 100, Minutes: 30}, false)
	if title != "计费网络：OneDrive 已用 350 MB" || body != "最近 30 分钟。点击可设置计费网络时暂停" {
		t.Errorf("heavy: %q %q", title, body)
	}
	if _, body := meteredHeavyNote(apitypes.MeteredUsage{AppName: "svchost", Bytes: 1 << 30, Minutes: 12}, true); body != "最近 12 分钟" {
		t.Errorf("system: %q", body)
	}
	m := apitypes.MeteredState{Metered: true, Text: "手机热点", Pausing: true,
		Apps: []apitypes.MeteredApp{{Name: "OneDrive", Paused: true}, {Name: "Steam", Paused: true}, {Name: "Dropbox"}}}
	if title, body := meteredPauseNote(m); title != "已连上手机热点" || body != "已暂停 OneDrive 等 2 个应用" {
		t.Errorf("pause: %q %q", title, body)
	}
	m.Apps = m.Apps[2:]
	if title, _ := meteredPauseNote(m); title != "" {
		t.Errorf("nothing paused, still told: %q", title)
	}
}

// TestSnapshotsTimed writes PNGs of the schedule editor, the app page's
// rules and the settings group to $SNAP (skipped without it).
func TestSnapshotsTimed(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("set SNAP=<dir>")
	}
	h := newHarness(t, true)
	st := h.st
	shot := func(name string) {
		h.settle()
		f, err := os.Create(filepath.Join(dir, "app-"+name+".png"))
		if err != nil {
			t.Fatal(err)
		}
		png.Encode(f, h.tt.Image())
		f.Close()
	}
	a := ordinaryApp(t, h)
	rules := []apitypes.ScheduleRule{{Days: []int{1, 2, 3, 4, 5}, From: "09:00", To: "18:00"}, {From: "22:00", To: "07:00"}}
	call(st, apitypes.MScheduleSet, map[string]any{"appId": a.ID, "rules": rules}, func(l []apitypes.AppSchedule) { st.tm.schedules = l })
	call(st, apitypes.MMeteredSetApp, map[string]any{"appId": a.ID, "pause": true}, func(m apitypes.MeteredState) { st.tm.metered = m })
	st.setSetting("metered.pause", true)
	h.settle()
	for _, dark := range []bool{false, true} {
		h.tt.SetDark(dark)
		mode := map[bool]string{false: "light", true: "dark"}[dark]
		st.openApp(a.ID)
		st.refreshPage()
		h.tt.SetSize(1120, 1900)
		h.settle()
		// as if a period is in force and the network is a hotspot
		for i := range st.tm.schedules {
			st.tm.schedules[i].Blocked, st.tm.schedules[i].Reason = true, "按定时规则禁止（09:00–18:00）"
		}
		st.tm.metered.Metered, st.tm.metered.Pausing, st.tm.metered.Text = true, true, "手机热点"
		shot(mode + "-app-timed")
		st.editRule(a.ID, 0)
		shot(mode + "-app-schedule-editor")
		st.tm.editApp = ""
		h.tt.SetSize(1120, 1600)
		st.goTo(route{page: "settings"})
		h.settle()
		st.tm.metered.Metered, st.tm.metered.Pausing, st.tm.metered.Text = true, true, "手机热点"
		st.tm.metered.Apps = append(st.tm.metered.Apps, apitypes.MeteredApp{AppID: "x", Name: "OneDrive", Paused: true, Suggested: true},
			apitypes.MeteredApp{AppID: "y", Name: "Steam", Suggested: true})
		shot(mode + "-settings-timed")
		h.tt.SetSize(1120, 760)
	}
}
