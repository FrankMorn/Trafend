package schedule

import (
	"testing"
	"time"
	_ "time/tzdata" // America/New_York on any machine

	"trafend.local/core/pkg/apitypes"
)

var workdays = []int{1, 2, 3, 4, 5}

// 2026-12-14 is a Monday.
func at(day, hour, min int) time.Time {
	return time.Date(2026, 12, 14+day, hour, min, 0, 0, time.Local)
}

func TestEvalDaytime(t *testing.T) {
	r := []apitypes.ScheduleRule{{Days: workdays, From: "09:00", To: "18:00"}}
	cases := []struct {
		t    time.Time
		want bool
	}{
		{at(0, 8, 59), false},
		{at(0, 9, 0), true},
		{at(0, 17, 59), true},
		{at(0, 18, 0), false}, // the end is not included
		{at(4, 12, 0), true},  // Friday
		{at(5, 12, 0), false}, // Saturday
		{at(6, 12, 0), false}, // Sunday
	}
	for _, c := range cases {
		if _, got := Eval(r, c.t); got != c.want {
			t.Errorf("%s: blocked %v, want %v", c.t.Format("Mon 15:04"), got, c.want)
		}
	}
	if why, _ := Eval(r, at(0, 10, 0)); why != "按定时规则禁止（09:00–18:00）" {
		t.Errorf("reason %q", why)
	}
}

func TestEvalOvernight(t *testing.T) {
	// Friday and Saturday nights from 22:00 to 07:00
	r := []apitypes.ScheduleRule{{Days: []int{5, 6}, From: "22:00", To: "07:00"}}
	cases := []struct {
		t    time.Time
		want bool
	}{
		{at(4, 21, 59), false},
		{at(4, 22, 0), true}, // Friday night
		{at(4, 23, 59), true},
		{at(5, 0, 0), true}, // Saturday morning belongs to Friday night
		{at(5, 6, 59), true},
		{at(5, 7, 0), false},
		{at(5, 22, 30), true}, // Saturday night
		{at(6, 3, 0), true},   // Sunday morning, from Saturday night
		{at(6, 22, 30), false},
		{at(0, 3, 0), false}, // Monday morning: Sunday night is not in the rule
		{at(3, 23, 0), false},
	}
	for _, c := range cases {
		if _, got := Eval(r, c.t); got != c.want {
			t.Errorf("%s: blocked %v, want %v", c.t.Format("Mon 15:04"), got, c.want)
		}
	}
	// every day: Sunday night carries over into Monday
	every := []apitypes.ScheduleRule{{From: "22:00", To: "07:00"}}
	if _, got := Eval(every, at(0, 3, 0)); !got {
		t.Error("every night: Monday 03:00 not blocked")
	}
}

func TestEvalAllowOnly(t *testing.T) {
	// a game only on weekend afternoons
	r := []apitypes.ScheduleRule{{Days: []int{0, 6}, From: "14:00", To: "20:00", Allow: true}}
	if _, b := Eval(r, at(5, 15, 0)); b {
		t.Error("Saturday 15:00 should be allowed")
	}
	why, b := Eval(r, at(2, 15, 0))
	if !b || why != "按定时规则禁止（只在 14:00–20:00 允许）" {
		t.Errorf("Wednesday: %v %q", b, why)
	}
	// a deny period inside an allowed one wins
	r = append(r, apitypes.ScheduleRule{From: "16:00", To: "17:00"})
	if _, b := Eval(r, at(5, 16, 30)); !b {
		t.Error("deny inside allow not blocked")
	}
}

func TestEvalAllDay(t *testing.T) {
	r := []apitypes.ScheduleRule{{Days: []int{3}, From: "00:00", To: "00:00"}}
	if _, b := Eval(r, at(1, 23, 59)); b {
		t.Error("Tuesday 23:59 blocked")
	}
	if why, b := Eval(r, at(2, 0, 0)); !b || why != "按定时规则禁止（全天）" {
		t.Errorf("Wednesday: %v %q", b, why)
	}
	if _, b := Eval(r, at(3, 0, 0)); b {
		t.Error("Thursday 00:00 blocked")
	}
}

// Wall-clock times hold across a daylight-saving change: the rule says
// 22:00–07:00 and means it on the night the clocks move.
func TestEvalDST(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	r := []apitypes.ScheduleRule{{From: "22:00", To: "07:00"}}
	// 2026-03-08: clocks go 02:00 → 03:00; 2026-11-01: 02:00 → 01:00
	for _, c := range []struct {
		t    time.Time
		want bool
	}{
		{time.Date(2026, 3, 8, 3, 30, 0, 0, ny), true},
		{time.Date(2026, 3, 8, 6, 59, 0, 0, ny), true},
		{time.Date(2026, 3, 8, 7, 0, 0, 0, ny), false},
		{time.Date(2026, 3, 7, 21, 59, 0, 0, ny), false},
		{time.Date(2026, 11, 1, 1, 30, 0, 0, ny), true},
		{time.Date(2026, 11, 1, 7, 0, 0, 0, ny), false},
		// 9 hours after 22:00 on the short night is 08:00 wall clock: open
		{time.Date(2026, 3, 7, 22, 0, 0, 0, ny).Add(9 * time.Hour), false},
	} {
		if _, got := Eval(r, c.t); got != c.want {
			t.Errorf("%s: blocked %v, want %v", c.t.Format(time.RFC3339), got, c.want)
		}
	}
}

func TestNormalize(t *testing.T) {
	got, err := Normalize([]apitypes.ScheduleRule{{Days: []int{5, 1, 1}, From: "9:5", To: " 18:00"}, {Days: []int{0, 1, 2, 3, 4, 5, 6}, From: "22:00", To: "7:00"}})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].From != "09:05" || got[0].To != "18:00" || len(got[0].Days) != 2 || got[0].Days[0] != 1 {
		t.Errorf("rule 0: %+v", got[0])
	}
	if got[1].Days != nil || got[1].To != "07:00" {
		t.Errorf("rule 1: %+v", got[1])
	}
	for _, bad := range []apitypes.ScheduleRule{{From: "24:00", To: "01:00"}, {From: "x", To: "01:00"}, {Days: []int{7}, From: "01:00", To: "02:00"}} {
		if _, err := Normalize([]apitypes.ScheduleRule{bad}); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := Normalize(make([]apitypes.ScheduleRule, MaxRules+1)); err == nil {
		t.Error("too many rules accepted")
	}
}

func TestDescribe(t *testing.T) {
	for _, c := range []struct {
		r    apitypes.ScheduleRule
		want string
	}{
		{apitypes.ScheduleRule{Days: workdays, From: "09:00", To: "18:00"}, "工作日 09:00–18:00 禁止联网"},
		{apitypes.ScheduleRule{From: "22:00", To: "07:00"}, "每天 22:00–07:00 禁止联网"},
		{apitypes.ScheduleRule{Days: []int{0, 6}, From: "14:00", To: "20:00", Allow: true}, "周末 14:00–20:00 允许联网，其余时间禁止"},
		{apitypes.ScheduleRule{Days: []int{0, 1, 3}, From: "08:00", To: "08:00"}, "周一、三、日全天禁止联网"},
	} {
		if got := Describe(c.r); got != c.want {
			t.Errorf("%+v: %q, want %q", c.r, got, c.want)
		}
	}
}
