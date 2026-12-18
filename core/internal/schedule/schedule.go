// Package schedule evaluates the times an app may go online (定时规则).
//
// A rule is a period on some weekdays: either the app may not connect in
// it, or it may connect only in it. Times are wall-clock times in the
// computer's time zone, compared as hour and minute, so a daylight-saving
// change moves nothing: 22:00 stays 22:00.
package schedule

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
)

// MaxRules is the most rules one app may have.
const MaxRules = 8

// minutes parses "HH:MM" into minutes after midnight.
func minutes(s string) (int, error) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if !ok || err1 != nil || err2 != nil || hh < 0 || hh > 23 || mm < 0 || mm > 59 {
		return 0, fmt.Errorf("时间 %q 不对，应为 时:分", s)
	}
	return hh*60 + mm, nil
}

func clock(min int) string { return fmt.Sprintf("%02d:%02d", min/60, min%60) }

// Normalize checks rules and writes their times as HH:MM and their days
// sorted without repeats. Every day is written as no days.
func Normalize(rules []apitypes.ScheduleRule) ([]apitypes.ScheduleRule, error) {
	if len(rules) > MaxRules {
		return nil, fmt.Errorf("一个应用最多 %d 条定时规则", MaxRules)
	}
	out := make([]apitypes.ScheduleRule, 0, len(rules))
	for _, r := range rules {
		f, err := minutes(r.From)
		if err != nil {
			return nil, err
		}
		t, err := minutes(r.To)
		if err != nil {
			return nil, err
		}
		var days []int
		for _, d := range r.Days {
			if d < 0 || d > 6 {
				return nil, errors.New("星期要在 0（周日）到 6（周六）之间")
			}
			if !slices.Contains(days, d) {
				days = append(days, d)
			}
		}
		slices.Sort(days)
		if len(days) == 7 {
			days = nil
		}
		out = append(out, apitypes.ScheduleRule{Days: days, From: clock(f), To: clock(t), Allow: r.Allow})
	}
	return out, nil
}

// on reports whether rule r covers wall-clock time t. A period that ends
// before it starts runs past midnight and belongs to the day it starts
// on: 周五 22:00–07:00 covers Friday night up to Saturday 07:00. Equal
// times cover the whole day.
func on(r apitypes.ScheduleRule, t time.Time) bool {
	f, err1 := minutes(r.From)
	to, err2 := minutes(r.To)
	if err1 != nil || err2 != nil {
		return false
	}
	day := func(w time.Weekday) bool { return len(r.Days) == 0 || slices.Contains(r.Days, int(w)) }
	m := t.Hour()*60 + t.Minute()
	wd := t.Weekday()
	switch {
	case f == to:
		return day(wd)
	case f < to:
		return day(wd) && m >= f && m < to
	}
	return day(wd) && m >= f || day((wd+6)%7) && m < to
}

// Eval says whether the rules forbid connecting at t, and why. A deny
// rule in force forbids; with allow rules, any time outside all of them
// is forbidden. Deny wins over allow.
func Eval(rules []apitypes.ScheduleRule, t time.Time) (reason string, blocked bool) {
	var allows []string
	allowed := false
	for _, r := range rules {
		if !r.Allow {
			if on(r, t) {
				return "按定时规则禁止（" + Span(r) + "）", true
			}
			continue
		}
		allows = append(allows, Span(r))
		if on(r, t) {
			allowed = true
		}
	}
	if len(allows) > 0 && !allowed {
		return "按定时规则禁止（只在 " + strings.Join(allows, "、") + " 允许）", true
	}
	return "", false
}

// Span is a rule's period: "22:00–07:00", or "全天".
func Span(r apitypes.ScheduleRule) string {
	if r.From == r.To {
		return "全天"
	}
	return r.From + "–" + r.To
}

var dayNames = []string{"日", "一", "二", "三", "四", "五", "六"}

// Days names a rule's days: 每天, 工作日, 周末, or 周一、三、五.
func Days(days []int) string {
	set := map[int]bool{}
	for _, d := range days {
		set[d] = true
	}
	switch {
	case len(set) == 0 || len(set) == 7:
		return "每天"
	case len(set) == 5 && !set[0] && !set[6]:
		return "工作日"
	case len(set) == 2 && set[0] && set[6]:
		return "周末"
	}
	var names []string
	for _, d := range []int{1, 2, 3, 4, 5, 6, 0} { // Monday first
		if set[d] {
			names = append(names, dayNames[d])
		}
	}
	return "周" + strings.Join(names, "、")
}

// Describe puts a rule in words: "工作日 09:00–18:00 禁止联网".
func Describe(r apitypes.ScheduleRule) string {
	when := Days(r.Days) + " " + Span(r) + " "
	if r.From == r.To {
		when = Days(r.Days) + "全天"
	}
	if r.Allow {
		return when + "允许联网，其余时间禁止"
	}
	return when + "禁止联网"
}
