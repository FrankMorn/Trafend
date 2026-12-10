package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"trafend.local/core/pkg/apitypes"
)

// weekly sends the weekly summary: once a week, in the daytime, a
// notification saying what Trafend did. The first week starts counting
// on the first run, so nobody gets a summary of nothing.
func (st *state) weekly() {
	now := time.Now()
	if st.win == nil || st.prefs.NoWeekly || !st.prefs.Onboarded {
		return
	}
	if st.prefs.WeeklyAt.IsZero() {
		st.prefs.WeeklyAt = now
		st.savePrefs()
		return
	}
	if now.Sub(st.prefs.WeeklyAt) < 7*24*time.Hour || now.Hour() < 9 || now.Hour() >= 21 || st.weeklyBusy {
		return
	}
	st.weeklyBusy = true
	call(st, apitypes.MLog, apitypes.LogQuery{Range: "7d", Filter: "blocked", Limit: 1}, func(b apitypes.LogPage) {
		call(st, apitypes.MLog, apitypes.LogQuery{Range: "7d", Filter: "allowed", Limit: 1}, func(a apitypes.LogPage) {
			st.weeklyBusy = false
			st.prefs.WeeklyAt = now
			st.savePrefs()
			if body := weeklyText(b.Stats, a.Stats); body != "" {
				mygo.NewNotification(mygo.NotificationOptions{ID: "weekly", Title: "Trafend 一周小结", Body: body, Silent: true}).Show()
			}
		})
	})
}

// weeklyText is the summary in a sentence or two; "" when there was
// nothing to tell.
func weeklyText(blocked, allowed *apitypes.LogStats) string {
	var parts []string
	if blocked != nil && blocked.Blocked > 0 {
		s := "过去 7 天拦下 " + num(blocked.Blocked) + " 次"
		var why []string
		for _, r := range blocked.Reasons {
			switch r.Key {
			case apitypes.ListAds:
				why = append(why, "广告和追踪 "+num(r.Count)+" 次")
			case apitypes.ListMalware:
				why = append(why, "恶意网站 "+num(r.Count)+" 次")
			}
		}
		if len(why) > 0 {
			s += "，其中" + strings.Join(why, "、")
		}
		parts = append(parts, s+"。")
		if len(blocked.TopApps) > 0 {
			t := blocked.TopApps[0]
			parts = append(parts, fmt.Sprintf("被拦最多的是 %s（%s 次）。", t.Name, num(t.Count)))
		}
	}
	if allowed != nil && len(allowed.TopApps) > 0 {
		t := allowed.TopApps[0]
		parts = append(parts, fmt.Sprintf("最爱联网的是 %s，连了 %s 次。", t.Name, num(t.Count)))
	}
	return strings.Join(parts, "")
}
