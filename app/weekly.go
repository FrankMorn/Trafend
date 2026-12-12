package main

import (
	"strings"
	"time"

	"github.com/egoist/mygo"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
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
				mygo.NewNotification(mygo.NotificationOptions{ID: "weekly", Title: l10n.T("Trafend 一周小结"), Body: body, Silent: true}).Show()
			}
		})
	})
}

// weeklyText is the summary in a sentence or two; "" when there was
// nothing to tell.
func weeklyText(blocked, allowed *apitypes.LogStats) string {
	var parts []string
	if blocked != nil && blocked.Blocked > 0 {
		ads, malware := 0, 0
		for _, r := range blocked.Reasons {
			switch r.Key {
			case apitypes.ListAds:
				ads = r.Count
			case apitypes.ListMalware:
				malware = r.Count
			}
		}
		n, all := blocked.Blocked, num(blocked.Blocked)
		switch {
		case ads > 0 && malware > 0:
			parts = append(parts, l10n.Tn(n, "过去 7 天拦下 %s 次，其中广告和追踪 %s 次、恶意网站 %s 次。", all, num(ads), num(malware)))
		case ads > 0:
			parts = append(parts, l10n.Tn(n, "过去 7 天拦下 %s 次，其中广告和追踪 %s 次。", all, num(ads)))
		case malware > 0:
			parts = append(parts, l10n.Tn(n, "过去 7 天拦下 %s 次，其中恶意网站 %s 次。", all, num(malware)))
		default:
			parts = append(parts, l10n.Tn(n, "过去 7 天拦下 %s 次。", all))
		}
		if len(blocked.TopApps) > 0 {
			t := blocked.TopApps[0]
			parts = append(parts, l10n.Tn(t.Count, "被拦最多的是 %s（%s 次）。", t.Name, num(t.Count)))
		}
	}
	if allowed != nil && len(allowed.TopApps) > 0 {
		t := allowed.TopApps[0]
		parts = append(parts, l10n.Tn(t.Count, "最爱联网的是 %s，连了 %s 次。", t.Name, num(t.Count)))
	}
	// sentences in Chinese and Japanese follow each other; in English a
	// space parts them
	var b strings.Builder
	for i, p := range parts {
		if i > 0 && strings.HasSuffix(parts[i-1], ".") {
			b.WriteString(" ")
		}
		b.WriteString(p)
	}
	return b.String()
}
