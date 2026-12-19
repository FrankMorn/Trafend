package main

// System notifications: prompts, blocked connections, denied apps.

import (
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/feedback"

	"trafend.local/app/internal/sysicon"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

func (st *state) notifyPrompt(apitypes.Prompt) {
	st.syncPanel() // the floating panel asks; no system notification
}

// notifyBlocked sends at most one notification every 10 seconds.
var lastBlockNote time.Time

func (st *state) notifyBlocked(cs []apitypes.Connection) {
	if st.win == nil {
		return
	}
	var blocked []apitypes.Connection
	for _, c := range cs {
		if c.Verdict == "block" {
			blocked = append(blocked, c)
		}
	}
	if len(blocked) == 0 || time.Since(lastBlockNote) < 10*time.Second {
		return
	}
	lastBlockNote = time.Now()
	c := blocked[0]
	// the app in the title and the address on a line of its own: a long
	// address in a sentence wraps at its hyphens
	title := l10n.Tf("已拦截 %s", c.AppName)
	body := toastHost(c.Domain) + " · " + shortReason(c.Reason)
	if len(blocked) > 1 {
		body += l10n.Tn(len(blocked)-1, "\n另有 %d 次", len(blocked)-1)
	}
	st.notifyApp(c.AppID, title, body)
}

// toastHost fits an address on one line of a notification by dropping its
// leading labels: nw-umwatson.events.data.microsoft.com → …events.data.microsoft.com.
func toastHost(d string) string {
	const max = 30
	cut := false
	for len(d) > max && strings.Count(d, ".") >= 2 {
		d = d[strings.IndexByte(d, '.')+1:]
		cut = true
	}
	if cut {
		return "…" + d
	}
	return d
}

// notifyApp shows a notification with the app's own icon (the balloon's
// large icon on Windows); clicking it opens the app's page.
func (st *state) notifyApp(appID, title, body string) {
	path := st.appPath(appID)
	go func() {
		var img []byte
		if p := bundlePath(path); p != "" {
			img, _ = mygo.Shell.FileIcon(sysicon.Source(p), 96)
		}
		mygo.NewNotification(mygo.NotificationOptions{ID: "app:" + appID, Title: title, Body: body, Silent: true, Image: img}).Show()
	}()
}

// deniedTries counts blocked connections of apps the user switched off,
// to tell them once when such an app keeps trying (a feature of it may
// be broken because of Trafend).
var (
	deniedTries = map[string][]time.Time{}
	deniedTold  = map[string]time.Time{}
)

// watchDenied: an app the user denied tried 5 times within 2 minutes →
// one notification per app per 6 hours, which leads to its switch.
func (st *state) watchDenied(cs []apitypes.Connection) {
	if st.win == nil {
		return
	}
	now := time.Now()
	for _, c := range cs {
		if c.Verdict != "block" || c.Reason.Decider != apitypes.DeciderAppOff || c.AppID == "" {
			continue
		}
		ts := append(deniedTries[c.AppID], now)
		for len(ts) > 0 && now.Sub(ts[0]) > 2*time.Minute {
			ts = ts[1:]
		}
		deniedTries[c.AppID] = ts
		if len(ts) >= 5 && now.Sub(deniedTold[c.AppID]) > 6*time.Hour {
			deniedTold[c.AppID] = now
			st.notifyApp(c.AppID, l10n.Tf("%s 多次尝试联网", c.AppName),
				l10n.T("已被拒绝。如功能异常，点此重新允许"))
		}
	}
}

// toastHost shows lobe toasts; it is drawn once per frame.
func (st *state) toastHost(c *ui.Context) {
	st.ctx = c
	st.toastFn = func(title, desc string) {
		feedback.ShowToast(c, feedback.ToastProps{Title: title, Description: desc})
	}
	st.undoFn = func(title string, undo func()) {
		feedback.ShowToast(c, feedback.ToastProps{ID: "undo", Title: title, Action: l10n.T("撤销"), OnAction: undo})
	}
	st.alertFn = func(title, desc string, look func()) {
		feedback.ShowToast(c, feedback.ToastProps{ID: "probe", Type: feedback.ToastError, Title: title, Description: desc,
			Timeout: 15 * time.Second, Action: l10n.T("查看"), OnAction: look})
	}
	feedback.ToastHost(c, feedback.ToastHostProps{})
}

// shortReason is why, in a word or two, where the address is shown
// already: which list and which entry are for the record's details.
func shortReason(r apitypes.Reason) string {
	switch r.List {
	case apitypes.ListAds:
		return l10n.T("广告与追踪")
	case apitypes.ListMalware:
		return l10n.T("恶意网站")
	case apitypes.ListAdult:
		return l10n.T("成人内容")
	}
	return r.Text
}
