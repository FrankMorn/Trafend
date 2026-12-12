package main

import (
	"context"
	"log"
	goruntime "runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/l10n"
)

// Updates of the app itself (mygo.Updater): `mygo build` signs an archive
// of each release and a manifest, which the GitHub release of the version
// serves (updates in mygo.json). The app checks a minute after it starts,
// then every 6 hours, says so when there is a newer version, and installs
// it only when asked: the new Trafend.app replaces this one and starts in
// its place. On macOS the new bundle carries its system extension, which
// the app activates at launch, as after any rebuild (updateSysext): macOS
// swaps it in without asking.

const (
	updateFirst = time.Minute
	updateEvery = 6 * time.Hour
)

type updateState struct {
	started  time.Time
	checkAt  time.Time    // last check
	checking bool         // a check is running
	found    *mygo.Update // a newer version, or nil
	err      string       // what went wrong last, for the settings page
	busy     bool         // downloading and installing
	got, of  int64        // progress of the download
	notified string       // the version the notification was shown for
}

// updatesEnabled reports whether this build can update itself: a release
// build with updates configured, installed where it can write.
func (st *state) updatesEnabled() bool {
	return st.win != nil && mygo.Updater.Enabled()
}

// maybeCheckUpdate checks for a newer version when it is time to.
func (st *state) maybeCheckUpdate() {
	u := &st.upd
	if u.started.IsZero() {
		u.started = time.Now()
	}
	if u.checking || u.busy || !st.updatesEnabled() {
		return
	}
	switch {
	case u.checkAt.IsZero() && time.Since(u.started) < updateFirst:
		return
	case !u.checkAt.IsZero() && time.Since(u.checkAt) < updateEvery:
		return
	}
	st.checkUpdate(false)
}

// checkUpdate asks the update feed for a newer version; by hand, it says
// what it found.
func (st *state) checkUpdate(byHand bool) {
	u := &st.upd
	if u.checking || u.busy {
		return
	}
	u.checking, u.err = true, ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		found, err := mygo.Updater.Check(ctx)
		st.postUI(func() {
			u.checking, u.checkAt = false, time.Now()
			if err != nil {
				log.Printf("update check: %v", err)
				u.err = l10n.T("没能检查更新，请检查网络后再试")
				if byHand {
					st.toast(l10n.T("没能检查更新"), l10n.T("请检查网络后再试"))
				}
				return
			}
			u.found = found
			switch {
			case found == nil && byHand:
				st.toast(l10n.T("已经是最新版本"), "Trafend "+mygo.App.Version())
			case found != nil && u.notified != found.Version:
				u.notified = found.Version
				mygo.NewNotification(mygo.NotificationOptions{ID: "update", Title: l10n.Tf("Trafend %s 可以更新了", found.Version),
					Body: l10n.T("打开 Trafend，点「更新并重启」，只需几秒。"), Silent: true}).Show()
			}
			st.trayChanged()
		})
	}()
}

// installUpdate downloads the update, checks its signature, puts the new
// app in place of this one and starts it.
func (st *state) installUpdate() {
	u := &st.upd
	if u.found == nil || u.busy {
		return
	}
	up := u.found
	u.busy, u.got, u.of, u.err = true, 0, 0, ""
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := up.Install(ctx, func(got, of int64) {
			st.postUI(func() { u.got, u.of = got, of })
		})
		st.postUI(func() {
			u.busy = false
			if err != nil {
				log.Printf("update install: %v", err)
				u.err = l10n.Tf("更新没装上：%s", err.Error())
				st.toast(l10n.T("更新没装上"), l10n.T("可以稍后再试，或从 GitHub 下载新版安装"))
				return
			}
			mygo.App.Relaunch()
		})
	}()
}

// updateLabel is the button that installs the update, with its progress.
func (st *state) updateLabel() string {
	u := &st.upd
	switch {
	case u.busy && u.of > 0:
		return l10n.Tf("正在下载 %d%%…", u.got*100/u.of)
	case u.busy:
		return l10n.T("正在更新…")
	}
	return l10n.T("更新并重启")
}

// updateBanner tells about a newer version on the overview.
func (st *state) updateBanner(c *ui.Context) {
	u := &st.upd
	if u.found == nil {
		return
	}
	ui.Column(c).Gap(8).Margin(0, 0, 24, 0).Children(func() {
		how := l10n.T("更新只需几秒：装好后 Trafend 自动重启，保护不会中断。")
		if goruntime.GOOS == "windows" {
			how = l10n.T("更新只需几秒：装好后 Trafend 自动重启，再请你同意一次，更新后台服务。")
		}
		feedback.Alert(c, l10n.Tf("Trafend %s 可以更新了", u.found.Version), feedback.AlertProps{Type: feedback.Info,
			Description: how + notesLine(u.found.Notes)})
		ui.Row(c).Children(func() {
			if action.Button(c, st.updateLabel(), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
				st.installUpdate()
			}
		})
	})
}

// updateField is the version and the update button in the settings.
func (st *state) updateField(c *ui.Context, fld func(name, label, desc string, value any, body func())) {
	u := &st.upd
	ver := mygo.App.Version()
	var desc string
	switch {
	case !st.updatesEnabled():
		desc = l10n.Tf("Trafend %s。这个版本不能自己更新（开发版，或装在了没有写权限的位置）", ver)
	case u.found != nil:
		desc = l10n.Tf("Trafend %s，可以更新到 %s", ver, u.found.Version) + notesLine(u.found.Notes)
	case u.err != "":
		desc = l10n.Tf("Trafend %s。%s", ver, u.err)
	case !u.checkAt.IsZero():
		desc = l10n.Tf("Trafend %s，已是最新（%s 检查过）", ver, u.checkAt.Format("15:04"))
	default:
		desc = l10n.Tf("Trafend %s。每 6 小时自动检查一次新版本", ver)
	}
	fld("update", l10n.T("版本"), desc, "", func() {
		if !st.updatesEnabled() {
			return
		}
		if u.found != nil {
			if action.Button(c, st.updateLabel(), action.ButtonProps{Variant: action.Primary, Size: theme.Small}).Clicked() {
				st.installUpdate()
			}
			return
		}
		label := l10n.T("检查更新")
		if u.checking {
			label = l10n.T("正在检查…")
		}
		if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() {
			st.checkUpdate(true)
		}
	})
}

// notesLine is the first line of the release notes (Markdown), after a
// line break.
func notesLine(notes string) string {
	for _, l := range strings.Split(notes, "\n") {
		l = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "-*#"))
		if l != "" {
			return "\n" + l
		}
	}
	return ""
}
