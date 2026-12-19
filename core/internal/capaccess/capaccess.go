// Package capaccess reads which apps used the camera, the microphone and
// the location lately. Windows records each use itself (the privacy
// indicator in the taskbar is drawn from the same record): per user, per
// capability, per app, when the use last started and stopped. Trafend only
// reads it. macOS keeps no such record: Control Center logs what its
// privacy indicators in the menu bar show (camera, microphone, screen
// recording, location), the log keeps that only about an hour, so the
// core follows it and keeps the uses itself (Watcher).
package capaccess

import (
	"slices"
	"strings"
	"time"

	"trafend.local/core/pkg/l10n"
)

// The capabilities, as Windows names their keys.
const (
	Webcam     = "webcam"
	Microphone = "microphone"
	Location   = "location"
	// Screen is screen recording (macOS only).
	Screen = "screen"
)

// Caps are the capabilities Windows records, read in this order.
var Caps = []string{Webcam, Microphone, Location}

// display is the display order of every capability.
var display = []string{Webcam, Microphone, Screen, Location}

// Entry is one app's record for one capability, as Windows keeps it.
type Entry struct {
	Cap      string
	Key      string // the app's key name: a package family name, or a path with # for \
	Packaged bool
	Start    uint64 // FILETIME of the last use's start; 0: never
	Stop     uint64 // FILETIME of its end; 0 with a start: in use now
}

// Use is one capability an app used.
type Use struct {
	Cap    string
	Start  time.Time
	Stop   time.Time // zero while in use
	Active bool
}

// App is an app with the capabilities it used.
type App struct {
	Name     string
	Path     string // the program, for desktop apps
	Package  string // the package family name, for Store apps
	Packaged bool
	BundleID string // macOS: the app's bundle identifier
	Uses     []Use
	Last     time.Time // the latest use
}

// Using reports the capabilities in use now.
func (a App) Using() []string {
	var out []string
	for _, u := range a.Uses {
		if u.Active {
			out = append(out, u.Cap)
		}
	}
	return out
}

// Used reports whether the app used cap (any time in the record).
func (a App) Used(cap string) bool {
	return slices.ContainsFunc(a.Uses, func(u Use) bool { return u.Cap == cap })
}

// filetimeEpoch is 1601-01-01 in Unix 100-nanosecond intervals.
const filetimeEpoch = 116444736000000000

// FileTime converts a Windows FILETIME (100 ns since 1601) to a time; 0
// and values before 1970 are zero.
func FileTime(ft uint64) time.Time {
	if ft <= filetimeEpoch {
		return time.Time{}
	}
	d := ft - filetimeEpoch
	return time.Unix(int64(d/1e7), int64(d%1e7)*100)
}

// DecodePath turns a NonPackaged key name back into a path: Windows writes
// the program's path with # for each \ ("C:#Program Files#Zoom#Zoom.exe").
func DecodePath(key string) string { return strings.ReplaceAll(key, "#", `\`) }

// PackageName is a Store app's readable name from its family name:
// "Microsoft.WindowsCamera_8wekyb3d8bbwe" → "WindowsCamera",
// "5319275A.WhatsAppDesktop_cv1g1gvanyjgm" → "WhatsAppDesktop".
func PackageName(family string) string {
	name, _, _ := strings.Cut(family, "_")
	if i := strings.LastIndexByte(name, '.'); i >= 0 && i < len(name)-1 {
		name = name[i+1:]
	}
	return name
}

// exeName is a program's file name without .exe.
func exeName(path string) string {
	base := path
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	if len(base) > 4 && strings.EqualFold(base[len(base)-4:], ".exe") {
		base = base[:len(base)-4]
	}
	return base
}

// Build groups the records by app: apps with a use since since, latest
// first. The same app recorded by several users is one, with each
// capability's latest use.
func Build(entries []Entry, since time.Time) []App {
	byKey := map[string]*App{}
	var order []string
	for _, e := range entries {
		start := FileTime(e.Start)
		if start.IsZero() {
			continue // allowed, never used
		}
		u := Use{Cap: e.Cap, Start: start, Stop: FileTime(e.Stop)}
		u.Active = e.Stop == 0 || u.Stop.Before(u.Start)
		if u.Active {
			u.Stop = time.Time{}
		}
		if !u.Active && u.Stop.Before(since) {
			continue // in use counts however long ago it began
		}
		k := strings.ToLower(e.Key)
		a := byKey[k]
		if a == nil {
			a = &App{Packaged: e.Packaged}
			if e.Packaged {
				a.Package, a.Name = e.Key, PackageName(e.Key)
			} else {
				a.Path = DecodePath(e.Key)
				a.Name = exeName(a.Path)
			}
			byKey[k] = a
			order = append(order, k)
		}
		if i := slices.IndexFunc(a.Uses, func(x Use) bool { return x.Cap == u.Cap }); i >= 0 {
			if newer(u, a.Uses[i]) {
				a.Uses[i] = u
			}
		} else {
			a.Uses = append(a.Uses, u)
		}
	}
	out := make([]App, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return finish(out)
}

// finish puts each app's uses in display order, notes its latest use and
// sorts the apps: in use first, then the latest.
func finish(out []App) []App {
	for i := range out {
		a := &out[i]
		slices.SortFunc(a.Uses, func(x, y Use) int { return capIndex(x.Cap) - capIndex(y.Cap) })
		for _, u := range a.Uses {
			t := u.Stop
			if u.Active {
				t = u.Start
			}
			if t.After(a.Last) {
				a.Last = t
			}
		}
	}
	slices.SortStableFunc(out, func(x, y App) int {
		ax, ay := len(x.Using()) > 0, len(y.Using()) > 0
		if ax != ay {
			if ax {
				return -1
			}
			return 1
		}
		return y.Last.Compare(x.Last)
	})
	return out
}

// capIndex is a capability's place in the display order (unknown last).
func capIndex(c string) int {
	if i := slices.Index(display, c); i >= 0 {
		return i
	}
	return len(display)
}

// newer: in use beats ended; else the later start.
func newer(a, b Use) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Start.After(b.Start)
}

// meetingApps call, meet and stream: using the camera or microphone while
// sending a lot is what they are for (by program name, lower case).
var meetingApps = map[string]bool{
	"zoom": true, "teams": true, "ms-teams": true, "msteams": true, "wemeetapp": true, "wemeet": true, "wmexternal": true,
	"feishu": true, "lark": true, "dingtalk": true, "wechat": true, "weixin": true, "wechatappex": true, "qq": true, "tim": true,
	"discord": true, "skype": true, "slack": true, "whatsapp": true, "telegram": true, "line": true, "webex": true,
	"ciscowebexstart": true, "atmgr": true, "gotomeeting": true, "obs64": true, "obs": true, "streamlabs": true,
	"chrome": true, "msedge": true, "firefox": true, "brave": true, "opera": true, "vivaldi": true, "360se": true,
	"360chrome": true, "qqbrowser": true, "sogouexplorer": true, "msedgewebview2": true, "lw_voip": true,
}

// macMeeting are macOS apps that call, meet, stream or record, and
// browsers, by bundle ID (lower case); a key ending in "." takes every ID
// that starts with it.
var macMeeting = []string{
	"us.zoom.", "com.microsoft.teams", "com.microsoft.teams2", "com.tencent.meeting", "com.tencent.xinwechat", "com.tencent.qq",
	"com.tencent.tim", "com.tencent.wemeet", "com.electron.lark", "com.bytedance.", "com.alibaba.dingtalkmac",
	"com.hnc.discord", "com.skype.", "com.tinyspeck.slackmacgap", "net.whatsapp.", "desktop.whatsapp",
	"ru.keepcoder.telegram", "org.telegram.", "jp.naver.line.", "com.cisco.webex", "cisco-systems.spark",
	"com.logmein.", "com.obsproject.", "com.loom.", "com.apple.facetime", "com.apple.photobooth",
	"com.apple.quicktimeplayerx", "com.apple.screencaptureui", "com.apple.screenshot", "com.google.chrome",
	"com.apple.safari", "org.mozilla.", "com.microsoft.edgemac", "com.brave.", "com.operasoftware.",
	"com.vivaldi.", "company.thebrowser.", "org.chromium.",
}

// Meeting reports a calling, meeting or streaming app, or a browser (web
// meetings), by its program, package name or bundle ID.
func (a App) Meeting() bool {
	if a.BundleID != "" {
		id := strings.ToLower(a.BundleID)
		for _, m := range macMeeting {
			if id == m || strings.HasSuffix(m, ".") && strings.HasPrefix(id, m) || strings.HasPrefix(id, m+".") {
				return true
			}
		}
		return false
	}
	if a.Packaged {
		n := strings.ToLower(a.Package)
		for _, w := range []string{"teams", "zoom", "whatsapp", "skype", "telegram", "discord", "camera"} {
			if strings.Contains(n, w) {
				return true
			}
		}
		return false
	}
	return meetingApps[strings.ToLower(exeName(a.Path))]
}

// CapText is a capability's name for people.
var CapText = map[string]string{Webcam: l10n.N("摄像头"), Microphone: l10n.N("麦克风"), Location: l10n.N("位置"), Screen: l10n.N("屏幕录制")}
