package risk

import (
	goruntime "runtime"
	"strings"
	"time"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Capture is an app that used the camera or the microphone lately.
type Capture struct {
	Key      string // the app's ID, else its program or package
	App      string // Trafend's app ID, when it knows the program
	Name     string
	Path     string
	Using    []string  // in use now: "webcam", "microphone"
	Used     []string  // in the last 7 days
	Since    time.Time // when the use now began
	Last     time.Time // the latest use
	Meeting  bool      // a meeting, call or streaming app, or a browser
	Unsigned bool      // a desktop program without a signature
	Upload   int64     // bytes it sent in about the last hour
}

// CaptureUpload is how much sent in about an hour, with the microphone or
// camera on, is a lot (scaled like the other thresholds).
const CaptureUpload = 20 * mb

// capWord says a capability in the middle of a sentence.
func capWord(c string) string {
	if c == "webcam" {
		return l10n.C("inline", "摄像头")
	}
	return l10n.C("inline", "麦克风")
}

func capsText(caps []string) string {
	var ws []string
	for _, c := range []string{"webcam", "microphone"} {
		for _, x := range caps {
			if x == c {
				ws = append(ws, capWord(c))
			}
		}
	}
	if len(ws) == 2 {
		return l10n.Tf("%s和%s", ws[0], ws[1])
	}
	return strings.Join(ws, "")
}

// CaptureFindings: a program not made for calls recording while it sends
// a lot, and an unsigned program, or one run from Downloads or a
// temporary folder, that used the camera or microphone. Only told.
func CaptureFindings(cs []Capture, alerts string) []apitypes.RiskFinding {
	m := 1.0
	switch alerts {
	case "few":
		m = 2
	case "many":
		m = 0.5
	}
	var out []apitypes.RiskFinding
	for _, c := range cs {
		on := capsText(c.Using)
		if on != "" && !c.Meeting && float64(c.Upload) >= CaptureUpload*m {
			out = append(out, apitypes.RiskFinding{ID: "capture:upload:" + c.Key, Kind: "capture", Level: "notice",
				AppID: c.App, AppName: c.Name, Path: c.Path,
				Title:    l10n.Tf("正在使用%s并大量上传", on),
				Detail:   l10n.Tf("约 1 小时内上传 %s", Size(c.Upload)),
				Evidence: []string{l10n.Tf("程序：%s", c.Path), l10n.Tf("%s使用中，开始于 %s", on, c.Since.Local().Format("15:04"))},
				Advice:   l10n.Tf("录音、录像和直播软件会这样做。如果你没有在用它录制或通话，请核实这个程序，必要时拒绝它联网，并在系统设置的隐私权限中关闭它的%s权限。", on)})
		}
		used := capsText(c.Used)
		if used == "" || c.Path == "" {
			continue
		}
		where, level := location(apitypes.App{Path: c.Path})
		if level != "notice" {
			where = ""
		}
		if !c.Unsigned && where == "" {
			continue
		}
		title := l10n.Tf("无签名程序使用过%s", used)
		if where != "" {
			title = l10n.Tf("从%s运行的程序使用过%s", where, used)
			if c.Unsigned {
				title = l10n.Tf("从%s运行的无签名程序使用过%s", where, used)
			}
		}
		out = append(out, apitypes.RiskFinding{ID: "capture:origin:" + c.Key, Kind: "capture", Level: "notice",
			AppID: c.App, AppName: c.Name, Path: c.Path,
			Title:    title,
			Detail:   l10n.Tf("%s · 最近一次 %s", c.Name, c.Last.Local().Format(l10n.T("1 月 2 日 15:04"))),
			Evidence: []string{l10n.Tf("程序：%s", c.Path)},
			Advice:   l10n.Tf(privacyAdvice(), used)})
	}
	return out
}

// privacyAdvice is the advice for an unsigned program that used the
// camera or the microphone, with where the system keeps the permission.
func privacyAdvice() string {
	if goruntime.GOOS == "darwin" {
		return l10n.T("正规软件通常带有数字签名并安装在「应用程序」文件夹。如不认识此程序，请在「系统设置 → 隐私与安全性」中关闭它的%s权限，拒绝它联网并查杀病毒。")
	}
	return l10n.T("正规软件通常带有数字签名并安装在程序目录。如不认识此程序，请在「设置 → 隐私和安全性」中关闭它的%s权限，拒绝它联网并查杀病毒。")
}
