package main

import (
	"fmt"
	"math/rand/v2"

	"github.com/egoist/mygo/ui"
)

// app 是列表里的一个应用。会独立变化的字段各自是一个 Signal，
// 这样某一行的开关或流量变化时只重绘那一行。
type app struct {
	ID      int
	Name    string
	Vendor  string
	Allowed *ui.Signal[bool]
	Bytes   *ui.Signal[int64] // 今日流量
	Blocked *ui.Signal[int]   // 今日拦截次数
}

// logEntry 是记录页的一行（人话）。
type logEntry struct {
	ID      int
	App     string
	Domain  string
	Blocked bool
	Reason  string
	Minutes int // 多少分钟前
}

var (
	baseNames = []string{
		"微信", "QQ", "钉钉", "飞书", "企业微信", "Safari", "Chrome", "Firefox", "Edge", "Zoom",
		"腾讯会议", "网易云音乐", "QQ音乐", "Spotify", "Steam", "Discord", "Slack", "Telegram", "WhatsApp", "Notion",
		"VS Code", "Xcode", "Docker", "GitHub Desktop", "Figma", "Photoshop", "Lightroom", "Final Cut Pro", "百度网盘", "阿里云盘",
		"迅雷", "WPS Office", "Microsoft Word", "Excel", "PowerPoint", "OneDrive", "Dropbox", "iCloud", "邮件", "日历",
	}
	// baseVendors 与 baseNames 一一对应。
	baseVendors = []string{
		"Tencent", "Tencent", "Alibaba", "ByteDance", "Tencent", "Apple", "Google", "Mozilla", "Microsoft", "Zoom",
		"Tencent", "NetEase", "Tencent", "Spotify", "Valve", "Discord", "Salesforce", "Telegram", "Meta", "Notion Labs",
		"Microsoft", "Apple", "Docker", "GitHub", "Figma", "Adobe", "Adobe", "Apple", "Baidu", "Alibaba",
		"Xunlei", "Kingsoft", "Microsoft", "Microsoft", "Microsoft", "Microsoft", "Dropbox", "Apple", "Apple", "Apple",
	}
	domains = []string{
		"weixin.qq.com", "ads.doubleclick.net", "api.github.com", "telemetry.example.com", "cdn.jsdelivr.net",
		"tracker.analytics.io", "update.microsoft.com", "pagead2.googlesyndication.com", "music.163.com", "zoom.us",
	}
)

// makeApps 生成 n 个假应用，用来压测长列表。
func makeApps(n int) []*app {
	r := rand.New(rand.NewPCG(1, 2))
	apps := make([]*app, n)
	for i := range n {
		name := baseNames[i%len(baseNames)]
		if i >= len(baseNames) {
			name = fmt.Sprintf("%s Helper %d", name, i/len(baseNames))
		}
		apps[i] = &app{
			ID:      i + 1,
			Name:    name,
			Vendor:  baseVendors[i%len(baseVendors)],
			Allowed: ui.NewSignal(r.IntN(10) > 0),
			Bytes:   ui.NewSignal(int64(r.ExpFloat64() * 80 * (1 << 20))),
			Blocked: ui.NewSignal(r.IntN(40)),
		}
	}
	return apps
}

func makeLog(n int) []logEntry {
	r := rand.New(rand.NewPCG(3, 4))
	out := make([]logEntry, n)
	for i := range n {
		blocked := r.IntN(3) == 0
		reason := ""
		if blocked {
			reason = []string{"广告与追踪列表", "恶意网站列表", "你关闭了它的联网"}[r.IntN(3)]
		}
		out[i] = logEntry{
			ID:      i + 1,
			App:     baseNames[r.IntN(len(baseNames))],
			Domain:  domains[r.IntN(len(domains))],
			Blocked: blocked,
			Reason:  reason,
			Minutes: i / 3,
		}
	}
	return out
}

// hourly 返回今天 24 小时每小时的拦截次数（假数据）。
func hourly() []float64 {
	r := rand.New(rand.NewPCG(5, 6))
	v := make([]float64, 24)
	for h := range v {
		base := 5.0
		if h >= 9 && h <= 22 {
			base = 40
		}
		v[h] = base + r.Float64()*base
	}
	return v
}

func humanBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(b)/(1<<10))
	}
	return fmt.Sprintf("%d B", b)
}
